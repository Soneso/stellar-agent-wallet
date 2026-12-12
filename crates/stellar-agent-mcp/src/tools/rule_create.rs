//! `stellar_rule_create` and `stellar_rule_create_commit` MCP tools
//! (Package D, GH issue #8).
//!
//! Simulate-then-commit pair letting an MCP agent PROPOSE an OZ
//! `add_context_rule` installation — including rules whose signer sets
//! contain human passkeys — without ever holding rule-write authority.
//!
//! `stellar_rule_create` resolves the full rule definition (context, name,
//! expiry, signers, policies, auth_rule_ids), runs the SAME wasm-hash pin
//! check `install_rule` runs, simulates via
//! [`stellar_agent_smart_account::managers::rules::ContextRuleManager::simulate_install_rule`],
//! mints the domain-separated `proposal_sha256` digest, and parks the FULLY
//! RESOLVED snapshot as an `ApprovalKind::RuleProposalSimulated` pending
//! approval through the shared rule-creation coordinator. The coordinator
//! reconstructs the stored request and checks its digest before
//! `stellar_rule_create_commit` verifies the operator's HMAC
//! attestation over that digest (via the dedicated
//! `PendingApprovalStore::verify_rule_proposal_gate` — the shared pay/claim
//! `verify_attestation_gate` is NOT used here and its `other =>` fallback
//! continues to reject this kind). After consent drains and signer acquisition,
//! the coordinator runs local preflight, persists both markers and the consumed
//! tombstone, releases both locks, and calls the existing installation engine.
//!
//! # Why no envelope_xdr / nonce_mint
//!
//! Unlike `stellar_pay` / `stellar_claim`, there is no unsigned envelope
//! handed from simulate to commit: `install_rule` re-derives and resubmits
//! the `add_context_rule` invocation itself at commit time. The pending
//! approval's `approval_nonce` is therefore the SOLE identifier binding a
//! commit call to a specific proposal — `approval_nonce` is a REQUIRED
//! (never optional) field on [`StellarRuleCreateCommitArgs`], unlike
//! pay/claim's optional `approval_nonce` (which is only present on the
//! `RequireApproval` policy path).
//!
//! # Credential resolution at propose time
//!
//! A `signers: [{ kind: "webauthn", credential_name }]` entry is resolved
//! into raw bytes (`pubkey_65 || credential_id`, the OZ canonical WebAuthn
//! verifier layout) AT PROPOSE TIME via the profile's passkey store and the
//! `VerifierRegistry` — never at commit. This freezes exactly what the
//! operator will see and closes the uncompletable-flow class (a credential
//! NAME reference resolved at commit time could point at a renamed/deleted
//! credential by then).
//!
//! # Mainnet write defence
//!
//! On a direct call with an unhalted mainnet server,
//! both tools refuse the server context before parsing with a
//! `network.mainnet_write_forbidden` business envelope.
//! On a direct call with a non-mainnet, unhalted server and an unprotected
//! profile, both tools refuse a `stellar:mainnet` `chain_id` with JSON-RPC
//! error -32602, whose message starts with `network.mainnet_write_forbidden`.
//! On the toolset route and on a halted or protected profile, an earlier
//! refusal can answer first. The toolset proposal route on an unhalted mainnet server
//! can answer `policy.deny.no_matching_rule` first.
//! These mainnet refusals match every other smart-account
//! write surface (`stellar-agent smart-account rules create`, `add-policy`,
//! etc.). `stellar_rule_create` refuses at propose time, before any RPC
//! call; `stellar_rule_create_commit` refuses AGAIN at commit time as
//! defense in depth — it does not rely solely on the propose-time refusal,
//! since a commit call's `chain_id` is caller-supplied and independent of
//! whatever chain_id a (possibly different) propose call used.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_core::approval::rule_proposal::{
    ContextRuleProposalSnapshot, RULE_PROPOSAL_MAX_AUTH_RULE_IDS, RuleProposalContextType,
    RuleProposalPolicy, RuleProposalSigner,
};
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::approval::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, RuleProposalGateError, open_with_retry,
};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::audit_log::{ExecutableRefPin, WasmHashPin};
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::keyring::enrolled_keyring_signer_sync as enrolled_keyring_signer;
use stellar_agent_smart_account::error::SaError;
use stellar_agent_smart_account::managers::credentials::{
    CredentialsManager, webauthn_signer_key_data,
};
use stellar_agent_smart_account::managers::rule_creation::{
    RuleCreation, RuleCreationError, RuleCreationOutput, RuleInstallRequest, RuleProposalIdentity,
    RuleProposalSpend, coordinate_rule_creation,
};
use stellar_agent_smart_account::managers::rules::{
    ContextRuleDefinition, ContextRuleManager, ContextRulePolicy, ContextRuleSignerInput,
    DELEGATED_SIGNER_ADDRESS_REASON, OZ_MAX_EXTERNAL_KEY_SIZE, OZ_MAX_NAME_SIZE, OZ_MAX_POLICIES,
    OZ_MAX_SIGNERS, RuleContext, RuleContextSurface, RuleDefinitionError, SignerInputFault,
    check_rule_signer_count, parse_c_strkey_to_smart_account, parse_delegated_signer_address,
};
use stellar_agent_smart_account::managers::signers::SignersManager;
use stellar_agent_smart_account::spending_limit_policy::{
    build_spending_limit_install_param, ensure_call_contract_context_for_spending_limit,
    ensure_valid_spending_limit_params,
};
use stellar_agent_smart_account::verifiers::VerifierRegistry;
use stellar_xdr::{Limits, ReadXdr as _, ScVal, WriteXdr as _};

use crate::server::WalletServer;
use crate::tools::common::{DispatchOutcome, approval_rejected_error, load_attestation_key};
use crate::tools::rules::{context_rule_manager_config, signers_manager_config};

/// Default submission-equivalent timeout (simulate + submit) in seconds.
const DEFAULT_TIMEOUT_SECONDS: u64 = 60;

/// Default `auth_rule_ids` when the caller omits the field: the
/// constructor-installed bootstrap rule (rule ID `0`) from `accounts
/// deploy-c`. Mirrors the CLI `smart-account rules create` default.
fn default_auth_rule_ids() -> Vec<u32> {
    vec![0]
}

// ─────────────────────────────────────────────────────────────────────────────
// Argument grammar
// ─────────────────────────────────────────────────────────────────────────────

/// One signer entry in `stellar_rule_create`'s `signers` array.
///
/// - `delegated`: a G-strkey (an ed25519-keyed account delegate) or a
///   C-strkey (a contract delegate, whose own authorization decides). Only
///   an account delegate is the ed25519 fallback signer of a passkey rule.
/// - `external`: raw escape hatch — an explicit verifier C-strkey and
///   hex-encoded `pubkey_data`, passed through unresolved (mirrors the
///   `raw` policy-kind precedent: a typed convenience path plus a raw
///   passthrough for signer shapes the typed resolvers don't cover).
/// - `webauthn`: a passkey credential name, resolved into
///   `pubkey_65 || credential_id` bytes at propose time via the profile's
///   passkey store and the `VerifierRegistry`.
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", tag = "kind", rename_all = "snake_case")]
pub enum RuleCreateSignerArg {
    /// Delegated signer: an ed25519 account or a contract.
    Delegated {
        /// G-strkey of an account, or C-strkey of a contract.
        address: String,
    },
    /// Raw `External` signer: explicit verifier + hex pubkey_data.
    External {
        /// Verifier-contract C-strkey.
        verifier: String,
        /// Hex-encoded verifier-specific public-key bytes.
        pubkey_data_hex: String,
    },
    /// WebAuthn passkey co-signer, resolved by credential name.
    Webauthn {
        /// Name as stored via `credentials add-passkey`.
        credential_name: String,
    },
}

/// One policy entry in `stellar_rule_create`'s `policies` array.
///
/// - `raw`: operator-facing escape hatch — an explicit policy C-strkey and
///   base64 (URL-safe, no padding) XDR `ScVal` install parameter, passed
///   through unvalidated.
/// - `spending_limit`: typed spending-limit policy. Resolves the deployed
///   OZ spending-limit policy from the `VerifierRegistry` (or the
///   `policy_address` override), builds the `SpendingLimitAccountParams`
///   install param from `limit_stroops` + `period_ledgers`, and refuses
///   non-`CallContract` rules (OZ `install` rejects them with
///   `OnlyCallContractAllowed`).
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", tag = "kind", rename_all = "snake_case")]
pub enum RuleCreatePolicyArg {
    /// Raw passthrough.
    Raw {
        /// Policy-contract C-strkey.
        policy_address: String,
        /// Base64 (URL-safe, no padding) XDR `ScVal` install parameter.
        install_param_xdr_b64: String,
    },
    /// Typed spending-limit policy.
    SpendingLimit {
        /// Spending limit in stroops, as a decimal string.
        ///
        /// Wire type is `String`, not `i128`: the toolset dispatcher routes
        /// tool args through `serde_json::from_value` on an already-parsed
        /// `serde_json::Value`, which does not support `i128`/`u128`
        /// deserialisation (a `serde_json` limitation distinct from parsing
        /// i128 directly from a JSON token stream). Decimal-string is the
        /// established wire convention for i128 quantities in this codebase.
        limit_stroops: String,
        /// Rolling-window length in ledgers.
        period_ledgers: u32,
        /// Optional policy-contract C-strkey override; defaults to the
        /// network's registered spending-limit policy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        policy_address: Option<String>,
    },
}

/// Arguments for the `stellar_rule_create` (propose) MCP tool.
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarRuleCreateArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// Smart-account contract C-strkey to install the rule on.
    pub smart_account: String,

    /// Context the rule authorizes. Accepted forms:
    /// `"default"`, `"call-contract:<C-strkey>"`,
    /// `"create-contract:<64-hex-wasm-hash>"`. Defaults to `"default"`.
    #[serde(default = "default_context_arg")]
    pub context: String,

    /// Operator-facing rule name. OZ length cap (20 bytes) enforced.
    pub name: String,

    /// Optional ledger sequence at which the rule expires. `None` (or
    /// omitted) means permanent.
    #[serde(default)]
    pub valid_until: Option<u32>,

    /// Signer set. At least one entry required. OZ `MAX_SIGNERS = 15` cap
    /// enforced client-side before any RPC round-trip.
    pub signers: Vec<RuleCreateSignerArg>,

    /// Policy set. OZ `MAX_POLICIES = 5` cap enforced client-side.
    #[serde(default)]
    pub policies: Vec<RuleCreatePolicyArg>,

    /// One to eight auth rule ids whose signers authorize this install. Defaults to
    /// `[0]` (the bootstrap rule).
    #[serde(default = "default_auth_rule_ids")]
    pub auth_rule_ids: Vec<u32>,

    /// Opt-in to proposing a rule whose verifier or policy contract is
    /// mutable: it has an admin/owner key, or its executable is an
    /// owner-managed external reference. See `smart-account rules create
    /// --accept-mutable-verifier` for the on-chain rationale. For an external
    /// reference the pin records the owner, the tag and the resolved hash, and
    /// signing refuses when the owner repoints the tag, the reference changes
    /// or the executable kind changes; `accept_unknown_verifier` is also
    /// required when the resolved hash is outside the allowlist. An external
    /// reference with no live tag entry, an undecodable instance and a
    /// non-Wasm executable are refused with `sa.contract_instance_unsupported`
    /// regardless of this flag.
    #[serde(default)]
    pub accept_mutable_verifier: bool,

    /// Opt-in to proposing a rule whose verifier or policy wasm hash is not
    /// in the compile-time allowlist.
    #[serde(default)]
    pub accept_unknown_verifier: bool,

    /// Acknowledge that this rule has no delegated (ed25519) fallback
    /// signer: required when the signers include an `external` or `webauthn`
    /// entry and no `delegated` account
    /// (G-strkey); a contract delegate is not a fallback signer. Mirrors the
    /// CLI's `--accept-no-delegated-fallback` external-only refusal.
    #[serde(default)]
    pub accept_no_delegated_fallback: bool,
}

fn default_context_arg() -> String {
    "default".to_owned()
}

/// Arguments for the `stellar_rule_create_commit` (commit) MCP tool.
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarRuleCreateCommitArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// Wallet-issued approval nonce from the `stellar_rule_create` response.
    ///
    /// REQUIRED (unlike pay/claim's optional `approval_nonce`): the
    /// resolved rule definition lives ONLY in the pending-approval store —
    /// there is no `envelope_xdr` fallback carrying it.
    pub approval_nonce: String,

    /// HMAC-SHA256 attestation blob, URL-safe base64 no-pad encoded (32
    /// bytes). Required on every call. The commit verifies the operator
    /// attestation whatever the policy verdict.
    #[serde(default)]
    pub approval_attestation: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Rule-context grammar (delegates to shared `RuleContext::parse_spec`)
// ─────────────────────────────────────────────────────────────────────────────

fn parse_rule_context_arg(s: &str) -> Result<RuleContext, String> {
    RuleContext::parse_spec(s).map_err(|error| error.render_for(RuleContextSurface::McpField))
}

/// Renders a [`RuleContext`] back into its core-side
/// [`RuleProposalContextType`] (the snapshot representation).
fn context_type_to_snapshot(context: &RuleContext) -> Result<RuleProposalContextType, String> {
    match context {
        RuleContext::Default => Ok(RuleProposalContextType::Default),
        RuleContext::CallContract { contract } => {
            // `RuleContext::CallContract` always wraps `ScAddress::Contract`
            // (by construction: `parse_c_strkey_to_smart_account` /
            // `parse_rule_context_arg`'s `call-contract:<C-strkey>` arm are
            // the only producers). A non-Contract address is structurally
            // unreachable but handled defensively rather than panicking.
            let stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(bytes))) =
                contract
            else {
                return Err(
                    "call-contract target is not a Contract address (structurally unreachable)"
                        .to_owned(),
                );
            };
            let strkey = stellar_strkey::Contract(*bytes)
                .to_string()
                .as_str()
                .to_owned();
            Ok(RuleProposalContextType::CallContract { contract: strkey })
        }
        RuleContext::CreateContract { wasm_hash } => Ok(RuleProposalContextType::CreateContract {
            wasm_hash_hex: wasm_hash.iter().map(|b| format!("{b:02x}")).collect(),
        }),
        // `RuleContext` is `#[non_exhaustive]` (defined in
        // stellar-agent-smart-account); a future variant fails closed here
        // rather than silently falling through.
        other => Err(format!(
            "context: unrecognised RuleContext variant {other:?}"
        )),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Signer resolution
// ─────────────────────────────────────────────────────────────────────────────

/// Resolved signer set: both the typed smart-account representation (used
/// for simulate + digest) and the core snapshot representation (used for
/// storage), built together from the SAME source bytes so the two can never
/// drift.
#[derive(Debug)]
struct ResolvedSigners {
    typed: Vec<ContextRuleSignerInput>,
    snapshot: Vec<RuleProposalSigner>,
}

/// Maps shared definition faults to the tool's stable invalid-parameter messages.
fn rule_definition_error(error: RuleDefinitionError) -> rmcp::ErrorData {
    let message = match error {
        RuleDefinitionError::NoSigners => {
            "signers must be non-empty (at least one signer required)".to_owned()
        }
        RuleDefinitionError::TooManySigners { attempted } => format!(
            "signers must have at most {OZ_MAX_SIGNERS} entries (OZ MAX_SIGNERS), got {attempted}"
        ),
        RuleDefinitionError::NameEmpty => {
            format!("name must be 1-{OZ_MAX_NAME_SIZE} bytes, got 0 bytes")
        }
        RuleDefinitionError::NameTooLong { name_len } => {
            format!("name must be 1-{OZ_MAX_NAME_SIZE} bytes, got {name_len} bytes")
        }
        RuleDefinitionError::Signer {
            index,
            fault: SignerInputFault::KeyDataEmpty,
        } => format!("signers[{index}].pubkey_data_hex: decodes to empty key data"),
        RuleDefinitionError::Signer {
            index,
            fault: SignerInputFault::KeyDataTooLong { got },
        } => format!(
            "signers[{index}].pubkey_data_hex: decodes to {got} bytes, max is {OZ_MAX_EXTERNAL_KEY_SIZE} (OZ MAX_EXTERNAL_KEY_SIZE)"
        ),
        RuleDefinitionError::NoDelegatedFallback { .. } => {
            "validation.passkey_only_rule_no_delegated_fallback: this rule has no \
         delegated (ed25519) fallback signer; if the authenticator device is lost \
         the rule becomes permanently inaccessible. A contract delegate is not a \
         fallback signer. Pass accept_no_delegated_fallback=true to acknowledge."
                .to_owned()
        }
        other => other.to_string(),
    };
    rmcp::ErrorData::invalid_params(message, None)
}

/// Builds both install and snapshot representations before audit or dispatch.
fn build_rule_definition(
    args: &StellarRuleCreateArgs,
    context: RuleContext,
    server: &WalletServer,
) -> Result<
    (
        ContextRuleDefinition,
        Vec<RuleProposalSigner>,
        Vec<RuleProposalPolicy>,
    ),
    rmcp::ErrorData,
> {
    let signers = resolve_signers(&args.signers, server)?;
    let (policies, snapshot) = resolve_policies(
        &args.policies,
        &context,
        server.context.network_passphrase(),
    )?;
    let definition = ContextRuleDefinition::new_checked(
        context,
        args.name.clone(),
        args.valid_until,
        signers.typed,
        policies,
        args.accept_no_delegated_fallback,
    )
    .map_err(rule_definition_error)?;
    Ok((definition, signers.snapshot, snapshot))
}

/// Bounds the authorization ids before audit, dispatch, and simulation.
fn check_auth_rule_ids(ids: &[u32]) -> Result<(), rmcp::ErrorData> {
    if ids.is_empty() {
        return Err(rmcp::ErrorData::invalid_params(
            "auth_rule_ids must be non-empty",
            None,
        ));
    }
    if ids.len() > RULE_PROPOSAL_MAX_AUTH_RULE_IDS {
        return Err(rmcp::ErrorData::invalid_params(
            format!(
                "auth_rule_ids must have at most {RULE_PROPOSAL_MAX_AUTH_RULE_IDS} entries, got {}",
                ids.len()
            ),
            None,
        ));
    }
    Ok(())
}

/// Resolves `signers` into both representations, tagging `is_proposer` on
/// any `Delegated` entry whose address equals the agent's own MCP signing
/// identity (`profile.mcp_signer_default.account`).
///
/// Only `Delegated` signers can ever be the proposing agent's own key: the
/// agent signs via its keyring-held ed25519 secret, never via a WebAuthn
/// ceremony or an arbitrary raw external key.
#[allow(
    clippy::result_large_err,
    reason = "SaError::SignerSetDiverged carries full diagnostic state by design \
              (see stellar-agent-smart-account's crate-level allow); an intermediate \
              closure result briefly holds it before mapping to rmcp::ErrorData"
)]
fn resolve_signers(
    signers: &[RuleCreateSignerArg],
    server: &WalletServer,
) -> Result<ResolvedSigners, rmcp::ErrorData> {
    check_rule_signer_count(signers.len()).map_err(rule_definition_error)?;

    let agent_g = server.profile.mcp_signer_default.account.clone();
    let mut typed = Vec::with_capacity(signers.len());
    let mut snapshot = Vec::with_capacity(signers.len());

    for (idx, s) in signers.iter().enumerate() {
        match s {
            RuleCreateSignerArg::Delegated { address } => {
                let is_proposer = address == &agent_g;
                // The refusal carries the parser's reason: the address is
                // caller input.
                let sc_addr = parse_delegated_signer_address(address).map_err(|_| {
                    rmcp::ErrorData::invalid_params(
                        format!("signers[{idx}].address: {DELEGATED_SIGNER_ADDRESS_REASON}"),
                        None,
                    )
                })?;
                typed.push(ContextRuleSignerInput::Delegated { address: sc_addr });
                snapshot.push(RuleProposalSigner::delegated(address.clone(), is_proposer));
            }
            RuleCreateSignerArg::External {
                verifier,
                pubkey_data_hex,
            } => {
                let verifier_addr = parse_c_strkey_to_smart_account(verifier).map_err(|e| {
                    rmcp::ErrorData::invalid_params(
                        format!("signers[{idx}].verifier: invalid C-strkey: {e}"),
                        None,
                    )
                })?;
                // The hex decoder's error quotes the offending character, so
                // the refusal names the field and the expected form only.
                let pubkey_data = hex::decode(pubkey_data_hex).map_err(|_| {
                    rmcp::ErrorData::invalid_params(
                        format!(
                            "signers[{idx}].pubkey_data_hex: must be an even-length string of \
                             hex digits"
                        ),
                        None,
                    )
                })?;
                let signer = ContextRuleSignerInput::External {
                    verifier: verifier_addr,
                    pubkey_data: pubkey_data.clone(),
                };
                signer.check().map_err(|fault| {
                    rule_definition_error(RuleDefinitionError::Signer { index: idx, fault })
                })?;
                typed.push(signer);
                snapshot.push(RuleProposalSigner::external(
                    verifier.clone(),
                    pubkey_data,
                    false,
                ));
            }
            RuleCreateSignerArg::Webauthn { credential_name } => {
                let (verifier_strkey, verifier_addr, pubkey_data) =
                    resolve_webauthn_signer(credential_name, server, idx)?;
                typed.push(ContextRuleSignerInput::External {
                    verifier: verifier_addr,
                    pubkey_data: pubkey_data.clone(),
                });
                snapshot.push(RuleProposalSigner::external(
                    verifier_strkey,
                    pubkey_data,
                    false,
                ));
            }
        }
    }

    Ok(ResolvedSigners { typed, snapshot })
}

/// Resolves a `webauthn` signer entry: looks up `credential_name` in the
/// profile's passkey store, decodes `public_key_sec1_b64` (65-byte
/// uncompressed SEC1 P-256) and `credential_id_b64url`, and concatenates
/// `pubkey_data = pubkey_65_bytes || credential_id_bytes` per the OZ
/// `canonicalize_key` WebAuthn verifier convention
/// (`verifiers/webauthn.rs:373-377`). The verifier-contract address is read
/// from the `VerifierRegistry` for the profile's network.
///
/// Returns `(verifier_c_strkey, verifier_sc_address, pubkey_data)`.
fn resolve_webauthn_signer(
    credential_name: &str,
    server: &WalletServer,
    idx: usize,
) -> Result<(String, stellar_xdr::ScAddress, Vec<u8>), rmcp::ErrorData> {
    // The refusal names the field by its position; the credential name stays
    // out, because a name the passkey store does not hold is refused input.
    let bad = |detail: String| {
        rmcp::ErrorData::invalid_params(format!("signers[{idx}].credential_name: {detail}"), None)
    };

    let registry = VerifierRegistry::open()
        .map_err(|e| bad(format!("could not open verifier registry: {e}")))?;
    let verifier_entry = registry
        .webauthn_verifier_for(server.context.network_passphrase())
        .ok_or_else(|| {
            bad("no WebAuthn verifier deployed for this network; run \
                 `smart-account deploy-webauthn-verifier`"
                .to_owned())
        })?;
    let verifier_strkey = verifier_entry.address.clone();
    let verifier_addr = parse_c_strkey_to_smart_account(&verifier_strkey)
        .map_err(|e| bad(format!("verifier registry address invalid: {e}")))?;

    let profile_name = server.profile_name_for_approval();
    let creds_mgr = CredentialsManager::from_defaults_readonly(&profile_name, "localhost")
        .map_err(|e| bad(format!("could not open passkeys registry: {e}")))?;
    let metadata = creds_mgr
        .show(credential_name)
        .map_err(|e| bad(format!("{e}")))?;

    let pubkey_data =
        webauthn_signer_key_data(&metadata).map_err(|error| bad(error.to_string()))?;

    Ok((verifier_strkey, verifier_addr, pubkey_data))
}

// ─────────────────────────────────────────────────────────────────────────────
// Policy resolution
// ─────────────────────────────────────────────────────────────────────────────

fn resolve_policies(
    policies: &[RuleCreatePolicyArg],
    context: &RuleContext,
    network_passphrase: &str,
) -> Result<(Vec<ContextRulePolicy>, Vec<RuleProposalPolicy>), rmcp::ErrorData> {
    if policies.len() > OZ_MAX_POLICIES as usize {
        return Err(rmcp::ErrorData::invalid_params(
            format!(
                "policies must have at most {OZ_MAX_POLICIES} entries (OZ MAX_POLICIES), got {}",
                policies.len()
            ),
            None,
        ));
    }

    let mut typed = Vec::with_capacity(policies.len());
    let mut snapshot = Vec::with_capacity(policies.len());

    for (idx, p) in policies.iter().enumerate() {
        let (policy_addr, policy_strkey, params) = match p {
            RuleCreatePolicyArg::Raw {
                policy_address,
                install_param_xdr_b64,
            } => {
                let addr = parse_c_strkey_to_smart_account(policy_address).map_err(|e| {
                    rmcp::ErrorData::invalid_params(
                        format!("policies[{idx}].policy_address: invalid C-strkey: {e}"),
                        None,
                    )
                })?;
                // Bounded decode (depth=500, len=10 MiB) — same convention as
                // the CLI `rules add-policy --kind raw --install-param` path.
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(install_param_xdr_b64)
                    .map_err(|_| {
                        rmcp::ErrorData::invalid_params(
                            format!(
                                "policies[{idx}].install_param_xdr_b64: must be unpadded \
                                 base64url"
                            ),
                            None,
                        )
                    })?;
                let scval = ScVal::from_xdr(
                    decoded,
                    Limits {
                        depth: 500,
                        len: 10 * 1024 * 1024,
                    },
                )
                .map_err(|e| {
                    rmcp::ErrorData::invalid_params(
                        format!("policies[{idx}].install_param_xdr_b64: XDR decode failed: {e:?}"),
                        None,
                    )
                })?;
                (addr, policy_address.clone(), scval)
            }
            RuleCreatePolicyArg::SpendingLimit {
                limit_stroops,
                period_ledgers,
                policy_address,
            } => {
                let limit_stroops: i128 = limit_stroops.parse().map_err(|_| {
                    rmcp::ErrorData::invalid_params(
                        format!("policies[{idx}].limit_stroops: not a valid decimal i128"),
                        None,
                    )
                })?;
                ensure_valid_spending_limit_params(limit_stroops, *period_ledgers).map_err(
                    |e| rmcp::ErrorData::invalid_params(format!("policies[{idx}]: {e}"), None),
                )?;
                ensure_call_contract_context_for_spending_limit(context).map_err(|e| {
                    rmcp::ErrorData::invalid_params(format!("policies[{idx}]: {e}"), None)
                })?;
                let strkey = if let Some(explicit) = policy_address {
                    explicit.clone()
                } else {
                    let registry = VerifierRegistry::open().map_err(|e| {
                        rmcp::ErrorData::invalid_params(
                            format!("policies[{idx}]: could not open verifier registry: {e}"),
                            None,
                        )
                    })?;
                    let entry = registry
                        .spending_limit_policy_for(network_passphrase)
                        .ok_or_else(|| {
                            rmcp::ErrorData::invalid_params(
                                format!(
                                    "policies[{idx}]: no spending-limit policy deployed for \
                                     this network; run \
                                     `smart-account deploy-spending-limit-policy` or pass \
                                     policy_address"
                                ),
                                None,
                            )
                        })?;
                    entry.address.clone()
                };
                let addr = parse_c_strkey_to_smart_account(&strkey).map_err(|e| {
                    rmcp::ErrorData::invalid_params(
                        format!("policies[{idx}].policy_address: invalid C-strkey: {e}"),
                        None,
                    )
                })?;
                let scval = build_spending_limit_install_param(limit_stroops, *period_ledgers)
                    .map_err(|e| {
                        rmcp::ErrorData::invalid_params(format!("policies[{idx}]: {e}"), None)
                    })?;
                (addr, strkey, scval)
            }
        };

        let params_xdr = params.to_xdr(Limits::none()).map_err(|e| {
            rmcp::ErrorData::internal_error(
                format!("policies[{idx}]: install-param XDR encode failed: {e:?}"),
                None,
            )
        })?;
        let params_xdr_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(params_xdr);

        typed.push(ContextRulePolicy::new(policy_addr, params));
        snapshot.push(RuleProposalPolicy::new(policy_strkey, params_xdr_b64));
    }

    Ok((typed, snapshot))
}

// ─────────────────────────────────────────────────────────────────────────────
// Manager construction — REAL per-operator profile (not the fixed
// observability profile the read-only rules.rs tools use)
// ─────────────────────────────────────────────────────────────────────────────

#[allow(
    clippy::result_large_err,
    reason = "SaError::SignerSetDiverged carries full diagnostic state by design \
              (see stellar-agent-smart-account's crate-level allow); this fn simply \
              propagates it"
)]
fn open_rule_create_audit_writer(
    server: &WalletServer,
) -> Result<Arc<Mutex<AuditWriter>>, SaError> {
    // Fail-closed, KEYED acquisition — the same (path, hmac_key) pair every
    // value-moving tool registers via require_value_audit_writer. The
    // AuditWriterRegistry pins (path, key) per profile name for the process
    // lifetime, so registering anything else here would brick later opens
    // (PathMismatch/HmacKeyMismatch) and leave these rows outside
    // `stellar-agent audit verify` coverage.
    let profile_name = server.profile_name_for_approval();
    let log_path = server.profile.audit_log_path.clone();
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| SaError::AuditWriterIo {
            detail: e.to_string(),
            path: log_path.clone(),
        })?;
    }
    super::value_audit::require_value_audit_writer(
        &server.profile,
        &profile_name,
        server.audit_binding,
    )
    .map_err(|e| SaError::AuditWriterIo {
        detail: e.to_string(),
        path: log_path,
    })
}

#[allow(
    clippy::result_large_err,
    reason = "SaError::SignerSetDiverged carries full diagnostic state by design \
              (see stellar-agent-smart-account's crate-level allow); this fn simply \
              propagates it"
)]
fn build_write_context_rule_manager(server: &WalletServer) -> Result<ContextRuleManager, SaError> {
    let now_ms = stellar_agent_core::timefmt::now_unix_ms().map_err(|_| {
        SaError::IntentRecordUnavailable {
            class: "policy_unavailable",
        }
    })?;
    let admission =
        super::submission_record::no_value_admission(server, "stellar_rule_create_commit", now_ms)
            .map_err(|_| SaError::IntentRecordUnavailable {
                class: "policy_unavailable",
            })?;
    let audit_writer = open_rule_create_audit_writer(server)?;
    let timeout = Duration::from_secs(DEFAULT_TIMEOUT_SECONDS);
    let signers_manager = SignersManager::new(
        signers_manager_config(
            &server.context,
            Arc::clone(&audit_writer),
            server.profile.audit_log_path.clone(),
            server.profile_name_for_approval(),
            timeout,
        )
        .with_intent_admission(Arc::clone(&admission)),
    )?;

    let config = context_rule_manager_config(&server.context, timeout)
        .with_intent_admission(admission)
        .with_signers_manager(Arc::new(signers_manager))
        .with_audit_writer(audit_writer);

    ContextRuleManager::new(config)
}

fn sa_error_result(err: &SaError) -> CallToolResult {
    crate::tools::common::business_error_result(err.wire_code(), err.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletServer — approval-spine helper
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Persists a [`PendingApproval`] entry for a `stellar_rule_create`
    /// propose call.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn persist_rule_create_pending_approval(
        &self,
        smart_account: &str,
        network_passphrase: &str,
        chain_id: &str,
        definition: ContextRuleProposalSnapshot,
        summary_line: String,
        profile_name: &str,
    ) -> Result<PendingApproval, String> {
        let approvals_dir = self
            .resolve_approval_dir()
            .map_err(|e| format!("approval dir resolution failed: {e}"))?;
        std::fs::create_dir_all(&approvals_dir)
            .map_err(|e| format!("approval dir create_all failed: {e}"))?;
        let store_path = approvals_dir.join(format!("{profile_name}.toml"));
        let mut store = open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
            .map_err(|e| format!("approval store open failed: {e}"))?;

        let uid =
            process_uid_for_attestation().map_err(|e| format!("process UID unavailable: {e}"))?;
        let entry = PendingApproval::new_rule_proposal_pending(
            smart_account.to_owned(),
            network_passphrase.to_owned(),
            chain_id.to_owned(),
            definition,
            summary_line,
            uid,
            crate::tools::common::APPROVAL_TTL_MS,
        )
        .map_err(|e| format!("PendingApproval::new_rule_proposal_pending failed: {e}"))?;

        let now_ms = now_unix_ms()
            .map_err(|e| format!("approval store insert: current time unavailable: {e}"))?;
        store
            .insert(entry.clone(), now_ms)
            .map_err(|e| format!("approval store insert failed: {e}"))?;

        Ok(entry)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

#[mcp_tool_router]
#[tool_router(router = rule_create_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Resolves and simulates an agent-proposed `add_context_rule`
    /// installation (propose step). Mints the domain-separated
    /// `proposal_sha256` digest and parks the FULLY RESOLVED rule
    /// definition as a `RuleProposalSimulated` pending approval through the
    /// shared workflow, only after successful simulation.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false` — persists a pending-approval entry.
    /// - `destructiveHint = false` — does NOT install anything on-chain.
    ///
    /// # Errors
    ///
    /// An unhalted mainnet server returns the canonical business refusal before parsing
    /// or other effects. Invalid account, context, signer or policy input returns
    /// invalid parameters. Manager, pin and simulation refusals retain their
    /// business envelopes; pending-store failures return an internal error.
    #[mcp_tool_item(
        name = "stellar_rule_create",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_rule_create",
        description = "Resolve and simulate an agent-proposed add_context_rule installation (propose step). \
                       Testnet-only; refuses chain_id=stellar:mainnet. Signers accept delegated (G-strkey \
                       account or C-strkey contract address), external (raw verifier and pubkey hex), or \
                       webauthn (passkey credential name resolved to bytes). Policies accept raw (address and \
                       XDR) or spending_limit (typed). Install and simulation refuse an invalid \
                       simple-threshold parameter with sa.simple_threshold_install_refused. A duplicate policy \
                       address or two simple-threshold policies refuse with sa.deployment_failed at phase \
                       build. stellar_rule_create refuses empty external key data, duplicate signers, \
                       and malformed passkey metadata as invalid parameters before audit and the policy gate. \
                       auth_rule_ids requires one to eight ids; empty or oversized lists refuse as invalid parameters \
                       before audit and dispatch. These input validation answers for stellar_rule_create apply to a \
                       direct call on a server that is not mainnet and not halted and whose profile is not protected. \
                       On the toolset route and on a halted or protected profile, \
                       an earlier refusal can answer first. Returns {approval_nonce, expires_at_unix_ms, \
                       summary}. The result also carries requires_operator_approval, \
                       proposal_sha256_hex, latest_ledger, and the pin fields mutable_override and \
                       unknown_override. The commit requires the attestation even when \
                       requires_operator_approval is false. Simulate responses include profile and chain_id at the top level. Pass \
                       approval_nonce to stellar_rule_create_commit once the operator approves via \
                       `stellar-agent approve --id <nonce> --profile <profile>`. \
                       destructive_hint=false; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_rule_create(
        &self,
        Parameters(args): Parameters<StellarRuleCreateArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if self.context.chain_id.is_mainnet() {
            return Ok(crate::tools::common::mainnet_write_forbidden_result());
        }
        // ── Mainnet write defence (structural, before any RPC call) ───────────
        if args.chain_id == "stellar:mainnet" {
            return Err(rmcp::ErrorData::invalid_params(
                "network.mainnet_write_forbidden: stellar_rule_create is testnet-only; \
                 rule-write authority changes are refused on mainnet",
                None,
            ));
        }

        // ── Parse smart_account ───────────────────────────────────────────────
        let smart_account = parse_c_strkey_to_smart_account(&args.smart_account).map_err(|e| {
            rmcp::ErrorData::invalid_params(
                format!("invalid smart_account (expected C-strkey): {e}"),
                None,
            )
        })?;

        // ── Parse context grammar (fail closed before any RPC call) ───────────
        let context = parse_rule_context_arg(&args.context)
            .map_err(|e| rmcp::ErrorData::invalid_params(e, None))?;
        let context_snapshot = context_type_to_snapshot(&context)
            .map_err(|e| rmcp::ErrorData::internal_error(e, None))?;

        let (rule_definition, signers_snapshot, policies_snapshot) =
            build_rule_definition(&args, context, self)?;
        check_auth_rule_ids(&args.auth_rule_ids)?;

        // ── Dispatch gate ──────────────────────────────────────────────────────
        let args_value = json!({
            "chain_id": &args.chain_id,
            "smart_account": &args.smart_account,
            "name": &args.name,
        });
        // ── Audit pre-flight: prove the writer is acquirable BEFORE any ──────
        // manager construction, signing, or submit — surfacing the same
        // audit.chain_key_unavailable wire code the other signing tools use.
        if let Err(err) = crate::tools::value_audit::require_value_audit_writer(
            &self.profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        ) {
            return Ok(crate::tools::common::business_error_result(
                err.code(),
                err.to_string(),
            ));
        }

        let dispatch_outcome = match self
            .dispatch_gate("stellar_rule_create", &args_value, &args.chain_id)
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };

        // ── Simulate (runs the SAME pin check install_rule runs) ─────────────
        let manager = match build_write_context_rule_manager(self) {
            Ok(m) => m,
            Err(err) => {
                return Err(rmcp::ErrorData::internal_error(
                    format!("smart_account_manager_error: {err}"),
                    None,
                ));
            }
        };
        let source_g = self.profile.mcp_signer_default.account.clone();
        let request_id = uuid::Uuid::new_v4().to_string();
        // ── Build the snapshot ─────────────────────────────────────────────────
        let context_label = rule_definition.context_type_label();
        let summary_line = format!(
            "{context_label} rule \"{name}\" with {signers} signer(s), {policies} \
             polic{plural}",
            name = args.name,
            signers = args.signers.len(),
            policies = args.policies.len(),
            plural = if args.policies.len() == 1 { "y" } else { "ies" },
        );
        let snapshot = ContextRuleProposalSnapshot::new(
            context_snapshot,
            args.name.clone(),
            args.valid_until,
            signers_snapshot,
            policies_snapshot,
            args.auth_rule_ids.clone(),
            args.accept_mutable_verifier,
            args.accept_unknown_verifier,
        );

        // Every successful proposal persists resolved identity, including Allow.
        let requires_operator_approval =
            matches!(dispatch_outcome, DispatchOutcome::RequireApproval(_));
        let profile_name = self.profile_name_for_approval();
        let result = coordinate_rule_creation(RuleCreation::Propose {
            manager: &manager,
            source: &source_g,
            request: RuleInstallRequest {
                smart_account,
                definition: rule_definition,
                auth_rule_ids: args
                    .auth_rule_ids
                    .iter()
                    .map(|id| stellar_agent_core::smart_account::rule_id::ContextRuleId::new(*id))
                    .collect(),
                request_id,
                accept_mutable_verifier: args.accept_mutable_verifier,
                accept_unknown_verifier: args.accept_unknown_verifier,
            },
            persist: Box::new(|| {
                self.persist_rule_create_pending_approval(
                    &args.smart_account,
                    self.context.network_passphrase(),
                    &args.chain_id,
                    snapshot,
                    summary_line,
                    &profile_name,
                )
                .map_err(|e| {
                    rmcp::ErrorData::internal_error(format!("approval.store_error: {e}"), None)
                })
            }),
        })
        .await;
        let (simulate_output, entry) = match result {
            Ok(RuleCreationOutput::Proposed(simulation, entry)) => (simulation, entry),
            Err(RuleCreationError::Manager(error)) => return Ok(sa_error_result(&error)),
            Err(RuleCreationError::Storage(error)) => return Err(error),
            _ => return Err(unexpected_creation_stage()),
        };

        let stellar_agent_core::approval::ApprovalKind::RuleProposalSimulated {
            proposal_sha256,
            smart_account,
            chain_id,
            definition,
            summary_line,
            ..
        } = &entry.kind
        else {
            return Err(rmcp::ErrorData::internal_error(
                "approval.store_error: wrong proposal kind",
                None,
            ));
        };

        // ── Build response ─────────────────────────────────────────────────────
        let mut view = json!({
            "approval_nonce": entry.approval_nonce,
            "profile": &profile_name,
            "chain_id": chain_id,
            "expires_at_unix_ms": entry.expires_at_unix_ms,
            "requires_operator_approval": requires_operator_approval,
            "proposal_sha256_hex": proposal_sha256.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "latest_ledger": simulate_output.latest_ledger,
            "mutable_override": simulate_output.pin_result.mutable_override,
            "unknown_override": simulate_output.pin_result.unknown_override,
            "summary": {
                "smart_account": smart_account,
                "context_type_label": json!(definition.context_type)["type"],
                "name": &definition.name,
                "valid_until": definition.valid_until,
                "signer_count": definition.signers.len(),
                "policy_count": definition.policies.len(),
                "auth_rule_ids": &definition.auth_rule_ids,
                "summary_line": summary_line,
            },
        });
        insert_pin_fields(
            &mut view,
            &simulate_output.pin_result.pinned_verifier_hashes(),
            &simulate_output.pin_result.pinned_policy_hashes(),
        );
        insert_executable_refs(
            &mut view,
            simulate_output.pin_result.verifier_executable_refs(),
            simulate_output.pin_result.policy_executable_refs(),
        );
        let envelope = stellar_agent_core::envelope::Envelope::ok(view);
        let json_out = envelope
            .to_json_pretty()
            .unwrap_or_else(|_| String::from("{}"));
        Ok(CallToolResult::success(vec![Content::text(json_out)]))
    }

    /// Verifies the operator's attestation and installs the proposed context
    /// rule (commit step).
    ///
    /// # Security invariants
    ///
    /// 1. The pending `RuleProposalSimulated` entry (looked up by
    ///    `approval_nonce`) is the SOLE source of the rule definition —
    ///    never caller-supplied args.
    /// 2. The shared workflow reconstructs the stored definition and recomputes
    ///    the existing digest under either policy outcome. A mismatch against
    ///    the entry's recorded digest is `simulation.divergence`.
    /// 3. The dedicated `PendingApprovalStore::verify_rule_proposal_gate`
    ///    then verifies the HMAC attestation over `proposal_sha256`.
    ///    Per-proposal attestation is mandatory under either policy outcome.
    /// 4. Audit draining, signer acquisition, and local checks from configuration
    ///    and stored baselines run without approval locks. The shared workflow
    ///    acquires both locks, revalidates authority, persists both markers
    ///    and the immutable tombstone, and releases both
    ///    store locks. Then `install_rule` acquires rule locks, runs
    ///    deadline-bounded baseline reads, pinning, divergence, signing, and
    ///    submission.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false` — signs and submits.
    /// - `destructiveHint = true` — installs a rule on-chain.
    #[mcp_tool_item(
        name = "stellar_rule_create_commit",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_rule_create_commit",
        description = "Verify the operator's attestation and install the proposed context rule (commit \
                       step). Testnet-only; refuses chain_id=stellar:mainnet. Always requires operator \
                       attestation, regardless of the policy verdict. Requires approval_nonce from \
                       stellar_rule_create and approval_attestation. The commit runs the local \
                       pre-install checks decidable from the profile, rule definition, and stored \
                       baselines before spending (leaving the approval unspent on refusal), then \
                       spends the approval before rule locks, deadline-bounded baseline reads, \
                       signing, and RPC calls start, so any outcome after the spend (including a \
                       rule_lock timeout, baseline_read deadline, signer failure, or RPC failure) \
                       leaves the approval spent and a retry with the same approval returns \
                       policy.approval_consumed. An unusable spent record \
                       refuses with approval.spent_record_unavailable and installs nothing. Install \
                       and simulation refuse an invalid simple-threshold parameter with \
                       sa.simple_threshold_install_refused. A \
                       duplicate policy address or two simple-threshold policies refuse with \
                       sa.deployment_failed at phase build. Every \
                       non-zero auth_rule_ids entry first passes the pre-submission checks, and a refusal \
                       signs nothing. Baseline and comparison refusals are \
                       sa.signer_set_missing_baseline, sa.signer_set_diverged, sa.audit_log, and \
                       network.rpc_divergence. Lock timeout is sa.auth_entry_construction_failed at stage \
                       rule_lock. A deadline that elapses during the baseline read or the comparison uses \
                       that code at baseline_read or signer_set_compare. Pin refusals are \
                       sa.verifier_hash_drift, sa.policy_hash_drift, sa.pinned_policy_absent, \
                       sa.pinned_verifier_absent, sa.wasm_pin_incomplete, and sa.pin_check_unavailable. \
                       A version 1 authorizing \
                       rule compares through its projection. Its own refusals are \
                       sa.threshold_policy_not_installed, sa.threshold_policy_identification_failed, and \
                       sa.deployment_failed. After the install confirms, the observed rule's signer \
                       identities and simple threshold must equal the proposal's. That observation is \
                       recorded as the rule's signer-set baseline. The name, context, expiry, and other \
                       policy attachments are not compared. Otherwise the rule stays on chain without a \
                       baseline, and the tool returns sa.install_state_mismatch or \
                       sa.baseline_write_failed with the transaction hash. Returns {rule_id, tx_hash}. \
                       destructive_hint=true; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_rule_create_commit(
        &self,
        Parameters(args): Parameters<StellarRuleCreateCommitArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_rule_create_commit_impl(args).await
    }

    /// Commits only an authenticated stored proposal, under either policy outcome.
    /// The shared workflow checks identity and orders preflight, spending and install.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn stellar_rule_create_commit_impl(
        &self,
        args: StellarRuleCreateCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // Keep the large commit state machine out of enclosing routing futures.
        Box::pin(async move {
            use crate::tools::common::approval_required_indistinguishable;

            // Structural mainnet refusal, keyed on the server's profile context:
            // before the argument check below, the policy gate, any key access,
            // and any RPC request, on the tool route and the toolset route alike.
            if self.context.chain_id.is_mainnet() {
                return Ok(crate::tools::common::mainnet_write_forbidden_result());
            }

            // ── Mainnet write defence (defense in depth) ──────────────────────────
            // Does NOT rely solely on stellar_rule_create's propose-time refusal:
            // this commit call's chain_id is caller-supplied and independent of
            // whatever chain_id the (possibly different) propose call used.
            if args.chain_id == "stellar:mainnet" {
                return Err(rmcp::ErrorData::invalid_params(
                    "network.mainnet_write_forbidden: stellar_rule_create_commit is testnet-only; \
                     rule-write authority changes are refused on mainnet",
                    None,
                ));
            }

            // ── Dispatch gate ──────────────────────────────────────────────────────
            let args_value = json!({
                "chain_id": &args.chain_id,
                "approval_nonce": &args.approval_nonce,
            });

            // ── Audit pre-flight: prove the writer is acquirable BEFORE any ──────
            // manager construction, signing, or submit — surfacing the same
            // audit.chain_key_unavailable wire code the other signing tools use.
            if let Err(err) = crate::tools::value_audit::require_value_audit_writer(
                &self.profile,
                &self.profile_name_for_approval(),
                self.audit_binding,
            ) {
                return Ok(crate::tools::common::business_error_result(
                    err.code(),
                    err.to_string(),
                ));
            }

            if let Err(e) = self
                .dispatch_gate("stellar_rule_create_commit", &args_value, &args.chain_id)
                .await
            {
                return e.into_result();
            }

            let spent = match self.lock_approval_spent(&args.approval_nonce) {
                Ok(spent) => spent,
                Err(err) => {
                    return Ok(err.into_result(crate::tools::common::rule_proposal_consumed_error));
                }
            };

            // ── Load the pending entry (the SOLE source of the definition) ───────
            let approvals_dir = match self.resolve_approval_dir() {
                Ok(dir) => dir,
                Err(_) => {
                    tracing::debug!(
                        tool = "stellar_rule_create_commit",
                        "approval dir resolution failed"
                    );
                    return Ok(approval_required_indistinguishable(
                        &self.profile_name_for_approval(),
                    ));
                }
            };
            let store_path =
                approvals_dir.join(format!("{}.toml", self.profile_name_for_approval()));
            let store =
                match open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF) {
                    Ok(s) => s,
                    Err(_) => {
                        tracing::debug!(
                            tool = "stellar_rule_create_commit",
                            "approval store open failed"
                        );
                        return Ok(approval_required_indistinguishable(
                            &self.profile_name_for_approval(),
                        ));
                    }
                };

            let entry = match store.get(&args.approval_nonce).cloned() {
                Some(e) => e,
                None => {
                    return Ok(approval_required_indistinguishable(
                        &self.profile_name_for_approval(),
                    ));
                }
            };

            let now_ms = now_unix_ms()
                .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
            if entry.is_expired(now_ms) || spent.check_expiry(entry.expires_at_unix_ms).is_err() {
                tracing::debug!(
                    tool = "stellar_rule_create_commit",
                    "approval entry expired"
                );
                return Ok(approval_required_indistinguishable(
                    &self.profile_name_for_approval(),
                ));
            }

            // Preparation uses an owned snapshot. The final gate rereads the entry
            // under both locks before publishing markers and consuming approval.
            drop(store);
            drop(spent);

            let (
                smart_account_str,
                entry_chain_id,
                definition_snapshot,
                stored_proposal_sha256,
                entry_passphrase,
                entry_summary,
            ) = match &entry.kind {
                stellar_agent_core::approval::ApprovalKind::Rejected { .. } => {
                    return Ok(approval_rejected_error());
                }
                // A consumed rule proposal carries its spent state so the caller
                // knows the install may have reached the network. Other consumed
                // kinds fall through to approval-required.
                stellar_agent_core::approval::ApprovalKind::Consumed {
                    original_kind_name, ..
                } if original_kind_name == "RuleProposalSimulated" => {
                    return Ok(crate::tools::common::rule_proposal_consumed_error());
                }
                stellar_agent_core::approval::ApprovalKind::RuleProposalSimulated {
                    smart_account,
                    chain_id,
                    definition,
                    proposal_sha256,
                    network_passphrase,
                    summary_line,
                    ..
                } => (
                    smart_account.clone(),
                    chain_id.clone(),
                    definition.clone(),
                    *proposal_sha256,
                    network_passphrase.clone(),
                    summary_line.clone(),
                ),
                _ => {
                    return Ok(approval_required_indistinguishable(
                        &self.profile_name_for_approval(),
                    ));
                }
            };

            // The coordinator carries installation state even for an identity check.
            let checked = match Box::pin(coordinate_rule_creation::<RuleCommitError>(
                RuleCreation::Check(RuleProposalIdentity {
                    smart_account: &smart_account_str,
                    passphrase: &entry_passphrase,
                    chain_id: &entry_chain_id,
                    expected_chain_id: &args.chain_id,
                    snapshot: &definition_snapshot,
                    summary: &entry_summary,
                    digest: stored_proposal_sha256,
                    request_id: uuid::Uuid::new_v4().to_string(),
                }),
            ))
            .await
            {
                Ok(RuleCreationOutput::Checked(checked)) => checked,
                Err(error) => {
                    return creation_error_result(error, &self.profile_name_for_approval());
                }
                _ => return Err(unexpected_creation_stage()),
            };
            let recomputed_digest = *checked.digest();

            // Every commit requires the dedicated proposal attestation.
            let (nonce_str, attestation_b64) = match args.approval_attestation.as_deref() {
                Some(a) => (args.approval_nonce.as_str(), a),
                None => {
                    tracing::debug!(
                        tool = "stellar_rule_create_commit",
                        "approval_attestation absent"
                    );
                    return Ok(approval_required_indistinguishable(
                        &self.profile_name_for_approval(),
                    ));
                }
            };
            let attestation_bytes: [u8; 32] = match base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(attestation_b64)
                .ok()
                .and_then(|v| v.try_into().ok())
            {
                Some(bytes) => bytes,
                None => {
                    tracing::debug!(
                        tool = "stellar_rule_create_commit",
                        "attestation base64 decode failed"
                    );
                    return Ok(approval_required_indistinguishable(
                        &self.profile_name_for_approval(),
                    ));
                }
            };

            let attestation_key = match load_attestation_key(&self.profile) {
                Ok(k) => k,
                Err(result) => return Ok(result),
            };
            if entry
                .verify_rule_proposal_gate(
                    &recomputed_digest,
                    &attestation_key,
                    &stellar_agent_core::approval::AttestationBinding::new(
                        &self.profile_name_for_approval(),
                        self.context.chain_id.caip2_str(),
                    ),
                    &attestation_bytes,
                    now_ms,
                )
                .is_err()
            {
                // The owned snapshot's kind was checked above. Any remaining
                // verification failure has the indistinguishable refusal code.
                return Ok(approval_required_indistinguishable(
                    &self.profile_name_for_approval(),
                ));
            }

            // ── Drain the audit outbox before the signing key loads ──────────────
            // The proposal was read and attested above under either policy outcome.
            // Acquiring the keyed writer
            // drains the outbox at open or on the cache hit, so a consent row
            // `stellar-agent approve` queued for this proposal is in the log before
            // the key is touched. Fail closed: no drain, no signing.
            if let Err(err) = crate::tools::value_audit::require_value_audit_writer(
                &self.profile,
                &self.profile_name_for_approval(),
                self.audit_binding,
            ) {
                return Ok(crate::tools::common::business_error_result(
                    err.code(),
                    err.to_string(),
                ));
            }

            // ── Load signer + build manager + run pre-spend local install checks ──
            // Run synchronously before spending so a refusal of the enrolled
            // signer load, the manager build, or the local install checks
            // (mainnet-endpoint refusal, definition checks, witness configuration,
            // smart-account validation, and non-zero auth-rule baseline reads)
            // leaves the pending approval unspent and the spent record unchanged,
            // without taking a rule lock. The coordinator performs its local checks
            // and writes synchronously. Rule locks, deadline-bounded baseline reads,
            // signing, and every RPC call run after the spend inside
            // `install_rule`, and a refusal there leaves the approval spent.
            let source_g = self.profile.mcp_signer_default.account.clone();
            let handle = match enrolled_keyring_signer(
                &self.profile_name_for_approval(),
                &self.profile,
                &source_g,
                self.established_owner().as_ref(),
            ) {
                Ok(h) => h,
                Err(err) => {
                    let envelope = stellar_agent_core::envelope::Envelope::<()>::err(&err);
                    let json = envelope
                        .to_json_pretty()
                        .unwrap_or_else(|_| String::from("{}"));
                    let mut result = CallToolResult::success(vec![Content::text(json)]);
                    result.is_error = Some(true);
                    return Ok(result);
                }
            };

            let manager = match build_write_context_rule_manager(self) {
                Ok(m) => m,
                Err(err) => {
                    return Err(rmcp::ErrorData::internal_error(
                        format!("smart_account_manager_error: {err}"),
                        None,
                    ));
                }
            };

            // Keep the installation future on the heap through the commit.
            let result = Box::pin(coordinate_rule_creation(RuleCreation::Commit {
                manager: &manager,
                checked,
                signer: &handle,
                acquire: Box::new(|| {
                    #[cfg(test)]
                    BEFORE_RULE_RELOCK.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().take() {
                            hook();
                        }
                    });
                    let spent = match self.lock_approval_spent(&args.approval_nonce) {
                        Ok(spent) => spent,
                        Err(err) => {
                            return Err(RuleCommitError::Business(
                                err.into_result(crate::tools::common::rule_proposal_consumed_error),
                            ));
                        }
                    };
                    let store = match open_with_retry(
                        &store_path,
                        DEFAULT_RETRY_ATTEMPTS,
                        DEFAULT_RETRY_BACKOFF,
                    ) {
                        Ok(store) => store,
                        Err(_) => {
                            return Err(RuleCommitError::Business(
                                approval_required_indistinguishable(
                                    &self.profile_name_for_approval(),
                                ),
                            ));
                        }
                    };
                    // The current entry and protected floor must still admit this exact
                    // attested digest. Keep both locks through marker publication and consume.
                    let current = store.get(nonce_str).ok_or_else(|| {
                        RuleCommitError::Business(approval_required_indistinguishable(
                            &self.profile_name_for_approval(),
                        ))
                    })?;
                    let expiry = current.expires_at_unix_ms;
                    let now_ms = now_unix_ms().map_err(|e| {
                        RuleCommitError::Rpc(rmcp::ErrorData::internal_error(
                            format!("clock_error: {e}"),
                            None,
                        ))
                    })?;
                    if spent.check_expiry(expiry).is_err() {
                        return Err(RuleCommitError::Business(
                            approval_required_indistinguishable(&self.profile_name_for_approval()),
                        ));
                    }
                    if let Err(error) = store.verify_rule_proposal_gate(
                        nonce_str,
                        &recomputed_digest,
                        &attestation_key,
                        &stellar_agent_core::approval::AttestationBinding::new(
                            &self.profile_name_for_approval(),
                            self.context.chain_id.caip2_str(),
                        ),
                        &attestation_bytes,
                        now_ms,
                    ) {
                        return Err(RuleCommitError::Business(match error {
                            RuleProposalGateError::Rejected => approval_rejected_error(),
                            _ => approval_required_indistinguishable(
                                &self.profile_name_for_approval(),
                            ),
                        }));
                    }

                    Ok(Box::new(LockedRuleProposal {
                        store,
                        spent,
                        nonce: args.approval_nonce.clone(),
                        profile: self.profile_name_for_approval(),
                        chain_id: self.context.chain_id.caip2_str().to_owned(),
                        expiry,
                        now_ms,
                    }))
                }),
            }))
            .await;
            match result {
                Ok(RuleCreationOutput::Installed(output)) => {
                    tracing::info!(
                        tool = "stellar_rule_create_commit",
                        chain = %args.chain_id,
                        rule_id = output.rule_id,
                        decision = "committed",
                        "stellar_rule_create_commit: rule installed"
                    );

                    let view = json!({
                        "rule_id": output.rule_id,
                        "tx_hash": output.tx_hash,
                    });
                    let envelope = stellar_agent_core::envelope::Envelope::ok(view);
                    let json_out = envelope
                        .to_json_pretty()
                        .unwrap_or_else(|_| String::from("{}"));
                    Ok(CallToolResult::success(vec![Content::text(json_out)]))
                }
                Err(error) => creation_error_result(error, &self.profile_name_for_approval()),
                _ => Err(unexpected_creation_stage()),
            }
        })
        .await
    }
}

/// Concrete writes under the shared spent-coordinate and pending-store locks.
struct LockedRuleProposal<'a> {
    // Fields drop in declaration order, releasing pending before spent.
    store: stellar_agent_core::approval::PendingApprovalStore,
    spent: crate::tools::approval_spent::LockedApprovalSpent<'a>,
    nonce: String,
    profile: String,
    chain_id: String,
    expiry: u64,
    now_ms: u64,
}

impl RuleProposalSpend for LockedRuleProposal<'_> {
    type Error = RuleCommitError;

    fn record(&mut self, digest: &[u8; 32]) -> Result<(), RuleCommitError> {
        let marker = stellar_agent_core::approval::rule_approval_spent_marker(
            &self.profile,
            &self.chain_id,
            &self.nonce,
            digest,
        );
        self.spent
            .record(Some(marker), self.expiry, self.now_ms)
            .map_err(RuleCommitError::Business)
    }

    fn consume(&mut self, digest: &[u8; 32]) -> Result<bool, RuleCommitError> {
        let proposal_digest_hex = stellar_agent_core::hex::encode(digest);
        let mut consume = || {
            self.store.consume(
                &self.nonce,
                &proposal_digest_hex,
                stellar_agent_core::approval::ConsumedOutcome::Unknown,
            )
        };
        #[cfg(any(test, feature = "test-helpers"))]
        let consumed = CONSUME_REFUSAL
            .with(|fault| fault.borrow_mut().take())
            .map_or_else(&mut consume, Err);
        #[cfg(not(any(test, feature = "test-helpers")))]
        let consumed = consume();
        #[cfg(test)]
        AFTER_RULE_CONSUME.with(|hook| {
            if let Some(hook) = hook.borrow_mut().take() {
                hook();
            }
        });
        consumed.map_err(|e| RuleCommitError::Business(consume_refusal(&e)))
    }
}

fn unexpected_creation_stage() -> rmcp::ErrorData {
    rmcp::ErrorData::internal_error("unexpected rule creation stage", None)
}

#[derive(Debug)]
enum RuleCommitError {
    Business(CallToolResult),
    Rpc(rmcp::ErrorData),
}

fn creation_error_result(
    error: RuleCreationError<RuleCommitError>,
    profile: &str,
) -> Result<CallToolResult, rmcp::ErrorData> {
    match error {
        RuleCreationError::Divergence(message) => Err(rmcp::ErrorData::internal_error(
            format!("simulation.divergence: {message}"),
            None,
        )),
        RuleCreationError::Manager(error) => Ok(sa_error_result(&error)),
        RuleCreationError::Storage(RuleCommitError::Business(result)) => Ok(result),
        RuleCreationError::Storage(RuleCommitError::Rpc(error)) => Err(error),
        RuleCreationError::NotConsumed => Ok(
            crate::tools::common::approval_required_indistinguishable(profile),
        ),
    }
}

/// Adds the pinned verifier and policy hashes to a rule-create view, each in
/// full as 64 lowercase hex characters.
fn insert_pin_fields(
    view: &mut serde_json::Value,
    verifier_hashes: &[WasmHashPin],
    policy_hashes: &[WasmHashPin],
) {
    view["pinned_verifier_wasm_hashes"] = json!(verifier_hashes);
    view["pinned_policy_wasm_hashes"] = json!(policy_hashes);
}

/// Adds the executable-reference pins to a rule-create view: each list is
/// aligned with its hash list and present only when at least one pinned
/// contract is an external reference.
fn insert_executable_refs(
    view: &mut serde_json::Value,
    verifier_refs: Vec<Option<ExecutableRefPin>>,
    policy_refs: Vec<Option<ExecutableRefPin>>,
) {
    for (field, refs) in [
        ("pinned_verifier_executable_refs", verifier_refs),
        ("pinned_policy_executable_refs", policy_refs),
    ] {
        if !refs.is_empty() {
            view[field] = json!(refs);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Toolset-dispatch helpers
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Invoke `stellar_rule_create` (propose step) by value, bypassing the
    /// rmcp transport layer. Used by the toolset-invocation routing path
    /// (`tools/toolsets.rs`) — granted by `Capability::ProposeTransaction`
    /// (ungated), mirroring `stellar_pay` / `stellar_claim`.
    ///
    /// # Errors
    ///
    /// Same as [`WalletServer::stellar_rule_create`].
    pub(crate) async fn invoke_stellar_rule_create(
        &self,
        args: StellarRuleCreateArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_rule_create(Parameters(args)).await
    }

    /// Routes to `stellar_rule_create_commit` with the per-action
    /// `RuleProposalSimulated` approval required unconditionally.
    ///
    /// Unlike the pay/claim toolset-gated wrappers, no "synthesise a fresh
    /// pending approval if the agent doesn't already have one" branch is
    /// needed here: `stellar_rule_create` ALWAYS persists a
    /// `RuleProposalSimulated` entry regardless of the propose-time policy
    /// outcome (`approval_nonce` is a REQUIRED field with no `envelope_xdr`
    /// fallback; see [`StellarRuleCreateCommitArgs`] docs). The supplied nonce
    /// must identify a live stored proposal; missing and consumed entries
    /// retain their normal refusals.
    ///
    /// # Errors
    ///
    /// Same as [`WalletServer::stellar_rule_create_commit`].
    pub(crate) async fn invoke_stellar_rule_create_commit_toolset_gated(
        &self,
        args: StellarRuleCreateCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_rule_create_commit_impl(args).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_rule_create` with the given args, bypassing the rmcp
    /// transport.
    #[doc(hidden)]
    pub async fn call_stellar_rule_create(
        &self,
        args: StellarRuleCreateArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_rule_create(Parameters(args)).await
    }

    /// Calls `stellar_rule_create_commit` with the given args, bypassing the
    /// rmcp transport.
    #[doc(hidden)]
    pub async fn call_stellar_rule_create_commit(
        &self,
        args: StellarRuleCreateCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_rule_create_commit(Parameters(args)).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests: arg schema round-trips + grammar parsing
// ─────────────────────────────────────────────────────────────────────────────

fn consume_refusal(error: &stellar_agent_core::approval::ApprovalError) -> CallToolResult {
    let error = stellar_agent_core::approval::attest::record_error(error);
    crate::tools::common::business_error_result(error.code(), error.to_string())
}

#[cfg(any(test, feature = "test-helpers"))]
thread_local! {
    static CONSUME_REFUSAL: std::cell::RefCell<Option<stellar_agent_core::approval::ApprovalError>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    static BEFORE_RULE_RELOCK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    // Pauses a consuming thread before either store lock is released.
    static AFTER_RULE_CONSUME: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;
    use stellar_agent_smart_account::managers::rules::context_rule_definition_from_snapshot;

    use stellar_agent_test_support::{BODY_STACK_SIZE, on_body_stack};

    #[test]
    fn rule_creation_divergence_wire_error() {
        let error =
            creation_error_result(RuleCreationError::Divergence("stored terms".into()), "test")
                .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert_eq!(error.message, "simulation.divergence: stored terms");
    }

    #[test]
    fn rule_creation_manager_wire_error() {
        let result = creation_error_result(
            RuleCreationError::Manager(SaError::MainnetWriteForbidden),
            "test",
        )
        .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "network.mainnet_write_forbidden"
        );
    }

    #[test]
    fn rule_creation_storage_wire_error() {
        let original = crate::tools::common::business_error_result(
            "approval.record_failed",
            "durable write refused",
        );
        let result = creation_error_result(
            RuleCreationError::Storage(RuleCommitError::Business(original.clone())),
            "test",
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(result).unwrap(),
            serde_json::to_value(original).unwrap()
        );
    }

    #[test]
    fn rule_creation_rpc_wire_error() {
        let original = rmcp::ErrorData::internal_error("clock_error: unavailable", None);
        let error = creation_error_result(
            RuleCreationError::Storage(RuleCommitError::Rpc(original.clone())),
            "test",
        )
        .unwrap_err();
        assert_eq!(error, original);
    }

    #[test]
    fn rule_creation_not_consumed_wire_error() {
        let result = creation_error_result(RuleCreationError::NotConsumed, "test").unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_required"
        );
    }

    fn encoded_spent_adapter_record() -> Vec<u8> {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _dir) = test_server();
        let record = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(record.clone());
        let mut adapter = LockedRuleProposal {
            spent: server.lock_approval_spent("nonce").unwrap(),
            store: PendingApprovalStore::open(sandbox.path().join("pending.toml")).unwrap(),
            nonce: "nonce".into(),
            profile: server.profile_name_for_approval(),
            chain_id: "stellar:testnet".into(),
            expiry: 20,
            now_ms: 10,
        };
        adapter.record(&[0x42; 32]).unwrap();
        let value = record.load().unwrap().unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value.strip_prefix("v1.").unwrap())
            .unwrap()
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_spent_adapter_retains_expiry() {
        let bytes = encoded_spent_adapter_record();
        assert_eq!(bytes.len(), 88);
        for marker in bytes[8..].as_chunks::<40>().0 {
            assert_eq!(u64::from_be_bytes(marker[32..].try_into().unwrap()), 20);
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_spent_adapter_retains_clock() {
        let bytes = encoded_spent_adapter_record();
        assert_eq!(u64::from_be_bytes(bytes[..8].try_into().unwrap()), 10);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn intent_total_recorder_codes_reach_mcp_adapter() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (case, code) in [
            ("unavailable", "policy.total_epoch_unavailable"),
            ("stale", "policy.total_epoch_stale"),
            ("retired", "policy.total_epoch_retired"),
            ("exhausted", "policy.deny.total_budget_exhausted"),
            ("binding", "submission.intent_binding_mismatch"),
            ("invalid", "submission.intent_record_unavailable"),
        ] {
            let error = stellar_agent_network::policy_state::store::total_intent_test_helpers::recorder_refusal(case).await;
            for mapped in
                stellar_agent_smart_account::signing::intent_test_helpers::total_intent_error_routes(
                    &error,
                )
            {
                let result = sa_error_result(&mapped);
                let (actual, _, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(actual, code, "{case}");
            }
        }
    }

    /// The rule-create view carries both hash lists in full: two hashes that
    /// share their first eight bytes stay distinct, and no `_first8` field
    /// appears.
    #[test]
    fn insert_pin_fields_adds_full_hash_lists() {
        let pinned = [0x42u8; 32];
        let mut twin = pinned;
        twin[8..].fill(0x43);
        let mut view = serde_json::json!({ "mutable_override": false });
        insert_pin_fields(
            &mut view,
            &[WasmHashPin::new(pinned)],
            &[WasmHashPin::new(twin)],
        );
        assert_eq!(
            view["pinned_verifier_wasm_hashes"],
            serde_json::json!([hex::encode(pinned)])
        );
        assert_eq!(
            view["pinned_policy_wasm_hashes"],
            serde_json::json!([hex::encode(twin)])
        );
        assert_eq!(
            view["pinned_verifier_wasm_hashes"][0]
                .as_str()
                .map(str::len),
            Some(64)
        );
        assert!(view.get("pinned_verifier_wasm_hashes_first8").is_none());
        assert!(view.get("pinned_policy_wasm_hashes_first8").is_none());
    }

    /// The rule-create view carries each executable-reference list only when
    /// it is non-empty, aligned with its hash list, with the full resolved
    /// hash.
    #[test]
    fn insert_executable_refs_adds_only_non_empty_lists() {
        use stellar_xdr::{ContractId, Hash, ScAddress, ScString};

        let pin = ExecutableRefPin::new(
            &ScAddress::Contract(ContractId(Hash([0u8; 32]))),
            &ScString(b"policy-v1".to_vec().try_into().unwrap()),
            &[0x42u8; 32],
        )
        .unwrap();

        let mut view = serde_json::json!({ "mutable_override": true });
        insert_executable_refs(&mut view, vec![], vec![]);
        assert_eq!(view, serde_json::json!({ "mutable_override": true }));

        insert_executable_refs(&mut view, vec![], vec![None, Some(pin.clone())]);
        assert!(view.get("pinned_verifier_executable_refs").is_none());
        assert_eq!(
            view["pinned_policy_executable_refs"],
            serde_json::json!([null, pin])
        );
        assert_eq!(
            view["pinned_policy_executable_refs"][1]["owner_redacted"],
            "CAAAA...ABSC4"
        );
        assert_eq!(
            view["pinned_policy_executable_refs"][1]["resolved_hash"],
            "42".repeat(32)
        );
    }

    #[test]
    fn stellar_rule_create_args_deserialise_minimal() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "smart_account": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "name": "spend-daily",
            "signers": [
                {"kind": "delegated", "address": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
            ],
        });
        let args: StellarRuleCreateArgs = serde_json::from_value(json).expect("deserialise");
        assert_eq!(args.context, "default");
        assert_eq!(args.auth_rule_ids, vec![0]);
        assert!(args.policies.is_empty());
        assert!(!args.accept_mutable_verifier);
    }

    #[test]
    fn stellar_rule_create_commit_args_requires_approval_nonce() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
        });
        let result: Result<StellarRuleCreateCommitArgs, _> = serde_json::from_value(json);
        assert!(result.is_err(), "approval_nonce must be required");
    }

    #[test]
    fn stellar_rule_create_commit_args_attestation_optional() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "approval_nonce": "AAAAAAAAAAAAAAAAAAAAAA",
        });
        let args: StellarRuleCreateCommitArgs = serde_json::from_value(json).expect("deserialise");
        assert!(args.approval_attestation.is_none());
    }

    // ── --context grammar ─────────────────────────────────────────────────────

    const CONTEXT_GRAMMAR: &str = "accepted context forms: 'default' (or omit the field), \
         'call-contract:<C-strkey>', 'create-contract:<64-hex-wasm-hash>'";

    #[test]
    fn context_grammar_default() {
        assert!(matches!(
            parse_rule_context_arg("default").unwrap(),
            RuleContext::Default
        ));
    }

    #[test]
    fn context_grammar_call_contract() {
        let ctx = parse_rule_context_arg(
            "call-contract:CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        )
        .unwrap();
        assert!(matches!(ctx, RuleContext::CallContract { .. }));
    }

    #[test]
    fn context_grammar_create_contract() {
        let ctx = parse_rule_context_arg(&format!("create-contract:{}", "ab".repeat(32))).unwrap();
        assert!(matches!(ctx, RuleContext::CreateContract { .. }));
    }

    #[test]
    fn context_grammar_rejects_unknown() {
        assert!(parse_rule_context_arg("bogus").is_err());
    }

    #[test]
    fn context_grammar_rejects_short_wasm_hash() {
        assert!(parse_rule_context_arg("create-contract:abcd").is_err());
    }

    // ── Signer arg tagged-enum round trips ────────────────────────────────────

    #[test]
    fn signer_arg_delegated_round_trip() {
        let json = serde_json::json!({"kind": "delegated", "address": "GAAA"});
        let arg: RuleCreateSignerArg = serde_json::from_value(json).unwrap();
        assert!(matches!(arg, RuleCreateSignerArg::Delegated { .. }));
    }

    #[test]
    fn signer_arg_webauthn_round_trip() {
        let json = serde_json::json!({"kind": "webauthn", "credential_name": "my-key"});
        let arg: RuleCreateSignerArg = serde_json::from_value(json).unwrap();
        assert!(matches!(arg, RuleCreateSignerArg::Webauthn { .. }));
    }

    #[test]
    fn policy_arg_spending_limit_round_trip() {
        let json = serde_json::json!({
            "kind": "spending_limit",
            "limit_stroops": "10000000",
            "period_ledgers": 17_280,
        });
        let arg: RuleCreatePolicyArg = serde_json::from_value(json).unwrap();
        assert!(matches!(arg, RuleCreatePolicyArg::SpendingLimit { .. }));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // The tests below exercise the resolution/validation logic and the
    // commit-side gate-refusal paths in this file
    // — the resolution/validation logic and the commit-side gate-refusal
    // paths, all of which fire before any RPC round-trip and so require no
    // wiremock server.
    // ─────────────────────────────────────────────────────────────────────────

    use stellar_agent_core::approval::{
        DEFAULT_TTL_MS, InMemoryRuleApprovalSpentStore, MAX_SPENT_RULE_APPROVALS,
        PendingApprovalStore, RuleApprovalSpentStore, SpentSet, SpentSetError,
        rule_approval_spent_marker,
    };
    use stellar_agent_core::policy::state_lock::WindowStoreLock;
    use stellar_agent_core::profile::schema::{
        KeyringEntryRef, Profile, rule_approval_spent_entry_ref,
    };
    use stellar_agent_network::keyring::KeyringRuleApprovalSpentStore;
    use stellar_agent_test_support::keyring_mock;

    const TEST_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const TEST_G_2: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
    const TEST_C: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
    const TEST_SMART_ACCOUNT: &str = "CC53XO53XO53XO53XO53XO53XO53XO53XO53XO53XO53XO53XO53WQD5";

    async fn rule_create_spy_server(
        dir: &std::path::Path,
    ) -> (
        WalletServer,
        wiremock::MockServer,
        Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};
        let rpc = wiremock::MockServer::start().await;
        let mut profile = test_profile(dir);
        profile.rpc_url = rpc.uri();
        profile.secondary_rpc_url =
            Some(stellar_agent_test_support::second_loopback_host(&rpc.uri()));
        let reads = Arc::new(AtomicUsize::new(0));
        let hook: Arc<dyn Fn() + Send + Sync> = {
            let reads = Arc::clone(&reads);
            Arc::new(move || {
                reads.fetch_add(1, Ordering::SeqCst);
            })
        };
        install_with_read_hooks(vec![
            ReadHook::new(
                &profile.audit_log_hash_chain_key_id.service,
                &profile.audit_log_hash_chain_key_id.account,
                Arc::clone(&hook),
            ),
            ReadHook::new(
                &profile.mcp_signer_default.service,
                &profile.mcp_signer_default.account,
                hook,
            ),
        ])
        .unwrap();
        keyring_core::Entry::new(
            &profile.audit_log_hash_chain_key_id.service,
            &profile.audit_log_hash_chain_key_id.account,
        )
        .unwrap()
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x37; 32]))
        .unwrap();
        let mut server = WalletServer::new(profile).unwrap();
        server.set_approval_dir_for_test(dir.join("approvals"));
        reads.store(0, Ordering::SeqCst);
        (server, rpc, reads)
    }

    fn save_rule_create_passkey(
        home: &std::path::Path,
        profile: &str,
        marker: u8,
        id_length: usize,
    ) -> Vec<u8> {
        let mut key = [7; 65];
        key[0] = marker;
        let id = vec![8; id_length];
        let encoder = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        std::fs::create_dir_all(home.join("passkeys")).unwrap();
        std::fs::write(home.join("passkeys").join(format!("{profile}.toml")), format!(
            "[[credentials]]\ncredential_name = \"laptop\"\ncredential_id_b64url = \"{}\"\nrp_id = \"localhost\"\ntransports = \"\"\nregistered_at_unix_ms = 0\npublic_key_sec1_b64 = \"{}\"\n",
            encoder.encode(&id), encoder.encode(key),
        )).unwrap();
        [key.to_vec(), id].concat()
    }

    fn seed_rule_create_verifier(home: &std::path::Path) {
        let mut registry = VerifierRegistry::open_at(home.join("networks.toml")).unwrap();
        registry
            .record_webauthn_verifier(
                NETWORK_PASSPHRASE,
                TEST_C.to_owned(),
                stellar_agent_smart_account::webauthn_verifier::WEBAUTHN_VERIFIER_WASM_SHA256
                    .to_owned(),
            )
            .unwrap();
        registry.persist().unwrap();
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_create_refusal_parity() {
        use std::sync::atomic::Ordering;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, rpc, reads) = rule_create_spy_server(sandbox.path()).await;
        seed_rule_create_verifier(sandbox.path());
        for row in [
            "empty_name",
            "repeated_signer",
            "empty_key_data",
            "too_many_signers",
            "key_marker",
            "empty_credential_id",
        ] {
            let delegate = RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            };
            let mut args = rule_create_test_args(vec![delegate.clone()]);
            let message = match row {
                "empty_name" => {
                    args.name.clear();
                    "name must be 1-20 bytes, got 0 bytes"
                }
                "repeated_signer" => {
                    args.signers.push(delegate);
                    "signers[1] repeats signers[0]"
                }
                "empty_key_data" => {
                    args.signers = vec![RuleCreateSignerArg::External {
                        verifier: TEST_C.to_owned(),
                        pubkey_data_hex: "".to_owned(),
                    }];
                    "signers[0].pubkey_data_hex: decodes to empty key data"
                }
                "too_many_signers" => {
                    args.signers = vec![delegate; 16];
                    "signers must have at most 15 entries (OZ MAX_SIGNERS), got 16"
                }
                "key_marker" => {
                    save_rule_create_passkey(
                        sandbox.path(),
                        &server.profile_name_for_approval(),
                        2,
                        16,
                    );
                    args.signers = vec![RuleCreateSignerArg::Webauthn {
                        credential_name: "laptop".to_owned(),
                    }];
                    "signers[0].credential_name: public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)"
                }
                "empty_credential_id" => {
                    save_rule_create_passkey(
                        sandbox.path(),
                        &server.profile_name_for_approval(),
                        4,
                        0,
                    );
                    args.signers = vec![RuleCreateSignerArg::Webauthn {
                        credential_name: "laptop".to_owned(),
                    }];
                    "signers[0].credential_name: credential_id_b64url is empty (corrupted credential store entry; delete and re-register)"
                }
                _ => unreachable!(),
            };
            let builder_error =
                build_rule_definition(&args, RuleContext::Default, &server).unwrap_err();
            reads.store(0, Ordering::SeqCst);
            let tool_error = server.call_stellar_rule_create(args).await.unwrap_err();
            for error in [builder_error, tool_error] {
                assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{row}");
                assert_eq!(error.message, message, "{row}");
            }
            assert_eq!(reads.load(Ordering::SeqCst), 0, "{row}");
            assert!(rpc.received_requests().await.unwrap().is_empty(), "{row}");
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_create_builder_encoding_and_refusals() {
        use stellar_agent_smart_account::managers::rules::build_add_context_rule_args_for_test;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, _dir) = test_server();
        seed_rule_create_verifier(sandbox.path());
        let bytes =
            save_rule_create_passkey(sandbox.path(), &server.profile_name_for_approval(), 4, 16);
        let webauthn = RuleCreateSignerArg::Webauthn {
            credential_name: "laptop".to_owned(),
        };
        let resolved = resolve_signers(std::slice::from_ref(&webauthn), &server).unwrap();
        assert!(
            matches!(&resolved.typed[0], ContextRuleSignerInput::External { pubkey_data, .. } if *pubkey_data == bytes)
        );
        assert_eq!(resolved.snapshot[0].pubkey_data.as_ref(), Some(&bytes));
        let mut args = rule_create_test_args(vec![
            RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            },
            RuleCreateSignerArg::Delegated {
                address: TEST_SMART_ACCOUNT.to_owned(),
            },
            webauthn,
            RuleCreateSignerArg::External {
                verifier: TEST_C.to_owned(),
                pubkey_data_hex: "ab".repeat(32),
            },
        ]);
        args.name = "a".repeat(20);
        args.valid_until = Some(100);
        args.context = format!("call-contract:{TEST_C}");
        let context = parse_rule_context_arg(&args.context).unwrap();
        let expected = ContextRuleDefinition::new(
            context.clone(),
            args.name.clone(),
            Some(100),
            vec![
                ContextRuleSignerInput::Delegated {
                    address: parse_delegated_signer_address(TEST_G).unwrap(),
                },
                ContextRuleSignerInput::Delegated {
                    address: parse_delegated_signer_address(TEST_SMART_ACCOUNT).unwrap(),
                },
                ContextRuleSignerInput::External {
                    verifier: parse_c_strkey_to_smart_account(TEST_C).unwrap(),
                    pubkey_data: bytes,
                },
                ContextRuleSignerInput::External {
                    verifier: parse_c_strkey_to_smart_account(TEST_C).unwrap(),
                    pubkey_data: vec![0xab; 32],
                },
            ],
            vec![],
        );
        for hex in ["ab".repeat(32), "AB".repeat(32)] {
            args.signers[3] = RuleCreateSignerArg::External {
                verifier: TEST_C.to_owned(),
                pubkey_data_hex: hex,
            };
            let (definition, _, _) =
                build_rule_definition(&args, context.clone(), &server).unwrap();
            assert_eq!(
                build_add_context_rule_args_for_test(&definition).unwrap(),
                build_add_context_rule_args_for_test(&expected).unwrap()
            );
        }
        for (name, expected) in [
            ("", "name must be 1-20 bytes, got 0 bytes"),
            (
                "abcdefghijklmnopqrstu",
                "name must be 1-20 bytes, got 21 bytes",
            ),
        ] {
            args.name = name.to_owned();
            let error = build_rule_definition(&args, context.clone(), &server).unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(error.message, expected);
        }
        args.name = "rule".to_owned();
        args.signers = ["ab", "AB"]
            .map(|hex| RuleCreateSignerArg::External {
                verifier: TEST_C.to_owned(),
                pubkey_data_hex: hex.repeat(32),
            })
            .to_vec();
        let error = build_rule_definition(&args, context, &server).unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(error.message, "signers[1] repeats signers[0]");
        let error = resolve_signers(
            &[RuleCreateSignerArg::External {
                verifier: TEST_C.to_owned(),
                pubkey_data_hex: "".to_owned(),
            }],
            &server,
        )
        .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(
            error.message,
            "signers[0].pubkey_data_hex: decodes to empty key data"
        );
    }

    #[test]
    fn rule_create_auth_rule_id_boundaries() {
        for (ids, message) in [
            (vec![], "auth_rule_ids must be non-empty"),
            (
                (0..9).collect(),
                "auth_rule_ids must have at most 8 entries, got 9",
            ),
        ] {
            let error = check_auth_rule_ids(&ids).unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(error.message, message);
        }
        assert!(check_auth_rule_ids(&(0..8).collect::<Vec<_>>()).is_ok());
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_create_builder_preserves_snapshot_and_policy_data() {
        use stellar_agent_smart_account::managers::rules::build_add_context_rule_args_for_test;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, _dir) = test_server();
        let mut args = rule_create_test_args(vec![
            RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            },
            RuleCreateSignerArg::External {
                verifier: TEST_C.to_owned(),
                pubkey_data_hex: "a1b2".to_owned(),
            },
        ]);
        let parameter = ScVal::U32(7);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(parameter.to_xdr(Limits::none()).unwrap());
        args.policies.push(RuleCreatePolicyArg::Raw {
            policy_address: TEST_C.to_owned(),
            install_param_xdr_b64: encoded.clone(),
        });
        let (definition, signers, policies) =
            build_rule_definition(&args, RuleContext::Default, &server).unwrap();
        assert_eq!(
            signers,
            vec![
                RuleProposalSigner::delegated(TEST_G.to_owned(), true),
                RuleProposalSigner::external(TEST_C.to_owned(), vec![0xa1, 0xb2], false),
            ]
        );
        assert_eq!(
            policies,
            vec![RuleProposalPolicy::new(TEST_C.to_owned(), encoded)]
        );
        let expected = ContextRuleDefinition::new(
            RuleContext::Default,
            "rule".to_owned(),
            None,
            vec![
                ContextRuleSignerInput::Delegated {
                    address: parse_delegated_signer_address(TEST_G).unwrap(),
                },
                ContextRuleSignerInput::External {
                    verifier: parse_c_strkey_to_smart_account(TEST_C).unwrap(),
                    pubkey_data: vec![0xa1, 0xb2],
                },
            ],
            vec![ContextRulePolicy::new(
                parse_c_strkey_to_smart_account(TEST_C).unwrap(),
                parameter,
            )],
        );
        assert_eq!(
            build_add_context_rule_args_for_test(&definition).unwrap(),
            build_add_context_rule_args_for_test(&expected).unwrap()
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_create_webauthn_refusal_messages() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, _dir) = test_server();
        seed_rule_create_verifier(sandbox.path());
        for (marker, id_length, message) in [
            (
                2,
                16,
                "signers[1].credential_name: public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
            ),
            (
                4,
                0,
                "signers[1].credential_name: credential_id_b64url is empty (corrupted credential store entry; delete and re-register)",
            ),
            (
                4,
                192,
                "signers[1].credential_name: resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
            ),
        ] {
            save_rule_create_passkey(
                sandbox.path(),
                &server.profile_name_for_approval(),
                marker,
                id_length,
            );
            let error = resolve_signers(
                &[
                    RuleCreateSignerArg::Delegated {
                        address: TEST_G.to_owned(),
                    },
                    RuleCreateSignerArg::Webauthn {
                        credential_name: "laptop".to_owned(),
                    },
                ],
                &server,
            )
            .unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(error.message, message);
        }
    }

    #[test]
    fn rule_create_signer_fault_messages() {
        for (fault, message) in [
            (SignerInputFault::KeyDataEmpty, "signers[3].pubkey_data_hex: decodes to empty key data".to_owned()),
            (SignerInputFault::KeyDataTooLong { got: 257 }, "signers[3].pubkey_data_hex: decodes to 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)".to_owned()),
            (SignerInputFault::AddressKind, format!("signers[3]: {}", SignerInputFault::AddressKind)),
        ] {
            let error = rule_definition_error(RuleDefinitionError::Signer { index: 3, fault });
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(error.message, message);
        }
    }

    async fn rule_create_auth_ids_refusal(ids: Vec<u32>, message: &str) {
        use std::sync::atomic::Ordering;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, rpc, reads) = rule_create_spy_server(sandbox.path()).await;
        let mut args = rule_create_test_args(vec![RuleCreateSignerArg::Delegated {
            address: TEST_G.to_owned(),
        }]);
        args.auth_rule_ids = ids;
        let error = server
            .call_stellar_rule_create(args.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(error.message, message);
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(rpc.received_requests().await.unwrap().is_empty());
        let store_path = server
            .resolve_approval_dir()
            .unwrap()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        assert!(PendingApprovalStore::open(store_path).unwrap().is_empty());
        args.auth_rule_ids = (0..8).collect();
        assert!(check_auth_rule_ids(&args.auth_rule_ids).is_ok());
        if let Err(error) = server.call_stellar_rule_create(args).await {
            assert!(!error.message.contains("auth_rule_ids"));
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_create_rejects_too_many_auth_rule_ids_before_effects() {
        rule_create_auth_ids_refusal(
            (0..9).collect(),
            "auth_rule_ids must have at most 8 entries, got 9",
        )
        .await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_create_rejects_empty_auth_rule_ids_before_effects() {
        rule_create_auth_ids_refusal(vec![], "auth_rule_ids must be non-empty").await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_create_signer_count_precedes_credential_lookup() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, _dir) = test_server();
        let args = rule_create_test_args(vec![
            RuleCreateSignerArg::Webauthn {
                credential_name: "missing".to_owned()
            };
            16
        ]);
        let error = server.call_stellar_rule_create(args).await.unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(
            error.message,
            "signers must have at most 15 entries (OZ MAX_SIGNERS), got 16"
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn duplicate_snapshot_commit_leaves_approval_unspent() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let mut snapshot = valid_rule_definition_snapshot();
        snapshot.signers.push(snapshot.signers[0].clone());
        let (server, args, path, record) =
            attested_commit_with_snapshot_and_memory_record(sandbox.path(), rpc.uri(), snapshot)
                .await;
        let nonce = args.approval_nonce.clone();
        let error = server
            .call_stellar_rule_create_commit(args)
            .await
            .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            error
                .message
                .starts_with("simulation.divergence: snapshot reconstruction failed")
        );
        assert_eq!(
            stored_kind(&path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap(), None);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    fn rule_create_test_args(signers: Vec<RuleCreateSignerArg>) -> StellarRuleCreateArgs {
        StellarRuleCreateArgs {
            chain_id: "stellar:testnet".to_owned(),
            smart_account: TEST_SMART_ACCOUNT.to_owned(),
            context: "default".to_owned(),
            name: "rule".to_owned(),
            valid_until: None,
            signers,
            policies: vec![],
            auth_rule_ids: vec![0],
            accept_mutable_verifier: false,
            accept_unknown_verifier: false,
            accept_no_delegated_fallback: true,
        }
    }

    /// A testnet profile with a `Noop` policy engine (so no signed policy file
    /// is required), a profile name of its own, and its audit log under `dir`.
    ///
    /// The audit-writer registry pins one log path per profile name for the
    /// process lifetime. Every test keeps its log in its own temp dir, so
    /// every test needs its own name.
    ///
    /// Its `mcp_signer_default.account` is [`TEST_G`], the identity
    /// `resolve_signers` compares `Delegated` addresses against for the
    /// `is_proposer` tag.
    fn test_profile(dir: &std::path::Path) -> Profile {
        let mut profile = Profile::builder_testnet("svc", TEST_G, "n-svc", "n-acct")
            .with_profile_name(
                stellar_agent_test_support::profile_fixtures::unique_profile_name(
                    "rule-create-test",
                ),
            )
            .with_noop_engine()
            .build();
        profile.rpc_url = "http://127.0.0.1:1".to_owned();
        profile.audit_log_path = dir.join("audit").join("rule-create.jsonl");
        profile
    }

    /// A `WalletServer` over [`test_profile`], with its approval store under
    /// the returned temp dir. Nothing it writes lands under the platform data
    /// root.
    fn test_server() -> (WalletServer, tempfile::TempDir) {
        // The audit pre-flight in both tools requires a loadable chain key,
        // so the fixture installs the mock store and seeds a key at the
        // profile's derived coordinate. The install replaces any earlier mock
        // store, so the seed lands on the fresh store; every test
        // using this fixture is `#[serial(keyring)]`.
        stellar_agent_test_support::keyring_mock::install().ok();
        let dir = tempfile::tempdir().expect("tempdir for the test server");
        let profile = test_profile(dir.path());
        {
            use base64::Engine as _;
            let coord = &profile.audit_log_hash_chain_key_id;
            let key_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x37u8; 32]);
            keyring_core::Entry::new(&coord.service, &coord.account)
                .expect("Entry::new for audit key")
                .set_password(&key_b64)
                .expect("set_password for audit key");
        }
        let mut server = WalletServer::new(profile).expect("WalletServer::new must not fail");
        server.set_approval_dir_for_test(dir.path().to_path_buf());
        (server, dir)
    }

    // ── context_type_to_snapshot ──────────────────────────────────────────────

    #[test]
    fn context_type_to_snapshot_default() {
        let snapshot = context_type_to_snapshot(&RuleContext::Default).unwrap();
        assert_eq!(snapshot, RuleProposalContextType::Default);
    }

    #[test]
    fn context_type_to_snapshot_call_contract_round_trips_strkey() {
        let ctx = parse_rule_context_arg(&format!("call-contract:{TEST_SMART_ACCOUNT}")).unwrap();
        let snapshot = context_type_to_snapshot(&ctx).unwrap();
        match snapshot {
            RuleProposalContextType::CallContract { contract } => {
                assert_eq!(contract, TEST_SMART_ACCOUNT);
            }
            other => panic!("expected CallContract, got {other:?}"),
        }
    }

    #[test]
    fn context_type_to_snapshot_create_contract_round_trips_hex() {
        let hex_hash = "ab".repeat(32);
        let ctx = parse_rule_context_arg(&format!("create-contract:{hex_hash}")).unwrap();
        let snapshot = context_type_to_snapshot(&ctx).unwrap();
        match snapshot {
            RuleProposalContextType::CreateContract { wasm_hash_hex } => {
                assert_eq!(wasm_hash_hex, hex_hash);
            }
            other => panic!("expected CreateContract, got {other:?}"),
        }
    }

    // ── resolve_signers ────────────────────────────────────────────────────────

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_rejects_empty() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let err = resolve_signers(&[], &server).unwrap_err();
        assert!(err.message.contains("non-empty"));
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_rejects_over_oz_max_signers() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers: Vec<RuleCreateSignerArg> = (0..=OZ_MAX_SIGNERS)
            .map(|_| RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            })
            .collect();
        let err = resolve_signers(&signers, &server).unwrap_err();
        assert!(err.message.contains("MAX_SIGNERS"));
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_delegated_tags_proposer_when_address_matches_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![RuleCreateSignerArg::Delegated {
            address: TEST_G.to_owned(),
        }];
        let resolved = resolve_signers(&signers, &server).unwrap();
        assert!(
            matches!(&resolved.typed[0], ContextRuleSignerInput::Delegated { address }
            if *address == parse_delegated_signer_address(TEST_G).unwrap())
        );
        assert_eq!(resolved.snapshot.len(), 1);
        assert!(
            resolved.snapshot[0].is_proposer,
            "the agent's own signing address must be tagged as proposer"
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_delegated_does_not_tag_proposer_for_a_different_address() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![RuleCreateSignerArg::Delegated {
            address: TEST_G_2.to_owned(),
        }];
        let resolved = resolve_signers(&signers, &server).unwrap();
        assert!(!resolved.snapshot[0].is_proposer);
    }

    /// A C-strkey delegate resolves to a contract-address `Delegated`
    /// signer, in both the typed definition and the snapshot.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_delegated_accepts_a_c_strkey() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![
            RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            },
            RuleCreateSignerArg::Delegated {
                address: TEST_SMART_ACCOUNT.to_owned(),
            },
        ];
        let resolved = resolve_signers(&signers, &server).unwrap();
        assert!(matches!(
            &resolved.typed[1],
            ContextRuleSignerInput::Delegated {
                address: stellar_xdr::ScAddress::Contract(_)
            }
        ));
        assert_eq!(
            resolved.snapshot[1].address.as_deref(),
            Some(TEST_SMART_ACCOUNT)
        );
        assert!(!resolved.snapshot[1].is_proposer);
    }

    /// A muxed M-strkey delegate is refused with the signer's index.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_delegated_refuses_an_m_strkey() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let muxed = format!(
            "{}",
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [0u8; 32],
                id: 7,
            }
        );
        let signers = vec![
            RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            },
            RuleCreateSignerArg::Delegated { address: muxed },
        ];
        let Err(err) = resolve_signers(&signers, &server) else {
            panic!("an M-strkey delegated signer must be refused");
        };
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(
            err.message,
            "signers[1].address: invalid delegated signer address: expected a G-strkey or a \
             C-strkey"
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_delegated_rejects_invalid_strkey() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![RuleCreateSignerArg::Delegated {
            address: "not-a-strkey".to_owned(),
        }];
        let err = resolve_signers(&signers, &server).unwrap_err();
        assert_eq!(
            err.message,
            "signers[0].address: invalid delegated signer address: expected a G-strkey or a \
             C-strkey"
        );
    }

    /// A contract delegate is not the fallback signer of a rule with an
    /// external signer: `[C-delegate, external]` refuses without the
    /// acknowledgement and proceeds with it, and `[G-delegate, external]`
    /// proceeds without it.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn only_an_account_delegate_is_the_fallback_signer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let external = RuleCreateSignerArg::External {
            verifier: TEST_C.to_owned(),
            pubkey_data_hex: "ab".repeat(65),
        };
        let contract_delegate = RuleCreateSignerArg::Delegated {
            address: TEST_SMART_ACCOUNT.to_owned(),
        };
        let account_delegate = RuleCreateSignerArg::Delegated {
            address: TEST_G_2.to_owned(),
        };

        let build = |signers, accept| {
            let mut args = rule_create_test_args(signers);
            args.accept_no_delegated_fallback = accept;
            build_rule_definition(&args, RuleContext::Default, &server)
        };
        let err = build(vec![contract_delegate.clone(), external.clone()], false).unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(
            err.message
                .starts_with("validation.passkey_only_rule_no_delegated_fallback: "),
            "{}",
            err.message
        );
        assert!(build(vec![contract_delegate.clone(), external.clone()], true).is_ok());
        assert!(build(vec![account_delegate, external], false).is_ok());
        assert!(build(vec![contract_delegate], false).is_ok());
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_external_valid() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![RuleCreateSignerArg::External {
            verifier: TEST_C.to_owned(),
            pubkey_data_hex: "ab".repeat(65),
        }];
        let resolved = resolve_signers(&signers, &server).unwrap();
        assert!(
            matches!(&resolved.typed[0], ContextRuleSignerInput::External { pubkey_data, .. }
            if pubkey_data.len() == 65)
        );
        assert!(!resolved.snapshot[0].is_proposer);
        assert_eq!(
            resolved.snapshot[0].pubkey_data.as_ref().map(Vec::len),
            Some(65)
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_external_rejects_invalid_verifier_strkey() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![RuleCreateSignerArg::External {
            verifier: "not-a-strkey".to_owned(),
            pubkey_data_hex: "ab".repeat(65),
        }];
        let err = resolve_signers(&signers, &server).unwrap_err();
        assert!(err.message.contains("verifier"));
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_external_rejects_invalid_hex() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![RuleCreateSignerArg::External {
            verifier: TEST_C.to_owned(),
            pubkey_data_hex: "not-hex!!".to_owned(),
        }];
        let err = resolve_signers(&signers, &server).unwrap_err();
        assert!(
            err.message
                .contains("must be an even-length string of hex digits")
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn resolve_signers_external_rejects_oversized_pubkey() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let signers = vec![RuleCreateSignerArg::External {
            verifier: TEST_C.to_owned(),
            pubkey_data_hex: "ab".repeat(OZ_MAX_EXTERNAL_KEY_SIZE + 1),
        }];
        let err = resolve_signers(&signers, &server).unwrap_err();
        assert!(err.message.contains("MAX_EXTERNAL_KEY_SIZE"));
    }

    // ── resolve_policies ───────────────────────────────────────────────────────

    const NETWORK_PASSPHRASE: &str = "Test SDF Network ; September 2015";

    #[test]
    fn resolve_policies_empty_is_ok() {
        let (typed, snapshot) = resolve_policies(&[], &RuleContext::Default, NETWORK_PASSPHRASE)
            .expect("empty policies must be accepted");
        assert!(typed.is_empty());
        assert!(snapshot.is_empty());
    }

    #[test]
    fn resolve_policies_rejects_over_oz_max_policies() {
        let policies: Vec<RuleCreatePolicyArg> = (0..=OZ_MAX_POLICIES)
            .map(|_| RuleCreatePolicyArg::Raw {
                policy_address: TEST_C.to_owned(),
                install_param_xdr_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(b"x"),
            })
            .collect();
        let err =
            resolve_policies(&policies, &RuleContext::Default, NETWORK_PASSPHRASE).unwrap_err();
        assert!(err.message.contains("MAX_POLICIES"));
    }

    #[test]
    fn resolve_policies_raw_rejects_invalid_base64() {
        let policies = vec![RuleCreatePolicyArg::Raw {
            policy_address: TEST_C.to_owned(),
            install_param_xdr_b64: "not valid base64!!".to_owned(),
        }];
        let err =
            resolve_policies(&policies, &RuleContext::Default, NETWORK_PASSPHRASE).unwrap_err();
        assert!(err.message.contains("must be unpadded base64url"));
    }

    #[test]
    fn resolve_policies_raw_rejects_invalid_xdr() {
        let policies = vec![RuleCreatePolicyArg::Raw {
            policy_address: TEST_C.to_owned(),
            install_param_xdr_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(b"not a valid ScVal encoding at all, much too long for any tag"),
        }];
        let err =
            resolve_policies(&policies, &RuleContext::Default, NETWORK_PASSPHRASE).unwrap_err();
        assert!(err.message.contains("XDR decode failed"));
    }

    #[test]
    fn resolve_policies_raw_valid_passes_through() {
        let param_bytes = ScVal::U32(7).to_xdr(Limits::none()).expect("encode");
        let param = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(param_bytes);
        let policies = vec![RuleCreatePolicyArg::Raw {
            policy_address: TEST_C.to_owned(),
            install_param_xdr_b64: param,
        }];
        let (typed, snapshot) =
            resolve_policies(&policies, &RuleContext::Default, NETWORK_PASSPHRASE)
                .expect("valid raw ScVal must be accepted");
        assert_eq!(typed.len(), 1);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].policy_address, TEST_C);
    }

    #[test]
    fn resolve_policies_spending_limit_rejects_non_call_contract_context() {
        let policies = vec![RuleCreatePolicyArg::SpendingLimit {
            limit_stroops: "10000000".to_owned(),
            period_ledgers: 17_280,
            policy_address: Some(TEST_C.to_owned()),
        }];
        // Default context (not CallContract) — OZ install rejects this with
        // OnlyCallContractAllowed; the client-side pre-flight must catch it
        // before ever reaching install_rule.
        let err =
            resolve_policies(&policies, &RuleContext::Default, NETWORK_PASSPHRASE).unwrap_err();
        assert!(err.message.to_lowercase().contains("callcontract"));
    }

    #[test]
    fn resolve_policies_spending_limit_rejects_zero_limit() {
        let ctx = parse_rule_context_arg(&format!("call-contract:{TEST_SMART_ACCOUNT}")).unwrap();
        let policies = vec![RuleCreatePolicyArg::SpendingLimit {
            limit_stroops: "0".to_owned(),
            period_ledgers: 17_280,
            policy_address: Some(TEST_C.to_owned()),
        }];
        let err = resolve_policies(&policies, &ctx, NETWORK_PASSPHRASE).unwrap_err();
        assert!(err.message.contains("positive"));
    }

    #[test]
    fn resolve_policies_spending_limit_rejects_zero_period() {
        let ctx = parse_rule_context_arg(&format!("call-contract:{TEST_SMART_ACCOUNT}")).unwrap();
        let policies = vec![RuleCreatePolicyArg::SpendingLimit {
            limit_stroops: "10000000".to_owned(),
            period_ledgers: 0,
            policy_address: Some(TEST_C.to_owned()),
        }];
        let err = resolve_policies(&policies, &ctx, NETWORK_PASSPHRASE).unwrap_err();
        assert!(err.message.contains("non-zero"));
    }

    #[test]
    fn resolve_policies_spending_limit_rejects_non_decimal_limit() {
        let ctx = parse_rule_context_arg(&format!("call-contract:{TEST_SMART_ACCOUNT}")).unwrap();
        let policies = vec![RuleCreatePolicyArg::SpendingLimit {
            limit_stroops: "not-a-number".to_owned(),
            period_ledgers: 17_280,
            policy_address: Some(TEST_C.to_owned()),
        }];
        let err = resolve_policies(&policies, &ctx, NETWORK_PASSPHRASE).unwrap_err();
        assert!(err.message.contains("not a valid decimal i128"));
    }

    #[test]
    fn resolve_policies_spending_limit_with_explicit_address_succeeds() {
        // An explicit policy_address bypasses the VerifierRegistry lookup
        // entirely, so this is hermetic (no ~/.config dependency).
        let ctx = parse_rule_context_arg(&format!("call-contract:{TEST_SMART_ACCOUNT}")).unwrap();
        let policies = vec![RuleCreatePolicyArg::SpendingLimit {
            limit_stroops: "10000000".to_owned(),
            period_ledgers: 17_280,
            policy_address: Some(TEST_C.to_owned()),
        }];
        let (typed, snapshot) =
            resolve_policies(&policies, &ctx, NETWORK_PASSPHRASE).expect("must succeed");
        assert_eq!(typed.len(), 1);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(snapshot[0].policy_address, TEST_C);
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn propose_time_and_snapshot_definitions_encode_the_same_install_arguments() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_smart_account::managers::rules::build_add_context_rule_args_for_test;

        let (server, _dir) = test_server();
        let signer_sets = [
            vec![RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            }],
            vec![
                RuleCreateSignerArg::Delegated {
                    address: TEST_G_2.to_owned(),
                },
                RuleCreateSignerArg::Delegated {
                    address: TEST_SMART_ACCOUNT.to_owned(),
                },
            ],
            vec![RuleCreateSignerArg::External {
                verifier: TEST_C.to_owned(),
                pubkey_data_hex: "ab".repeat(65),
            }],
            vec![
                RuleCreateSignerArg::Delegated {
                    address: TEST_G.to_owned(),
                },
                RuleCreateSignerArg::External {
                    verifier: TEST_C.to_owned(),
                    pubkey_data_hex: "ab".repeat(65),
                },
            ],
        ];
        let raw_policy = |address: String, value| RuleCreatePolicyArg::Raw {
            policy_address: address,
            install_param_xdr_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(ScVal::U32(value).to_xdr(Limits::none()).unwrap()),
        };
        let mut cases = 0;
        for context_arg in [
            "default".to_owned(),
            format!("call-contract:{TEST_SMART_ACCOUNT}"),
            format!("create-contract:{}", "ab".repeat(32)),
        ] {
            let context = parse_rule_context_arg(&context_arg).unwrap();
            let mut policy_sets = vec![
                vec![],
                vec![raw_policy(TEST_C.to_owned(), 7)],
                vec![
                    raw_policy(TEST_C.to_owned(), 7),
                    raw_policy(stellar_strkey::Contract([2; 32]).to_string().to_string(), 8),
                ],
            ];
            if matches!(context, RuleContext::CallContract { .. }) {
                policy_sets.push(vec![RuleCreatePolicyArg::SpendingLimit {
                    limit_stroops: "10000000".to_owned(),
                    period_ledgers: 17_280,
                    policy_address: Some(TEST_C.to_owned()),
                }]);
            }
            for signers in &signer_sets {
                for policies in &policy_sets {
                    for valid_until in [None, Some(100)] {
                        let resolved = resolve_signers(signers, &server).unwrap();
                        let (typed_policies, snapshot_policies) =
                            resolve_policies(policies, &context, NETWORK_PASSPHRASE).unwrap();
                        let proposed = ContextRuleDefinition::new(
                            context.clone(),
                            "fixture-rule".to_owned(),
                            valid_until,
                            resolved.typed,
                            typed_policies,
                        );
                        let snapshot = ContextRuleProposalSnapshot::new(
                            context_type_to_snapshot(&context).unwrap(),
                            "fixture-rule".to_owned(),
                            valid_until,
                            resolved.snapshot,
                            snapshot_policies,
                            vec![1, 2],
                            false,
                            false,
                        );
                        let reconstructed =
                            context_rule_definition_from_snapshot(&snapshot).unwrap();
                        assert_eq!(
                            build_add_context_rule_args_for_test(&proposed).unwrap(),
                            build_add_context_rule_args_for_test(&reconstructed).unwrap(),
                            "{context_arg}: {snapshot:?}"
                        );
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 80);
    }

    // ── stellar_rule_create_commit_impl: gate-refusal paths ───────────────────
    //
    // Every scenario below fires before `signer_from_keyring` / `install_rule`
    // are ever reached, so none requires a wiremock RPC server.

    fn valid_rule_definition_snapshot() -> ContextRuleProposalSnapshot {
        ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(TEST_G.to_owned(), true)],
            vec![],
            vec![0],
            false,
            false,
        )
    }

    /// Computes the digest a genuine propose call would store for
    /// [`valid_rule_definition_snapshot`] against `smart_account`, so gate
    /// tests that must pass the digest-consistency check can use a value that
    /// genuinely matches (rather than an arbitrary placeholder).
    fn matching_digest_for(smart_account: &stellar_xdr::ScAddress) -> [u8; 32] {
        stellar_agent_core::approval::rule_proposal_digest(
            &smart_account.to_string(),
            NETWORK_PASSPHRASE,
            "stellar:testnet",
            &valid_rule_definition_snapshot(),
            "Default rule \"spend-daily\"",
        )
    }

    /// Inserts a `RuleProposalSimulated` entry (with a genuinely-matching
    /// digest, unless `digest` overrides it) into a fresh store under
    /// `server`'s test approval dir, and returns its nonce.
    fn insert_rule_proposal_entry(
        server: &WalletServer,
        chain_id: &str,
        digest_override: Option<[u8; 32]>,
        ttl_ms: u64,
    ) -> String {
        let approvals_dir = server.resolve_approval_dir().unwrap();
        let store_path = approvals_dir.join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(store_path).unwrap();
        let mut entry = PendingApproval::new_rule_proposal_pending(
            TEST_SMART_ACCOUNT.to_owned(),
            NETWORK_PASSPHRASE.to_owned(),
            chain_id.to_owned(),
            valid_rule_definition_snapshot(),
            "Default rule \"spend-daily\"".to_owned(),
            process_uid_for_attestation().unwrap(),
            ttl_ms,
        )
        .unwrap();
        if let Some(digest) = digest_override
            && let stellar_agent_core::approval::ApprovalKind::RuleProposalSimulated {
                proposal_sha256,
                ..
            } = &mut entry.kind
        {
            *proposal_sha256 = digest;
        }
        let nonce = entry.approval_nonce.clone();
        let now_ms = now_unix_ms().unwrap();
        store.insert(entry, now_ms).unwrap();
        nonce
    }

    fn commit_args(chain_id: &str, approval_nonce: String) -> StellarRuleCreateCommitArgs {
        StellarRuleCreateCommitArgs {
            chain_id: chain_id.to_owned(),
            approval_nonce,
            approval_attestation: None,
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_unknown_nonce_is_indistinguishable_approval_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        let result = server
            .call_stellar_rule_create_commit(commit_args(
                "stellar:testnet",
                "unknown-nonce".to_owned(),
            ))
            .await;
        let result = result.expect("unknown nonce must be Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_expired_entry_is_indistinguishable_approval_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, 0);
        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:testnet", nonce))
            .await;
        let result = result.expect("expired entry must be Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_rejected_tombstone_returns_distinguishable_rejected() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, DEFAULT_TTL_MS);
        // Reject it — leaves a Rejected tombstone under the same nonce.
        let approvals_dir = server.resolve_approval_dir().unwrap();
        let store_path = approvals_dir.join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(store_path).unwrap();
        store
            .reject(&nonce, now_unix_ms().unwrap(), DEFAULT_TTL_MS)
            .expect("reject must succeed on a live entry");
        drop(store);

        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:testnet", nonce))
            .await;
        let result = result.expect("rejected tombstone must be surfaced as Ok(is_error) envelope");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(
            code, "policy.approval_rejected",
            "a live Rejected tombstone must be distinguishable"
        );
    }

    /// SECURITY regression guard: the PUBLIC `stellar_rule_create_commit`
    /// handler requires proposal attestation unconditionally, so even a policy
    /// engine that returns `Allow` (like `test_server()`'s `Noop` engine on
    /// testnet) can never let a commit through without operator attestation.
    /// This is a deliberate divergence from the payment/claim precedent,
    /// where an engine `Allow` on the commit tool DOES bypass the
    /// attestation requirement — a rule-create `Allow` would otherwise let
    /// the agent grant itself permanent authority.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_via_public_handler_with_allow_engine_still_requires_attestation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, DEFAULT_TTL_MS);
        // Calls the PUBLIC handler (`stellar_rule_create_commit`), not
        // `_impl` directly — this is the exact path a real MCP client uses.
        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:testnet", nonce))
            .await;
        let result = result.expect(
            "an Allow-engine profile must still refuse an unattested commit through the public \
             handler, surfaced as an Ok(is_error) envelope",
        );
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_commit_foreign_consumed_kind_requires_approval() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, _dir) = test_server();
        let path = server
            .resolve_approval_dir()
            .unwrap()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        let entry = PendingApproval::new_payment_pending(
            "b64xdr".into(),
            b"fake-xdr",
            TEST_G.into(),
            1_000_000,
            "XLM".into(),
            None,
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, now_unix_ms().unwrap()).unwrap();
        assert!(
            store
                .consume(
                    &nonce,
                    &"42".repeat(32),
                    stellar_agent_core::approval::ConsumedOutcome::Unknown
                )
                .unwrap()
        );
        drop(store);
        let before = std::fs::read(&path).unwrap();
        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:testnet", nonce))
            .await
            .unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_proposal_mainnet_context_precedes_parsing() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _dir) = test_server();
        server.context.chain_id = stellar_agent_core::profile::caip2::Caip2::Mainnet;
        let mut args = rule_create_test_args(vec![]);
        args.smart_account = "invalid".into();
        let result = server
            .call_stellar_rule_create(args)
            .await
            .expect("mainnet context precedes malformed input");
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "network.mainnet_write_forbidden"
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_proposal_mainnet_context_refuses_before_effects() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use stellar_agent_core::approval::mainnet_fixtures::{
            ENDPOINT_HOST, MainnetConsentFixture, ORACLE_HOST,
        };
        use stellar_agent_core::profile::{
            name::ProfileNameSource, schema::signer_identity_entry_ref,
            signer_identity::SignerIdentityRecord,
        };

        let signer_reads = Arc::new(AtomicUsize::new(0));
        let audit_reads = Arc::new(AtomicUsize::new(0));
        let fixture = MainnetConsentFixture::with_profile("rule-proposals", |profile| {
            let hooks = [
                (&profile.mcp_signer_default, &signer_reads),
                (&profile.audit_log_hash_chain_key_id, &audit_reads),
            ]
            .into_iter()
            .map(|(key, reads)| {
                let reads = Arc::clone(reads);
                keyring_mock::ReadHook::new(
                    &key.service,
                    &key.account,
                    Arc::new(move || {
                        reads.fetch_add(1, Ordering::SeqCst);
                    }),
                )
            })
            .collect();
            keyring_mock::install_with_read_hooks(hooks).unwrap();
        });
        let profile = fixture.profile();
        let identity = SignerIdentityRecord::signed_for_test(
            ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                .verifying_key()
                .to_bytes(),
            fixture.name(),
            profile,
            &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
        );
        stellar_agent_network::keyring::write_keyring_string(
            &signer_identity_entry_ref(&profile.mcp_signer_default),
            &identity.render().unwrap(),
        )
        .unwrap();
        for key in [
            &profile.policy_window_state_key_id,
            &profile.audit_log_hash_chain_key_id,
        ] {
            stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account)
                .unwrap();
        }
        let rpc = wiremock::MockServer::start().await;
        let mut server = WalletServer::new_with_selection_and_routes_for_test(
            profile.clone(),
            ProfileNameSource::Flag,
            &fixture.home().join("profiles"),
            &[(ENDPOINT_HOST, &rpc.uri()), (ORACLE_HOST, &rpc.uri())],
        )
        .unwrap();
        assert!(server.profile.chain_id.is_mainnet());
        assert!(server.context.chain_id.is_mainnet());
        assert_eq!(
            server.profile.policy.engine,
            stellar_agent_core::profile::schema::PolicyEngineKind::V1
        );
        let approvals = fixture.home().join("proposal-approvals");
        server.set_approval_dir_for_test(approvals.clone());
        seed_rule_create_verifier(fixture.home());
        save_rule_create_passkey(fixture.home(), &server.profile_name_for_approval(), 4, 16);
        let spent = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(spent.clone());
        signer_reads.store(0, Ordering::SeqCst);
        audit_reads.store(0, Ordering::SeqCst);
        for malformed in [false, true] {
            let mut args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
                credential_name: "laptop".into(),
            }]);
            if malformed {
                args.smart_account = "invalid".into();
            }
            let result = server
                .call_stellar_rule_create(args)
                .await
                .expect("mainnet context must return a business envelope before parsing");
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "network.mainnet_write_forbidden");
            assert_eq!(signer_reads.load(Ordering::SeqCst), 0);
            assert_eq!(audit_reads.load(Ordering::SeqCst), 0);
            let result = server
                .call_stellar_toolset_invoke(crate::server::StellarToolsetInvokeArgs {
                    toolset: "rule-proposals".into(),
                    action: "stellar_rule_create".into(),
                    chain_id: Some("stellar:testnet".into()),
                    args: json!({
                        "chain_id": "stellar:testnet",
                        "smart_account": if malformed { "invalid" } else { TEST_SMART_ACCOUNT },
                        "name": "daily",
                        "signers": [{"kind": "webauthn", "credential_name": "laptop"}],
                    }),
                })
                .await
                .expect("toolset policy denial must return a business envelope");
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "policy.deny.no_matching_rule"
            );
            assert!(!approvals.exists());
            assert_eq!(spent.load().unwrap(), None);
            assert_eq!(signer_reads.load(Ordering::SeqCst), 0);
            assert_eq!(audit_reads.load(Ordering::SeqCst), 0);
            assert!(rpc.received_requests().await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_wrong_kind_entry_is_indistinguishable_approval_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        // Insert a PaymentSimulated entry under the nonce the commit call
        // will present: stellar_rule_create_commit_impl's kind match must
        // refuse it, not treat it as a rule proposal.
        let approvals_dir = server.resolve_approval_dir().unwrap();
        let store_path = approvals_dir.join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(store_path).unwrap();
        let entry = PendingApproval::new_payment_pending(
            "b64xdr".to_owned(),
            b"fake-xdr",
            TEST_G.to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            1,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        store.insert(entry, now_unix_ms().unwrap()).unwrap();
        drop(store);

        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:testnet", nonce))
            .await;
        let result = result.expect("wrong-kind entry must return a business error envelope");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_chain_id_mismatch_is_simulation_divergence() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        // The presented chain_id ("stellar:testnet") must itself match the
        // profile to pass dispatch_gate's own chain_id validation; the
        // mismatch under test is against the STORED entry's chain_id
        // ("stellar:mainnet", e.g. a store shared across profiles), not
        // against the profile.
        let nonce = insert_rule_proposal_entry(&server, "stellar:mainnet", None, DEFAULT_TTL_MS);
        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:testnet", nonce))
            .await;
        let err = result.expect_err("chain_id mismatch must be Err");
        assert!(err.message.contains("simulation.divergence"));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_digest_mismatch_is_simulation_divergence() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        // Store an entry whose recorded digest does NOT match what
        // recomputing from its own snapshot would produce.
        let nonce = insert_rule_proposal_entry(
            &server,
            "stellar:testnet",
            Some([0xFFu8; 32]),
            DEFAULT_TTL_MS,
        );
        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:testnet", nonce))
            .await;
        let err = result.expect_err("digest mismatch must be Err");
        assert!(
            err.message.contains("simulation.divergence"),
            "got: {}",
            err.message
        );
        assert!(err.message.contains("recomputed digest"));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_missing_attestation_when_required_is_indistinguishable_approval_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, DEFAULT_TTL_MS);
        let result = server
            .stellar_rule_create_commit_impl(commit_args("stellar:testnet", nonce))
            .await;
        let result = result.expect("missing attestation under RequireApproval must be Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_malformed_attestation_base64_is_indistinguishable_approval_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();

        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, DEFAULT_TTL_MS);
        let mut args = commit_args("stellar:testnet", nonce.clone());
        args.approval_attestation = Some("not valid base64!!".to_owned());
        let result = server.stellar_rule_create_commit_impl(args).await;
        let result = result.expect("malformed attestation base64 must be Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_wrong_attestation_is_indistinguishable_approval_required() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, mut args, _, _) =
            attested_commit_without_listener(storage_sandbox.path()).await;
        let signer_accesses = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let signer = &server.profile.mcp_signer_default;
        let _access_guard = keyring_mock::count_entry_constructions(
            &signer.service,
            &signer.account,
            signer_accesses.clone(),
        );
        // A recorded scope and available key let the wrong HMAC reach comparison.
        args.approval_attestation =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]));
        let result = server.stellar_rule_create_commit_impl(args).await;
        let result = result.expect("wrong attestation must be Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
        assert_eq!(signer_accesses.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_non_32_byte_attestation_is_approval_required() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, mut args, path, record) =
            attested_commit_without_listener(sandbox.path()).await;
        let nonce = args.approval_nonce.clone();
        let key = &server.profile.attestation_key_id;
        let key_accesses = Arc::new(AtomicUsize::new(0));
        let _key_access_guard = keyring_mock::count_entry_constructions(
            &key.service,
            &key.account,
            key_accesses.clone(),
        );
        for length in [0, 31, 33] {
            args.approval_attestation =
                Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(vec![0u8; length]));
            let result = server
                .stellar_rule_create_commit_impl(args.clone())
                .await
                .expect("an invalid attestation length returns a business envelope");
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "policy.approval_required",
                "{length}"
            );
            assert_eq!(key_accesses.load(Ordering::SeqCst), 0, "{length}");
            assert_eq!(
                stored_kind(&path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_missing_attestation_key_is_approval_required() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, args, path, record) = attested_commit_without_listener(sandbox.path()).await;
        let nonce = args.approval_nonce.clone();
        let key = &server.profile.attestation_key_id;
        keyring_core::Entry::new(&key.service, &key.account)
            .unwrap()
            .delete_credential()
            .unwrap();
        let result = server
            .stellar_rule_create_commit_impl(args)
            .await
            .expect("an unavailable attestation key returns a business envelope");
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_required"
        );
        assert_eq!(
            stored_kind(&path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap(), None);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_valid_attestation_reaches_signer_without_spending() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, args, path, record) = attested_commit_without_listener(sandbox.path()).await;
        let nonce = args.approval_nonce.clone();
        keyring_mock::inject_error(
            &server.profile.mcp_signer_default.service,
            &server.profile.mcp_signer_default.account,
            keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other("keyring locked"))),
        )
        .unwrap();
        let result = server
            .stellar_rule_create_commit_impl(args)
            .await
            .expect("signer access after a valid attestation returns a business envelope");
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "auth.keyring_platform_error"
        );
        assert_eq!(
            stored_kind(&path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap(), None);
    }

    // ── Mainnet write defence ─────────────────────────────────────────────────

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn propose_refuses_mainnet_chain_id() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        let json = serde_json::json!({
            "chain_id": "stellar:mainnet",
            "smart_account": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "name": "spend-daily",
            "signers": [
                {"kind": "delegated", "address": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}
            ],
        });
        let args: StellarRuleCreateArgs = serde_json::from_value(json).expect("deserialise");
        let result = server.call_stellar_rule_create(args).await;
        let err = result.expect_err("mainnet must be refused before any RPC call");
        assert!(
            err.message.contains("network.mainnet_write_forbidden"),
            "got: {}",
            err.message
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_refuses_mainnet_chain_id() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (server, _dir) = test_server();
        // The mainnet refusal fires before any nonce lookup, so an
        // arbitrary/never-inserted nonce is sufficient for this test.
        let result = server
            .call_stellar_rule_create_commit(commit_args("stellar:mainnet", "any-nonce".to_owned()))
            .await;
        let err = result.expect_err("mainnet must be refused before any nonce lookup");
        assert!(
            err.message.contains("network.mainnet_write_forbidden"),
            "got: {}",
            err.message
        );
    }

    // ── A consent row queued after the pre-flight ────────────────────────────

    /// A consent row queued after the commit's audit pre-flight, while the
    /// commit reads its approval, is in the log before the signing key loads.
    ///
    /// The writer is cached in-process by an earlier keyed call. A read hook at
    /// the attestation key queues the row while the gate verifies the
    /// attestation. A read hook at the signer coordinate records whether the
    /// row is in the log when the signing key loads. No signer is seeded, so
    /// the commit refuses there.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn commit_logs_a_consent_row_queued_after_its_pre_flight_before_the_signer_loads() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        use stellar_agent_core::approval::attestation::compute_attestation_v4;
        use stellar_agent_core::audit_log::{AuditEntry, AuditOutbox, AuditWriterRegistry};
        use stellar_agent_test_support::keyring_mock::{ReadHook, install_with_read_hooks};

        let dir = tempfile::tempdir().unwrap();
        let profile = test_profile(dir.path());
        let log_path = profile.audit_log_path.clone();

        let queued = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let queue_hook = {
            let queued = Arc::clone(&queued);
            let log_path = log_path.clone();
            let outbox_store = stellar_agent_network::keyring::KeyringTipAnchorStore::shared(
                &profile.audit_log_hash_chain_key_id,
                &log_path,
            );
            Arc::new(move || {
                if queued.swap(true, Ordering::SeqCst) {
                    return;
                }
                AuditOutbox::for_log(&log_path, outbox_store.clone())
                    .append(&AuditEntry::new_approval_attested(
                        "RuleProposalSimulated",
                        "stellar_rule_create_commit",
                        None,
                        "queued-rule-consent",
                        "cli",
                        "queued-consent",
                    ))
                    .unwrap();
            }) as Arc<dyn Fn() + Send + Sync>
        };
        let signer_hook = {
            let seen = Arc::clone(&seen);
            let log_path = log_path.clone();
            Arc::new(move || {
                seen.lock().unwrap().push(
                    std::fs::read_to_string(&log_path)
                        .unwrap_or_default()
                        .contains(r#""kind":"approval_attested""#),
                );
            }) as Arc<dyn Fn() + Send + Sync>
        };
        install_with_read_hooks(vec![
            ReadHook::new(
                &profile.attestation_key_id.service,
                &profile.attestation_key_id.account,
                queue_hook,
            ),
            ReadHook::new(
                &profile.mcp_signer_default.service,
                &profile.mcp_signer_default.account,
                signer_hook,
            ),
        ])
        .unwrap();
        crate::tools::identity_fixture::store_signer_identity_of_account(&profile);
        {
            use base64::Engine as _;
            let coord = &profile.audit_log_hash_chain_key_id;
            keyring_core::Entry::new(&coord.service, &coord.account)
                .unwrap()
                .set_password(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x38_u8; 32]),
                )
                .unwrap();
        }
        let attestation_key = [0x39_u8; 32];
        {
            use base64::Engine as _;
            keyring_core::Entry::new(
                &profile.attestation_key_id.service,
                &profile.attestation_key_id.account,
            )
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(attestation_key))
            .unwrap();
        }

        let mut server = WalletServer::new(profile.clone()).unwrap();
        server.set_approval_dir_for_test(dir.path().to_path_buf());
        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, DEFAULT_TTL_MS);
        let smart_account = parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap();
        let stored = {
            let approvals_dir = server.resolve_approval_dir().unwrap();
            let store_path =
                approvals_dir.join(format!("{}.toml", server.profile_name_for_approval()));
            PendingApprovalStore::open(store_path)
                .unwrap()
                .get(&nonce)
                .unwrap()
                .clone()
        };
        let blob = compute_attestation_v4(
            &attestation_key,
            &stellar_agent_core::approval::AttestationBinding::new(
                &server.profile_name_for_approval(),
                "stellar:testnet",
            ),
            &nonce,
            &matching_digest_for(&smart_account),
            &process_uid_for_attestation().unwrap(),
            &stored.attested_lifetime(),
            &stellar_agent_core::approval::AttestedApprover::Local,
        );
        {
            let approvals_dir = server.resolve_approval_dir().unwrap();
            let store_path =
                approvals_dir.join(format!("{}.toml", server.profile_name_for_approval()));
            let mut store = PendingApprovalStore::open(store_path).unwrap();
            store
                .record_rule_proposal_attestation(
                    &nonce,
                    blob,
                    stellar_agent_core::approval::AttestedApprover::Local,
                )
                .unwrap();
        }

        // An earlier keyed call caches the writer in this process.
        let _cached = AuditWriterRegistry::get_or_open_keyed(
            &server.profile_name_for_approval(),
            &log_path,
            stellar_agent_network::keyring::keyed_audit_access(
                &profile,
                &server.profile_name_for_approval(),
                server.audit_binding,
            )
            .unwrap(),
        )
        .unwrap();

        let mut args = commit_args("stellar:testnet", nonce);
        args.approval_attestation = Some({
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob)
        });
        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        assert_eq!(result.is_error, Some(true), "no signer is seeded");
        assert!(
            queued.load(Ordering::SeqCst),
            "the gate read the attestation key"
        );
        let seen = seen.lock().unwrap().clone();
        assert!(!seen.is_empty(), "the commit reached the signer load");
        assert!(
            seen.iter().all(|in_log| *in_log),
            "the consent row must be in the log when the signing key loads: {seen:?}"
        );
    }

    // ── The commit spends its approval before the install ────────────────────

    /// The message of the rule-proposal consumed refusal.
    const RULE_PROPOSAL_CONSUMED_MESSAGE: &str = "this rule-proposal approval is already spent; \
                                                  list the account's rules before proposing the \
                                                  rule again";

    /// A loopback RPC endpoint that accepts, counts, and closes every
    /// connection.
    ///
    /// On the first connection, before closing it, the endpoint records the
    /// kind of the approval entry it watches. The install waits on that
    /// connection while the record is taken, so the record shows the store as
    /// the install found it when it first reached the network. Every
    /// connection a commit opens is accepted before the commit returns, since
    /// the client waits for the close.
    struct FirstContactRpc {
        address: std::net::SocketAddr,
        state: std::sync::Arc<FirstContactState>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    /// State shared by [`FirstContactRpc`] and its accept worker.
    struct FirstContactState {
        accepted: std::sync::atomic::AtomicUsize,
        watched: std::sync::OnceLock<(std::path::PathBuf, String)>,
        first_kind: std::sync::Mutex<Option<String>>,
        shutdown: std::sync::atomic::AtomicBool,
    }

    impl FirstContactState {
        /// The kind of the watched entry, or why it could not be read.
        fn watched_kind(&self) -> String {
            let Some((store_path, nonce)) = self.watched.get() else {
                return "no watched entry".to_owned();
            };
            match PendingApprovalStore::open(store_path.clone()) {
                Ok(store) => store.get(nonce).map_or_else(
                    || "absent".to_owned(),
                    |entry| entry.kind.kind_name().to_owned(),
                ),
                Err(e) => format!("store unavailable: {e}"),
            }
        }
    }

    impl FirstContactRpc {
        fn start() -> Self {
            use std::sync::atomic::Ordering;

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let state = std::sync::Arc::new(FirstContactState {
                accepted: std::sync::atomic::AtomicUsize::new(0),
                watched: std::sync::OnceLock::new(),
                first_kind: std::sync::Mutex::new(None),
                shutdown: std::sync::atomic::AtomicBool::new(false),
            });
            let worker_state = std::sync::Arc::clone(&state);
            let worker = std::thread::spawn(move || {
                while !worker_state.shutdown.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            if worker_state.accepted.fetch_add(1, Ordering::SeqCst) == 0 {
                                let kind = worker_state.watched_kind();
                                *worker_state.first_kind.lock().unwrap() = Some(kind);
                            }
                            drop(stream);
                        }
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(5)),
                    }
                }
            });
            Self {
                address,
                state,
                worker: Some(worker),
            }
        }

        fn uri(&self) -> String {
            format!("http://{}", self.address)
        }

        /// Watches the entry under `nonce` in the store at `store_path`.
        fn watch(&self, store_path: std::path::PathBuf, nonce: String) {
            self.state.watched.set((store_path, nonce)).unwrap();
        }

        fn accepted(&self) -> usize {
            self.state
                .accepted
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        /// The watched entry's kind at the first connection.
        fn first_kind(&self) -> Option<String> {
            self.state.first_kind.lock().unwrap().clone()
        }
    }

    impl Drop for FirstContactRpc {
        fn drop(&mut self) {
            self.state
                .shutdown
                .store(true, std::sync::atomic::Ordering::Release);
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap();
            }
        }
    }

    const RULE_ATTESTATION_KEY: [u8; 32] = [0x3b; 32];

    /// Builds an enrolled signer, a pending proposal, and matching commit
    /// arguments. Returns the server, arguments, store path, and HMAC blob.
    async fn pending_commit_setup(
        dir: &std::path::Path,
        approvals_dir: std::path::PathBuf,
        rpc_url: String,
        configure_keyring: impl FnOnce(&mut Profile),
    ) -> (
        WalletServer,
        StellarRuleCreateCommitArgs,
        std::path::PathBuf,
        [u8; 32],
    ) {
        // Port 1 fixtures intentionally have no responder. They need a distinct
        // witness host, but no forwarding listener for a simulated response.
        let secondary = if rpc_url == "http://127.0.0.1:1" {
            "http://127.0.0.2:1".to_owned()
        } else {
            stellar_agent_test_support::second_loopback_host(&rpc_url)
        };
        pending_commit_setup_with_secondary(
            dir,
            approvals_dir,
            rpc_url,
            secondary,
            configure_keyring,
        )
        .await
    }

    async fn pending_commit_setup_with_secondary(
        dir: &std::path::Path,
        approvals_dir: std::path::PathBuf,
        rpc_url: String,
        secondary: String,
        configure_keyring: impl FnOnce(&mut Profile),
    ) -> (
        WalletServer,
        StellarRuleCreateCommitArgs,
        std::path::PathBuf,
        [u8; 32],
    ) {
        use stellar_agent_core::approval::attestation::compute_attestation_v4;
        use stellar_agent_network::Signer as _;

        let seed = [0x5a_u8; 32];
        let account = stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes(seed)
            .public_key()
            .await
            .unwrap()
            .to_string()
            .to_string();
        let mut profile = test_profile(dir);
        profile.secondary_rpc_url = Some(secondary);
        profile.rpc_url = rpc_url;
        profile.mcp_signer_default.account.clone_from(&account);
        configure_keyring(&mut profile);
        keyring_core::Entry::new(&profile.mcp_signer_default.service, &account)
            .unwrap()
            .set_password(
                &stellar_strkey::ed25519::PrivateKey(seed)
                    .as_unredacted()
                    .to_string(),
            )
            .unwrap();
        crate::tools::identity_fixture::store_signer_identity(&profile, seed);
        {
            let coord = &profile.audit_log_hash_chain_key_id;
            keyring_core::Entry::new(&coord.service, &coord.account)
                .unwrap()
                .set_password(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3a_u8; 32]),
                )
                .unwrap();
        }
        let attestation_key = RULE_ATTESTATION_KEY;
        keyring_core::Entry::new(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        )
        .unwrap()
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(attestation_key))
        .unwrap();

        std::fs::create_dir_all(&approvals_dir).unwrap();
        let mut server = WalletServer::new(profile).unwrap();
        server.set_approval_dir_for_test(approvals_dir.clone());
        server.policy_window_state_path_override = Some(dir.join("policy").join("commit.window"));
        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, DEFAULT_TTL_MS);
        let store_path = approvals_dir.join(format!("{}.toml", server.profile_name_for_approval()));
        let smart_account = parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap();
        let store = PendingApprovalStore::open(store_path.clone()).unwrap();
        let lifetime = store.get(&nonce).unwrap().attested_lifetime();
        let blob = compute_attestation_v4(
            &attestation_key,
            &stellar_agent_core::approval::AttestationBinding::new(
                &server.profile_name_for_approval(),
                "stellar:testnet",
            ),
            &nonce,
            &matching_digest_for(&smart_account),
            &process_uid_for_attestation().unwrap(),
            &lifetime,
            &stellar_agent_core::approval::AttestedApprover::Local,
        );
        drop(store);

        let mut args = commit_args("stellar:testnet", nonce);
        args.approval_attestation =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob));
        (server, args, store_path, blob)
    }

    async fn attested_commit_without_listener(
        dir: &std::path::Path,
    ) -> (
        WalletServer,
        StellarRuleCreateCommitArgs,
        std::path::PathBuf,
        Arc<InMemoryRuleApprovalSpentStore>,
    ) {
        let (mut server, args, path, blob) = pending_commit_setup_with_secondary(
            dir,
            dir.join("approvals"),
            "http://127.0.0.1:1".into(),
            "http://127.0.0.2:1".into(),
            |_| {
                keyring_mock::install().unwrap();
            },
        )
        .await;
        PendingApprovalStore::open(path.clone())
            .unwrap()
            .record_rule_proposal_attestation(
                &args.approval_nonce,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .unwrap();
        let record = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(record.clone());
        (server, args, path, record)
    }

    /// Builds an enrolled signer with an attested proposal and matching
    /// commit arguments. Returns the server, arguments, and store path.
    async fn attested_commit_with_enrolled_signer(
        dir: &std::path::Path,
        approvals_dir: std::path::PathBuf,
        rpc_url: String,
    ) -> (
        WalletServer,
        StellarRuleCreateCommitArgs,
        std::path::PathBuf,
    ) {
        attested_commit_with_keyring(dir, approvals_dir, rpc_url, |_| {
            keyring_mock::install().unwrap();
        })
        .await
    }

    /// [`attested_commit_with_enrolled_signer`] over the keyring and profile
    /// state `configure_keyring` prepares.
    async fn attested_commit_with_keyring(
        dir: &std::path::Path,
        approvals_dir: std::path::PathBuf,
        rpc_url: String,
        configure_keyring: impl FnOnce(&mut Profile),
    ) -> (
        WalletServer,
        StellarRuleCreateCommitArgs,
        std::path::PathBuf,
    ) {
        let (server, args, store_path, blob) =
            pending_commit_setup(dir, approvals_dir, rpc_url, configure_keyring).await;
        let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
        store
            .record_rule_proposal_attestation(
                &args.approval_nonce,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .unwrap();
        (server, args, store_path)
    }

    /// [`attested_commit_with_enrolled_signer`] over an in-memory spent record,
    /// which the caller seeds and observes.
    async fn attested_commit_with_memory_record(
        dir: &std::path::Path,
        rpc_url: String,
    ) -> (
        WalletServer,
        StellarRuleCreateCommitArgs,
        std::path::PathBuf,
        Arc<InMemoryRuleApprovalSpentStore>,
    ) {
        let (mut server, args, store_path) =
            attested_commit_with_enrolled_signer(dir, dir.join("approvals"), rpc_url).await;
        let record = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(record.clone());
        (server, args, store_path, record)
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn approve_reports_the_store_refusal_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let (server, args, _, _) = attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
        CONSUME_REFUSAL.with(|fault| {
            *fault.borrow_mut() = Some(stellar_agent_core::approval::ApprovalError::WrongKind {
                expected: "RuleProposalSimulated",
                actual: "PaymentSimulated",
            })
        });
        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        assert!(
            CONSUME_REFUSAL.with(|fault| fault.borrow().is_none()),
            "the adapter reaches consume"
        );
        let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "approval.wrong_kind");
        assert_eq!(rpc.accepted(), 0);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_commit_records_both_markers_before_install_and_survives_collection() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let (server, args, path, record) =
            attested_commit_with_memory_record(dir.path(), "http://127.0.0.1:1".to_owned()).await;
        let snapshot = std::fs::read(&path).unwrap();
        CONSUME_REFUSAL.with(|fault| {
            *fault.borrow_mut() = Some(stellar_agent_core::approval::ApprovalError::NotFound);
        });
        let result = server
            .call_stellar_rule_create_commit(args.clone())
            .await
            .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "approval.not_found"
        );
        assert!(CONSUME_REFUSAL.with(|fault| fault.borrow().is_none()));
        let spent = SpentSet::parse(record.load().unwrap().as_deref()).unwrap();
        let nonce_marker = stellar_agent_core::approval::approval_nonce_spent_marker(
            &server.profile_name_for_approval(),
            "stellar:testnet",
            &args.approval_nonce,
        );
        assert!(
            spent.contains(&nonce_marker),
            "marker precedes consumption and install"
        );
        let smart_account = parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap();
        assert!(spent.contains(&rule_approval_spent_marker(
            &server.profile_name_for_approval(),
            "stellar:testnet",
            &args.approval_nonce,
            &matching_digest_for(&smart_account),
        )));
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .consume(
                &args.approval_nonce,
                &"ab".repeat(32),
                stellar_agent_core::approval::ConsumedOutcome::Unknown,
            )
            .unwrap();
        store.allow_collection_with(|entry| {
            spent.contains(&stellar_agent_core::approval::approval_nonce_spent_marker(
                &server.profile_name_for_approval(),
                "stellar:testnet",
                &entry.approval_nonce,
            ))
        });
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 1);
        drop(store);
        for state in ["collected", "deleted", "corrupt", "restored", "locked"] {
            match state {
                "deleted" => std::fs::remove_file(&path).unwrap(),
                "corrupt" => std::fs::write(&path, "invalid [").unwrap(),
                "restored" => std::fs::write(&path, &snapshot).unwrap(),
                _ => {}
            }
            let _held =
                (state == "locked").then(|| PendingApprovalStore::open(path.clone()).unwrap());
            let result = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "policy.approval_consumed", "{state}");
            assert_eq!(message, RULE_PROPOSAL_CONSUMED_MESSAGE, "{state}");
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_spend_transaction_precedes_install() {
        on_body_stack(|| async {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use stellar_agent_smart_account::managers::rule_creation::observe_rule_install_for_test;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let (server, args, path, record) =
                attested_commit_without_listener(sandbox.path()).await;
            let nonce = args.approval_nonce.clone();
            let profile = server.profile_name_for_approval();
            let window = server.resolve_policy_window_state_path();
            let lock_key = rule_approval_spent_entry_ref(&server.profile.attestation_key_id);
            let entries = Arc::new(AtomicUsize::new(0));
            let calls = entries.clone();
            observe_rule_install_for_test(Some(Box::new(move |request| {
                calls.fetch_add(1, Ordering::SeqCst);
                let _spent_lock = WindowStoreLock::acquire_for(&window, &lock_key).unwrap();
                let pending = PendingApprovalStore::open(path.clone()).unwrap();
                let digest = matching_digest_for(
                    &parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap(),
                );
                match &pending.get(&nonce).unwrap().kind {
                    stellar_agent_core::approval::ApprovalKind::Consumed {
                        original_kind_name,
                        tx_hash,
                        outcome,
                    } => {
                        assert_eq!(original_kind_name, "RuleProposalSimulated");
                        assert_eq!(tx_hash, &stellar_agent_core::hex::encode(&digest));
                        assert_eq!(
                            *outcome,
                            stellar_agent_core::approval::ConsumedOutcome::Unknown
                        );
                    }
                    other => panic!("install saw {}", other.kind_name()),
                }
                let spent = SpentSet::parse(record.load().unwrap().as_deref()).unwrap();
                assert!(spent.contains(&rule_approval_spent_marker(
                    &profile,
                    "stellar:testnet",
                    &nonce,
                    &digest
                )));
                assert!(spent.contains(
                    &stellar_agent_core::approval::approval_nonce_spent_marker(
                        &profile,
                        "stellar:testnet",
                        &nonce
                    )
                ));
                assert_eq!(
                    request.smart_account,
                    parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap()
                );
                assert_eq!(
                    request.auth_rule_ids,
                    vec![stellar_agent_core::smart_account::rule_id::ContextRuleId::new(0)]
                );
                assert_eq!(request.definition.name, "spend-daily");
                assert!(!request.accept_mutable_verifier);
                assert!(!request.accept_unknown_verifier);
                assert!(uuid::Uuid::parse_str(&request.request_id).is_ok());
            })));
            let result = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            assert_eq!(entries.load(Ordering::SeqCst), 1);
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "sa.auth_entry_construction_failed");
            for gated in [false, true] {
                let result = if gated {
                    server
                        .invoke_stellar_rule_create_commit_toolset_gated(args.clone())
                        .await
                } else {
                    server.call_stellar_rule_create_commit(args.clone()).await
                }
                .unwrap();
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "policy.approval_consumed"
                );
            }
            assert_eq!(entries.load(Ordering::SeqCst), 1);
            observe_rule_install_for_test(None);
        });
    }

    fn configure_race_toolset(
        dir: &std::path::Path,
        first: &mut WalletServer,
        second: Option<&mut WalletServer>,
    ) {
        let toolsets = dir.join("toolsets");
        let grants = dir.join("grants.toml");
        let pin_key = || {
            stellar_agent_toolsets_runtime::PinKey::from_bytes(zeroize::Zeroizing::new([0x5b; 32]))
        };
        stellar_agent_toolsets_install::write_toolset_for_test(
            &toolsets,
            "rule-race",
            &["sign-rule-create"],
            &[],
            "2026-06-02T00:00:00Z",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &pin_key(),
        )
        .unwrap();
        let now = now_unix_ms().unwrap();
        let grant = stellar_agent_core::approval::build_attested_grant(
            "rule-race".into(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            "1.0.0".into(),
            "00".repeat(32),
            "sign-rule-create".into(),
            TEST_SMART_ACCOUNT.into(),
            stellar_agent_toolsets_runtime::matrix::SIGN_RULE_CREATE_ASSET_SENTINEL.into(),
            0,
            stellar_agent_toolsets_runtime::matrix::SIGN_RULE_CREATE_AMOUNT_SENTINEL,
            process_uid_for_attestation().unwrap(),
            now,
            DEFAULT_TTL_MS,
            &RULE_ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(
                &first.profile_name_for_approval(),
                "stellar:testnet",
            ),
        )
        .unwrap();
        stellar_agent_core::approval::ToolsetGrantStore::open(grants.clone(), now)
            .unwrap()
            .insert(grant)
            .unwrap();
        for server in std::iter::once(&mut *first).chain(second) {
            server.set_toolsets_root_for_test(toolsets.clone());
            server.set_toolset_pin_key_for_test(pin_key());
            server.set_grant_store_path_for_test(grants.clone());
        }
        let resolved = stellar_agent_toolsets_runtime::resolve_toolset_sign_payment_gated(
            &stellar_agent_toolsets_runtime::GatedInvokeParams {
                toolset_name: "rule-race",
                action: "stellar_rule_create_commit",
                toolsets_root: &toolsets,
                profile_name: &first.profile_name_for_approval(),
                attestation_key: &RULE_ATTESTATION_KEY,
                attestation_binding: &stellar_agent_core::approval::AttestationBinding::new(
                    &first.profile_name_for_approval(),
                    "stellar:testnet",
                ),
                requirements: first.security_profile().protection_requirements(),
                authoritative_destination: TEST_SMART_ACCOUNT,
                authoritative_asset:
                    stellar_agent_toolsets_runtime::matrix::SIGN_RULE_CREATE_ASSET_SENTINEL,
                authoritative_amount_stroops:
                    stellar_agent_toolsets_runtime::matrix::SIGN_RULE_CREATE_AMOUNT_SENTINEL,
                now_unix_ms: now,
                process_uid: &process_uid_for_attestation().unwrap(),
                pin_key: Some(&pin_key()),
                approval_dir_override: Some(first.resolve_approval_dir().unwrap()),
                grant_store_path_override: Some(grants),
            },
        )
        .unwrap();
        assert!(matches!(
            resolved,
            stellar_agent_toolsets_runtime::GatedResolveOutcome::Resolved {
                tool_name: "stellar_rule_create_commit",
                ..
            }
        ));
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_concurrent_routes_enter_install_once() {
        on_body_stack(|| async {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use stellar_agent_smart_account::managers::rule_creation::observe_rule_install_for_test;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            for routes in [[0, 0], [0, 1], [1, 1], [0, 2], [2, 2]] {
                let dir = tempfile::tempdir_in(sandbox.path()).unwrap();
                let (mut first, args, _, record) =
                    attested_commit_without_listener(dir.path()).await;
                let mut second = WalletServer::new((*first.profile).clone()).unwrap();
                second.set_approval_dir_for_test(first.resolve_approval_dir().unwrap());
                second.policy_window_state_path_override =
                    first.policy_window_state_path_override.clone();
                second.rule_approval_spent_store_override = Some(record);
                configure_race_toolset(dir.path(), &mut first, Some(&mut second));
                crate::tools::value_audit::require_value_audit_writer(
                    &first.profile,
                    &first.profile_name_for_approval(),
                    first.audit_binding,
                )
                .unwrap();
                crate::tools::value_audit::require_value_audit_writer(
                    &second.profile,
                    &second.profile_name_for_approval(),
                    second.audit_binding,
                )
                .unwrap();
                let entries = Arc::new(AtomicUsize::new(0));
                let barrier = Arc::new(std::sync::Barrier::new(2));
                std::thread::scope(|scope| {
                    let mut threads = Vec::new();
                    for (server, route) in [(&first, routes[0]), (&second, routes[1])] {
                        let entries = entries.clone();
                        let barrier = barrier.clone();
                        let args = args.clone();
                        threads.push(std::thread::Builder::new().stack_size(BODY_STACK_SIZE).spawn_scoped(scope, move || {
                            observe_rule_install_for_test(Some(Box::new(move |_| {
                                entries.fetch_add(1, Ordering::SeqCst);
                            })));
                            barrier.wait();
                            let result = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                                .unwrap()
                                .block_on(async {
                                    if route == 2 {
                                        server
                                            .call_stellar_toolset_invoke(crate::server::StellarToolsetInvokeArgs {
                                                toolset: "rule-race".into(),
                                                action: "stellar_rule_create_commit".into(),
                                                chain_id: Some("stellar:testnet".into()),
                                                args: json!({
                                                    "chain_id": args.chain_id,
                                                    "approval_nonce": args.approval_nonce,
                                                    "approval_attestation": args.approval_attestation,
                                                }),
                                            })
                                            .await
                                    } else if route == 1 {
                                        server
                                            .invoke_stellar_rule_create_commit_toolset_gated(args)
                                            .await
                                    } else {
                                        server.call_stellar_rule_create_commit(args).await
                                    }
                                })
                                .unwrap();
                            observe_rule_install_for_test(None);
                            crate::tools::common::assert_business_envelope(&result).0
                        }).unwrap());
                    }
                    let codes: Vec<_> = threads
                        .into_iter()
                        .map(|thread| thread.join().unwrap())
                        .collect();
                    assert_eq!(
                        codes
                            .iter()
                            .filter(|code| code.as_str() == "sa.auth_entry_construction_failed")
                            .count(),
                        1,
                        "{codes:?}"
                    );
                    assert_eq!(
                        codes
                            .iter()
                            .filter(|code| code.as_str() == "policy.approval_consumed")
                            .count(),
                        1,
                        "{codes:?}"
                    );
                });
                assert_eq!(entries.load(Ordering::SeqCst), 1, "{routes:?}");
                for server in [&first, &second] {
                    let result = server
                        .call_stellar_rule_create_commit(args.clone())
                        .await
                        .unwrap();
                    assert_eq!(
                        crate::tools::common::assert_business_envelope(&result).0,
                        "policy.approval_consumed"
                    );
                }
            }
        });
    }

    async fn call_rule_route(
        server: &WalletServer,
        args: StellarRuleCreateCommitArgs,
        route: usize,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        match route {
            2 => server.call_stellar_toolset_invoke(crate::server::StellarToolsetInvokeArgs {
                toolset: "rule-race".into(),
                action: "stellar_rule_create_commit".into(),
                chain_id: Some("stellar:testnet".into()),
                args: json!({"chain_id": args.chain_id, "approval_nonce": args.approval_nonce, "approval_attestation": args.approval_attestation}),
            }).await,
            1 => server.invoke_stellar_rule_create_commit_toolset_gated(args).await,
            _ => server.call_stellar_rule_create_commit(args).await,
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn toolset_rule_commit_grant_readers_share_and_writers_refuse() {
        on_body_stack(|| async {
            use stellar_agent_core::approval::toolset_grant::ToolsetGrantReader;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let (mut first, args, _, record) =
                attested_commit_without_listener(sandbox.path()).await;
            configure_race_toolset(sandbox.path(), &mut first, None);
            let path = first.grant_store_path_override.as_ref().unwrap();
            let writer = stellar_agent_core::approval::ToolsetGrantStore::open(
                path.clone(),
                now_unix_ms().unwrap(),
            )
            .unwrap();
            let result = call_rule_route(&first, args.clone(), 2).await;
            assert!(
                result.is_ok(),
                "writer contention is a business refusal: {result:?}"
            );
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result.unwrap()).0,
                "toolset.coordination_busy"
            );
            assert_eq!(record.load().unwrap(), None);
            drop(writer);
            let _reader = ToolsetGrantReader::open_existing(path).unwrap().unwrap();
            let result = call_rule_route(&first, args, 2).await.unwrap();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "sa.auth_entry_construction_failed"
            );
        });
    }

    /// Consumption is durable while the winner still owns both store locks.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_consumed_while_winner_holds_spent_lock() {
        on_body_stack(|| {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use stellar_agent_smart_account::managers::rule_creation::observe_rule_install_for_test;

            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let runtime = || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
            };
            for (routes, after_consume) in [
                ([0, 0], true),
                ([0, 1], true),
                ([0, 2], true),
                ([2, 2], true),
                ([0, 0], false),
                ([0, 1], false),
                ([0, 2], false),
                ([2, 2], false),
            ] {
                let dir = tempfile::tempdir_in(sandbox.path()).unwrap();
                let (mut first, args, _store_path, record) =
                    runtime().block_on(attested_commit_without_listener(dir.path()));
                let mut second = WalletServer::new((*first.profile).clone()).unwrap();
                second.set_approval_dir_for_test(first.resolve_approval_dir().unwrap());
                second.policy_window_state_path_override =
                    first.policy_window_state_path_override.clone();
                second.rule_approval_spent_store_override = Some(record);
                configure_race_toolset(dir.path(), &mut first, Some(&mut second));
                // Every routed contender must coexist with another grant reader.
                let _grant_reader =
                    stellar_agent_core::approval::toolset_grant::ToolsetGrantReader::open_existing(
                        first.grant_store_path_override.as_ref().unwrap(),
                    )
                    .unwrap()
                    .unwrap();
                let entries = Arc::new(AtomicUsize::new(0));
                let (consumed_tx, consumed_rx) = std::sync::mpsc::channel();
                let (release_tx, release_rx) = std::sync::mpsc::channel();
                let (winner, loser) = std::thread::scope(|scope| {
                    let first_args = args.clone();
                    let first_entries = entries.clone();
                    let winner = std::thread::Builder::new()
                        .stack_size(BODY_STACK_SIZE)
                        .spawn_scoped(scope, move || {
                            let pause = if after_consume {
                                &AFTER_RULE_CONSUME
                            } else {
                                &BEFORE_RULE_RELOCK
                            };
                            pause.with(|hook| {
                                *hook.borrow_mut() = Some(Box::new(move || {
                                    consumed_tx.send(()).unwrap();
                                    release_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                                }));
                            });
                            observe_rule_install_for_test(Some(Box::new(move |_| {
                                first_entries.fetch_add(1, Ordering::SeqCst);
                            })));
                            let result = runtime()
                                .block_on(call_rule_route(&first, first_args, routes[0]))
                                .unwrap();
                            observe_rule_install_for_test(None);
                            result
                        })
                        .unwrap();
                    consumed_rx.recv_timeout(Duration::from_secs(30)).unwrap();
                    let second_entries = entries.clone();
                    observe_rule_install_for_test(Some(Box::new(move |_| {
                        second_entries.fetch_add(1, Ordering::SeqCst);
                    })));
                    let loser = runtime().block_on(call_rule_route(&second, args, routes[1]));
                    observe_rule_install_for_test(None);
                    // Release before assertions, so a failed assertion cannot strand the winner.
                    release_tx.send(()).unwrap();
                    let winner = winner.join().unwrap();
                    assert!(
                        loser.is_ok(),
                        "commit routes return a business result: {loser:?}"
                    );
                    (winner, loser.unwrap())
                });
                let (winner, loser) = if after_consume {
                    (winner, loser)
                } else {
                    (loser, winner)
                };
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&loser).0,
                    "policy.approval_consumed",
                    "routes={routes:?}"
                );
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&winner).0,
                    "sa.auth_entry_construction_failed"
                );
                assert_eq!(entries.load(Ordering::SeqCst), 1);
            }
            std::future::ready(())
        });
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_attestation_key_read_holds_no_approval_locks() {
        on_body_stack(|| async {
            use std::sync::atomic::{AtomicUsize, Ordering};
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let coordinates = Arc::new(Mutex::new(
                None::<(std::path::PathBuf, KeyringEntryRef, std::path::PathBuf)>,
            ));
            let reads = Arc::new(AtomicUsize::new(0));
            let observed = reads.clone();
            let hook_coordinates = coordinates.clone();
            let (mut server, args, path, blob) = pending_commit_setup_with_secondary(
                sandbox.path(),
                sandbox.path().join("approvals"),
                "http://127.0.0.1:1".into(),
                "http://127.0.0.2:1".into(),
                move |profile| {
                    keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                        &profile.attestation_key_id.service,
                        &profile.attestation_key_id.account,
                        Arc::new(move || {
                            if let Some((window, coordinate, pending)) =
                                &*hook_coordinates.lock().unwrap()
                            {
                                assert!(
                                    WindowStoreLock::acquire_for(window, coordinate).is_ok(),
                                    "attestation read holds no spent lock"
                                );
                                assert!(
                                    PendingApprovalStore::open(pending.clone()).is_ok(),
                                    "attestation read holds no pending lock"
                                );
                                observed.fetch_add(1, Ordering::SeqCst);
                            }
                        }),
                    )])
                    .unwrap();
                },
            )
            .await;
            PendingApprovalStore::open(path.clone())
                .unwrap()
                .record_rule_proposal_attestation(
                    &args.approval_nonce,
                    blob,
                    stellar_agent_core::approval::AttestedApprover::Local,
                )
                .unwrap();
            let record = Arc::new(InMemoryRuleApprovalSpentStore::default());
            server.rule_approval_spent_store_override = Some(record);
            *coordinates.lock().unwrap() = Some((
                server.resolve_policy_window_state_path(),
                rule_approval_spent_entry_ref(&server.profile.attestation_key_id),
                path,
            ));
            let result = server.call_stellar_rule_create_commit(args).await.unwrap();
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                "sa.auth_entry_construction_failed"
            );
            assert_eq!(reads.load(Ordering::SeqCst), 1);
        });
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_revalidates_after_unlocked_preparation() {
        on_body_stack(|| async {
            use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
            use stellar_agent_core::policy::state_lock::WindowStoreLock;
            use stellar_agent_core::profile::schema::rule_approval_spent_entry_ref;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            for change in [
                "none",
                "remove",
                "proof",
                "reject",
                "corrupt",
                "spent-corrupt",
                "floor",
                "replacement-floor",
                "elapsed",
                "clock-error",
            ] {
                let dir = tempfile::tempdir_in(sandbox.path()).unwrap();
                let (server, args, path, record) =
                    attested_commit_without_listener(dir.path()).await;
                let window = server.resolve_policy_window_state_path();
                let coordinate = rule_approval_spent_entry_ref(&server.profile.attestation_key_id);
                let nonce = args.approval_nonce.clone();
                let original = PendingApprovalStore::open(path.clone())
                    .unwrap()
                    .get(&nonce)
                    .unwrap()
                    .clone();
                let time_under_locks = Arc::new(AtomicBool::new(false));
                let check_time_locks = time_under_locks.clone();
                let time_window = window.clone();
                let time_coordinate = coordinate.clone();
                let time_pending = path.clone();
                let expected_record = Arc::new(Mutex::new(record.load().unwrap()));
                let hook_expected = expected_record.clone();
                let hook_record = record.clone();
                let clock = Arc::new(AtomicU64::new(now_unix_ms().unwrap()));
                let clock_read = clock.clone();
                let _clock_guard = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                    stellar_agent_core::timefmt::MockClock::new(move || {
                        if check_time_locks.swap(false, Ordering::SeqCst) {
                            assert!(
                                WindowStoreLock::acquire_for(&time_window, &time_coordinate)
                                    .is_err(),
                                "final clock read holds spent lock"
                            );
                            assert!(
                                PendingApprovalStore::open(time_pending.clone()).is_err(),
                                "final clock read holds pending lock"
                            );
                        }
                        let now = clock_read.load(Ordering::SeqCst);
                        if now == u64::MAX {
                            Err(
                                stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                                    detail: "test clock unavailable".into(),
                                    source: None,
                                },
                            )
                        } else {
                            Ok(now)
                        }
                    }),
                ));
                let hook_nonce = nonce.clone();
                let hook_clock = clock.clone();
                BEFORE_RULE_RELOCK.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move || {
                        let nonce = hook_nonce;
                        let clock = hook_clock;
                        let spent = WindowStoreLock::acquire_for(&window, &coordinate);
                        assert!(spent.is_ok(), "preparation releases the spent lock");
                        let _spent = spent.unwrap();
                        let store = PendingApprovalStore::open(path.clone());
                        assert!(store.is_ok(), "preparation releases the pending lock");
                        let mut store = store.unwrap();
                        match change {
                            "none" => {
                                clock.fetch_add(1_000, Ordering::SeqCst);
                            }
                            "remove" => {
                                assert!(store.remove(&nonce).unwrap());
                            }
                            "proof" => {
                                let mut entry = store.get(&nonce).unwrap().clone();
                                entry.process_uid = "999999999".into();
                                assert!(store.remove(&nonce).unwrap());
                                store.insert(entry, clock.load(Ordering::SeqCst)).unwrap();
                            }
                            "reject" => {
                                assert!(
                                    store
                                        .reject(&nonce, now_unix_ms().unwrap(), DEFAULT_TTL_MS)
                                        .unwrap()
                                );
                            }
                            "floor" => {
                                let expiry = store.get(&nonce).unwrap().expires_at_unix_ms;
                                let mut spent = stellar_agent_core::approval::SpentSet::default();
                                spent.insert([9; 32], expiry + 100, expiry + 1).unwrap();
                                hook_record.store(&spent.encode()).unwrap();
                            }
                            "replacement-floor" => {
                                let expiry = store.get(&nonce).unwrap().expires_at_unix_ms - 1;
                                let now = clock.load(Ordering::SeqCst);
                                assert!(store.reject(&nonce, now, expiry - now).unwrap());
                                drop(store);
                                let reloaded = PendingApprovalStore::open(path.clone()).unwrap();
                                assert_eq!(
                                    reloaded.get(&nonce).unwrap().expires_at_unix_ms,
                                    expiry
                                );
                                assert!(matches!(
                                    reloaded.get(&nonce).unwrap().kind,
                                    stellar_agent_core::approval::ApprovalKind::Rejected { .. }
                                ));
                                let mut spent = stellar_agent_core::approval::SpentSet::default();
                                spent.insert([9; 32], expiry + 100, expiry).unwrap();
                                hook_record.store(&spent.encode()).unwrap();
                            }
                            "elapsed" => {
                                clock.store(
                                    store.get(&nonce).unwrap().expires_at_unix_ms,
                                    Ordering::SeqCst,
                                );
                            }
                            "clock-error" => {
                                clock.store(u64::MAX, Ordering::SeqCst);
                            }
                            "corrupt" => {
                                drop(store);
                                std::fs::write(path, "invalid toml [").unwrap();
                            }
                            "spent-corrupt" => {
                                hook_record.store("invalid spent record").unwrap();
                            }
                            _ => {}
                        }
                        *hook_expected.lock().unwrap() = hook_record.load().unwrap();
                        if matches!(change, "none" | "elapsed" | "clock-error") {
                            time_under_locks.store(true, Ordering::SeqCst);
                        }
                    }));
                });
                let result = server.call_stellar_rule_create_commit(args).await;
                if change == "clock-error" {
                    assert!(result.is_err(), "clock failure returns a JSON-RPC error");
                    let error = result.unwrap_err();
                    assert_eq!(error.code.0, -32603);
                    assert_eq!(
                        error.message,
                        "clock_error: wallet clock error: test clock unavailable"
                    );
                    assert_eq!(
                        record.load().unwrap(),
                        *expected_record.lock().unwrap(),
                        "clock failure leaves the stored record unchanged"
                    );
                    continue;
                }
                assert!(
                    result.is_ok(),
                    "{change}: validation returns a business result"
                );
                let result = result.unwrap();
                let expected = match change {
                    "none" => "sa.auth_entry_construction_failed",
                    "reject" => "policy.approval_rejected",
                    "spent-corrupt" => "approval.spent_record_unavailable",
                    _ => "policy.approval_required",
                };
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    expected,
                    "{change}"
                );
                if change != "none" {
                    assert_eq!(
                        record.load().unwrap(),
                        *expected_record.lock().unwrap(),
                        "{change}: refusal must not publish markers"
                    );
                } else {
                    let stellar_agent_core::approval::ApprovalKind::RuleProposalSimulated {
                        proposal_sha256,
                        ..
                    } = original.kind
                    else {
                        panic!("proposal")
                    };
                    let mut expected = stellar_agent_core::approval::SpentSet::default();
                    let profile = server.profile_name_for_approval();
                    for marker in [
                        stellar_agent_core::approval::rule_approval_spent_marker(
                            &profile,
                            "stellar:testnet",
                            &nonce,
                            &proposal_sha256,
                        ),
                        stellar_agent_core::approval::approval_nonce_spent_marker(
                            &profile,
                            "stellar:testnet",
                            &nonce,
                        ),
                    ] {
                        expected
                            .insert(
                                marker,
                                original.expires_at_unix_ms,
                                clock.load(Ordering::SeqCst),
                            )
                            .unwrap();
                    }
                    assert_eq!(
                        record.load().unwrap(),
                        Some(expected.encode()),
                        "markers retain the authenticated expiry and current clock"
                    );
                }
            }
        });
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn toolset_rule_commit_refuses_protected_floor() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut first, args, path, record) =
            attested_commit_without_listener(sandbox.path()).await;
        configure_race_toolset(sandbox.path(), &mut first, None);
        let mut store = PendingApprovalStore::open(path).unwrap();
        let entry = store.get(&args.approval_nonce).unwrap();
        let expiry = entry.expires_at_unix_ms;
        let stellar_agent_core::approval::ApprovalKind::RuleProposalSimulated {
            proposal_sha256,
            ..
        } = &entry.kind
        else {
            panic!("proposal")
        };
        let digest = stellar_agent_core::hex::encode(proposal_sha256);
        assert!(
            store
                .consume(
                    &args.approval_nonce,
                    &digest,
                    stellar_agent_core::approval::ConsumedOutcome::Unknown
                )
                .unwrap()
        );
        drop(store);
        let mut spent = stellar_agent_core::approval::SpentSet::default();
        spent.insert([9; 32], expiry + 100, expiry + 1).unwrap();
        record.store(&spent.encode()).unwrap();
        let result = first.call_stellar_toolset_invoke(crate::server::StellarToolsetInvokeArgs {
            toolset: "rule-race".into(),
            action: "stellar_rule_create_commit".into(),
            chain_id: Some("stellar:testnet".into()),
            args: json!({"chain_id": args.chain_id, "approval_nonce": args.approval_nonce, "approval_attestation": args.approval_attestation}),
        }).await.unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_required"
        );
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_distinct_proposals_remain_independent() {
        on_body_stack(|| async {
            use std::sync::atomic::{AtomicUsize, Ordering};
            use stellar_agent_core::approval::attestation::compute_attestation_v4;
            use stellar_agent_smart_account::managers::rule_creation::observe_rule_install_for_test;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let (server, first, path, record) =
                attested_commit_without_listener(sandbox.path()).await;
            let mut snapshot = valid_rule_definition_snapshot();
            snapshot.name = "second-rule".into();
            let entry = PendingApproval::new_rule_proposal_pending(
                TEST_SMART_ACCOUNT.into(),
                NETWORK_PASSPHRASE.into(),
                "stellar:testnet".into(),
                snapshot.clone(),
                "second".into(),
                process_uid_for_attestation().unwrap(),
                DEFAULT_TTL_MS,
            )
            .unwrap();
            let digest = stellar_agent_core::approval::rule_proposal_digest(
                TEST_SMART_ACCOUNT,
                NETWORK_PASSPHRASE,
                "stellar:testnet",
                &snapshot,
                "second",
            );
            let blob = compute_attestation_v4(
                &RULE_ATTESTATION_KEY,
                &stellar_agent_core::approval::AttestationBinding::new(
                    &server.profile_name_for_approval(),
                    "stellar:testnet",
                ),
                &entry.approval_nonce,
                &digest,
                &process_uid_for_attestation().unwrap(),
                &entry.attested_lifetime(),
                &stellar_agent_core::approval::AttestedApprover::Local,
            );
            let mut second = commit_args("stellar:testnet", entry.approval_nonce.clone());
            second.approval_attestation =
                Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob));
            let mut store = PendingApprovalStore::open(path).unwrap();
            store.insert(entry, now_unix_ms().unwrap()).unwrap();
            store
                .record_rule_proposal_attestation(
                    &second.approval_nonce,
                    blob,
                    stellar_agent_core::approval::AttestedApprover::Local,
                )
                .unwrap();
            drop(store);
            let entries = Arc::new(AtomicUsize::new(0));
            let calls = entries.clone();
            observe_rule_install_for_test(Some(Box::new(move |_| {
                calls.fetch_add(1, Ordering::SeqCst);
            })));
            for args in [&first, &second] {
                let result = server
                    .call_stellar_rule_create_commit(args.clone())
                    .await
                    .unwrap();
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "sa.auth_entry_construction_failed"
                );
            }
            let spent = SpentSet::parse(record.load().unwrap().as_deref()).unwrap();
            for (args, digest) in [
                (
                    &first,
                    matching_digest_for(
                        &parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap(),
                    ),
                ),
                (&second, digest),
            ] {
                assert!(spent.contains(&rule_approval_spent_marker(
                    &server.profile_name_for_approval(),
                    "stellar:testnet",
                    &args.approval_nonce,
                    &digest
                )));
                assert!(spent.contains(
                    &stellar_agent_core::approval::approval_nonce_spent_marker(
                        &server.profile_name_for_approval(),
                        "stellar:testnet",
                        &args.approval_nonce
                    )
                ));
                let result = server
                    .invoke_stellar_rule_create_commit_toolset_gated(args.clone())
                    .await
                    .unwrap();
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "policy.approval_consumed"
                );
            }
            assert_eq!(entries.load(Ordering::SeqCst), 2);
            observe_rule_install_for_test(None);
        });
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn a_missing_or_locked_signer_refuses_and_leaves_the_approval_unspent() {
        on_body_stack(|| async {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());

            // Locked / unreadable keyring refuses and leaves the approval unspent,
            // and the next call after the lock clears reaches the install.
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let (server, args, store_path, record) =
                attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
            let nonce = args.approval_nonce.clone();
            keyring_mock::inject_error(
                &server.profile.mcp_signer_default.service,
                &server.profile.mcp_signer_default.account,
                keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other(
                    "keyring locked",
                ))),
            )
            .unwrap();
            let result = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "auth.keyring_platform_error");
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);
            // The injected error is single-shot; retrying now proceeds to install.
            let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&retry);
            assert!(code.starts_with("sa."), "{code}");
            assert!(rpc.accepted() > 0);
            assert_eq!(stored_kind(&store_path, &nonce).kind_name(), "Consumed");

            // Missing signer refuses and leaves the approval unspent and retryable
            // once the signer entry is restored.
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let (server, args, store_path, record) =
                attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
            let nonce = args.approval_nonce.clone();
            let entry = keyring_core::Entry::new(
                &server.profile.mcp_signer_default.service,
                &server.profile.mcp_signer_default.account,
            )
            .unwrap();
            let saved_seed = entry.get_password().unwrap();
            entry.delete_credential().unwrap();
            let result = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "auth.keyring_not_found");
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);
            entry.set_password(&saved_seed).unwrap();
            let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&retry);
            assert!(code.starts_with("sa."), "{code}");
            assert!(rpc.accepted() > 0);
        });
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_manager_build_failure_refuses_and_leaves_the_approval_unspent() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let (mut server, args, store_path, record) =
            attested_commit_with_memory_record(dir.path(), "http://127.0.0.1:1".to_owned()).await;
        let nonce = args.approval_nonce.clone();
        server.context.rpc_url = "not-a-valid-url".to_owned();
        let err = server
            .call_stellar_rule_create_commit(args)
            .await
            .unwrap_err();
        assert!(
            err.message.contains("smart_account_manager_error"),
            "{}",
            err.message
        );
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap(), None);
    }

    async fn attested_commit_with_snapshot_and_memory_record(
        dir: &std::path::Path,
        rpc_url: String,
        snapshot: ContextRuleProposalSnapshot,
    ) -> (
        WalletServer,
        StellarRuleCreateCommitArgs,
        std::path::PathBuf,
        Arc<InMemoryRuleApprovalSpentStore>,
    ) {
        use stellar_agent_core::approval::attestation::compute_attestation_v4;

        let (server, _default_args, store_path, record) =
            attested_commit_with_memory_record(dir, rpc_url).await;
        let summary = "Custom rule \"preflight-check\"".to_owned();
        let entry = PendingApproval::new_rule_proposal_pending(
            TEST_SMART_ACCOUNT.to_owned(),
            NETWORK_PASSPHRASE.to_owned(),
            "stellar:testnet".to_owned(),
            snapshot.clone(),
            summary.clone(),
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let lifetime = entry.attested_lifetime();
        let smart_account = parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap();
        let digest = stellar_agent_core::approval::rule_proposal_digest(
            &smart_account.to_string(),
            NETWORK_PASSPHRASE,
            "stellar:testnet",
            &snapshot,
            &summary,
        );
        let blob = compute_attestation_v4(
            &RULE_ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(
                &server.profile_name_for_approval(),
                "stellar:testnet",
            ),
            &nonce,
            &digest,
            &process_uid_for_attestation().unwrap(),
            &lifetime,
            &stellar_agent_core::approval::AttestedApprover::Local,
        );
        let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
        store.insert(entry, now_unix_ms().unwrap()).unwrap();
        store
            .record_rule_proposal_attestation(
                &nonce,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .unwrap();
        drop(store);

        let mut args = commit_args("stellar:testnet", nonce);
        args.approval_attestation =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob));
        (server, args, store_path, record)
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn a_mainnet_endpoint_after_proposal_refuses_and_leaves_the_approval_unspent() {
        on_body_stack(|| async {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let (mut server, args, store_path, record) =
                attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
            let nonce = args.approval_nonce.clone();
            let testnet_rpc = server.context.rpc_url.clone();

            server.context.rpc_url = "https://soroban-mainnet.stellar.org".to_owned();
            Arc::make_mut(&mut server.profile)
                .rpc_url
                .clone_from(&server.context.rpc_url);

            let result = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "network.mainnet_write_forbidden");
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);

            server.context.rpc_url = testnet_rpc.clone();
            Arc::make_mut(&mut server.profile).rpc_url = testnet_rpc;
            let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&retry);
            assert!(code.starts_with("sa."), "{code}");
            assert!(rpc.accepted() > 0);
            assert_eq!(stored_kind(&store_path, &nonce).kind_name(), "Consumed");
        });
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn local_install_preflight_refusals_leave_the_approval_unspent() {
        on_body_stack(|| async {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());

            // Missing or same-host secondary witness refuses before spending and
            // stays retryable once a distinct secondary endpoint is restored.
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let (mut server, args, store_path, record) =
                attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
            let nonce = args.approval_nonce.clone();
            let saved_secondary = server.context.secondary_rpc_url.take();
            Arc::make_mut(&mut server.profile).secondary_rpc_url = None;

            let missing = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&missing);
            assert_eq!(code, "smart_account.ledger_witness_unavailable");
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);

            server.context.secondary_rpc_url = Some(server.context.rpc_url.clone());
            Arc::make_mut(&mut server.profile)
                .secondary_rpc_url
                .clone_from(&server.context.secondary_rpc_url);
            let same_host = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&same_host);
            assert_eq!(code, "smart_account.ledger_witness_unavailable");
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);

            server
                .context
                .secondary_rpc_url
                .clone_from(&saved_secondary);
            Arc::make_mut(&mut server.profile).secondary_rpc_url = saved_secondary;
            let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&retry);
            assert!(code.starts_with("sa."), "{code}");
            assert!(rpc.accepted() > 0);
            assert_eq!(stored_kind(&store_path, &nonce).kind_name(), "Consumed");

            // Non-zero auth_rule_ids without a signer-set baseline in the audit log.
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let missing_baseline = ContextRuleProposalSnapshot::new(
                RuleProposalContextType::Default,
                "spend-daily".to_owned(),
                None,
                vec![RuleProposalSigner::delegated(TEST_G.to_owned(), true)],
                vec![],
                vec![1],
                false,
                false,
            );
            let (server, args, store_path, record) =
                attested_commit_with_snapshot_and_memory_record(
                    dir.path(),
                    rpc.uri(),
                    missing_baseline,
                )
                .await;
            let nonce = args.approval_nonce.clone();
            let result = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "sa.signer_set_missing_baseline");
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);

            // External signer with empty pubkey_data.
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let empty_ext = ContextRuleProposalSnapshot::new(
                RuleProposalContextType::Default,
                "spend-daily".to_owned(),
                None,
                vec![RuleProposalSigner::external(
                    TEST_C.to_owned(),
                    vec![],
                    false,
                )],
                vec![],
                vec![0],
                false,
                false,
            );
            let (server, args, store_path, record) =
                attested_commit_with_snapshot_and_memory_record(dir.path(), rpc.uri(), empty_ext)
                    .await;
            let nonce = args.approval_nonce.clone();
            let error = server
                .call_stellar_rule_create_commit(args)
                .await
                .unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
            assert!(
                error
                    .message
                    .starts_with("simulation.divergence: snapshot reconstruction failed")
            );
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);

            // Duplicate policy address in the rule definition.
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let void_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(ScVal::Void.to_xdr(Limits::none()).unwrap());
            let dup_policy = ContextRuleProposalSnapshot::new(
                RuleProposalContextType::Default,
                "spend-daily".to_owned(),
                None,
                vec![RuleProposalSigner::delegated(TEST_G.to_owned(), true)],
                vec![
                    RuleProposalPolicy::new(TEST_C.to_owned(), void_b64.clone()),
                    RuleProposalPolicy::new(TEST_C.to_owned(), void_b64),
                ],
                vec![0],
                false,
                false,
            );
            let (server, args, store_path, record) =
                attested_commit_with_snapshot_and_memory_record(dir.path(), rpc.uri(), dup_policy)
                    .await;
            let nonce = args.approval_nonce.clone();
            let result = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, msg, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "sa.deployment_failed");
            assert!(msg.contains("policy address listed twice"), "{msg}");
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);

            // Muxed contract address (W...) inside a policy install parameter.
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let muxed = stellar_xdr::ScAddress::MuxedContract(stellar_xdr::MuxedContract {
                contract_id: stellar_xdr::ContractId(stellar_xdr::Hash([0x22; 32])),
                id: 7,
            });
            let muxed_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(ScVal::Address(muxed).to_xdr(Limits::none()).unwrap());
            let muxed_policy = ContextRuleProposalSnapshot::new(
                RuleProposalContextType::Default,
                "spend-daily".to_owned(),
                None,
                vec![RuleProposalSigner::delegated(TEST_G.to_owned(), true)],
                vec![RuleProposalPolicy::new(TEST_C.to_owned(), muxed_b64)],
                vec![0],
                false,
                false,
            );
            let (server, args, store_path, record) =
                attested_commit_with_snapshot_and_memory_record(
                    dir.path(),
                    rpc.uri(),
                    muxed_policy,
                )
                .await;
            let nonce = args.approval_nonce.clone();
            let result = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, msg, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "sa.deployment_failed");
            assert!(
                msg.contains(stellar_agent_core::sc_address::MUXED_CONTRACT_REFUSAL),
                "{msg}"
            );
            assert_eq!(rpc.accepted(), 0);
            assert_eq!(
                stored_kind(&store_path, &nonce).kind_name(),
                "RuleProposalSimulated"
            );
            assert_eq!(record.load().unwrap(), None);
        });
    }

    /// A held rule lock refuses after the approval is spent (taking no rule
    /// lock before the spend): the commit returns `sa.auth_entry_construction_failed`
    /// at stage `rule_lock`, installs nothing (zero RPCs and no created-rule
    /// audit row), and a retry with the same approval refuses with
    /// `policy.approval_consumed`.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_held_rule_lock_refuses_at_rule_lock_and_leaves_the_approval_spent() {
        use stellar_agent_core::audit_log::entry::AuditEntry;
        use stellar_agent_core::audit_log::signer_set::{
            BaselineReason, SignerEntryV2, SignerIdentityV2, SignerSetSnapshotV2, account_digest,
        };
        use stellar_agent_core::observability::{RedactedStrkey, redact_strkey_first5_last5};

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        // Delegated-only rule with no policies under non-zero auth_rule_ids=[1],
        // so pin_referenced_contracts issues no RPCs and install reaches rule_lock directly.
        let snapshot = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(TEST_G.to_owned(), true)],
            vec![],
            vec![1],
            false,
            false,
        );
        let (server, args, store_path, record) =
            attested_commit_with_snapshot_and_memory_record(dir.path(), rpc.uri(), snapshot).await;
        let nonce = args.approval_nonce.clone();

        // Seed a valid V2 signer-set baseline for rule 1 on TEST_SMART_ACCOUNT
        // through the server's keyed audit writer so pre-spend checks pass.
        let writer = crate::tools::value_audit::require_value_audit_writer(
            &server.profile,
            &server.profile_name_for_approval(),
            server.audit_binding,
        )
        .unwrap();
        {
            let mut guard = writer.lock().unwrap();
            let tip = guard.current_chain_tip();
            let snapshot_v2 = SignerSetSnapshotV2 {
                signers: vec![SignerEntryV2 {
                    id: 0,
                    identity: SignerIdentityV2::Ed25519 { pubkey: [0x11; 32] },
                }],
                threshold: None,
            };
            let entry = AuditEntry::new_sa_signer_set_baselined_v2(
                1,
                &snapshot_v2,
                100,
                1_700_000_000_000,
                BaselineReason::first_observation(),
                tip,
                account_digest(NETWORK_PASSPHRASE, TEST_SMART_ACCOUNT),
                RedactedStrkey::from_already_redacted(redact_strkey_first5_last5(
                    TEST_SMART_ACCOUNT,
                )),
                "stellar:testnet",
                "req-seed-baseline",
            );
            guard.write_entry(entry).unwrap();
        }

        // Hold rule 1's lock on TEST_SMART_ACCOUNT in the same audit log path.
        let signers_manager = SignersManager::new(signers_manager_config(
            &server.context,
            Arc::clone(&writer),
            server.profile.audit_log_path.clone(),
            server.profile_name_for_approval(),
            Duration::from_secs(1),
        ))
        .unwrap();
        let held_lock = stellar_agent_smart_account::test_helpers::hold_rule_lock(
            &signers_manager,
            TEST_SMART_ACCOUNT,
            1,
            Duration::from_secs(1),
        )
        .await
        .unwrap();

        tokio::time::pause();
        let result = server
            .call_stellar_rule_create_commit(args.clone())
            .await
            .unwrap();
        tokio::time::resume();

        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sa.auth_entry_construction_failed", "{message}");
        assert!(
            message.contains("rule_lock"),
            "expected rule_lock refusal, got: {message}"
        );
        assert_eq!(rpc.accepted(), 0, "no RPC reached the network");
        let log = std::fs::read_to_string(&server.profile.audit_log_path).unwrap();
        assert!(
            !log.contains("sa_context_rule_created"),
            "no rule was installed: {log}"
        );
        assert!(
            log.contains("sa.auth_entry_construction_failed"),
            "install failure row recorded: {log}"
        );
        assert_eq!(stored_kind(&store_path, &nonce).kind_name(), "Consumed");
        assert!(record.load().unwrap().is_some());

        // Release the rule lock and retry with the same approval: stays spent.
        drop(held_lock);
        let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&retry);
        assert_eq!(code, "policy.approval_consumed");
        assert_eq!(message, RULE_PROPOSAL_CONSUMED_MESSAGE);
        assert_eq!(rpc.accepted(), 0);
    }

    /// H3 (`R:787-793` at MCP boundary): an audit-log integrity error (here a
    /// structurally malformed V2 signer-set snapshot that passes the writer's
    /// tip-anchor check) refuses with `sa.audit_log` during pre-spend baseline
    /// validation, making zero RPCs and leaving the approval unspent.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_tampered_audit_log_refuses_before_spending_the_rule_approval() {
        use stellar_agent_core::audit_log::entry::AuditEntry;
        use stellar_agent_core::audit_log::signer_set::{
            BaselineReason, SignerEntryV2, SignerIdentityV2, SignerSetSnapshotV2, account_digest,
        };
        use stellar_agent_core::observability::{RedactedStrkey, redact_strkey_first5_last5};

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let snapshot = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(TEST_G.to_owned(), true)],
            vec![],
            vec![1],
            false,
            false,
        );
        let (server, args, store_path, record) =
            attested_commit_with_snapshot_and_memory_record(dir.path(), rpc.uri(), snapshot).await;
        let nonce = args.approval_nonce.clone();

        // Keep the active audit log hash chain and tip anchor intact so
        // `require_value_audit_writer` succeeds, while writing a structurally
        // malformed V2 snapshot (non-ascending signer IDs) so
        // `check_install_rule_local`'s baseline scan through `AuditReader`
        // refuses with `sa.audit_log` before spending.
        let writer = crate::tools::value_audit::require_value_audit_writer(
            &server.profile,
            &server.profile_name_for_approval(),
            server.audit_binding,
        )
        .unwrap();
        {
            let mut guard = writer.lock().unwrap();
            let tip = guard.current_chain_tip();
            let malformed_v2 = SignerSetSnapshotV2 {
                signers: vec![
                    SignerEntryV2 {
                        id: 1,
                        identity: SignerIdentityV2::Ed25519 { pubkey: [0x11; 32] },
                    },
                    SignerEntryV2 {
                        id: 0,
                        identity: SignerIdentityV2::Ed25519 { pubkey: [0x22; 32] },
                    },
                ],
                threshold: None,
            };
            let entry = AuditEntry::new_sa_signer_set_baselined_v2(
                1,
                &malformed_v2,
                100,
                1_700_000_000_000,
                BaselineReason::first_observation(),
                tip,
                account_digest(NETWORK_PASSPHRASE, TEST_SMART_ACCOUNT),
                RedactedStrkey::from_already_redacted(redact_strkey_first5_last5(
                    TEST_SMART_ACCOUNT,
                )),
                "stellar:testnet",
                "req-malformed-v2-row",
            );
            guard.write_entry(entry).unwrap();
        }

        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sa.audit_log");
        assert_eq!(rpc.accepted(), 0);
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap(), None);
    }

    /// H3 (`M/rule_create.rs:1547`): each commit mints a fresh UUIDv4
    /// `request_id` and forwards it into `install_rule`'s audit emission.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_correlates_a_unique_uuid_request_id_into_install() {
        on_body_stack(|| async {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());

            let mut request_ids = Vec::new();
            for _ in 0..2 {
                let dir = tempfile::tempdir().unwrap();
                let rpc = FirstContactRpc::start();
                let (server, args, _, _) =
                    attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
                let result = server.call_stellar_rule_create_commit(args).await.unwrap();
                let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
                assert!(code.starts_with("sa."), "{code}");
                let log = std::fs::read_to_string(&server.profile.audit_log_path).unwrap();
                let sa_rows: Vec<serde_json::Value> = log
                    .lines()
                    .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                    .filter(|row| row["kind"] == "sa_raw_invocation")
                    .collect();
                assert_eq!(sa_rows.len(), 1, "expected one SaRawInvocation row: {log}");
                let req_id = sa_rows[0]["request_id"].as_str().unwrap().to_owned();
                let parsed = uuid::Uuid::parse_str(&req_id)
                    .unwrap_or_else(|e| panic!("expected UUID request_id, got {req_id:?}: {e}"));
                assert_eq!(
                    parsed.get_version(),
                    Some(uuid::Version::Random),
                    "expected UUIDv4 request_id, got {req_id}"
                );
                request_ids.push(req_id);
            }
            assert_ne!(
                request_ids[0], request_ids[1],
                "distinct commits must mint distinct request_ids"
            );
        });
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_commit_and_sep43_share_one_lock_order() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        struct ConcurrentRecord {
            inner: InMemoryRuleApprovalSpentStore,
            pending: std::path::PathBuf,
            entered: std::sync::mpsc::Sender<()>,
            loads: AtomicUsize,
            stores: AtomicUsize,
        }
        impl RuleApprovalSpentStore for ConcurrentRecord {
            fn load(&self) -> Result<Option<String>, SpentSetError> {
                assert!(
                    PendingApprovalStore::open(self.pending.clone()).is_ok(),
                    "the spent lock is acquired before the pending lock"
                );
                if self.loads.fetch_add(1, Ordering::SeqCst) == 0 {
                    self.entered.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(30));
                }
                self.inner.load()
            }
            fn store(&self, value: &str) -> Result<(), SpentSetError> {
                self.stores.fetch_add(1, Ordering::SeqCst);
                self.inner.store(value)
            }
        }
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let (mut server, args, path, _) =
            attested_commit_with_memory_record(dir.path(), "http://127.0.0.1:1".to_owned()).await;
        let xdr = crate::tools::sep43_effects::tests::bump_sequence([0; 32]);
        let entry = stellar_agent_core::approval::PendingApproval::new_payment_pending(
            xdr.clone(),
            xdr.as_bytes(),
            server.profile.mcp_signer_default.account.clone(),
            1,
            "XLM".to_owned(),
            None,
            100,
            1,
            stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        PendingApprovalStore::open(path.clone())
            .unwrap()
            .insert(entry, stellar_agent_core::timefmt::now_unix_ms().unwrap())
            .unwrap();
        let (entered, ready) = std::sync::mpsc::channel();
        let record = Arc::new(ConcurrentRecord {
            inner: InMemoryRuleApprovalSpentStore::default(),
            pending: path,
            entered,
            loads: AtomicUsize::new(0),
            stores: AtomicUsize::new(0),
        });
        server.rule_approval_spent_store_override = Some(record.clone());
        let (finished, results) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let finished_rule = finished.clone();
            let server_ref = &server;
            scope.spawn(move || {
                CONSUME_REFUSAL.with(|fault| {
                    *fault.borrow_mut() =
                        Some(stellar_agent_core::approval::ApprovalError::NotFound);
                });
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(server_ref.call_stellar_rule_create_commit(args))
                    .unwrap();
                finished_rule
                    .send((
                        "rule",
                        Some(crate::tools::common::assert_business_envelope(&result).0),
                    ))
                    .unwrap();
            });
            ready.recv_timeout(Duration::from_secs(2)).unwrap();
            scope.spawn(|| {
                let result = server.sep43_spend_approval(&nonce, &xdr);
                finished
                    .send((
                        "sep43",
                        result.err().map(|result| {
                            crate::tools::common::assert_business_envelope(&result).0
                        }),
                    ))
                    .unwrap();
            });
            let mut outcomes = std::collections::BTreeMap::new();
            for _ in 0..2 {
                let (name, result) = results
                    .recv_timeout(Duration::from_secs(2))
                    .expect("both calls finish within the bound");
                outcomes.insert(name, result);
            }
            assert_eq!(outcomes["rule"].as_deref(), Some("approval.not_found"));
            assert_eq!(outcomes["sep43"], None, "SEP-43 releases its signature");
        });
        assert_eq!(
            record.loads.load(Ordering::SeqCst),
            3,
            "rule snapshot and consume, plus SEP-43"
        );
        assert_eq!(
            record.stores.load(Ordering::SeqCst),
            2,
            "one store per call"
        );
        assert!(matches!(
            PendingApprovalStore::open(record.pending.clone())
                .unwrap()
                .get(&nonce)
                .unwrap()
                .kind,
            stellar_agent_core::approval::ApprovalKind::Consumed { .. }
        ));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_commit_capacity_reserves_two_of_sixteen_records() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for count in [14, 15, 16] {
            let dir = tempfile::tempdir().unwrap();
            let (server, args, _, record) =
                attested_commit_with_memory_record(dir.path(), "http://127.0.0.1:1".to_owned())
                    .await;
            let original = live_spent_record(count);
            record.store(&original).unwrap();
            CONSUME_REFUSAL.with(|fault| {
                *fault.borrow_mut() = Some(stellar_agent_core::approval::ApprovalError::NotFound);
            });
            let result = server.call_stellar_rule_create_commit(args).await.unwrap();
            let reached = CONSUME_REFUSAL.with(|fault| fault.borrow_mut().take().is_none());
            let code = crate::tools::common::assert_business_envelope(&result).0;
            if count == 14 {
                assert_eq!(code, "approval.not_found");
                assert!(reached);
                assert_ne!(record.load().unwrap(), Some(original));
            } else {
                assert_eq!(code, "approval.spent_record_unavailable");
                assert!(
                    !reached,
                    "capacity refusal precedes consumption and install"
                );
                assert_eq!(record.load().unwrap(), Some(original));
            }
        }
    }

    /// An encoded spent record holding `count` live records of other approvals.
    fn live_spent_record(count: usize) -> String {
        let mut set = SpentSet::default();
        for index in 0..count {
            set.insert([index as u8; 32], u64::MAX, 1).unwrap();
        }
        set.encode()
    }

    /// The approval entry stored under `nonce` at `store_path`.
    fn stored_kind(
        store_path: &std::path::Path,
        nonce: &str,
    ) -> stellar_agent_core::approval::ApprovalKind {
        let kind = PendingApprovalStore::open(store_path.to_path_buf())
            .unwrap()
            .get(nonce)
            .unwrap()
            .kind
            .clone();
        stellar_agent_core::approval::verify_rule_proposal_entry_terms(&kind).unwrap();
        kind
    }

    /// The expiry of the approval entry stored under `nonce` at `store_path`.
    fn stored_expiry(store_path: &std::path::Path, nonce: &str) -> u64 {
        PendingApprovalStore::open(store_path.to_path_buf())
            .unwrap()
            .get(nonce)
            .unwrap()
            .expires_at_unix_ms
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_definition_swapped_after_approval_does_not_install() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{
            ApprovalKind, AttestedApprover, ConsentAudit, ConsentAuthorization, Surface,
            attest_and_persist,
        };

        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let (server, args, store_path, _) =
            pending_commit_setup(dir.path(), dir.path().join("approvals"), rpc.uri(), |_| {
                stellar_agent_test_support::keyring_mock::install().unwrap()
            })
            .await;
        let nonce = args.approval_nonce.clone();
        let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
        let mut entry = store.get(&nonce).unwrap().clone();
        let original = entry.kind.clone();
        if let ApprovalKind::RuleProposalSimulated { definition, .. } = &mut entry.kind {
            definition.name = "replacement-rule".to_owned();
        }
        store.remove(&nonce).unwrap();
        store.insert(entry.clone(), now_unix_ms().unwrap()).unwrap();
        let mut audit = stellar_agent_core::audit_log::writer::AuditWriter::open(
            dir.path().join("consent.jsonl"),
            None,
        )
        .unwrap();
        let error = attest_and_persist(
            &mut store,
            &entry,
            &RULE_ATTESTATION_KEY,
            &stellar_agent_core::approval::AttestationBinding::new(
                &server.profile_name_for_approval(),
                "stellar:testnet",
            ),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_req, _key| Err("rule approval does not create a grant".to_owned()),
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.entry_inconsistent");
        assert!(store.get(&nonce).unwrap().attestation_blob_b64.is_none());
        entry.kind = original;
        store.remove(&nonce).unwrap();
        store.insert(entry, now_unix_ms().unwrap()).unwrap();
        drop(store);
        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
        assert_eq!(rpc.accepted(), 0);
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
    }

    async fn restored_commit_is_spent(new_server: bool) {
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let approvals = dir.path().join("approvals");
        let (server, args, store_path) =
            attested_commit_with_enrolled_signer(dir.path(), approvals.clone(), rpc.uri()).await;
        let snapshot = std::fs::read(&store_path).unwrap();
        let first = server
            .call_stellar_rule_create_commit(args.clone())
            .await
            .unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&first);
        assert!(code.starts_with("sa."));
        assert!(rpc.accepted() > 0);
        let contacts = rpc.accepted();
        std::fs::write(&store_path, snapshot).unwrap();
        let server = if new_server {
            let profile = (*server.profile).clone();
            let window_path = server.policy_window_state_path_override.clone();
            drop(server);
            let mut server = WalletServer::new(profile).unwrap();
            server.set_approval_dir_for_test(approvals);
            server.policy_window_state_path_override = window_path;
            server
        } else {
            server
        };
        let second = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&second);
        assert_eq!(code, "policy.approval_consumed");
        assert_eq!(rpc.accepted(), contacts);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_nonce_marker_refuses_a_collected_rule_payload_before_lookup() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, dir) = test_server();
        let record = Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(record.clone());
        let nonce = insert_rule_proposal_entry(&server, "stellar:testnet", None, 120_000);
        let args = commit_args("stellar:testnet", nonce);
        let path = dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let snapshot = std::fs::read(&path).unwrap();
        let expiry = stored_expiry(&path, &args.approval_nonce);
        server
            .record_approval_spent(&args.approval_nonce, expiry, 1)
            .unwrap();
        let mut store = PendingApprovalStore::open(path.clone()).unwrap();
        store
            .consume(
                &args.approval_nonce,
                &"ab".repeat(32),
                stellar_agent_core::approval::ConsumedOutcome::Unknown,
            )
            .unwrap();
        store.allow_collection_with(|_| true);
        assert_eq!(store.gc_expired_and_consumed(1).unwrap(), 1);
        drop(store);
        let result = server
            .call_stellar_rule_create_commit(args.clone())
            .await
            .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_consumed"
        );
        std::fs::write(&path, &snapshot).unwrap();
        let result = server
            .call_stellar_rule_create_commit(args.clone())
            .await
            .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_consumed"
        );
        let profile = (*server.profile).clone();
        let window = server.policy_window_state_path_override.clone();
        drop(server);
        let mut server = WalletServer::new(profile).unwrap();
        server.set_approval_dir_for_test(dir.path().to_path_buf());
        server.policy_window_state_path_override = window;
        server.rule_approval_spent_store_override = Some(record);
        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_consumed"
        );
        assert_eq!(std::fs::read(path).unwrap(), snapshot);
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn a_restored_pending_store_does_not_rearm_a_spent_rule_approval() {
        on_body_stack(|| async {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            restored_commit_is_spent(false).await;
        });
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn a_spent_record_survives_a_new_server() {
        on_body_stack(|| async {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            restored_commit_is_spent(true).await;
        });
    }

    /// A later commit prunes the marker of an approval past its expiry. With
    /// the clock back before that expiry and the pending entry restored, the
    /// protected floor rejects the restored expiry with `policy.approval_required`
    /// before the gate or a second install.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn a_pruned_approval_stays_refused_when_the_clock_moves_back() {
        on_body_stack(|| async {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let (server, args, store_path, record) =
                attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
            let snapshot = std::fs::read(&store_path).unwrap();
            let expiry = stored_expiry(&store_path, &args.approval_nonce);
            let first = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&first);
            assert!(code.starts_with("sa."));
            assert!(rpc.accepted() > 0);
            let contacts = rpc.accepted();

            let smart_account = parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap();
            let marker = rule_approval_spent_marker(
                &server.profile_name_for_approval(),
                "stellar:testnet",
                &args.approval_nonce,
                &matching_digest_for(&smart_account),
            );
            let mut spent = SpentSet::parse(record.load().unwrap().as_deref()).unwrap();
            assert!(spent.contains(&marker));
            spent
                .insert([0x77; 32], expiry + 1_000, expiry + 1)
                .unwrap();
            assert!(!spent.contains(&marker));
            let later_record = spent.encode();
            record.store(&later_record).unwrap();

            std::fs::write(&store_path, snapshot).unwrap();
            let second = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&second);
            assert_eq!(code, "policy.approval_required");
            assert_eq!(rpc.accepted(), contacts);
            assert_eq!(record.load().unwrap(), Some(later_record));
        });
    }

    async fn spent_record_failure_refuses(write: bool) {
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let mut write_switch = None;
        let (server, args, store_path, blob) = pending_commit_setup(
            dir.path(),
            dir.path().join("approvals"),
            rpc.uri(),
            |profile| {
                let entry = rule_approval_spent_entry_ref(&profile.attestation_key_id);
                if write {
                    write_switch = Some(
                        keyring_mock::install_with_write_failure_switch(
                            &entry.service,
                            &entry.account,
                        )
                        .unwrap(),
                    );
                } else {
                    keyring_mock::install().unwrap();
                }
            },
        )
        .await;
        let nonce = args.approval_nonce.clone();
        PendingApprovalStore::open(store_path.clone())
            .unwrap()
            .record_rule_proposal_attestation(
                &nonce,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .unwrap();
        let record = KeyringRuleApprovalSpentStore::new(&server.profile.attestation_key_id);
        let seeded = live_spent_record(2);
        record.store(&seeded).unwrap();
        if let Some(switch) = write_switch {
            switch.store(true, std::sync::atomic::Ordering::SeqCst);
        } else {
            let entry = rule_approval_spent_entry_ref(&server.profile.attestation_key_id);
            keyring_mock::inject_error(
                &entry.service,
                &entry.account,
                keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(
                    "rejected-value",
                ))),
            )
            .unwrap();
        }
        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "approval.spent_record_unavailable");
        assert!(message.contains(if write {
            "it cannot be written"
        } else {
            "it cannot be read"
        }));
        assert_eq!(rpc.accepted(), 0);
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap(), Some(seeded));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_spent_record_write_failure_refuses_before_the_install() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        spent_record_failure_refuses(true).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_spent_record_read_failure_refuses_before_the_install() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        spent_record_failure_refuses(false).await;
    }

    /// A write that replaces the value and then reports an error refuses the
    /// commit, and the stored marker keeps the approval spent.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_marker_stored_before_a_write_error_keeps_the_approval_spent() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let (server, args, store_path, record) =
            attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
        record
            .fail_after_write
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let refused = server
            .call_stellar_rule_create_commit(args.clone())
            .await
            .unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&refused);
        assert_eq!(code, "approval.spent_record_unavailable");
        assert!(message.contains("it cannot be written"));
        assert_eq!(rpc.accepted(), 0);
        let nonce = args.approval_nonce.clone();
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );

        record
            .fail_after_write
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&retry);
        assert_eq!(code, "policy.approval_consumed");
        assert_eq!(rpc.accepted(), 0);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_commit_storage_faults_never_enter_install() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_smart_account::managers::rule_creation::observe_rule_install_for_test;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let entries = Arc::new(AtomicUsize::new(0));
        let count = entries.clone();
        observe_rule_install_for_test(Some(Box::new(move |_| {
            count.fetch_add(1, Ordering::SeqCst);
        })));
        for gated in [false, true] {
            for fault in ["parse", "full", "write-after-effect", "consume"] {
                let dir = tempfile::tempdir().unwrap();
                let (server, args, path, record) =
                    attested_commit_without_listener(dir.path()).await;
                let pending = std::fs::read(&path).unwrap();
                match fault {
                    "parse" => record.store("not-a-record").unwrap(),
                    "full" => record
                        .store(&live_spent_record(MAX_SPENT_RULE_APPROVALS))
                        .unwrap(),
                    "write-after-effect" => record.fail_after_write.store(true, Ordering::SeqCst),
                    "consume" => CONSUME_REFUSAL.with(|slot| {
                        *slot.borrow_mut() =
                            Some(stellar_agent_core::approval::ApprovalError::NotFound);
                    }),
                    _ => unreachable!(),
                }
                let before = record.load().unwrap();
                let result = if gated {
                    server
                        .invoke_stellar_rule_create_commit_toolset_gated(args.clone())
                        .await
                } else {
                    server.call_stellar_rule_create_commit(args.clone()).await
                }
                .unwrap();
                let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(
                    code,
                    if fault == "consume" {
                        "approval.not_found"
                    } else {
                        "approval.spent_record_unavailable"
                    },
                    "{fault}"
                );
                assert_eq!(std::fs::read(&path).unwrap(), pending, "{fault}");
                assert_eq!(entries.load(Ordering::SeqCst), 0, "{fault}");
                if matches!(fault, "parse" | "full") {
                    assert_eq!(record.load().unwrap(), before);
                    assert!(message.contains(if fault == "parse" {
                        "it does not parse"
                    } else {
                        "it is full until an approval expires"
                    }));
                } else {
                    record.fail_after_write.store(false, Ordering::SeqCst);
                    let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
                    assert_eq!(
                        crate::tools::common::assert_business_envelope(&retry).0,
                        "policy.approval_consumed"
                    );
                    assert_eq!(entries.load(Ordering::SeqCst), 0);
                }
            }
        }
        observe_rule_install_for_test(None);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_spent_adapter_consumption_is_immutable() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, args, path, _) = attested_commit_without_listener(sandbox.path()).await;
        let mut adapter = LockedRuleProposal {
            spent: server.lock_approval_spent(&args.approval_nonce).unwrap(),
            store: PendingApprovalStore::open(path.clone()).unwrap(),
            nonce: args.approval_nonce,
            profile: server.profile_name_for_approval(),
            chain_id: "stellar:testnet".into(),
            expiry: 20,
            now_ms: 10,
        };
        assert!(adapter.consume(&[1; 32]).unwrap());
        let first = std::fs::read(&path).unwrap();
        assert!(!adapter.consume(&[1; 32]).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), first);
        let RuleCommitError::Business(refusal) = adapter.consume(&[2; 32]).unwrap_err() else {
            panic!("consume returns a business refusal");
        };
        assert!(
            crate::tools::common::assert_business_envelope(&refusal)
                .1
                .contains("consumed approval digest cannot change")
        );
        assert_eq!(
            crate::tools::common::assert_business_envelope(&refusal).0,
            "approval.record_failed"
        );
        assert_eq!(std::fs::read(&path).unwrap(), first);
    }

    async fn stored_record_refuses(seeded: &str, reason: &str) {
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let (server, args, store_path, record) =
            attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
        record.store(seeded).unwrap();
        let nonce = args.approval_nonce.clone();
        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "approval.spent_record_unavailable");
        assert!(message.contains(reason), "{message}");
        assert_eq!(rpc.accepted(), 0);
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap().as_deref(), Some(seeded));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_malformed_spent_record_refuses_before_the_install() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stored_record_refuses("not-a-record", "it does not parse").await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_full_spent_record_refuses_before_the_install() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stored_record_refuses(
            &live_spent_record(MAX_SPENT_RULE_APPROVALS),
            "it is full until an approval expires",
        )
        .await;
    }

    /// The window-state path a commit of `server` locks, with its directory.
    fn spent_lock_coordinates(server: &WalletServer) -> (std::path::PathBuf, KeyringEntryRef) {
        let window_path = server.resolve_policy_window_state_path();
        std::fs::create_dir_all(window_path.parent().unwrap()).unwrap();
        (
            window_path,
            rule_approval_spent_entry_ref(&server.profile.attestation_key_id),
        )
    }

    /// A spent record that notes, per access, whether the coordinate's lock
    /// was held.
    struct LockObservingRecord {
        inner: InMemoryRuleApprovalSpentStore,
        window_path: std::path::PathBuf,
        entry: KeyringEntryRef,
        accesses: Mutex<Vec<(&'static str, bool)>>,
    }

    impl LockObservingRecord {
        fn note(&self, access: &'static str) {
            let held = WindowStoreLock::acquire_for(&self.window_path, &self.entry).is_err();
            self.accesses.lock().unwrap().push((access, held));
        }
    }

    impl RuleApprovalSpentStore for LockObservingRecord {
        fn load(&self) -> Result<Option<String>, SpentSetError> {
            self.note("load");
            self.inner.load()
        }

        fn store(&self, value: &str) -> Result<(), SpentSetError> {
            self.note("store");
            self.inner.store(value)
        }
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn the_spent_record_lock_spans_the_load_and_the_store() {
        on_body_stack(|| async {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let dir = tempfile::tempdir().unwrap();
            let (mut server, args, _store_path, _) =
                attested_commit_without_listener(dir.path()).await;
            let (window_path, entry) = spent_lock_coordinates(&server);
            let record = Arc::new(LockObservingRecord {
                inner: InMemoryRuleApprovalSpentStore::default(),
                window_path,
                entry,
                accesses: Mutex::new(Vec::new()),
            });
            server.rule_approval_spent_store_override = Some(record.clone());
            server.call_stellar_rule_create_commit(args).await.unwrap();
            assert_eq!(
                *record.accesses.lock().unwrap(),
                [("load", true), ("load", true), ("store", true)]
            );
        });
    }

    /// The lock names the entry, not the profile, so the commits of every
    /// profile sharing the coordinate contend for it. A commit that cannot
    /// take it refuses and leaves the record as it stands.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_held_spent_record_lock_refuses_before_the_install() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let (server, args, store_path, record) =
            attested_commit_with_memory_record(dir.path(), rpc.uri()).await;
        let seeded = live_spent_record(2);
        record.store(&seeded).unwrap();
        let (window_path, entry) = spent_lock_coordinates(&server);
        let guard = WindowStoreLock::acquire_for(&window_path, &entry).unwrap();
        let nonce = args.approval_nonce.clone();
        let result = server.call_stellar_rule_create_commit(args).await.unwrap();
        drop(guard);
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "approval.spent_record_unavailable");
        assert!(message.contains("it is busy"), "{message}");
        assert_eq!(rpc.accepted(), 0);
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );
        assert_eq!(record.load().unwrap(), Some(seeded));
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn profiles_sharing_a_coordinate_both_keep_their_markers() {
        on_body_stack(|| async {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let shared = KeyringEntryRef::new("stellar-agent-attestation-shared", "default");
            let first_shared = shared.clone();
            let first_dir = dir.path().join("first");
            let second_dir = dir.path().join("second");
            let window_path = dir.path().join("policy").join("shared.window");
            let (mut first, first_args, first_path) = attested_commit_with_keyring(
                &first_dir,
                first_dir.join("approvals"),
                rpc.uri(),
                |profile| {
                    keyring_mock::install().unwrap();
                    profile.attestation_key_id = first_shared;
                },
            )
            .await;
            let (mut second, second_args, second_path) = attested_commit_with_keyring(
                &second_dir,
                second_dir.join("approvals"),
                rpc.uri(),
                |profile| {
                    profile.mcp_signer_default.service = "svc-second".to_owned();
                    profile.attestation_key_id = shared;
                },
            )
            .await;
            first.policy_window_state_path_override = Some(window_path.clone());
            second.policy_window_state_path_override = Some(window_path);
            assert_ne!(
                first.profile_name_for_approval(),
                second.profile_name_for_approval()
            );

            let first_snapshot = std::fs::read(&first_path).unwrap();
            let second_snapshot = std::fs::read(&second_path).unwrap();
            for (server, args) in [(&first, &first_args), (&second, &second_args)] {
                let result = server
                    .call_stellar_rule_create_commit(args.clone())
                    .await
                    .unwrap();
                let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
                assert!(code.starts_with("sa."), "{code}: {message}");
            }
            let contacts = rpc.accepted();
            assert!(contacts > 0);
            std::fs::write(&first_path, first_snapshot).unwrap();
            std::fs::write(&second_path, second_snapshot).unwrap();
            for (server, args) in [(&first, first_args), (&second, second_args)] {
                let result = server.call_stellar_rule_create_commit(args).await.unwrap();
                let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "policy.approval_consumed");
            }
            assert_eq!(rpc.accepted(), contacts);
        });
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn rule_commit_shared_coordinate_survives_profile_restores() {
        on_body_stack(|| async {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let dir = tempfile::tempdir().unwrap();
            use std::sync::atomic::{AtomicUsize, Ordering};
            use stellar_agent_smart_account::managers::rule_creation::observe_rule_install_for_test;
            let entries = Arc::new(AtomicUsize::new(0));
            let calls = entries.clone();
            observe_rule_install_for_test(Some(Box::new(move |_| {
                calls.fetch_add(1, Ordering::SeqCst);
            })));
            let shared = KeyringEntryRef::new("stellar-agent-attestation-shared", "default");
            let first_shared = shared.clone();
            let first_dir = dir.path().join("first");
            let second_dir = dir.path().join("second");
            let window_path = dir.path().join("policy").join("shared.window");
            let (mut first, first_args, first_path) = attested_commit_with_keyring(
                &first_dir,
                first_dir.join("approvals"),
                "http://127.0.0.1:1".to_owned(),
                |profile| {
                    keyring_mock::install().unwrap();
                    profile.attestation_key_id = first_shared;
                },
            )
            .await;
            let (mut second, second_args, second_path) = attested_commit_with_keyring(
                &second_dir,
                second_dir.join("approvals"),
                "http://127.0.0.1:1".to_owned(),
                |profile| {
                    profile.mcp_signer_default.service = "svc-second".to_owned();
                    profile.attestation_key_id = shared;
                },
            )
            .await;
            first.policy_window_state_path_override = Some(window_path.clone());
            second.policy_window_state_path_override = Some(window_path);
            assert_ne!(
                first.profile_name_for_approval(),
                second.profile_name_for_approval()
            );

            let first_snapshot = std::fs::read(&first_path).unwrap();
            let second_snapshot = std::fs::read(&second_path).unwrap();
            for (server, args) in [(&first, &first_args), (&second, &second_args)] {
                let result = server
                    .call_stellar_rule_create_commit(args.clone())
                    .await
                    .unwrap();
                let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "sa.auth_entry_construction_failed", "{message}");
            }
            assert_eq!(entries.load(Ordering::SeqCst), 2);
            std::fs::write(&first_path, first_snapshot).unwrap();
            let record = KeyringRuleApprovalSpentStore::new(&first.profile.attestation_key_id);
            let spent = SpentSet::parse(record.load().unwrap().as_deref()).unwrap();
            for (server, args) in [(&first, &first_args), (&second, &second_args)] {
                let profile = server.profile_name_for_approval();
                assert!(spent.contains(
                    &stellar_agent_core::approval::approval_nonce_spent_marker(
                        &profile,
                        "stellar:testnet",
                        &args.approval_nonce,
                    )
                ));
                assert!(spent.contains(&rule_approval_spent_marker(
                    &profile,
                    "stellar:testnet",
                    &args.approval_nonce,
                    &matching_digest_for(
                        &parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap()
                    ),
                )));
            }
            std::fs::write(&second_path, second_snapshot).unwrap();
            for (server, args) in [(&first, first_args), (&second, second_args)] {
                let result = server.call_stellar_rule_create_commit(args).await.unwrap();
                let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "policy.approval_consumed");
            }
            assert_eq!(entries.load(Ordering::SeqCst), 2);
            observe_rule_install_for_test(None);
        });
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_rule_approval_issued_before_the_upgrade_cannot_be_committed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::approval::{
            ApprovalKind, AttestationBinding, AttestedApprover, compute_attestation_v4,
        };
        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let (server, mut args, store_path, _) =
            pending_commit_setup(dir.path(), dir.path().join("approvals"), rpc.uri(), |_| {
                keyring_mock::install().unwrap();
            })
            .await;
        let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
        let mut entry = store.get(&args.approval_nonce).unwrap().clone();
        let legacy_digest = [0x91; 32];
        if let ApprovalKind::RuleProposalSimulated {
            proposal_sha256, ..
        } = &mut entry.kind
        {
            *proposal_sha256 = legacy_digest;
        }
        let blob = compute_attestation_v4(
            &RULE_ATTESTATION_KEY,
            &AttestationBinding::new(&server.profile_name_for_approval(), "stellar:testnet"),
            &args.approval_nonce,
            &legacy_digest,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &AttestedApprover::Local,
        );
        store.remove(&args.approval_nonce).unwrap();
        store.insert(entry, now_unix_ms().unwrap()).unwrap();
        store
            .record_rule_proposal_attestation(&args.approval_nonce, blob, AttestedApprover::Local)
            .unwrap();
        drop(store);
        args.approval_attestation =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob));
        let error = server
            .call_stellar_rule_create_commit(args)
            .await
            .unwrap_err();
        assert!(error.message.contains("simulation.divergence"));
        assert_eq!(
            KeyringRuleApprovalSpentStore::new(&server.profile.attestation_key_id)
                .load()
                .unwrap(),
            None
        );
        assert_eq!(rpc.accepted(), 0);
    }

    /// The approval is spent before the install reaches the network, and an
    /// install that then fails leaves it spent: the entry is a tombstone
    /// holding the proposal digest, and a second commit with the same
    /// approval and attestation is refused as consumed without contacting the
    /// network. The install fails because the RPC endpoint closes every
    /// connection.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn a_failed_install_spends_the_rule_approval() {
        on_body_stack(|| async {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let dir = tempfile::tempdir().unwrap();
            let rpc = FirstContactRpc::start();
            let (server, args, store_path) = attested_commit_with_enrolled_signer(
                dir.path(),
                dir.path().join("approvals"),
                rpc.uri(),
            )
            .await;
            let nonce = args.approval_nonce.clone();
            rpc.watch(store_path.clone(), nonce.clone());

            let result = server
                .call_stellar_rule_create_commit(args.clone())
                .await
                .unwrap();
            let (code, message, _text) = crate::tools::common::assert_business_envelope(&result);
            assert!(
                code.starts_with("sa.") && message.contains(&rpc.uri()),
                "the commit must pass the gate and fail in the install: {code}: {message}"
            );
            assert!(rpc.accepted() > 0, "the install reached the network");
            assert_eq!(
                rpc.first_kind().as_deref(),
                Some("Consumed"),
                "the approval must be spent when the install first reaches the network"
            );

            let smart_account = parse_c_strkey_to_smart_account(TEST_SMART_ACCOUNT).unwrap();
            let expected_digest =
                stellar_agent_core::hex::encode(&matching_digest_for(&smart_account));
            match stored_kind(&store_path, &nonce) {
                stellar_agent_core::approval::ApprovalKind::Consumed {
                    original_kind_name,
                    tx_hash,
                    outcome,
                } => {
                    assert_eq!(original_kind_name, "RuleProposalSimulated");
                    assert_eq!(tx_hash, expected_digest);
                    assert_eq!(
                        outcome,
                        stellar_agent_core::approval::ConsumedOutcome::Unknown
                    );
                }
                other => panic!("the approval must be spent, got {}", other.kind_name()),
            }

            let contacts = rpc.accepted();
            let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
            let (code, message, _text) = crate::tools::common::assert_business_envelope(&retry);
            assert_eq!(code, "policy.approval_consumed");
            assert_eq!(message, RULE_PROPOSAL_CONSUMED_MESSAGE);
            assert_eq!(
                rpc.accepted(),
                contacts,
                "the refused retry must not reach the network"
            );
        });
    }

    /// A tombstone write that fails before it replaces the store file refuses
    /// the commit before the install reaches the network. The entry stays
    /// pending and the stored marker keeps the approval spent, so a retry is
    /// refused as consumed. The write fails at the temporary file, which the
    /// read-only approval directory refuses.
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_consume_write_failure_refuses_before_the_install() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let rpc = FirstContactRpc::start();
        let approvals_dir = dir.path().join("approvals");
        let (server, args, store_path) =
            attested_commit_with_enrolled_signer(dir.path(), approvals_dir.clone(), rpc.uri())
                .await;
        let nonce = args.approval_nonce.clone();
        rpc.watch(store_path.clone(), nonce.clone());

        std::fs::set_permissions(&approvals_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = server.call_stellar_rule_create_commit(args.clone()).await;
        std::fs::set_permissions(&approvals_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let result = result.unwrap();
        let (code, message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "approval.record_failed", "{message}");
        assert_eq!(rpc.accepted(), 0, "the install must not reach the network");
        assert_eq!(
            stored_kind(&store_path, &nonce).kind_name(),
            "RuleProposalSimulated"
        );

        let retry = server.call_stellar_rule_create_commit(args).await.unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&retry);
        assert_eq!(code, "policy.approval_consumed");
        assert_eq!(rpc.accepted(), 0);
    }

    /// The propose tool refuses a malformed context, external signer key,
    /// credential name, install parameter and spending limit by the field and
    /// the expected form or constraint, and no refusal repeats the argument.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn rule_create_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let (server, _dir) = test_server();
        let delegated = serde_json::json!([{ "kind": "delegated", "address": TEST_G }]);
        let call_contract = format!("call-contract:{TEST_SMART_ACCOUNT}");
        let cases: Vec<(serde_json::Value, &str, Option<String>)> = vec![
            (
                serde_json::json!({ "context": CREDENTIAL_MARKER, "signers": delegated }),
                CREDENTIAL_MARKER,
                Some(format!("unknown context; {CONTEXT_GRAMMAR}")),
            ),
            (
                serde_json::json!({ "signers": [{
                    "kind": "external", "verifier": TEST_C, "pubkey_data_hex": CREDENTIAL_MARKER
                }] }),
                CREDENTIAL_MARKER,
                Some(
                    "signers[0].pubkey_data_hex: must be an even-length string of hex digits"
                        .to_owned(),
                ),
            ),
            (
                serde_json::json!({ "signers": [{
                    "kind": "webauthn", "credential_name": CREDENTIAL_MARKER
                }] }),
                CREDENTIAL_MARKER,
                None,
            ),
            (
                serde_json::json!({ "signers": delegated, "policies": [{
                    "kind": "raw", "policy_address": TEST_C,
                    "install_param_xdr_b64": format!("{CREDENTIAL_MARKER}*")
                }] }),
                CREDENTIAL_MARKER,
                Some("policies[0].install_param_xdr_b64: must be unpadded base64url".to_owned()),
            ),
            (
                serde_json::json!({ "context": call_contract, "signers": delegated, "policies": [{
                    "kind": "spending_limit", "limit_stroops": CREDENTIAL_MARKER,
                    "period_ledgers": 17_280, "policy_address": TEST_C
                }] }),
                CREDENTIAL_MARKER,
                Some("policies[0].limit_stroops: not a valid decimal i128".to_owned()),
            ),
            (
                serde_json::json!({ "context": call_contract, "signers": delegated, "policies": [{
                    "kind": "spending_limit", "limit_stroops": "-7777777",
                    "period_ledgers": 17_280, "policy_address": TEST_C
                }] }),
                "7777777",
                Some(
                    "policies[0]: spending-limit policy install refused: --limit must be \
                     positive (OZ install rejects a non-positive spending_limit with \
                     InvalidLimitOrPeriod)"
                        .to_owned(),
                ),
            ),
        ];
        for (overrides, marker, expected) in cases {
            let mut args = serde_json::json!({
                "chain_id": "stellar:testnet",
                "smart_account": TEST_SMART_ACCOUNT,
                "name": "spend-daily",
            });
            for (key, value) in overrides.as_object().unwrap() {
                args[key] = value.clone();
            }
            let args: StellarRuleCreateArgs = serde_json::from_value(args).unwrap();
            let err = server
                .call_stellar_rule_create(args)
                .await
                .expect_err("the argument is refused");
            match expected {
                Some(expected) => assert_eq!(err.message, expected),
                None => assert!(
                    err.message.starts_with("signers[0].credential_name: "),
                    "{}",
                    err.message
                ),
            }
            assert_no_marker_in_text(&format!("{err:?}"), marker);
        }
    }

    // Shared passkey, context, parity, effect, and admission proofs.

    fn write_mcp_passkey_raw(
        home: &std::path::Path,
        profile: &str,
        name: &str,
        key_b64: Option<&str>,
        id_b64: &str,
    ) {
        let dir = home.join("passkeys");
        std::fs::create_dir_all(&dir).unwrap();
        let mut toml = format!(
            "[[credentials]]\ncredential_name = \"{name}\"\ncredential_id_b64url = \"{id_b64}\"\n\
             rp_id = \"localhost\"\ntransports = \"\"\nregistered_at_unix_ms = 0\n"
        );
        if let Some(key) = key_b64 {
            toml.push_str(&format!("public_key_sec1_b64 = \"{key}\"\n"));
        }
        std::fs::write(dir.join(format!("{profile}.toml")), toml).unwrap();
    }

    fn seed_mcp_webauthn_verifier(home: &std::path::Path, verifier_c_strkey: &str) {
        let mut registry = VerifierRegistry::open_at(home.join("networks.toml")).unwrap();
        registry
            .record_webauthn_verifier(
                NETWORK_PASSPHRASE,
                verifier_c_strkey.to_owned(),
                stellar_agent_smart_account::webauthn_verifier::WEBAUTHN_VERIFIER_WASM_SHA256
                    .to_owned(),
            )
            .unwrap();
        registry.persist().unwrap();
    }

    fn install_rule_proposer_toolset(server: &mut WalletServer, root: &std::path::Path) {
        let pin_key =
            stellar_agent_toolsets_runtime::PinKey::from_bytes(zeroize::Zeroizing::new([0x5a; 32]));
        std::fs::create_dir_all(root).unwrap();
        stellar_agent_toolsets_install::write_toolset_for_test(
            root,
            "rule-proposer",
            &["propose-transaction"],
            &[],
            "2026-06-02T00:00:00Z",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &pin_key,
        )
        .unwrap();
        stellar_agent_toolsets_install::write_toolset_for_test(
            root,
            "balance-only",
            &["read-balance"],
            &[],
            "2026-06-02T00:00:00Z",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &pin_key,
        )
        .unwrap();
        server.set_toolsets_root_for_test(root.to_path_buf());
        server.set_toolset_pin_key_for_test(pin_key);
    }

    fn rule_create_args_to_json(args: &StellarRuleCreateArgs) -> serde_json::Value {
        let signers: Vec<serde_json::Value> = args
            .signers
            .iter()
            .map(|s| match s {
                RuleCreateSignerArg::Delegated { address } => serde_json::json!({
                    "kind": "delegated",
                    "address": address,
                }),
                RuleCreateSignerArg::Webauthn { credential_name } => serde_json::json!({
                    "kind": "webauthn",
                    "credential_name": credential_name,
                }),
                RuleCreateSignerArg::External {
                    verifier,
                    pubkey_data_hex,
                } => serde_json::json!({
                    "kind": "external",
                    "verifier": verifier,
                    "pubkey_data_hex": pubkey_data_hex,
                }),
            })
            .collect();
        serde_json::json!({
            "chain_id": args.chain_id,
            "smart_account": args.smart_account,
            "context": args.context,
            "name": args.name,
            "valid_until": args.valid_until,
            "signers": signers,
            "policies": [],
            "auth_rule_ids": args.auth_rule_ids,
            "accept_mutable_verifier": args.accept_mutable_verifier,
            "accept_unknown_verifier": args.accept_unknown_verifier,
            "accept_no_delegated_fallback": args.accept_no_delegated_fallback,
        })
    }

    fn toolset_rule_create_invoke_args(
        toolset: &str,
        args: &StellarRuleCreateArgs,
    ) -> crate::tools::toolsets::StellarToolsetInvokeArgs {
        let mut args_value = rule_create_args_to_json(args);
        let chain_id = args_value
            .as_object_mut()
            .and_then(|obj| obj.remove("chain_id"))
            .and_then(|v| v.as_str().map(str::to_owned));
        crate::tools::toolsets::StellarToolsetInvokeArgs {
            toolset: toolset.to_owned(),
            action: "stellar_rule_create".to_owned(),
            chain_id,
            args: args_value,
        }
    }

    fn approval_dir_is_empty(dir: &std::path::Path) -> bool {
        if !dir.exists() {
            return true;
        }
        std::fs::read_dir(dir).unwrap().next().is_none()
    }

    /// MCP production path (`parse_rule_context_arg(&args.context)` followed
    /// by `build_rule_definition(&args, context, &server)`) encodes to the
    /// exact independent install-argument fixture and XDR bytes shared with
    /// CLI, including `None` expiry (`Void`) and all three context variants.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn mcp_production_builder_matches_install_fixture() {
        use stellar_agent_smart_account::managers::rules::build_add_context_rule_args_for_test;
        use stellar_agent_test_support::rule_install_fixture as fx;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (server, _dir) = test_server();
        let selected_profile = server.profile_name_for_approval();
        assert_ne!(selected_profile, "default");

        seed_mcp_webauthn_verifier(sandbox.path(), &fx::webauthn_verifier_strkey());

        let key_b64 = fx::webauthn_public_key_sec1_b64url();
        let id_b64 = fx::webauthn_credential_id_b64url();
        write_mcp_passkey_raw(
            sandbox.path(),
            "default",
            fx::WEBAUTHN_CREDENTIAL_NAME,
            Some(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x04_u8; 65])),
            &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xee_u8; 16]),
        );
        write_mcp_passkey_raw(
            sandbox.path(),
            &selected_profile,
            fx::WEBAUTHN_CREDENTIAL_NAME,
            Some(&key_b64),
            &id_b64,
        );

        let build_case = |context_spec: String, valid_until: Option<u32>| {
            let args = StellarRuleCreateArgs {
                chain_id: "stellar:testnet".to_owned(),
                smart_account: fx::delegated_contract_strkey(),
                context: context_spec,
                name: fx::RULE_NAME.to_owned(),
                valid_until,
                signers: vec![
                    RuleCreateSignerArg::Delegated {
                        address: fx::delegated_account_strkey(),
                    },
                    RuleCreateSignerArg::Delegated {
                        address: fx::delegated_contract_strkey(),
                    },
                    RuleCreateSignerArg::Webauthn {
                        credential_name: fx::WEBAUTHN_CREDENTIAL_NAME.to_owned(),
                    },
                    RuleCreateSignerArg::External {
                        verifier: fx::ed25519_verifier_strkey(),
                        pubkey_data_hex: fx::ed25519_public_key_hex(),
                    },
                ],
                policies: vec![],
                auth_rule_ids: vec![0],
                accept_mutable_verifier: false,
                accept_unknown_verifier: false,
                accept_no_delegated_fallback: false,
            };
            // Match `stellar_rule_create`: parse `args.context` with the
            // production parser before invoking `build_rule_definition`.
            let context = parse_rule_context_arg(&args.context)
                .expect("MCP context parser must accept valid fixture context");
            let (definition, _, _) = build_rule_definition(&args, context, &server)
                .expect("MCP production builder must accept the mixed-signer fixture");
            build_add_context_rule_args_for_test(&definition).unwrap()
        };

        let primary_actual = build_case(fx::call_contract_context_spec(), Some(fx::EXPIRY_LEDGER));
        let primary_expected = fx::expected_mixed_signer_install_args();
        assert_eq!(primary_actual, primary_expected);
        assert_eq!(
            fx::encode_scvals_xdr(&primary_actual),
            fx::encode_scvals_xdr(&primary_expected)
        );

        for (ctx_spec, expiry, expected_ctx) in [
            (
                fx::call_contract_context_spec(),
                None,
                fx::FixtureContext::CallContract(fx::DELEGATED_CONTRACT_BYTES),
            ),
            ("default".to_owned(), None, fx::FixtureContext::Default),
            (
                fx::create_contract_context_spec(),
                Some(fx::EXPIRY_LEDGER),
                fx::FixtureContext::CreateContract(fx::CREATE_CONTRACT_WASM_HASH),
            ),
        ] {
            let actual = build_case(ctx_spec.clone(), expiry);
            let expected = fx::expected_install_args_for(expected_ctx, expiry);
            assert_eq!(actual, expected, "context={ctx_spec}, expiry={expiry:?}");
            assert_eq!(
                fx::encode_scvals_xdr(&actual),
                fx::encode_scvals_xdr(&expected),
                "XDR bytes for context={ctx_spec}, expiry={expiry:?}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn mcp_context_parser_delegates() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));

        let c_str = stellar_strkey::Contract([0x22; 32])
            .to_string()
            .as_str()
            .to_owned();
        let wasm_hash = [0xab_u8; 32];
        let lower_hex = hex::encode(wasm_hash);
        let mixed_hex = format!("{}{}", &lower_hex[..32], lower_hex[32..].to_uppercase());

        for spec in ["default", "DEFAULT", "DeFaUlT"] {
            let ctx = parse_rule_context_arg(spec).unwrap();
            assert_eq!(ctx, RuleContext::Default);
            let mut args = rule_create_test_args(vec![RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            }]);
            args.context = spec.to_owned();
            let parsed = parse_rule_context_arg(&args.context).unwrap();
            let (def, _, _) = build_rule_definition(&args, parsed, &server).unwrap();
            assert_eq!(def.context_type, RuleContext::Default);
        }
        {
            let mut args = rule_create_test_args(vec![RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            }]);
            args.context = format!("call-contract:{c_str}");
            let parsed = parse_rule_context_arg(&args.context).unwrap();
            let (def, _, _) = build_rule_definition(&args, parsed, &server).unwrap();
            assert_eq!(
                def.context_type,
                RuleContext::CallContract {
                    contract: parse_c_strkey_to_smart_account(&c_str).unwrap(),
                }
            );
        }
        for hash_hex in [&lower_hex, &mixed_hex] {
            let mut args = rule_create_test_args(vec![RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            }]);
            args.context = format!("create-contract:{hash_hex}");
            let parsed = parse_rule_context_arg(&args.context).unwrap();
            let (def, _, _) = build_rule_definition(&args, parsed, &server).unwrap();
            assert_eq!(def.context_type, RuleContext::CreateContract { wasm_hash });
        }

        let invalid_cases = [
            (
                "CREDMARKER7".to_owned(),
                format!("unknown context; {CONTEXT_GRAMMAR}"),
                Some("CREDMARKER7"),
            ),
            (
                " default".to_owned(),
                format!("unknown context; {CONTEXT_GRAMMAR}"),
                None,
            ),
            (
                format!("call-contract:{TEST_G}"),
                format!("call-contract target is not a valid C-strkey; {CONTEXT_GRAMMAR}"),
                Some(TEST_G),
            ),
            (
                format!("create-contract:{}", "a".repeat(63)),
                format!(
                    "create-contract wasm hash must be 64 hex chars (32 bytes), got 63; \
                     {CONTEXT_GRAMMAR}"
                ),
                None,
            ),
            (
                format!("create-contract:{}", "z".repeat(64)),
                format!("create-contract wasm hash is not valid hex; {CONTEXT_GRAMMAR}"),
                Some("zzzz"),
            ),
        ];

        for (raw, expected_msg, secret_marker) in invalid_cases {
            let parser_err = parse_rule_context_arg(&raw).expect_err("parser must reject");
            assert_eq!(parser_err, expected_msg);

            let mut args = rule_create_test_args(vec![RuleCreateSignerArg::Delegated {
                address: TEST_G.to_owned(),
            }]);
            args.context = raw.clone();

            let direct_err = server
                .call_stellar_rule_create(args.clone())
                .await
                .expect_err("direct MCP route must reject invalid context");
            let toolset_err = server
                .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                    "rule-proposer",
                    &args,
                ))
                .await
                .expect_err("admitted toolset route must reject invalid context");

            for err in [direct_err, toolset_err] {
                assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{raw:?}");
                assert_eq!(err.message, expected_msg, "{raw:?}");
                if let Some(marker) = secret_marker {
                    assert!(!err.message.contains(marker), "echoed {marker}");
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn all_passkey_sources_reject_bad_sec1_marker() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
        seed_rule_create_verifier(sandbox.path());
        save_rule_create_passkey(
            sandbox.path(),
            &server.profile_name_for_approval(),
            0x02,
            16,
        );

        let args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
            credential_name: "laptop".to_owned(),
        }]);
        let expected = "signers[0].credential_name: public_key_sec1_b64 is not an uncompressed \
                        SEC1 point (first byte must be 0x04)";

        let ctx = parse_rule_context_arg(&args.context).unwrap();
        let builder_err = build_rule_definition(&args, ctx, &server).unwrap_err();
        let direct_err = server
            .call_stellar_rule_create(args.clone())
            .await
            .unwrap_err();
        let toolset_err = server
            .call_stellar_toolset_invoke(toolset_rule_create_invoke_args("rule-proposer", &args))
            .await
            .unwrap_err();
        for err in [builder_err, direct_err, toolset_err] {
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(err.message, expected);
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn all_passkey_sources_reject_empty_credential_id() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
        seed_rule_create_verifier(sandbox.path());
        save_rule_create_passkey(sandbox.path(), &server.profile_name_for_approval(), 0x04, 0);

        let args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
            credential_name: "laptop".to_owned(),
        }]);
        let expected = "signers[0].credential_name: credential_id_b64url is empty \
                        (corrupted credential store entry; delete and re-register)";

        let ctx = parse_rule_context_arg(&args.context).unwrap();
        let builder_err = build_rule_definition(&args, ctx, &server).unwrap_err();
        let direct_err = server
            .call_stellar_rule_create(args.clone())
            .await
            .unwrap_err();
        let toolset_err = server
            .call_stellar_toolset_invoke(toolset_rule_create_invoke_args("rule-proposer", &args))
            .await
            .unwrap_err();
        for err in [builder_err, direct_err, toolset_err] {
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(err.message, expected);
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn all_passkey_sources_enforce_key_and_id_bounds() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
        seed_rule_create_verifier(sandbox.path());
        let profile = server.profile_name_for_approval();

        let mut valid_key = [0x55_u8; 65];
        valid_key[0] = 0x04;
        let valid_key_b64 = URL_SAFE_NO_PAD.encode(valid_key);

        for id_len in [1_usize, 191_usize] {
            let id = vec![0x66_u8; id_len];
            let id_b64 = URL_SAFE_NO_PAD.encode(&id);
            let expected_bytes = [valid_key.as_slice(), id.as_slice()].concat();
            write_mcp_passkey_raw(
                sandbox.path(),
                &profile,
                "laptop",
                Some(&valid_key_b64),
                &id_b64,
            );

            let args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
                credential_name: "laptop".to_owned(),
            }]);
            let ctx = parse_rule_context_arg(&args.context).unwrap();
            let (def, snapshot_signers, _) = build_rule_definition(&args, ctx, &server)
                .expect("1-byte and 191-byte credential ids must be accepted");
            assert_eq!(
                def.signers[0],
                ContextRuleSignerInput::External {
                    verifier: parse_c_strkey_to_smart_account(TEST_C).unwrap(),
                    pubkey_data: expected_bytes.clone(),
                },
                "MCP builder id_len={id_len}"
            );
            assert_eq!(
                snapshot_signers[0].pubkey_data.as_ref(),
                Some(&expected_bytes),
                "MCP snapshot id_len={id_len}"
            );
        }

        let id_16 = URL_SAFE_NO_PAD.encode([0x66_u8; 16]);
        let id_192 = URL_SAFE_NO_PAD.encode([0x66_u8; 192]);
        let key_64 = URL_SAFE_NO_PAD.encode([0x04_u8; 64]);
        let key_66 = URL_SAFE_NO_PAD.encode([0x04_u8; 66]);
        let key_padded = format!("{valid_key_b64}=");
        let cases: [(&str, Option<&str>, &str, &str); 7] = [
            (
                "missing_key",
                None,
                &id_16,
                "credential is missing public_key_sec1_b64 (delete and re-register)",
            ),
            (
                "padded_key",
                Some(&key_padded),
                &id_16,
                "public_key_sec1_b64 is not valid base64url",
            ),
            (
                "nonalphabet_key",
                Some("not*base64!"),
                &id_16,
                "public_key_sec1_b64 is not valid base64url",
            ),
            (
                "key_64",
                Some(&key_64),
                &id_16,
                "public_key_sec1_b64 decodes to 64 bytes, expected 65",
            ),
            (
                "key_66",
                Some(&key_66),
                &id_16,
                "public_key_sec1_b64 decodes to 66 bytes, expected 65",
            ),
            (
                "malformed_id",
                Some(&valid_key_b64),
                "bad*id!",
                "credential_id_b64url is not valid base64url",
            ),
            (
                "id_192",
                Some(&valid_key_b64),
                &id_192,
                "resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
            ),
        ];

        for (label, key_b64, id_b64, text) in cases {
            write_mcp_passkey_raw(sandbox.path(), &profile, "laptop", key_b64, id_b64);
            let args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
                credential_name: "laptop".to_owned(),
            }]);
            let expected = format!("signers[0].credential_name: {text}");
            let direct_err = server
                .call_stellar_rule_create(args.clone())
                .await
                .unwrap_err();
            let toolset_err = server
                .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                    "rule-proposer",
                    &args,
                ))
                .await
                .unwrap_err();
            for err in [direct_err, toolset_err] {
                assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{label}");
                assert_eq!(err.message, expected, "{label}");
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn all_passkey_sources_use_shared_fault_text() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
        seed_rule_create_verifier(sandbox.path());
        let profile = server.profile_name_for_approval();

        let mut valid_key = [0x55_u8; 65];
        valid_key[0] = 0x04;
        let valid_key_b64 = URL_SAFE_NO_PAD.encode(valid_key);
        let mut bad_marker = [0x55_u8; 65];
        bad_marker[0] = 0x02;
        let bad_marker_b64 = URL_SAFE_NO_PAD.encode(bad_marker);
        let key_64 = URL_SAFE_NO_PAD.encode([0x04_u8; 64]);
        let id_16 = URL_SAFE_NO_PAD.encode([0x66_u8; 16]);
        let id_192 = URL_SAFE_NO_PAD.encode([0x66_u8; 192]);

        let seven_faults: [(&str, Option<&str>, &str, &str); 7] = [
            (
                "missing_key",
                None,
                &id_16,
                "credential is missing public_key_sec1_b64 (delete and re-register)",
            ),
            (
                "key_b64",
                Some("not*base64!"),
                &id_16,
                "public_key_sec1_b64 is not valid base64url",
            ),
            (
                "key_len",
                Some(&key_64),
                &id_16,
                "public_key_sec1_b64 decodes to 64 bytes, expected 65",
            ),
            (
                "marker",
                Some(&bad_marker_b64),
                &id_16,
                "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
            ),
            (
                "id_b64",
                Some(&valid_key_b64),
                "bad*id!",
                "credential_id_b64url is not valid base64url",
            ),
            (
                "empty_id",
                Some(&valid_key_b64),
                "",
                "credential_id_b64url is empty (corrupted credential store entry; delete and re-register)",
            ),
            (
                "combined_len",
                Some(&valid_key_b64),
                &id_192,
                "resolved pubkey_data is 257 bytes, max is 256 (OZ MAX_EXTERNAL_KEY_SIZE)",
            ),
        ];

        for (label, key_b64, id_b64, text) in seven_faults {
            write_mcp_passkey_raw(
                sandbox.path(),
                &profile,
                "secret-cred-name",
                key_b64,
                id_b64,
            );
            for idx in [0_usize, 1_usize] {
                let signers = if idx == 0 {
                    vec![RuleCreateSignerArg::Webauthn {
                        credential_name: "secret-cred-name".to_owned(),
                    }]
                } else {
                    vec![
                        RuleCreateSignerArg::Delegated {
                            address: TEST_G.to_owned(),
                        },
                        RuleCreateSignerArg::Webauthn {
                            credential_name: "secret-cred-name".to_owned(),
                        },
                    ]
                };
                let args = rule_create_test_args(signers);
                let expected = format!("signers[{idx}].credential_name: {text}");
                let direct_err = server
                    .call_stellar_rule_create(args.clone())
                    .await
                    .unwrap_err();
                let toolset_err = server
                    .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                        "rule-proposer",
                        &args,
                    ))
                    .await
                    .unwrap_err();
                for err in [direct_err, toolset_err] {
                    assert_eq!(
                        err.code,
                        rmcp::model::ErrorCode::INVALID_PARAMS,
                        "{label} idx={idx}"
                    );
                    assert_eq!(err.message, expected, "{label} idx={idx}");
                    assert!(!err.message.contains("secret-cred-name"));
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn passkey_fault_precedence_is_shared() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
        seed_rule_create_verifier(sandbox.path());
        let profile = server.profile_name_for_approval();

        let key_64_02 = {
            let mut k = [0x55_u8; 64];
            k[0] = 0x02;
            URL_SAFE_NO_PAD.encode(k)
        };
        let key_65_02 = {
            let mut k = [0x55_u8; 65];
            k[0] = 0x02;
            URL_SAFE_NO_PAD.encode(k)
        };

        for (label, key_b64, id_b64, expected_text) in [
            (
                "missing_key_before_bad_id",
                None,
                "bad*id!",
                "credential is missing public_key_sec1_b64 (delete and re-register)",
            ),
            (
                "len_before_marker_and_empty_id",
                Some(key_64_02.as_str()),
                "",
                "public_key_sec1_b64 decodes to 64 bytes, expected 65",
            ),
            (
                "marker_before_bad_id",
                Some(key_65_02.as_str()),
                "bad*id!",
                "public_key_sec1_b64 is not an uncompressed SEC1 point (first byte must be 0x04)",
            ),
        ] {
            write_mcp_passkey_raw(sandbox.path(), &profile, "laptop", key_b64, id_b64);
            let args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
                credential_name: "laptop".to_owned(),
            }]);
            let expected = format!("signers[0].credential_name: {expected_text}");
            let direct_err = server
                .call_stellar_rule_create(args.clone())
                .await
                .unwrap_err();
            let toolset_err = server
                .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                    "rule-proposer",
                    &args,
                ))
                .await
                .unwrap_err();
            for err in [direct_err, toolset_err] {
                assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS, "{label}");
                assert_eq!(err.message, expected, "{label}");
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn malformed_passkey_sources_refuse_before_effects() {
        use std::sync::atomic::Ordering;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, rpc, reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
        seed_rule_create_verifier(sandbox.path());
        save_rule_create_passkey(
            sandbox.path(),
            &server.profile_name_for_approval(),
            0x02,
            16,
        );

        let args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
            credential_name: "laptop".to_owned(),
        }]);
        let expected = "signers[0].credential_name: public_key_sec1_b64 is not an uncompressed \
                        SEC1 point (first byte must be 0x04)";

        // Direct route: zero keyring reads, zero RPC, no audit log, no approval writes.
        reads.store(0, Ordering::SeqCst);
        let direct_err = server
            .call_stellar_rule_create(args.clone())
            .await
            .unwrap_err();
        assert_eq!(direct_err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(direct_err.message, expected);
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(rpc.received_requests().await.unwrap().is_empty());
        assert!(
            !sandbox
                .path()
                .join("audit")
                .join("rule-create.jsonl")
                .exists()
        );
        assert!(approval_dir_is_empty(&sandbox.path().join("approvals")));

        // Toolset route: account for outer admission (0 reads/RPC on ungated
        // testnet toolset) and assert zero added effects after handoff.
        let before_reads = reads.load(Ordering::SeqCst);
        let before_reqs = rpc.received_requests().await.unwrap().len();
        let toolset_err = server
            .call_stellar_toolset_invoke(toolset_rule_create_invoke_args("rule-proposer", &args))
            .await
            .unwrap_err();
        assert_eq!(toolset_err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(toolset_err.message, expected);
        assert_eq!(reads.load(Ordering::SeqCst) - before_reads, 0);
        assert_eq!(
            rpc.received_requests().await.unwrap().len() - before_reqs,
            0
        );
        assert!(
            !sandbox
                .path()
                .join("audit")
                .join("rule-create.jsonl")
                .exists()
        );
        assert!(approval_dir_is_empty(&sandbox.path().join("approvals")));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn malformed_context_refuses_before_effects() {
        use std::sync::atomic::Ordering;

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let (mut server, rpc, reads) = rule_create_spy_server(sandbox.path()).await;
        install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));

        let mut args = rule_create_test_args(vec![RuleCreateSignerArg::Delegated {
            address: TEST_G.to_owned(),
        }]);
        args.context = "CREDMARKER7".to_owned();
        let expected = format!("unknown context; {CONTEXT_GRAMMAR}");

        reads.store(0, Ordering::SeqCst);
        let direct_err = server
            .call_stellar_rule_create(args.clone())
            .await
            .unwrap_err();
        assert_eq!(direct_err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(direct_err.message, expected);
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(rpc.received_requests().await.unwrap().is_empty());
        assert!(
            !sandbox
                .path()
                .join("audit")
                .join("rule-create.jsonl")
                .exists()
        );
        assert!(approval_dir_is_empty(&sandbox.path().join("approvals")));

        let before_reads = reads.load(Ordering::SeqCst);
        let before_reqs = rpc.received_requests().await.unwrap().len();
        let toolset_err = server
            .call_stellar_toolset_invoke(toolset_rule_create_invoke_args("rule-proposer", &args))
            .await
            .unwrap_err();
        assert_eq!(toolset_err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert_eq!(toolset_err.message, expected);
        assert_eq!(reads.load(Ordering::SeqCst) - before_reads, 0);
        assert_eq!(
            rpc.received_requests().await.unwrap().len() - before_reqs,
            0
        );
        assert!(
            !sandbox
                .path()
                .join("audit")
                .join("rule-create.jsonl")
                .exists()
        );
        assert!(approval_dir_is_empty(&sandbox.path().join("approvals")));
    }

    async fn call_tool_over_duplex(
        server: WalletServer,
        tool_name: &str,
        arguments: serde_json::Value,
    ) -> serde_json::Value {
        use rmcp::ServiceExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        let (server_read, server_write) = tokio::io::split(server_side);
        tokio::spawn(async move {
            let service = server
                .serve((server_read, server_write))
                .await
                .expect("MCP server initializes");
            let _ = service.waiting().await;
        });

        let (read, mut write) = tokio::io::split(client_side);
        let mut lines = BufReader::new(read).lines();

        async fn send(
            w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
            msg: serde_json::Value,
        ) {
            let mut buf = serde_json::to_vec(&msg).unwrap();
            buf.push(b'\n');
            w.write_all(&buf).await.unwrap();
            w.flush().await.unwrap();
        }

        send(
            &mut write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "rule-create-admission-test", "version": "0" },
                }
            }),
        )
        .await;
        loop {
            let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == serde_json::json!(1) {
                assert!(msg.get("result").is_some(), "initialize failed: {msg}");
                break;
            }
        }
        send(
            &mut write,
            serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;
        send(
            &mut write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": arguments }
            }),
        )
        .await;
        loop {
            let line = tokio::time::timeout(std::time::Duration::from_secs(10), lines.next_line())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let msg: serde_json::Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == serde_json::json!(2) {
                return msg;
            }
        }
    }

    fn tool_result_error_code(result: &CallToolResult) -> Option<String> {
        let content = result.content.first()?;
        let text = content.as_text()?;
        let val: serde_json::Value = serde_json::from_str(&text.text).ok()?;
        val["error"]["code"].as_str().map(str::to_owned)
    }

    /// Mainnet (in both feature states), halted profiles, protected-testnet
    /// profiles, and toolset outer admission refuse before passkey metadata or
    /// context validation runs.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn passkey_sources_keep_admission_first() {
        use stellar_agent_core::profile::ProtectionSetting;
        use stellar_agent_core::profile::halt::{HaltMarker, write_halt};

        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        keyring_mock::install().unwrap();
        seed_rule_create_verifier(sandbox.path());

        let mut bad_args = rule_create_test_args(vec![RuleCreateSignerArg::Webauthn {
            credential_name: "laptop".to_owned(),
        }]);
        bad_args.context = "CREDMARKER7".to_owned();

        // 1. Direct testnet server with requested `chain_id = stellar:mainnet`
        //    refuses `network.mainnet_write_forbidden` before context/passkey work.
        {
            let (server, _dir) = test_server();
            save_rule_create_passkey(
                sandbox.path(),
                &server.profile_name_for_approval(),
                0x02,
                16,
            );
            let mut mainnet_req = bad_args.clone();
            mainnet_req.chain_id = "stellar:mainnet".to_owned();
            let err = server
                .call_stellar_rule_create(mainnet_req)
                .await
                .unwrap_err();
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(
                err.message.contains("network.mainnet_write_forbidden"),
                "{}",
                err.message
            );
        }

        // 2. Direct mainnet server refuses `network.mainnet_write_forbidden`
        //    in both feature states before context/passkey work.
        {
            let mainnet_name = stellar_agent_test_support::profile_fixtures::unique_profile_name(
                "rule-create-mainnet",
            );
            let mut mainnet_profile =
                Profile::builder_mainnet("https://127.0.0.1:9", "svc", TEST_G, "n-svc", "n-acct")
                    .with_profile_name(mainnet_name.clone())
                    .with_noop_engine()
                    .build();
            mainnet_profile.audit_log_path = sandbox.path().join("audit").join("mainnet.jsonl");
            save_rule_create_passkey(sandbox.path(), &mainnet_name, 0x02, 16);
            let mut server = WalletServer::new(mainnet_profile).unwrap();
            install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));

            let res = server
                .call_stellar_rule_create(bad_args.clone())
                .await
                .unwrap();
            assert_eq!(res.is_error, Some(true));
            assert_eq!(
                tool_result_error_code(&res).as_deref(),
                Some("network.mainnet_write_forbidden")
            );

            // Toolset route on mainnet without a signed policy refuses at the
            // dispatcher's outer policy gate before reaching rule-create
            // context/passkey validation.
            let ts_res = server
                .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                    "rule-proposer",
                    &bad_args,
                ))
                .await
                .unwrap();
            assert_eq!(ts_res.is_error, Some(true));
            assert_eq!(
                tool_result_error_code(&ts_res).as_deref(),
                Some("policy.engine_required")
            );
        }

        // 3. Toolset outer admission: uninstalled toolset and missing capability
        //    refuse before handoff to rule-create validation.
        {
            let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
            install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
            save_rule_create_passkey(
                sandbox.path(),
                &server.profile_name_for_approval(),
                0x02,
                16,
            );

            let missing_err = server
                .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                    "not-installed",
                    &bad_args,
                ))
                .await
                .unwrap_err();
            assert_eq!(missing_err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(
                missing_err.message.contains("toolset.not_installed"),
                "{}",
                missing_err.message
            );

            let cap_err = server
                .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                    "balance-only",
                    &bad_args,
                ))
                .await
                .unwrap_err();
            assert_eq!(cap_err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(
                cap_err.message.contains("toolset.capability_not_declared"),
                "{}",
                cap_err.message
            );
        }

        // 4. Halted testnet profile refuses `profile.halted` on both direct
        //    JSON-RPC `tools/call` and toolset invoke before context/passkey work.
        {
            let (mut server, _rpc, _reads) = rule_create_spy_server(sandbox.path()).await;
            install_rule_proposer_toolset(&mut server, &sandbox.path().join("toolsets"));
            let halted_profile = server.profile_name_for_approval();
            save_rule_create_passkey(sandbox.path(), &halted_profile, 0x02, 16);
            let marker = HaltMarker::new(
                "2026-10-31T12:00:00Z".to_owned(),
                Some("rule creation refuses halted profiles".to_owned()),
            )
            .unwrap();
            write_halt(sandbox.path(), &halted_profile, &marker).unwrap();

            let ts_res = server
                .call_stellar_toolset_invoke(toolset_rule_create_invoke_args(
                    "rule-proposer",
                    &bad_args,
                ))
                .await
                .unwrap();
            assert_eq!(ts_res.is_error, Some(true));
            assert_eq!(
                tool_result_error_code(&ts_res).as_deref(),
                Some("profile.halted")
            );

            let rpc_resp = call_tool_over_duplex(
                server,
                "stellar_rule_create",
                rule_create_args_to_json(&bad_args),
            )
            .await;
            assert_eq!(
                rpc_resp["result"]["isError"],
                serde_json::json!(true),
                "{rpc_resp}"
            );
            let envelope: serde_json::Value =
                serde_json::from_str(rpc_resp["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(envelope["error"]["code"], "profile.halted");
        }

        // 5. Protected-testnet profile refuses at outer protection admission
        //    (`profile.protected_writes_unavailable`) on JSON-RPC `tools/call`
        //    before passkey/context validation.
        {
            let protected_name = stellar_agent_test_support::profile_fixtures::unique_profile_name(
                "rule-create-protected",
            );
            let mut protected_profile = Profile::builder_testnet("svc", TEST_G, "n-svc", "n-acct")
                .with_profile_name(protected_name.clone())
                .rpc_url("https://127.0.0.1:9")
                .protections(ProtectionSetting::MainnetEquivalent)
                .with_noop_engine()
                .build();
            protected_profile.audit_log_path = sandbox.path().join("audit").join("protected.jsonl");
            save_rule_create_passkey(sandbox.path(), &protected_name, 0x02, 16);
            let server = WalletServer::new(protected_profile).unwrap();

            let rpc_resp = call_tool_over_duplex(
                server,
                "stellar_rule_create",
                rule_create_args_to_json(&bad_args),
            )
            .await;
            assert_eq!(
                rpc_resp["result"]["isError"],
                serde_json::json!(true),
                "{rpc_resp}"
            );
            let envelope: serde_json::Value =
                serde_json::from_str(rpc_resp["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(
                envelope["error"]["code"],
                stellar_agent_core::profile::protections::PROTECTED_WRITES_UNAVAILABLE_CODE,
                "protected testnet outer admission must precede context/passkey parsing: {envelope}"
            );
        }
    }
}
