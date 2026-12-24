//! Multicall router invocation for the OZ smart-account bundle flow.
//!
//! # Surface
//!
//! - [`MULTICALL_WASM`] / [`MULTICALL_WASM_SHA256`]: vendored router WASM + pinned digest.
//! - [`MulticallRegistry`]: per-network address registry with binary-const trust-anchor
//!   enforcement at register, lookup, and load time.
//! - [`MulticallInvocation`]: typed description of a single inner call in a bundle.
//! - [`MulticallSubmitArgs`]: full argument set for [`submit_multicall_bundle`].
//! - [`MulticallResult`] / [`MulticallInnerResult`]: structured return values.
//! - [`submit_multicall_bundle`]: 8-step submit flow with policy gate + cross-RPC
//!   trust-anchor enforcement + audit emission.
//! - [`build_exec_invocations`]: pure XDR encoder for the router's `invocations` arg.
//! - `cross_rpc_compare_simulate_responses` / `cross_rpc_compare_wasm_hashes`: comparators
//!   consumed by the `submit_signed_invoke` Step 4 dispatch.
//!
//! # Canonical-source citations
//!
//! The router is the in-tree contract `contracts/multicall-router/src/lib.rs`, whose
//! `exec(caller, invocations: Vec<(Address, Symbol, Vec<Val>)>)` takes the bundle as
//! one `(Address, Symbol, Vec<Val>)` tuple per inner call.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hex;
use serde::{Deserialize, Serialize};
use stellar_xdr::{HostFunction, InvokeContractArgs, ScAddress, ScSymbol, ScVal, VecM};
use tracing::warn;

use stellar_agent_core::audit_log::AuditWriter;
use stellar_agent_core::audit_log::entry::{AuditEntry, redact_decision_reason};
use stellar_agent_core::observability::{RedactedStrkey, redact_strkey_first5_last5};
use stellar_agent_core::policy::v1::PolicyEngineV1;
use stellar_agent_core::policy::v1::bundle::{
    BundleStateOverlay, BundleView, decompose_bundle_calls,
};
use stellar_agent_core::policy::{Decision, DenyReason};
use stellar_agent_core::profile::protections::refuse_unsupported_write;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::scval::scval_variant_name;
use stellar_agent_network::quote_server_text;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::simulated_resources::{
    decode_simulation_results, decode_transaction_data,
};

use crate::SaError;
use crate::error::PostSubmitVerificationKind;
use crate::managers::rules::parse_c_strkey_to_smart_account;
use crate::signing::ledger_witness::checked_secondary_rpc_url;
use crate::submit::{
    DeclaredSubInvocations, MulticallCheck, ResolvedFeePerOp, SubmitInvokeArgs, refuse_mainnet_sa,
    submit_signed_invoke,
};
use crate::verifiers::save_merged_toml_section;

// ── WASM provenance constants ─────────────────────────────────────────────────

/// Vendored multicall router WASM bytes.
///
/// Included at compile time from
/// `vendor/multicall-router/v0.1.0/multicall_router.wasm` for the digest and
/// identity tests. Runtime trust in a router rests on
/// [`MULTICALL_WASM_SHA256`]. The registry enforces that digest on every entry.
/// A submission verifies the deployed router's on-chain Wasm hash against it
/// over both RPC endpoints. The file is built from the in-tree
/// contract `contracts/multicall-router/`, and the `vendored-wasm` workflow
/// rebuilds it from that source and fails unless the rebuilt bytes equal it.
/// `build.rs` fails every build of the crate unless that file hashes to its
/// `WASM_PINS` row, and the tests in `src/vendored_wasm_tests.rs` fail unless
/// this constant is that file.
///
/// Provenance: `vendor/multicall-router/v0.1.0/REFERENCE.md`.
pub const MULTICALL_WASM: &[u8] =
    include_bytes!("../vendor/multicall-router/v0.1.0/multicall_router.wasm");

/// Expected SHA-256 of [`MULTICALL_WASM`], as 64-char lowercase hex.
///
/// Equal to the `expected_sha256` of the `multicall_router.wasm` row of
/// `WASM_PINS` in `crates/stellar-agent-smart-account/build.rs` and to the
/// digest in `vendor/multicall-router/v0.1.0/REFERENCE.md`. `build.rs`
/// compares the vendored file with its `WASM_PINS` row,
/// `multicall_wasm_sha256_matches_provenance` compares [`MULTICALL_WASM`] with
/// this constant, and the tests in `src/vendored_wasm_tests.rs` bind both
/// constants to the vendored file. The `vendored-wasm` workflow rebuilds that
/// file from `contracts/multicall-router/` and fails unless the rebuilt bytes
/// equal it.
///
/// # Trust-anchor rotation
///
/// A change to the router source, its toolchain, or its stellar-cli changes
/// the built WASM. The file, this constant, the `WASM_PINS` row, and the
/// record then change together in one reviewed change.
pub const MULTICALL_WASM_SHA256: &str =
    "2bf863ffdeba3315e1d9ca4fc2a970b2f16fe72ca92a7fdef0166eb3699db69d";

/// Leading base64 characters of an inner return value that an
/// `SaMulticallInnerExecuted` audit row keeps: the 32 the row's
/// `return_scval_b64_prefix` field documents in
/// `stellar_agent_core::audit_log::schema::EventKind`.
const RETURN_SCVAL_B64_PREFIX_MAX_BYTES: usize = 32;

// ── Bundle-size caps ──────────────────────────────────────────────────────────

/// Default maximum number of inner invocations in a multicall bundle.
///
/// A bundle with more than this many inners is rejected at Step 1 (build
/// validation) with `MulticallFailed { phase: "build" }` before any policy gate
/// or RPC round-trip.
///
/// The operator may register a LOWER cap via the `inner_invocation_count_cap`
/// policy criterion; they cannot raise above [`UPPER_BOUND_MULTICALL_BUNDLE_CAP`].
///
/// The value is
/// `stellar_agent_core::profile::loader::MIRRORED_MULTICALL_BUNDLE_CAP`, the
/// policy engine's hard floor.
pub const MULTICALL_BUNDLE_CAP: u32 =
    stellar_agent_core::profile::loader::MIRRORED_MULTICALL_BUNDLE_CAP;

/// Absolute ceiling for the multicall bundle size.
///
/// Matches OZ `MAX_SIGNERS × MAX_POLICIES = 75` storage-entry upper bound.
/// No policy configuration or CLI flag may raise the effective cap above this value.
/// The value is
/// `stellar_agent_core::profile::loader::MIRRORED_UPPER_BOUND_MULTICALL_BUNDLE_CAP`.
pub const UPPER_BOUND_MULTICALL_BUNDLE_CAP: u32 =
    stellar_agent_core::profile::loader::MIRRORED_UPPER_BOUND_MULTICALL_BUNDLE_CAP;

/// Compile-time invariant: the effective host-side cap MUST NOT exceed the
/// absolute amplification ceiling. A future refactor that raises
/// `MULTICALL_BUNDLE_CAP` above `UPPER_BOUND_MULTICALL_BUNDLE_CAP` would
/// fail this assertion at build time, surfacing the amplification-defence
/// violation immediately rather than at runtime.
const _: () = assert!(
    MULTICALL_BUNDLE_CAP <= UPPER_BOUND_MULTICALL_BUNDLE_CAP,
    "MULTICALL_BUNDLE_CAP must not exceed UPPER_BOUND_MULTICALL_BUNDLE_CAP \
     (amplification-defence ceiling)",
);

/// Phase inventory for `SaError::MulticallFailed::phase`.
///
/// Closed 7-value set. A compile-time assertion below and the tests
/// `multicall_failed_phases_closed_set_has_seven_entries` and
/// `multicall_failed_phases_contains_canonical_names` hold its length and
/// members. Every production emit site uses a string from this set; no check
/// scans the emit sites, so review keeps them inside it.
const MULTICALL_FAILED_PHASES: &[&str] = &[
    "build",
    "policy_gate",
    "rpc_divergence",
    "simulate",
    "sign",
    "submit",
    "post_submit_verification",
];

// ── Closed-set compile-time enforcement ──────────────────────────────────────

/// Compile-time size assertion: MULTICALL_FAILED_PHASES must have exactly 7 entries.
const _: () = {
    assert!(
        MULTICALL_FAILED_PHASES.len() == 7,
        "MULTICALL_FAILED_PHASES must have exactly 7 entries (closed set)"
    );
};

// ── MulticallInvocation ───────────────────────────────────────────────────────

/// A single inner invocation within a multicall bundle.
///
/// Caller-supplied before bundle validation. Each field is validated at
/// Step 1 (build) of [`submit_multicall_bundle`]: `target_contract` as a valid
/// C-strkey, `fn_name` as a valid Soroban symbol string (≤32 UTF-8 bytes,
/// no special characters), and `args_json` as a JSON value.
///
/// # Canonical source
///
/// Each invocation becomes one `(Address, Symbol, Vec<Val>)` tuple of the
/// router's `invocations` argument. The router is the in-tree contract
/// `contracts/multicall-router/src/lib.rs`, whose
/// `exec(caller, invocations: Vec<(Address, Symbol, Vec<Val>)>)` takes those
/// tuples in bundle order.
#[derive(Debug, Clone)]
pub struct MulticallInvocation {
    /// C-strkey of the target contract to invoke.
    ///
    /// Validated at Step 1 via `stellar_strkey::Contract::from_string`.
    pub target_contract: String,
    /// Soroban symbol name of the function to call.
    ///
    /// Validated at Step 1 as ≤ 32 UTF-8 bytes with no special characters
    /// (Soroban symbol constraint per soroban-env-host).
    pub fn_name: String,
    /// JSON-encoded arguments for the function call.
    ///
    /// Elements are integers, strings, null, or exact single-member objects
    /// `{"scval": "<base64 XDR ScVal>"}`. The build stage decodes each element
    /// once for valuation, the declaration and the router arguments.
    pub args_json: serde_json::Value,
}

// ── MulticallSubmitArgs ───────────────────────────────────────────────────────

/// Arguments for [`submit_multicall_bundle`].
///
/// All fields are required; there are no optional defaults. The non-`Option`
/// `secondary_rpc_url` field enforces at the type level that the caller has
/// configured a secondary RPC endpoint: the ledger witness of the signature
/// and the cross-RPC 4-way trust-anchor equality check both require it.
pub struct MulticallSubmitArgs<'a> {
    /// C-strkey of the smart-account contract executing the multicall.
    pub smart_account: &'a str,
    /// Context-rule ID under which the multicall is authorised.
    pub rule_id: u32,
    /// The ordered list of inner invocations to bundle atomically.
    ///
    /// Length must be in `[1, MULTICALL_BUNDLE_CAP]`; validated at Step 1.
    pub bundle: Vec<MulticallInvocation>,
    /// Signer for auth-entry construction and envelope signing.
    pub signer: &'a (dyn Signer + Send + Sync),
    /// Primary Soroban RPC URL (simulate + submit).
    pub primary_rpc_url: &'a str,
    /// Secondary Soroban RPC URL (mandatory for the ledger witness and 4-way
    /// trust-anchor equality).
    ///
    /// Non-`Option` by design: a secondary RPC URL is unconditionally required
    /// for multicall submission (cross-RPC trust-anchor model). It must be on
    /// a host other than the primary's and serve the same network: signing
    /// refuses otherwise.
    pub secondary_rpc_url: &'a str,
    /// Stellar network passphrase (auth-digest + envelope signing).
    pub network_passphrase: &'a str,
    /// Policy engine for per-inner + bundle-level gate evaluation at Step 2.
    pub policy_engine: Arc<PolicyEngineV1>,
    /// Active profile for policy evaluation.
    pub profile: &'a Profile,
    /// Optional audit writer for structured event emission.
    ///
    /// `None` disables audit emission; Step 4 sets `MulticallResult::audit_degraded = true`
    /// when `Some(writer)` is present but emission fails post-submit.
    pub audit_writer: Option<Arc<Mutex<AuditWriter>>>,
    /// Submission polling timeout.
    pub timeout: Duration,
    /// Per-operation base fee in stroops.
    pub fee: ResolvedFeePerOp,
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`).
    pub chain_id: &'a str,
    /// Per-invocation UUIDv4 request correlation ID for audit log entries.
    ///
    /// Callers MUST generate a fresh `uuid::Uuid::new_v4().to_string()` per
    /// `submit_multicall_bundle` call.  All audit rows emitted in a single
    /// bundle submission share this `request_id` for forensic correlation.
    pub request_id: &'a str,
    /// Signers manager for the pinned-hash drift check of `rule_id`
    /// ([`crate::submit::PinCheck`]); its audit writer holds the rule's pin
    /// record. Rule 0 is never checked.
    pub signers_manager: &'a crate::managers::signers::SignersManager,
}

/// Builds the durable record from the same bundle view the policy gate evaluated.
///
/// The gate admits only [`Decision::Allow`] to submission, so the record
/// carries an allow decision.
fn build_bundle_recorder<'a>(
    args: &MulticallSubmitArgs<'a>,
    tool: &stellar_agent_core::policy::ToolDescriptor,
    bundle: &stellar_agent_core::policy::v1::bundle::BundleView<'_>,
) -> Result<stellar_agent_network::submission_record::WalletSubmissionRecorder<'a>, SaError> {
    use stellar_agent_core::audit_log::schema::ValueLegRecord;
    use stellar_agent_core::policy::v1::value::{ValueClass, value_class_for_inner};
    use stellar_agent_core::profile::receipt::ReceiptStore;
    use stellar_agent_network::policy_state::PersistedWindowStore;
    use stellar_agent_network::submission_record::WalletSubmissionRecorder;

    let unavailable = |message: String| SaError::SubmissionUnresolved {
        kind: crate::error::SubmissionUnresolvedKind::RecordUnavailable,
        message,
        tx_hash: None,
        envelope_hash: None,
        timeout_seconds: None,
    };
    let profile_name = args.policy_engine.profile_name();
    let receipts = ReceiptStore::open(profile_name)
        .map_err(|e| unavailable(format!("submission receipt store unavailable: {e}")))?;
    let now_ms = stellar_agent_core::timefmt::now_unix_ms()
        .map_err(|e| unavailable(format!("submission clock unavailable: {e}")))?;
    let sizing = args
        .policy_engine
        .record_confirmed_bundle_checked(tool, args.profile, bundle)
        .map_err(|e| unavailable(format!("bundle accounting unavailable: {e}")))?;
    let sizing = match sizing {
        stellar_agent_core::policy::v1::SizingOutcome::Sized(sizing) => sizing,
        stellar_agent_core::policy::v1::SizingOutcome::Refused(reason) => {
            return Err(SaError::PolicyDenied {
                reason: Box::new(reason),
            });
        }
        _ => {
            return Err(SaError::IntentRecordUnavailable {
                class: "policy_unavailable",
            });
        }
    };
    let legs = bundle
        .inners
        .iter()
        .flat_map(|inner| match value_class_for_inner(inner) {
            ValueClass::Value(effects) => effects.legs().iter().map(ValueLegRecord::from).collect(),
            _ => Vec::new(),
        })
        .collect();
    Ok(WalletSubmissionRecorder::new(
        args.profile,
        profile_name,
        "stellar_smart_account_multicall",
        Some(args.chain_id.to_owned()),
        stellar_agent_core::audit_log::PolicyDecision::Allow,
        legs,
        sizing.entries().to_vec(),
        receipts,
        PersistedWindowStore::for_profile(profile_name),
        args.audit_writer.clone(),
        None,
        args.request_id,
        now_ms,
    )
    .with_signing_sizing(sizing))
}

// ── MulticallResult ───────────────────────────────────────────────────────────

/// Outcome of a successful [`submit_multicall_bundle`] call.
///
/// `audit_degraded` is `true` when the bundle was submitted and confirmed
/// on-chain but the post-submit audit emission failed.  The caller should surface
/// this as a warning; the transaction itself landed and is irreversible.
#[derive(Debug)]
pub struct MulticallResult {
    /// Transaction hash of the confirmed multicall bundle (first-8-last-8 redacted form).
    pub bundle_tx_hash: String,
    /// Ledger sequence at which the bundle was confirmed.
    pub ledger: u32,
    /// Number of inner invocations in the bundle (matches `bundle.len()`).
    pub inner_count: u32,
    /// Per-inner return values parsed from the on-chain result.
    pub inner_results: Vec<MulticallInnerResult>,
    /// `true` when the bundle landed on-chain but audit emission failed post-submit.
    ///
    /// The transaction is irreversible; the caller SHOULD surface this as a
    /// `tracing::error!` and continue (not retry the submission).
    pub audit_degraded: bool,
}

/// Return value from a single inner invocation within a confirmed multicall bundle.
#[derive(Debug)]
pub struct MulticallInnerResult {
    /// Zero-based index of this inner within the bundle.
    pub inner_index: u32,
    /// C-strkey of the target contract (redacted first-5-last-5).
    pub target_contract: String,
    /// Function name that was called.
    pub fn_name: String,
    /// Base64-encoded `ScVal` return value from the router's result `Vec<Val>`.
    ///
    /// `None` when the return value is `Val::Void` or when base64 encoding fails.
    pub return_scval_b64: String,
}

// ── MulticallRegistry ─────────────────────────────────────────────────────────

/// Environment-variable name to override the networks.toml registry path.
///
/// When set to a non-empty path, `MulticallRegistry::load` uses that path
/// instead of the caller-supplied `config_path` argument.  This supports test
/// isolation (writing to a temp file instead of
/// `<canonical_data_root>/networks.toml`) and operator overrides for
/// non-standard installation layouts.
///
/// Re-exported from [`crate::verifiers::STELLAR_AGENT_NETWORKS_TOML_ENV`];
/// the same env var gates both registries' default-path resolution; see
/// [`crate::verifiers::default_networks_toml_path`] for the single
/// derivation point both registries' callers resolve the default path
/// through.
///
/// # Example
///
/// ```sh
/// STELLAR_AGENT_NETWORKS_TOML=/tmp/my-networks.toml smart-account register-multicall ...
/// ```
pub use crate::verifiers::STELLAR_AGENT_NETWORKS_TOML_ENV as STELLAR_AGENT_MULTICALL_REGISTRY_TOML_ENV;

/// Per-network multicall router registry.
///
/// Maps network passphrases to deployed multicall router contract addresses and
/// their associated WASM SHA-256 fingerprints. Backed by
/// `<canonical_data_root>/networks.toml` (same file as `VerifierRegistry`;
/// each registry type owns its own `[multicall.<network_safename>]` section).
///
/// # Binary-const trust-anchor consistency
///
/// Three enforcement points:
/// 1. **Register-time**: `register` refuses `wasm_sha256 != MULTICALL_WASM_SHA256`.
/// 2. **Lookup-time**: `lookup` refuses stored `wasm_sha256 != MULTICALL_WASM_SHA256`.
/// 3. **Re-register drift**: existing entry with different SHA →
///    `SaError::MulticallSha256Drift`.
///
/// # Per-entry load tolerance
///
/// `load` skips malformed entries (bad C-strkey, bad hex SHA, non-canonical network)
/// and accumulates `RegistryLoadWarning` values in `partial_load_warnings` (capped
/// at 32 entries; per-warning text capped at 256 bytes). The whole load never fails
/// due to a single corrupted entry; operators can recover via
/// `smart-account unregister-multicall --force`.
///
/// # Thread safety
///
/// Not `Sync`; designed for single-operator CLI invocation.
///
#[derive(Debug)]
pub struct MulticallRegistry {
    entries: Vec<MulticallRegistryEntry>,
    config_path: PathBuf,
    /// Warnings accumulated during `load` for malformed entries.
    ///
    /// Capped at 32 entries; per-entry text capped at 256 bytes (truncated
    /// with `"..."` suffix). Callers inspect this after `load` to surface
    /// operator-facing diagnostics.
    pub partial_load_warnings: Vec<RegistryLoadWarning>,
}

/// A single network → multicall router mapping entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MulticallRegistryEntry {
    /// Stellar network passphrase (canonical network identity).
    pub network_passphrase: String,
    /// Deployed multicall router contract C-strkey.
    ///
    /// Full C-strkey (56 characters, starting with `C`). Not redacted here;
    /// call sites that log this value apply
    /// `stellar_agent_core::observability::redact_strkey_first5_last5`.
    pub address: String,
    /// SHA-256 of the vendored multicall WASM, as 64-char lowercase hex.
    ///
    /// Verified against `MULTICALL_WASM_SHA256` at register-time and
    /// lookup-time. Must equal `MULTICALL_WASM_SHA256` at both points.
    pub wasm_sha256: String,
}

/// Load-tolerance warning for a malformed registry entry.
///
/// Accumulated in [`MulticallRegistry::partial_load_warnings`] during `load`.
/// Text is capped at 256 bytes (truncated with `"..."` suffix).
#[derive(Debug, Clone)]
pub struct RegistryLoadWarning {
    /// Network safename (TOML section key; not the passphrase).
    pub network_safename: String,
    /// Human-readable reason the entry was skipped.
    ///
    /// Capped at 256 bytes; truncated with `"..."` suffix when longer.
    pub reason: String,
}

/// Raw on-disk TOML schema for multicall entries in `networks.toml`.
///
/// Parsed from `[multicall.<network_safename>]` sections.
#[derive(Debug, Default, Serialize, Deserialize)]
struct MulticallRegistryFile {
    /// Map from network safename (TOML table key) to entry.
    #[serde(default)]
    multicall: std::collections::HashMap<String, RawMulticallEntry>,
}

/// Per-network raw TOML entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RawMulticallEntry {
    network_passphrase: String,
    address: String,
    wasm_sha256: String,
}

impl From<&MulticallRegistryEntry> for RawMulticallEntry {
    fn from(e: &MulticallRegistryEntry) -> Self {
        Self {
            network_passphrase: e.network_passphrase.clone(),
            address: e.address.clone(),
            wasm_sha256: e.wasm_sha256.clone(),
        }
    }
}

/// A raw unparsed registry entry returned by `unregister_force`.
///
/// Carries the raw string values from the on-disk TOML entry before any
/// strkey or hex validation. Used by the `--force` corruption-recovery path
/// in the CLI `unregister-multicall` command.
#[derive(Debug, Clone)]
pub struct RawEntry {
    /// Network safename (TOML section key).
    pub network_safename: String,
    /// Raw address string from TOML (may be invalid strkey).
    pub address: String,
    /// Raw wasm_sha256 string from TOML (may be invalid hex).
    pub wasm_sha256: String,
    /// Raw network passphrase from TOML.
    pub network_passphrase: String,
}

impl MulticallRegistry {
    /// Loads the registry from the given path or `STELLAR_AGENT_NETWORKS_TOML` override.
    ///
    /// Path resolution order:
    /// 1. If `STELLAR_AGENT_NETWORKS_TOML` is set in the process environment,
    ///    that path overrides `config_path`.
    /// 2. Otherwise, `config_path` is used.
    ///
    /// If the resolved file does not exist, returns an empty registry. Malformed
    /// entries are skipped and accumulated in `partial_load_warnings`; the load
    /// never fails due to a single corrupted entry.
    ///
    /// # Errors
    ///
    /// - `SaError::NetworksTomlIo`: file exists but cannot be read.
    /// - `SaError::NetworksTomlParse`: file exists but TOML is invalid.
    pub fn load(config_path: &Path) -> Result<Self, SaError> {
        // Honour the env-var override (test isolation + operator flexibility).
        // The const `STELLAR_AGENT_MULTICALL_REGISTRY_TOML_ENV` is the canonical
        // env-var name; rustdoc on the const describes this behaviour.
        let actual_path: std::borrow::Cow<'_, Path> = crate::verifiers::networks_toml_override()
            .map_or(
                std::borrow::Cow::Borrowed(config_path),
                std::borrow::Cow::Owned,
            );
        let actual_path: &Path = actual_path.as_ref();

        let mut registry = Self {
            entries: Vec::new(),
            config_path: actual_path.to_path_buf(),
            partial_load_warnings: Vec::new(),
        };

        if !actual_path.exists() {
            return Ok(registry);
        }

        let contents = std::fs::read_to_string(actual_path)
            .map_err(|e| SaError::NetworksTomlIo { source: e })?;

        let file: MulticallRegistryFile =
            toml::from_str(&contents).map_err(|e| SaError::NetworksTomlParse {
                position: stellar_agent_core::profile::toml_diagnostic::toml_error_position(
                    &contents,
                    e.span().map(|span| span.start),
                ),
                path: actual_path.to_path_buf(),
            })?;

        const WARNING_CAP: usize = 32;

        for (safename, raw) in file.multicall {
            // Validate C-strkey address.
            if stellar_strkey::Contract::from_string(&raw.address).is_err() {
                if registry.partial_load_warnings.len() < WARNING_CAP {
                    registry.partial_load_warnings.push(RegistryLoadWarning {
                        network_safename: safename.clone(),
                        reason: "address must be a C-strkey".to_owned(),
                    });
                }
                warn!(
                    network_safename = %safename,
                    "multicall registry: skipping entry with invalid C-strkey address"
                );
                continue;
            }

            // Validate hex SHA-256.
            if !is_valid_sha256_hex(&raw.wasm_sha256) {
                if registry.partial_load_warnings.len() < WARNING_CAP {
                    registry.partial_load_warnings.push(RegistryLoadWarning {
                        network_safename: safename.clone(),
                        reason: "wasm_sha256 must be 64 hex characters".to_owned(),
                    });
                }
                warn!(
                    network_safename = %safename,
                    "multicall registry: skipping entry with invalid wasm_sha256 hex"
                );
                continue;
            }

            // Warn on SHA drift but still load (emits warning; lookup will refuse).
            if raw.wasm_sha256 != MULTICALL_WASM_SHA256 {
                if registry.partial_load_warnings.len() < WARNING_CAP {
                    registry.partial_load_warnings.push(RegistryLoadWarning {
                        network_safename: safename.clone(),
                        reason: "wasm_sha256 does not match MULTICALL_WASM_SHA256; lookup will refuse (update wasm_sha256 after re-vendoring)".to_owned(),
                    });
                }
                warn!(
                    network_safename = %safename,
                    "multicall registry: entry wasm_sha256 does not match binary const; \
                     lookup will return MulticallSha256Drift"
                );
            }

            registry.entries.push(MulticallRegistryEntry {
                network_passphrase: raw.network_passphrase,
                address: raw.address,
                wasm_sha256: raw.wasm_sha256,
            });
        }

        Ok(registry)
    }

    /// Returns the registry entry for `network_passphrase`, or `None`.
    ///
    /// Returns `None` (not `Err`) when no entry is found. Returns
    /// `Err(SaError::MulticallSha256Drift)` when an entry exists but its
    /// `wasm_sha256` does not equal [`MULTICALL_WASM_SHA256`]: the entry is
    /// present but cannot be trusted.
    ///
    /// # Errors
    ///
    /// - `SaError::MulticallSha256Drift`: stored SHA differs from binary const.
    pub fn lookup(
        &self,
        network_passphrase: &str,
    ) -> Result<Option<&MulticallRegistryEntry>, SaError> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.network_passphrase == network_passphrase);

        let Some(entry) = entry else {
            return Ok(None);
        };

        if entry.wasm_sha256 != MULTICALL_WASM_SHA256 {
            return Err(SaError::MulticallSha256Drift {
                expected: MULTICALL_WASM_SHA256.to_owned(),
            });
        }

        Ok(Some(entry))
    }

    /// Registers a new multicall router entry for `entry.network_passphrase`.
    ///
    /// # Binary-const trust-anchor enforcement
    ///
    /// Refuses if `entry.wasm_sha256 != MULTICALL_WASM_SHA256` with
    /// `SaError::MulticallSha256Drift`. Refuses re-registration with a different
    /// SHA when an entry already exists.
    ///
    /// # Errors
    ///
    /// - `SaError::MulticallSha256Drift`: `entry.wasm_sha256` does not match
    ///   `MULTICALL_WASM_SHA256`, or an existing entry has a different SHA.
    pub fn register(&mut self, entry: MulticallRegistryEntry) -> Result<(), SaError> {
        // Binary-const trust-anchor enforcement at register-time.
        if entry.wasm_sha256 != MULTICALL_WASM_SHA256 {
            return Err(SaError::MulticallSha256Drift {
                expected: MULTICALL_WASM_SHA256.to_owned(),
            });
        }

        // Drift guard on re-register.
        if let Some(existing) = self
            .entries
            .iter()
            .find(|e| e.network_passphrase == entry.network_passphrase)
        {
            if existing.wasm_sha256 != entry.wasm_sha256 {
                return Err(SaError::MulticallSha256Drift {
                    expected: MULTICALL_WASM_SHA256.to_owned(),
                });
            }
            // Same SHA → idempotent; no mutation.
            return Ok(());
        }

        self.entries.push(entry);
        Ok(())
    }

    /// Removes and returns the registry entry for `network_passphrase`.
    ///
    /// # Errors
    ///
    /// - `SaError::MulticallRegistryEntryNotFound` when no entry exists for
    ///   `network_passphrase`.
    pub fn unregister(
        &mut self,
        network_passphrase: &str,
    ) -> Result<MulticallRegistryEntry, SaError> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.network_passphrase == network_passphrase)
            .ok_or_else(|| SaError::MulticallRegistryEntryNotFound {
                network_safename: network_passphrase.to_owned(),
            })?;
        Ok(self.entries.remove(idx))
    }

    /// Forcibly removes the entry identified by `network_safename` (TOML key),
    /// bypassing strkey/hex validation.
    ///
    /// This is the corruption-recovery path for `smart-account unregister-multicall
    /// --force`. It locates entries by `network_safename` (the TOML section key)
    /// rather than `network_passphrase`, and returns the raw string values before
    /// validation for forensic audit emission.
    ///
    /// # Errors
    ///
    /// - `SaError::MulticallRegistryEntryNotFound` when no entry exists with the
    ///   given safename. (The safename is matched as the section key used at load
    ///   time. For `unregister_force`, the caller passes the network safename as
    ///   stored in TOML, not the passphrase.)
    ///
    /// # Safety invariant
    ///
    /// This is a destructive recovery path. The `--force` path emits a
    /// `SaMulticallUnregisteredForce` audit row with raw (possibly invalid) values.
    pub fn unregister_force(&mut self, network_safename: &str) -> Result<RawEntry, SaError> {
        // The registry stores passphrases, not safenames: an entry matches when
        // the safename derived from its passphrase equals `network_safename`, or
        // when its passphrase equals `network_safename` exactly.
        let idx = self
            .entries
            .iter()
            .position(|e| {
                network_safename_from_passphrase(&e.network_passphrase) == network_safename
                    || e.network_passphrase == network_safename
            })
            .ok_or_else(|| SaError::MulticallRegistryEntryNotFound {
                network_safename: network_safename.to_owned(),
            })?;
        let entry = self.entries.remove(idx);
        Ok(RawEntry {
            network_safename: network_safename.to_owned(),
            address: entry.address,
            wasm_sha256: entry.wasm_sha256,
            network_passphrase: entry.network_passphrase,
        })
    }

    /// Persists the registry to disk atomically.
    ///
    /// Replaces only `[multicall]` with the same preservation and permission
    /// guarantees as [`VerifierRegistry::persist`](crate::verifiers::VerifierRegistry::persist).
    ///
    /// # Errors
    ///
    /// Returns [`SaError::NetworksTomlParse`] for invalid UTF-8 or TOML and
    /// [`SaError::NetworksTomlIo`] for read, serialization or write failures.
    pub fn save(&self) -> Result<(), SaError> {
        let mut multicall_map = std::collections::BTreeMap::new();
        for entry in &self.entries {
            let safename = network_safename_from_passphrase(&entry.network_passphrase);
            multicall_map.insert(safename, RawMulticallEntry::from(entry));
        }
        save_merged_toml_section(&self.config_path, "multicall", &multicall_map)
    }

    /// Returns the config path this registry was loaded from (or will save to).
    #[must_use]
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }
}

/// Adapter implementing `stellar_agent_core::profile::loader::MulticallRegistryHook`
/// so that `Profile::load_*` functions can refuse profiles registering a multicall
/// without providing a secondary RPC URL.
///
/// The trait-object hook pattern at
/// `crates/stellar-agent-core/src/profile/loader.rs` requires a `Send + Sync`
/// implementor that collapses both error and present-vs-absent into the trait's
/// binary `Option<()>` contract. Drift-class lookup errors are folded to `None`
/// (absent for hook purposes) because the loader's downstream guard cares only
/// about presence; the drift detection itself fires at `submit_multicall_bundle`
/// time via the binary-const consistency check.
impl stellar_agent_core::profile::loader::MulticallRegistryHook for MulticallRegistry {
    fn lookup(&self, network_passphrase: &str) -> Option<()> {
        match Self::lookup(self, network_passphrase) {
            Ok(Some(_)) => Some(()),
            Ok(None) | Err(_) => None,
        }
    }
}

// ── Cross-RPC comparators ─────────────────────────────────────────────────────

/// Enforces byte-exact equality between the four WASM hash sources.
///
/// The four sources are:
/// 1. `registry_sha256`: hex from the local `MulticallRegistry`.
/// 2. `primary_on_chain_hex`: hex returned by the primary RPC for the deployed contract.
/// 3. `secondary_on_chain_hex`: hex returned by the secondary RPC.
/// 4. [`MULTICALL_WASM_SHA256`]: the binary const compiled into the wallet.
///
/// All four must agree byte-exact.
///
/// Returns `Err(SaError::MulticallFailed { phase: "rpc_divergence", .. })` if
/// any pair disagrees. The error message names the leg that diverged and the
/// first eight hex characters of [`MULTICALL_WASM_SHA256`]; the refused hash
/// is named in no part.
pub(crate) fn cross_rpc_compare_wasm_hashes(
    registry_sha256: &str,
    primary_on_chain_hex: &str,
    secondary_on_chain_hex: &str,
) -> Result<(), SaError> {
    let expected = MULTICALL_WASM_SHA256;

    if registry_sha256 != expected {
        return Err(SaError::MulticallFailed {
            phase: "rpc_divergence",
            redacted_reason: format!(
                "registry leg must report the multicall router hash {}",
                &expected[..8],
            ),
            post_submit_kind: None,
        });
    }

    if primary_on_chain_hex != expected {
        return Err(SaError::MulticallFailed {
            phase: "rpc_divergence",
            redacted_reason: format!(
                "primary-RPC leg must report the multicall router hash {}",
                &expected[..8],
            ),
            post_submit_kind: None,
        });
    }

    if secondary_on_chain_hex != expected {
        return Err(SaError::MulticallFailed {
            phase: "rpc_divergence",
            redacted_reason: format!(
                "secondary-RPC leg must report the multicall router hash {}",
                &expected[..8],
            ),
            post_submit_kind: None,
        });
    }

    Ok(())
}

// ── Step-4 dispatch helpers ───────────────────────────────────────────────────

/// Builds the `rpc_divergence` refusal for a failed RPC client call.
///
/// The client error text can carry the endpoint URL, with credentials in its
/// userinfo, path, or query, and account or contract strkeys.
/// [`quote_server_text`] keeps only the authority of every URL and shortens
/// every address, as the `MulticallFailed` contract requires.
pub(crate) fn rpc_client_divergence(context: &str, error: &dyn std::fmt::Display) -> SaError {
    SaError::MulticallFailed {
        phase: "rpc_divergence",
        redacted_reason: format!("{context}: {}", quote_server_text(&error.to_string())),
        post_submit_kind: None,
    }
}

/// Fetches the on-chain WASM hash for a deployed contract via an RPC endpoint.
///
/// Used by `submit.rs` Step 4 to obtain primary-RPC and secondary-RPC hashes
/// for the 4-way equality check.
///
/// Returns the WASM hash as a lowercase hex string, or
/// `SaError::MulticallFailed { phase: "rpc_divergence", .. }` on any RPC
/// failure.
///
/// The instance entry is requested under the key built by
/// [`crate::managers::rules::contract_instance_key`]. Only a returned entry
/// whose own key decodes, under the untrusted-decode limits, to that
/// requested key is read; a returned key that does not decode, or no entry
/// under the requested key, refuses.
///
/// Uses `stellar_rpc_client::Client` (not `stellar_agent_network::StellarRpcClient`)
/// to keep XDR type families consistent: both use the same stellar-xdr version
/// as the workspace, avoiding type-incompatibility at the `LedgerKey` site.
///
pub(crate) async fn fetch_wasm_hash_via_rpc(
    rpc_url: &str,
    contract_address: &str,
    timeout: std::time::Duration,
) -> Result<String, SaError> {
    use stellar_rpc_client::Client;
    use stellar_xdr::{
        ContractExecutable, ContractId, Hash, LedgerEntryData, LedgerKey, ReadXdr, ScAddress, ScVal,
    };

    let rpc_err = |detail: String| SaError::MulticallFailed {
        phase: "rpc_divergence",
        redacted_reason: detail,
        post_submit_kind: None,
    };

    let server = Client::new(rpc_url)
        .map_err(|e| rpc_client_divergence("Server construction failed for wasm-hash fetch", &e))?;

    // Parse the contract C-strkey to derive the ScAddress.
    let c_strkey = stellar_strkey::Contract::from_string(contract_address)
        .map_err(|e| rpc_err(format!("invalid multicall router address strkey: {e}")))?;
    let contract_scaddr = ScAddress::Contract(ContractId(Hash(c_strkey.0)));

    let instance_key = crate::managers::rules::contract_instance_key(&contract_scaddr);

    let resp = tokio::time::timeout(
        timeout,
        server.get_ledger_entries(std::slice::from_ref(&instance_key)),
    )
    .await
    .map_err(|_| rpc_err("get_ledger_entries timed out for contract instance fetch".to_owned()))?
    .map_err(|e| {
        rpc_client_divergence("get_ledger_entries failed for contract instance fetch", &e)
    })?;

    let entries = resp.entries.unwrap_or_default();
    let mut matching = None;
    for candidate in &entries {
        let returned_key = LedgerKey::from_xdr_base64(
            &candidate.key,
            stellar_agent_xdr_limits::untrusted_decode_limits(candidate.key.len()),
        )
        .map_err(|_| rpc_err("RPC returned a malformed ledger key".to_owned()))?;
        if returned_key == instance_key {
            matching = Some(candidate);
            break;
        }
    }
    let entry = matching.ok_or_else(|| {
        rpc_err("RPC returned no contract-instance entry for multicall router address".to_owned())
    })?;

    // Decode the XDR from the LedgerEntryResult. stellar-rpc-client exposes
    // `entry.xdr: String` (base64); decode via LedgerEntryData::from_xdr_base64.
    let entry_data = LedgerEntryData::from_xdr_base64(
        &entry.xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(entry.xdr.len()),
    )
    .map_err(|_| rpc_err("RPC returned malformed ledger-entry XDR".to_owned()))?;

    let LedgerEntryData::ContractData(cd) = entry_data else {
        return Err(rpc_err("ledger entry was not ContractData".to_owned()));
    };

    let hash_bytes: [u8; 32] = match &cd.val {
        ScVal::ContractInstance(inst) => match &inst.executable {
            ContractExecutable::Wasm(Hash(b)) => *b,
            ContractExecutable::StellarAsset => {
                return Err(rpc_err(
                    "multicall router deployed as StellarAsset (not WASM)".to_owned(),
                ));
            }
            // The owner can repoint an external reference at any time, so no
            // hash read here describes the code that runs at submit time.
            ContractExecutable::ExternalRef(external) => {
                let external = stellar_agent_network::ExternalRefExecutable::from_xdr(external);
                return Err(rpc_err(format!(
                    "multicall router executable is an external reference managed by {} \
                     under tag \"{}\"; the wallet does not route through owner-managed code",
                    external.owner_redacted(),
                    external.tag_display(),
                )));
            }
        },
        _ => {
            return Err(rpc_err(
                "ContractData val was not ContractInstance".to_owned(),
            ));
        }
    };

    Ok(hex::encode(hash_bytes))
}

/// Compares primary and secondary simulations for the multicall cross-RPC check.
///
/// Check 1 guards against a primary RPC that returns an invocation tree with
/// authorizations the caller did not request. The host draws an
/// address-credential nonce per simulation. The wallet keeps the primary
/// simulation's nonce, sets its own signature expiration ledger, and signs its
/// own entry. The secondary simulation's nonce, expiration ledger, and
/// signature therefore carry nothing the check binds.
///
/// Compares:
/// 1. Authorization entries as sorted XDR after zeroing address-credential nonces
///    and expiration ledgers and setting signatures to void on cloned entries.
///    Credential addresses, source-account credentials, and entire invocation
///    trees stay byte-exact.
/// 2. Transaction data field by field after zeroing temporary read-write nonce
///    keys that match the simulation's address credentials. The host records
///    consumed nonces in the footprint. A persistent read-write nonce key, or a
///    read-write nonce key that matches no address credential of its own
///    simulation, refuses. A nonce key in another access mode stays unchanged,
///    so the comparison refuses it when its nonce differs between the
///    simulations. Two nonnegative `resource_fee` values hold within the same
///    5 percent tolerance as `min_resource_fee`, because the rent component
///    depends on the ledger at which the endpoint simulated. A pair that
///    includes a negative value is compared exactly. Every other field is
///    compared exactly.
/// 3. `min_resource_fee` within 5 percent numeric tolerance.
///
/// Ledger heights can differ between RPCs and are excluded from this comparison.
/// Every refusal is a `MulticallFailed` error with phase `rpc_divergence`. A
/// transaction-data refusal names each differing part in fixed words
/// (`footprint`, `instructions`, `read bytes`, `write bytes`, `resource fee`).
/// It names `resource fee` when nonnegative fees exceed the tolerance or when
/// unequal fees include a negative value. A fee refusal names
/// `min resource fee`. Neither of these two refusals carries a value of either
/// simulation.
pub(crate) fn cross_rpc_compare_simulate_responses(
    primary: &stellar_rpc_client::SimulateTransactionResponse,
    secondary: &stellar_rpc_client::SimulateTransactionResponse,
) -> Result<(), SaError> {
    use stellar_xdr::{Limits, SorobanAuthorizationEntry, SorobanCredentials, WriteXdr};

    // Check 1 preserves each invocation tree and credential address.
    let auth_entries = |response: &stellar_rpc_client::SimulateTransactionResponse| {
        decode_simulation_results(response)
            .ok()
            .and_then(|results| results.into_iter().next())
            .map(|result| result.auth)
            .unwrap_or_default()
    };
    let primary_entries = auth_entries(primary);
    let secondary_entries = auth_entries(secondary);
    let normalized_auth = |entries: &[SorobanAuthorizationEntry]| {
        let mut entries: Vec<String> = entries
            .iter()
            .map(|entry| {
                let mut entry = entry.clone();
                if let SorobanCredentials::Address(credentials) = &mut entry.credentials {
                    credentials.nonce = 0;
                    credentials.signature_expiration_ledger = 0;
                    // Submission rebuilds the signature locally.
                    credentials.signature = ScVal::Void;
                }
                entry.to_xdr_base64(Limits::none()).unwrap_or_default()
            })
            .collect();
        entries.sort();
        entries
    };
    let primary_auth = normalized_auth(&primary_entries);
    let secondary_auth = normalized_auth(&secondary_entries);

    if primary_auth != secondary_auth {
        // Surface first-8 chars of each side's first auth-entry XDR for forensics.
        let p_prefix = primary_auth
            .first()
            .map(|s: &String| &s[..8_usize.min(s.len())])
            .unwrap_or("(empty)");
        let s_prefix = secondary_auth
            .first()
            .map(|s: &String| &s[..8_usize.min(s.len())])
            .unwrap_or("(empty)");
        return Err(SaError::MulticallFailed {
            phase: "rpc_divergence",
            redacted_reason: format!(
                "sub_invocations tree disagreement: primary {p_prefix}, secondary {s_prefix}"
            ),
            post_submit_kind: None,
        });
    }

    // Check 2 preserves transaction data after normalizing consumed nonce keys.
    //
    // `check_simulated_resources` in submit.rs runs after this check and
    // refuses `transaction_data` that is empty or does not decode.
    let primary_td = decode_transaction_data(primary).ok();
    let secondary_td = decode_transaction_data(secondary).ok();

    match (primary_td, secondary_td) {
        (None, None) => {}
        (Some(_), None) | (None, Some(_)) => {
            return Err(SaError::MulticallFailed {
                phase: "rpc_divergence",
                redacted_reason:
                    "primary RPC returned transaction_data but secondary did not (or vice versa)"
                        .to_owned(),
                post_submit_kind: None,
            });
        }
        (Some(p_td), Some(s_td)) => {
            let p_td = normalize_simulated_nonce_keys(p_td, &primary_entries)?;
            let s_td = normalize_simulated_nonce_keys(s_td, &secondary_entries)?;
            // `diverging_transaction_data_parts` destructures every field, so no
            // field of the transaction data escapes the comparison.
            let parts = diverging_transaction_data_parts(&p_td, &s_td);
            if !parts.is_empty() {
                return Err(SaError::MulticallFailed {
                    phase: "rpc_divergence",
                    redacted_reason: format!(
                        "transaction_data diverges between primary and secondary RPC: {}",
                        parts.join(", ")
                    ),
                    post_submit_kind: None,
                });
            }
        }
    }

    // Check 3 holds min_resource_fee, a u64, within 5 percent numeric tolerance.
    let primary_fee = primary.min_resource_fee;
    let secondary_fee = secondary.min_resource_fee;

    check_numeric_tolerance(primary_fee, secondary_fee)?;

    Ok(())
}

/// Names the parts of two simulations' transaction data that differ, in a
/// fixed order and fixed words.
///
/// The resource fee differs only beyond the 5 percent tolerance of
/// `beyond_five_percent`. A negative fee on either side is compared exactly.
/// Every other field is compared exactly. The destructuring names every field,
/// so a field the XDR gains fails to compile here rather than diverging
/// unnamed. The extension lists archived entries by their index in the
/// read-write footprint, so a differing extension is reported as `footprint`.
/// The words carry no value of either simulation.
fn diverging_transaction_data_parts(
    primary: &stellar_xdr::SorobanTransactionData,
    secondary: &stellar_xdr::SorobanTransactionData,
) -> Vec<&'static str> {
    let stellar_xdr::SorobanTransactionData {
        ext: primary_ext,
        resources:
            stellar_xdr::SorobanResources {
                footprint: primary_footprint,
                instructions: primary_instructions,
                disk_read_bytes: primary_read_bytes,
                write_bytes: primary_write_bytes,
            },
        resource_fee: primary_resource_fee,
    } = primary;
    let stellar_xdr::SorobanTransactionData {
        ext: secondary_ext,
        resources:
            stellar_xdr::SorobanResources {
                footprint: secondary_footprint,
                instructions: secondary_instructions,
                disk_read_bytes: secondary_read_bytes,
                write_bytes: secondary_write_bytes,
            },
        resource_fee: secondary_resource_fee,
    } = secondary;
    // The rent component of the fee depends on the ledger at which each endpoint simulates.
    let fee_differs = match (
        u64::try_from(*primary_resource_fee),
        u64::try_from(*secondary_resource_fee),
    ) {
        (Ok(primary_fee), Ok(secondary_fee)) => beyond_five_percent(primary_fee, secondary_fee),
        _ => primary_resource_fee != secondary_resource_fee,
    };
    [
        (
            primary_footprint != secondary_footprint || primary_ext != secondary_ext,
            "footprint",
        ),
        (
            primary_instructions != secondary_instructions,
            "instructions",
        ),
        (primary_read_bytes != secondary_read_bytes, "read bytes"),
        (primary_write_bytes != secondary_write_bytes, "write bytes"),
        (fee_differs, "resource fee"),
    ]
    .into_iter()
    .filter_map(|(differs, part)| differs.then_some(part))
    .collect()
}

/// Normalizes the host's consumed nonce keys in a simulation's transaction data.
///
/// The wallet signs with the primary simulation's nonce and its own signature
/// expiration ledger, so the nonce in a consumed nonce key differs per
/// simulation and carries nothing the check binds. Each temporary read-write
/// nonce key must match an address credential of that simulation by address
/// and nonce, and its nonce is then zeroed. A persistent read-write nonce key,
/// or one that matches no address credential of its own simulation, refuses
/// with phase `rpc_divergence`. A nonce key in another access mode stays
/// unchanged, so the comparison refuses it with the same phase when
/// its nonce differs between the simulations. Addresses, access modes, key
/// counts, and resources stay exact.
fn normalize_simulated_nonce_keys(
    mut data: stellar_xdr::SorobanTransactionData,
    auth: &[stellar_xdr::SorobanAuthorizationEntry],
) -> Result<stellar_xdr::SorobanTransactionData, SaError> {
    use stellar_xdr::{ContractDataDurability, LedgerKey, SorobanCredentials};

    for key in data.resources.footprint.read_write.iter_mut() {
        if let LedgerKey::ContractData(contract_data) = key
            && let ScVal::LedgerKeyNonce(nonce_key) = &mut contract_data.key
        {
            let matches_credential = auth.iter().any(|entry| {
                matches!(
                    &entry.credentials,
                    SorobanCredentials::Address(credentials)
                        if credentials.address == contract_data.contract
                            && credentials.nonce == nonce_key.nonce
                )
            });
            if contract_data.durability != ContractDataDurability::Temporary || !matches_credential
            {
                return Err(SaError::MulticallFailed {
                    phase: "rpc_divergence",
                    redacted_reason: "footprint nonce key does not match simulated authorization"
                        .to_owned(),
                    post_submit_kind: None,
                });
            }
            nonce_key.nonce = 0;
        }
    }
    Ok(data)
}

// ── build_exec_invocations ────────────────────────────────────────────────────

/// Encodes a `Vec<MulticallInvocation>` into the XDR `ScVal` representation
/// required by the multicall router's `invocations` argument.
///
/// The router is the in-tree contract `contracts/multicall-router/src/lib.rs`,
/// whose `exec(caller, invocations: Vec<(Address, Symbol, Vec<Val>)>)` takes the
/// value this function returns as its `invocations` argument.
///
/// Each `MulticallInvocation` becomes a `ScVal::Vec` containing three elements:
/// 1. `ScVal::Address`, the target contract address.
/// 2. `ScVal::Symbol`, the function name.
/// 3. `ScVal::Vec`, the function arguments as a `Vec<Val>`.
///
/// # Errors
///
/// - `SaError::MulticallFailed { phase: "build", .. }` on any XDR encoding
///   failure (invalid C-strkey, invalid symbol, argument encoding error).
pub fn build_exec_invocations(bundle: &[MulticallInvocation]) -> Result<Vec<ScVal>, SaError> {
    exec_invocations_from_calls(&bundle_calls(bundle)?)
}

/// Encodes the declared calls for the router without reinterpreting arguments.
fn exec_invocations_from_calls(calls: &[InvokeContractArgs]) -> Result<Vec<ScVal>, SaError> {
    calls
        .iter()
        .cloned()
        .enumerate()
        .map(|(idx, call)| {
            // The (Address, Symbol, Vec<Val>) tuple as a ScVal::Vec.
            let tuple_elements: VecM<ScVal> = vec![
                ScVal::Address(call.contract_address),
                ScVal::Symbol(call.function_name),
                ScVal::Vec(Some(call.args.into())),
            ]
            .try_into()
            .map_err(|_| SaError::MulticallFailed {
                phase: "build",
                redacted_reason: format!("inner[{idx}]: tuple VecM encoding failed"),
                post_submit_kind: None,
            })?;
            Ok(ScVal::Vec(Some(tuple_elements.into())))
        })
        .collect()
}

/// Encodes each bundle entry as the call the router's `exec` dispatches:
/// target contract, function name and arguments.
///
/// [`build_exec_invocations`] encodes the same calls for the router's
/// `invocations` argument, and [`submit_multicall_bundle`] declares them as
/// the sub-invocations the wallet authorizes under `exec`, so the signed
/// tree holds only calls the bundle names.
///
/// # Errors
///
/// - `SaError::MulticallFailed { phase: "build", .. }` on any XDR encoding
///   failure (invalid C-strkey, invalid symbol, argument encoding error).
fn bundle_calls(bundle: &[MulticallInvocation]) -> Result<Vec<InvokeContractArgs>, SaError> {
    bundle
        .iter()
        .enumerate()
        .map(|(idx, invocation)| bundle_call(idx, invocation).map_err(|(_, error)| error))
        .collect()
}

/// The check of [`bundle_call`] that refuses an invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InvalidCall {
    /// `target_contract` is not a C-strkey.
    TargetContract,
    /// `fn_name` is not a Soroban symbol.
    FnName,
    /// `args_json` is neither a JSON array nor null.
    ArgsShape,
    /// An element of `args_json` does not encode.
    ArgsEncoding,
}

/// Encodes one invocation for valuation, authorization and router dispatch.
///
/// # Errors
///
/// The check that refuses the invocation, with
/// `SaError::MulticallFailed { phase: "build", .. }`.
fn bundle_call(
    idx: usize,
    invocation: &MulticallInvocation,
) -> Result<InvokeContractArgs, (InvalidCall, SaError)> {
    use stellar_xdr::{ContractId, Hash};

    let build_err = |check: InvalidCall, reason: String| {
        (
            check,
            SaError::MulticallFailed {
                phase: "build",
                redacted_reason: reason,
                post_submit_kind: None,
            },
        )
    };

    // 1. The target contract address.
    let contract_strkey = stellar_strkey::Contract::from_string(&invocation.target_contract)
        .map_err(|e| {
            build_err(
                InvalidCall::TargetContract,
                format!("inner[{idx}]: invalid target_contract C-strkey: {e}"),
            )
        })?;

    // 2. The function name as a Soroban symbol.
    let symbol_str = validate_soroban_symbol(&invocation.fn_name).map_err(|e| {
        build_err(
            InvalidCall::FnName,
            format!("inner[{idx}]: invalid fn_name symbol: {e}"),
        )
    })?;
    let function_name = ScSymbol(symbol_str.as_bytes().try_into().map_err(|_| {
        build_err(
            InvalidCall::FnName,
            format!("inner[{idx}]: fn_name symbol encoding failed"),
        )
    })?);

    // 3. The JSON args as the call's argument vector.
    let args = json_args_to_scval_vec(&invocation.args_json, idx).map_err(|e| {
        let check = if invocation.args_json.is_array() || invocation.args_json.is_null() {
            InvalidCall::ArgsEncoding
        } else {
            InvalidCall::ArgsShape
        };
        build_err(check, format!("inner[{idx}]: args encoding failed: {e}"))
    })?;

    Ok(InvokeContractArgs {
        contract_address: ScAddress::Contract(ContractId(Hash(contract_strkey.0))),
        function_name,
        args,
    })
}

/// The deny wire code and the error with which the build step of
/// [`submit_multicall_bundle`] refuses the invocation at `idx`, given the
/// `check` and the `error` of [`bundle_call`].
fn invalid_call_refusal(idx: usize, check: InvalidCall, error: SaError) -> (&'static str, SaError) {
    let build_failed = |redacted_reason: String| SaError::MulticallFailed {
        phase: "build",
        redacted_reason,
        post_submit_kind: None,
    };
    match check {
        InvalidCall::TargetContract => (
            "multicall.invalid_target_contract",
            build_failed(format!("inner[{idx}]: invalid C-strkey target_contract")),
        ),
        InvalidCall::FnName => (
            "multicall.invalid_fn_name",
            build_failed(
                "fn_name must be a non-empty Soroban symbol of at most 32 bytes \
                 using only [A-Za-z0-9_]; correct the bundle function name."
                    .to_owned(),
            ),
        ),
        InvalidCall::ArgsShape => (
            "multicall.invalid_args_json",
            build_failed(format!(
                "inner[{idx}]: args_json must be a JSON array or null"
            )),
        ),
        InvalidCall::ArgsEncoding => ("multicall.invalid_args_json", error),
    }
}

// ── submit_multicall_bundle ───────────────────────────────────────────────────

/// Submits a multicall bundle as a single signed `InvokeHostFunction` transaction.
///
/// # 8-step flow
///
/// 1. **build**: validate bundle size ∈ [1, `MULTICALL_BUNDLE_CAP`]; validate
///    each invocation shape (C-strkey target, symbol fn_name, JSON args). Fail-CLOSED
///    `MulticallFailed { phase: "build" }` + emit `SaMulticallBundleDenied`.
/// 2. **policy_gate**: decompose the encoded calls via `decompose_bundle_calls`,
///    then build `BundleView`
///    → call `policy_engine.evaluate_bundle`. Only `Allow` proceeds to submission.
///    Every other decision refuses with `MulticallFailed { phase: "policy_gate" }`
///    and emits `SaMulticallBundleDenied`: a `Deny` carries its reason code and
///    `denied_inner_index`, `RequireApproval` carries `multicall.approval_required`
///    (this path has no approval route), and any other decision carries
///    `multicall.unexpected_decision`.
/// 3. **submit**: build `HostFunction` targeting the registered multicall address;
///    build `MulticallCheck`; call `submit_signed_invoke` with
///    `required_checks: &["multicall"]`. The free function performs wasm-hash pre-flight
///    + simulate + cross-RPC check + sign + submit + post-submit verification.
/// 4. **audit**: on `Ok`, emit `SaMulticallBundleSubmitted` + N
///    `SaMulticallInnerExecuted` rows. On failure, emit `SaMulticallBundleDenied`
///    with the appropriate `refusal_phase`. A chain disagreement returns before any audit row.
///
/// A mainnet passphrase or a recognized mainnet primary RPC endpoint refuses
/// first, with `SaError::MainnetWriteForbidden`. A protected `args.profile` refuses after
/// it, with `SaError::MulticallFailed`. Both refuse before bundle validation,
/// policy evaluation or any audit row.
///
/// # Errors
///
/// After a signed request, match these errors through [`SaError::inner`].
///
/// - `SaError::MainnetWriteForbidden`: the bundle was declared for mainnet,
///   aimed at a mainnet-pattern endpoint, or sent to an endpoint that reports
///   the mainnet passphrase. Only a refusal discovered during submission
///   emits a denied row at phase `policy_gate`.
/// - `SaError::MulticallFailed { phase: "build", .. }`: bundle shape invalid.
/// - `SaError::MulticallFailed { phase: "policy_gate", .. }`: protected profile, chain
///   disagreement or policy denial. The first two return before processing or emitting any
///   audit row. For a protected profile, the reason starts with
///   `network.mainnet_write_forbidden` on mainnet and
///   `profile.protected_writes_unavailable` on testnet.
/// - `SaError::MulticallFailed { phase: "rpc_divergence", .. }`: cross-RPC check failed.
/// - `SaError::MulticallFailed { phase: "simulate", .. }`: RPC simulate error.
/// - `SaError::MulticallFailed { phase: "sign", .. }`: auth-entry signing error.
/// - `SaError::MulticallFailed { phase: "submit", .. }`: on-chain submission error.
/// - `SaError::MulticallFailed { phase: "post_submit_verification", .. }`: on-chain
///   result did not match the expected inner count.
/// - `SaError::MulticallRegistryEntryNotFound`: no multicall router registered for
///   `args.network_passphrase`.
///
/// # Audit-emission discipline
///
/// Audit emission is caller-side relative to `submit_signed_invoke`. This function emits
/// its OWN audit rows for the multicall-specific events after the free function returns.
pub async fn submit_multicall_bundle(
    args: MulticallSubmitArgs<'_>,
    registry: &MulticallRegistry,
) -> Result<MulticallResult, SaError> {
    refuse_mainnet_sa(args.network_passphrase, args.primary_rpc_url)?;
    refuse_unsupported_write(
        args.policy_engine.profile_name(),
        args.profile.protection_requirements(),
    )
    .map_err(|error| SaError::MulticallFailed {
        phase: "policy_gate",
        // The message of `error` names the profile, a caller's free text.
        redacted_reason: format!("{}: this route supports no protected profile", error.code()),
        post_submit_kind: None,
    })?;
    // Policy and accounting use the profile chain. Audit rows and submission
    // identity use the call chain. Both identifiers must agree before processing begins.
    if args.chain_id != args.profile.chain_id.caip2_str() {
        return Err(SaError::MulticallFailed {
            phase: "policy_gate",
            redacted_reason: "chain_id does not match the profile chain".to_owned(),
            post_submit_kind: None,
        });
    }

    let smart_account_redacted = redact_strkey_first5_last5(args.smart_account);

    // Helper: emit a denied audit row.
    let chain_id = args.chain_id;
    let request_id = args.request_id;
    let emit_denied = |writer: &Option<Arc<Mutex<AuditWriter>>>,
                       denied_inner_index: Option<u32>,
                       observed_inner_count: Option<u32>,
                       bundle_tx_hash_redacted: Option<String>,
                       deny_wire_code: String,
                       refusal_phase: &str,
                       inner_count: u32| {
        emit_audit_event(
            writer,
            MulticallRow::BundleDenied(AuditEntry::new_sa_multicall_bundle_denied(
                RedactedStrkey::from_already_redacted(smart_account_redacted.clone()),
                args.rule_id,
                inner_count,
                denied_inner_index,
                observed_inner_count,
                deny_wire_code,
                refusal_phase.to_owned(),
                bundle_tx_hash_redacted,
                chain_id,
                request_id,
            )),
            request_id,
        )
    };

    // ── Step 1: build validation ──────────────────────────────────────────────

    let inner_count = u32::try_from(args.bundle.len()).unwrap_or(u32::MAX);

    if args.bundle.is_empty() {
        let _ = emit_denied(
            &args.audit_writer,
            None,
            None,
            None,
            "multicall.bundle_empty".to_owned(),
            "build",
            0,
        );
        return Err(SaError::MulticallFailed {
            phase: "build",
            redacted_reason: "bundle must contain at least 1 invocation".to_owned(),
            post_submit_kind: None,
        });
    }

    if args.bundle.len() > MULTICALL_BUNDLE_CAP as usize {
        let _ = emit_denied(
            &args.audit_writer,
            None,
            None,
            None,
            "multicall.bundle_too_large".to_owned(),
            "build",
            inner_count,
        );
        return Err(SaError::MulticallFailed {
            phase: "build",
            redacted_reason: format!(
                "bundle length {} exceeds MULTICALL_BUNDLE_CAP {}",
                args.bundle.len(),
                MULTICALL_BUNDLE_CAP,
            ),
            post_submit_kind: None,
        });
    }

    // Validate and encode every call before policy evaluation.
    let mut declared_calls = Vec::with_capacity(args.bundle.len());
    for (idx, inv) in args.bundle.iter().enumerate() {
        match bundle_call(idx, inv) {
            Ok(call) => declared_calls.push(call),
            Err((check, error)) => {
                let (deny_wire_code, error) = invalid_call_refusal(idx, check, error);
                let _ = emit_denied(
                    &args.audit_writer,
                    Some(u32::try_from(idx).unwrap_or(u32::MAX)),
                    None,
                    None,
                    deny_wire_code.to_owned(),
                    "build",
                    inner_count,
                );
                return Err(error);
            }
        }
    }

    // ── Step 2: policy gate ───────────────────────────────────────────────────

    // The ledger witness and the trust anchor need a second endpoint. A
    // configuration that cannot supply one refuses here, before the policy
    // gate spends anything on a bundle that cannot be signed.
    if let Err(refusal) = checked_secondary_rpc_url(
        args.primary_rpc_url,
        Some(args.secondary_rpc_url),
        args.network_passphrase,
    ) {
        let _ = emit_denied(
            &args.audit_writer,
            None,
            None,
            None,
            format!("multicall.{}", refusal.wire_code()),
            "policy_gate",
            inner_count,
        );
        return Err(refusal);
    }

    // The gate values the encoded calls the wallet declares and dispatches.
    let caller_scaddr = parse_c_strkey_to_smart_account(args.smart_account)?;
    let descriptors = decompose_bundle_calls(&declared_calls, &caller_scaddr);

    let overlay = BundleStateOverlay::default();
    let bundle_view = BundleView {
        inners: &descriptors,
        overlay: &overlay,
    };

    // Build a synthetic ToolDescriptor for multicall.
    use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor};
    let tool_reg = McpToolRegistration {
        name: "wallet_multicall",
        destructive_hint: true,
        read_only_hint: false,
        chain_id_required: true,
        // wallet_multicall dispatches a bundle of value-moving inner operations;
        // its value effect is realised per-inner via the bundle path
        // (value_class_for_inner), so it is classified MovesValue. It has no
        // #[mcp_tool_item] twin (smart-account-internal), so this classification
        // stands on its own value-moving nature.
        value_kind: stellar_agent_core::policy::ToolValueKind::MovesValue,
    };
    // Bundle evaluation and accounting use the profile's chain.
    let mut tool = ToolDescriptor::from_registration(&tool_reg);
    tool.chain_id = args.profile.chain_id.caip2_str().to_owned();
    let eval_args = serde_json::json!({
        "smart_account": args.smart_account,
        "rule_id": args.rule_id,
    });

    let window = stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
        args.policy_engine.profile_name(),
    );
    window.observe_before_policy(args.profile).await;
    args.policy_engine
        .state_store()
        .clear()
        .map_err(|error| SaError::MulticallFailed {
            phase: "policy_gate",
            redacted_reason: error.to_string(),
            post_submit_kind: None,
        })?;
    window
        .load_into(
            args.policy_engine.profile_name(),
            args.profile,
            args.policy_engine.state_store(),
        )
        .map_err(|error| SaError::MulticallFailed {
            phase: "policy_gate",
            redacted_reason: error.to_string(),
            post_submit_kind: None,
        })?;
    let policy_decision = args
        .policy_engine
        .evaluate_bundle(&tool, &eval_args, args.profile, &bundle_view)
        .map_err(|e| SaError::MulticallFailed {
            phase: "policy_gate",
            redacted_reason: format!("policy engine error: {e}"),
            post_submit_kind: None,
        })?;

    if let Some(refusal) = policy_gate_refusal(&policy_decision) {
        let _ = emit_denied(
            &args.audit_writer,
            refusal.denied_inner_index,
            None,
            None,
            refusal.deny_wire_code,
            "policy_gate",
            inner_count,
        );

        return Err(SaError::MulticallFailed {
            phase: "policy_gate",
            redacted_reason: refusal.redacted_reason.to_owned(),
            post_submit_kind: None,
        });
    }

    // ── Step 3: submit via free function ─────────────────────────────────────

    // Look up the registered multicall router address for this network.
    let registry_entry = registry.lookup(args.network_passphrase)?.ok_or_else(|| {
        SaError::MulticallRegistryEntryNotFound {
            network_safename: network_safename_from_passphrase(args.network_passphrase),
        }
    })?;

    // Build the exec invocations XDR arg.
    let exec_invocations_xdr = exec_invocations_from_calls(&declared_calls)?;

    // Build the InvokeContractArgs for the router's `exec` function.
    let exec_invocations_scval: VecM<ScVal> =
        exec_invocations_xdr
            .try_into()
            .map_err(|_| SaError::MulticallFailed {
                phase: "build",
                redacted_reason: "exec invocations VecM encoding failed".to_owned(),
                post_submit_kind: None,
            })?;

    let caller_scval = ScVal::Address(caller_scaddr);

    // Build the args for `exec(caller, invocations)`.
    let all_args: VecM<ScVal> = vec![
        caller_scval,
        ScVal::Vec(Some(exec_invocations_scval.into())),
    ]
    .try_into()
    .map_err(|_| SaError::MulticallFailed {
        phase: "build",
        redacted_reason: "exec all_args VecM encoding failed".to_owned(),
        post_submit_kind: None,
    })?;

    // Parse the router contract address.
    let router_contract =
        stellar_strkey::Contract::from_string(&registry_entry.address).map_err(|e| {
            SaError::MulticallFailed {
                phase: "build",
                redacted_reason: format!("invalid registry address strkey: {e}"),
                post_submit_kind: None,
            }
        })?;

    use stellar_xdr::{ContractId, Hash};
    let router_scaddr = ScAddress::Contract(ContractId(Hash(router_contract.0)));

    let invoke_args = InvokeContractArgs {
        contract_address: router_scaddr,
        function_name: ScSymbol(b"exec".as_slice().try_into().map_err(|_| {
            SaError::MulticallFailed {
                phase: "build",
                redacted_reason: "exec symbol encoding failed".to_owned(),
                post_submit_kind: None,
            }
        })?),
        args: all_args,
    };

    let host_function = HostFunction::InvokeContract(invoke_args);

    // Build the MulticallCheck for the submit path.
    let multicall_check = MulticallCheck {
        registry_entry_address: registry_entry.address.clone(),
        registry_entry_wasm_sha256: registry_entry.wasm_sha256.clone(),
        network_passphrase: args.network_passphrase.to_owned(),
    };

    use stellar_agent_core::smart_account::rule_id::ContextRuleId;
    let rule_id = ContextRuleId::from(args.rule_id);
    let auth_rule_ids = vec![rule_id];

    let recorder = build_bundle_recorder(&args, &tool, &bundle_view)?;

    // The transaction invokes the router's `exec`; the wallet is the
    // authorizing address whose credentials sign `exec` as the root, with the
    // bundle's wallet-authorized calls under it.
    let submit_result = submit_signed_invoke(
        SubmitInvokeArgs::builder()
            .target_contract(&registry_entry.address)
            .auth_address(args.smart_account)
            .auth_rule_ids(&auth_rule_ids)
            .host_function(host_function)
            // The calls the gate valued and the router argument carries,
            // declared as the sub-invocations the wallet authorizes under
            // `exec`: a simulated subtree holding any other call is refused
            // before signing.
            .sub_invocations(DeclaredSubInvocations::Calls(&declared_calls))
            .signer(args.signer)
            .primary_rpc_url(args.primary_rpc_url)
            .secondary_rpc_url(args.secondary_rpc_url)
            .network_passphrase(args.network_passphrase)
            .chain_id(args.chain_id)
            .timeout(args.timeout)
            .fee(args.fee)
            .op_label("multicall_bundle")
            .emit_observability_logs(true)
            .required_checks(&["multicall"])
            .multicall_check(multicall_check)
            .admission(stellar_agent_network::SigningAdmission::Recorded(&recorder))
            .pin_check(crate::submit::PinCheck {
                signers_manager: args.signers_manager,
                request_id: args.request_id,
                migrating_rule: None,
            })
            .build(),
    )
    .await;

    // ── Step 4: audit ─────────────────────────────────────────────────────────

    match submit_result {
        Err(sa_err) => {
            let (denied_row, returned) = classify_submit_failure(sa_err);
            if let Some(row) = denied_row {
                let _ = emit_denied(
                    &args.audit_writer,
                    None,
                    None,
                    None,
                    row.deny_wire_code,
                    row.refusal_phase,
                    inner_count,
                );
            }
            Err(returned)
        }
        Ok(submit_ok) => {
            // Redact the real transaction hash to first-8-last-8 before logging or emitting.
            let bundle_tx_hash_redacted = stellar_agent_network::redact_tx_hash(&submit_ok.tx_hash);

            // Build inner results from the on-chain return value.
            // The router returns a Vec<Val> with one entry per inner in bundle order.
            // Failure here means the bundle landed on-chain but the post-submit
            // verification detected a shape anomaly: emit a denied row and return.
            let inner_results = match build_inner_results(
                &args.bundle,
                &submit_ok.return_val,
                &bundle_tx_hash_redacted,
            ) {
                Ok(results) => results,
                Err(sa_err) => {
                    // Router return value was malformed or inner-count mismatched.
                    // Use the typed post-submit discriminator for audit routing.
                    let (deny_wire_code, observed_inner_count) = match sa_err {
                        SaError::MulticallFailed {
                            post_submit_kind:
                                Some(PostSubmitVerificationKind::InnerCountMismatch {
                                    observed_inner_count,
                                }),
                            ..
                        } => (
                            "multicall.post_submit_inner_count_mismatch".to_owned(),
                            Some(observed_inner_count),
                        ),
                        _ => ("multicall.post_submit_xdr_parse_failed".to_owned(), None),
                    };

                    let _ = emit_denied(
                        &args.audit_writer,
                        None,
                        observed_inner_count,
                        Some(bundle_tx_hash_redacted.clone()),
                        deny_wire_code,
                        "post_submit_verification",
                        inner_count,
                    );
                    return Err(submit_ok.confirmed_error(sa_err));
                }
            };

            let mut audit_degraded = false;

            // Emit parent row.
            let parent_ok = emit_audit_event(
                &args.audit_writer,
                MulticallRow::BundleSubmitted(AuditEntry::new_sa_multicall_bundle_submitted(
                    RedactedStrkey::from_already_redacted(smart_account_redacted.clone()),
                    args.rule_id,
                    bundle_tx_hash_redacted.clone(),
                    inner_count,
                    chain_id,
                    request_id,
                )),
                request_id,
            );
            if parent_ok.is_err() {
                audit_degraded = true;
            }

            // Emit per-inner rows.
            for inner in &inner_results {
                let row_ok = emit_audit_event(
                    &args.audit_writer,
                    MulticallRow::InnerExecuted(AuditEntry::new_sa_multicall_inner_executed(
                        bundle_tx_hash_redacted.clone(),
                        inner.inner_index,
                        RedactedStrkey::from_full(&inner.target_contract),
                        inner.fn_name.clone(),
                        if inner.return_scval_b64.is_empty() {
                            None
                        } else {
                            Some(
                                inner.return_scval_b64[..RETURN_SCVAL_B64_PREFIX_MAX_BYTES
                                    .min(inner.return_scval_b64.len())]
                                    .to_owned(),
                            )
                        },
                        chain_id,
                        request_id,
                    )),
                    request_id,
                );
                if row_ok.is_err() {
                    audit_degraded = true;
                }
            }

            if audit_degraded {
                tracing::error!(
                    smart_account = %smart_account_redacted,
                    rule_id = args.rule_id,
                    "multicall: audit emission failed post-submit (bundle landed on-chain)"
                );
            }

            Ok(MulticallResult {
                bundle_tx_hash: bundle_tx_hash_redacted,
                ledger: submit_ok.ledger,
                inner_count,
                inner_results,
                audit_degraded,
            })
        }
    }
}

// ── Private helpers ───────────────────────────────────────────────────────────

/// Validates that `s` is a valid Soroban symbol string (≤ 32 bytes, alphanumeric
/// or `_`).
///
/// Returns `Ok(&str)` on success, `Err(String)` describing the violation.
fn validate_soroban_symbol(s: &str) -> Result<&str, String> {
    if s.is_empty() {
        return Err("symbol must not be empty".to_owned());
    }
    if s.len() > stellar_xdr::SCSYMBOL_LIMIT as usize {
        return Err(format!(
            "symbol must contain at most {} bytes; got {}",
            stellar_xdr::SCSYMBOL_LIMIT,
            s.len()
        ));
    }
    for (offset, c) in s.char_indices() {
        if !c.is_ascii_alphanumeric() && c != '_' {
            return Err(format!(
                "symbol contains an invalid character at byte offset {offset}; expected [A-Za-z0-9_]"
            ));
        }
    }
    Ok(s)
}

/// Converts JSON arguments to a `ScVal::Vec`.
///
/// Supported JSON element shapes and their `ScVal` mappings:
///
/// | JSON shape | Condition | `ScVal` result |
/// |------------|-----------|----------------|
/// | `Number` (non-negative, fits u64) | `as_u64()` succeeds | `I128(Int128Parts { hi: 0, lo: v })` |
/// | `Number` (negative, fits i64) | `as_i64()` succeeds and value is negative | `I128(Int128Parts { hi: -1, lo: v as u64 })` (sign-extended) |
/// | `String` | any UTF-8 | `ScVal::String` |
/// | `Null` | top level or element | empty argument list or `ScVal::Void` |
/// | `Array` | (only at top level; NOT nested) | the elements of the array |
/// | `{"scval": "<base64 XDR ScVal>"}` | exactly one member, bounded XDR | decoded argument value |
/// | Any other shape (bool, other object, nested array) | unsupported | explicit error |
///
/// Non-primitive JSON shapes are rejected with an explicit error rather than
/// silently converting to `ScVal::Void`. The router passes arguments directly
/// as `Vec<Val>` to the target contract; a `Void` from a caller-supplied
/// `true` or `{ "key": "val" }` would produce an incorrect invocation
/// that the target contract cannot decode.
///
/// # Negative integer encoding
///
/// Soroban `I128` encodes sign via two's-complement 128-bit split:
/// - Non-negative `v` (0 ≤ v ≤ i64::MAX): `hi = 0`, `lo = v as u64`.
/// - Negative `v` (i64::MIN ≤ v < 0): `hi = -1` (all-1-bits high word),
///   `lo = v as u64` (two's complement bit pattern).
///
/// This matches the `Int128Parts { hi, lo }` definition in
/// `Stellar-contract.x`.
///
/// # Errors
///
/// Returns a description string on encoding failure or unsupported JSON shape.
fn json_args_to_scval_vec(
    args_json: &serde_json::Value,
    idx: usize,
) -> Result<VecM<ScVal>, String> {
    use stellar_xdr::{Int128Parts, ScString};

    let arr = match args_json {
        serde_json::Value::Array(a) => a.clone(),
        serde_json::Value::Null => Vec::new(),
        _ => {
            return Err(format!("inner[{idx}] args_json is not an array"));
        }
    };

    let mut elements: Vec<ScVal> = Vec::with_capacity(arr.len());
    for (elem_idx, elem) in arr.iter().enumerate() {
        let scval = match elem {
            serde_json::Value::Number(n) => {
                // Prefer u64 path for non-negative numbers (avoids i64 sign truncation
                // for values in (i64::MAX, u64::MAX]).
                if let Some(v) = n.as_u64() {
                    ScVal::I128(Int128Parts { hi: 0, lo: v })
                } else if let Some(v) = n.as_i64() {
                    // Negative value: sign-extend to 128-bit two's complement.
                    // hi = -1 (all 1-bits) when v < 0; lo = v as u64 (bit pattern).
                    // Canonical source: `Int128Parts { hi, lo }` in `Stellar-contract.x`.
                    ScVal::I128(Int128Parts {
                        hi: -1_i64,
                        lo: v as u64,
                    })
                } else {
                    return Err(format!(
                        "inner[{idx}] arg[{elem_idx}]: numeric value out of i64/u64 range"
                    ));
                }
            }
            serde_json::Value::String(s) => {
                ScVal::String(ScString(s.as_bytes().try_into().map_err(|_| {
                    format!("inner[{idx}] arg[{elem_idx}]: string arg too long")
                })?))
            }
            serde_json::Value::Object(object)
                if object.len() == 1 && object.contains_key("scval") =>
            {
                use stellar_xdr::ReadXdr as _;
                let encoded = object["scval"].as_str().ok_or_else(|| {
                    format!("inner[{idx}] arg[{elem_idx}]: scval must be a base64 XDR string")
                })?;
                let value = ScVal::from_xdr_base64(
                    encoded,
                    stellar_agent_xdr_limits::untrusted_decode_limits(encoded.len()),
                )
                .map_err(|_| {
                    format!("inner[{idx}] arg[{elem_idx}]: scval must be a base64 XDR string")
                })?;
                if stellar_agent_core::sc_address::scval_has_muxed_contract(&value) {
                    return Err(format!(
                        "inner[{idx}] arg[{elem_idx}]: {}",
                        stellar_agent_core::sc_address::MUXED_CONTRACT_REFUSAL
                    ));
                }
                if matches!(
                    value,
                    ScVal::ContractInstance(_)
                        | ScVal::LedgerKeyContractInstance
                        | ScVal::LedgerKeyNonce(_)
                ) {
                    return Err(format!(
                        "inner[{idx}] arg[{elem_idx}]: ledger-only ScVal is not a contract argument"
                    ));
                }
                value
            }
            serde_json::Value::Bool(_)
            | serde_json::Value::Object(_)
            | serde_json::Value::Array(_) => {
                let kind = match elem {
                    serde_json::Value::Bool(_) => "Bool",
                    serde_json::Value::Object(_) => "Object",
                    _ => "Array (nested)",
                };
                return Err(format!(
                    "inner[{idx}] arg[{elem_idx}]: unsupported {kind}; use integers, strings or null; use {{\"scval\": \"<base64 XDR ScVal>\"}} for any other type"
                ));
            }
            serde_json::Value::Null => {
                // Null at argument level is encoded as Void.  Distinct from null
                // at the top-level (which signals an empty args list).
                ScVal::Void
            }
        };
        elements.push(scval);
    }

    elements
        .try_into()
        .map_err(|_| format!("inner[{idx}] args VecM encoding failed"))
}

/// Builds `MulticallInnerResult` values from the confirmed on-chain return value.
///
/// The multicall router returns `ScVal::Vec(Some(VecM))` where each element is
/// the per-inner return value in bundle order. Canonical source: `exec` in the
/// in-tree router contract `contracts/multicall-router/src/lib.rs`, which
/// collects the inner results into a `Vec<Val>` in input order and returns it.
///
/// # Errors
///
/// Returns `Err(SaError::MulticallFailed { phase: "post_submit_verification", .. })` when:
/// - `return_val` is not `ScVal::Vec(Some(_))` (XDR parse failure / unexpected shape).
/// - The parsed vector length does not equal `bundle.len()` (inner-count mismatch).
///
/// On success, returns `Ok((redacted_tx_hash, inner_results))`.
fn build_inner_results(
    bundle: &[MulticallInvocation],
    return_val: &ScVal,
    // `bundle_tx_hash_redacted` is embedded in inner-result rows for auditability.
    bundle_tx_hash_redacted: &str,
) -> Result<Vec<MulticallInnerResult>, SaError> {
    use stellar_xdr::{Limits, WriteXdr};

    let post_verify_err =
        |reason: String, kind: PostSubmitVerificationKind| SaError::MulticallFailed {
            phase: "post_submit_verification",
            redacted_reason: reason,
            post_submit_kind: Some(kind),
        };

    // Emit at trace level for post-submit auditability (tx_hash is already
    // redacted to first-8-last-8 by the caller before reaching here).
    tracing::trace!(
        bundle_tx_hash_redacted = %bundle_tx_hash_redacted,
        "post_submit_verification: parsing router return value"
    );

    // The router returns ScVal::Vec(Some(VecM)) with one element per inner.
    let parsed: Vec<ScVal> = match return_val {
        ScVal::Vec(Some(vecm)) => vecm.to_vec(),
        ScVal::Vec(None) => {
            return Err(post_verify_err(
                "router return value is ScVal::Vec(None) — expected non-empty Vec".to_owned(),
                PostSubmitVerificationKind::XdrEmptyVec,
            ));
        }
        other => {
            let observed_discriminant = scval_variant_name(other);
            return Err(post_verify_err(
                format!(
                    "router return value is not ScVal::Vec; got discriminant {}",
                    observed_discriminant
                ),
                PostSubmitVerificationKind::XdrUnexpectedShape {
                    observed_discriminant,
                },
            ));
        }
    };

    // Inner-count must equal the submitted bundle length.
    if parsed.len() != bundle.len() {
        return Err(post_verify_err(
            format!(
                "inner-count mismatch: bundle={}, on-chain={}",
                bundle.len(),
                parsed.len()
            ),
            PostSubmitVerificationKind::InnerCountMismatch {
                observed_inner_count: u32::try_from(parsed.len()).unwrap_or(u32::MAX),
            },
        ));
    }

    // Build per-inner result rows.
    let mut results = Vec::with_capacity(bundle.len());
    for (idx, (inv, inner_scval)) in bundle.iter().zip(parsed.iter()).enumerate() {
        // Encode the per-inner ScVal as base64 XDR.
        let return_scval_b64 = inner_scval
            .to_xdr_base64(Limits::none())
            .unwrap_or_default();

        results.push(MulticallInnerResult {
            inner_index: u32::try_from(idx).unwrap_or(u32::MAX),
            target_contract: inv.target_contract.clone(),
            fn_name: inv.fn_name.clone(),
            return_scval_b64,
        });
    }

    Ok(results)
}

/// The `sa.auth_entry_construction_failed` stages the rule checks of the
/// submit path raise: the rule locks and the signer-set steps.
const RULE_CHECK_STAGES: &[&str] = &[
    "rule_lock",
    "rule_lock_missing",
    "rule_locks_without_pin_check",
    "baseline_read",
    "signer_set_compare",
];

/// The refusal the policy gate of [`submit_multicall_bundle`] reports for a
/// decision other than [`Decision::Allow`].
#[derive(Debug, PartialEq, Eq)]
struct PolicyGateRefusal {
    /// `denied_inner_index` of the `SaMulticallBundleDenied` row.
    denied_inner_index: Option<u32>,
    /// `deny_wire_code` of the `SaMulticallBundleDenied` row.
    deny_wire_code: String,
    /// `redacted_reason` of the returned [`SaError::MulticallFailed`].
    redacted_reason: &'static str,
}

/// Maps a bundle decision to the refusal the gate reports, or `None` for
/// [`Decision::Allow`], the only decision that proceeds to submission.
///
/// - [`Decision::Deny`]: `multicall.<reason>`, with the inner index of a
///   [`DenyReason::BundleDenied`].
/// - [`Decision::RequireApproval`]: `multicall.approval_required`. The
///   multicall path has no approval route, so the bundle is refused.
/// - Any other decision: `multicall.unexpected_decision`.
fn policy_gate_refusal(decision: &Decision) -> Option<PolicyGateRefusal> {
    match decision {
        Decision::Allow => None,
        Decision::Deny(reason) => {
            let (denied_inner_index, code) = match reason {
                DenyReason::BundleDenied {
                    inner_index,
                    deny_reason,
                } => (Some(*inner_index), deny_reason_wire_code(deny_reason)),
                other => (None, deny_reason_wire_code(other)),
            };
            Some(PolicyGateRefusal {
                denied_inner_index,
                deny_wire_code: format!("multicall.{code}"),
                redacted_reason: "policy denied the multicall bundle",
            })
        }
        Decision::RequireApproval(_) => Some(PolicyGateRefusal {
            denied_inner_index: None,
            deny_wire_code: "multicall.approval_required".to_owned(),
            redacted_reason: "policy requires approval for the multicall bundle; \
                              this submission path has no approval route",
        }),
        _ => Some(PolicyGateRefusal {
            denied_inner_index: None,
            deny_wire_code: "multicall.unexpected_decision".to_owned(),
            redacted_reason: "policy returned an unexpected decision for the multicall bundle",
        }),
    }
}

/// The denied audit row [`submit_multicall_bundle`] writes for a failed
/// submission.
#[derive(Debug, PartialEq, Eq)]
struct SubmitDeniedRow {
    /// `deny_wire_code` of the `SaMulticallBundleDenied` row.
    deny_wire_code: String,
    /// `refusal_phase` of the `SaMulticallBundleDenied` row.
    refusal_phase: &'static str,
}

/// Classifies a failed `submit_signed_invoke` result of a bundle into the
/// denied row to write, if any, and the error to return.
///
/// - [`SaError::SubmissionUnresolved`] and [`SaError::PolicyDenied`] pass
///   through unwrapped with no row. The recorder's closing row records them.
/// - [`SaError::MainnetWriteForbidden`], [`SaError::LedgerWitnessUnavailable`]
///   and [`SaError::LedgerWitnessMismatch`] pass through unwrapped and keep
///   their codes. Each row has phase `policy_gate` and deny code
///   `multicall.<wire code>`: a signed simulation can precede this refusal.
/// - A nested [`SaError::MulticallFailed`] keeps its phase, reason, and
///   post-submit kind, and writes a denied row at that phase.
/// - Every other error writes a row at the phase of
///   `map_sa_error_to_multicall_phase` and becomes [`SaError::MulticallFailed`]
///   in that phase, with the reason `submit error: <wire code>: <message>`. The
///   reason passes [`redact_decision_reason`]; the row holds no message.
fn classify_submit_failure(sa_err: SaError) -> (Option<SubmitDeniedRow>, SaError) {
    match sa_err {
        SaError::AfterSignedRequest(source, ledger) => {
            let (row, error) = classify_submit_failure(*source);
            (row, SaError::AfterSignedRequest(Box::new(error), ledger))
        }
        SaError::SubmissionUnresolved { .. } => (None, sa_err),
        SaError::PolicyDenied { .. }
        | SaError::IntentRecordUnavailable { .. }
        | SaError::IntentBindingMismatch { .. }
        | SaError::MainnetWriteForbidden
        | SaError::LedgerWitnessUnavailable { .. }
        | SaError::LedgerWitnessMismatch { .. } => (
            Some(SubmitDeniedRow {
                deny_wire_code: format!("multicall.{}", sa_err.wire_code()),
                refusal_phase: "policy_gate",
            }),
            sa_err,
        ),
        other => {
            let phase = map_sa_error_to_multicall_phase(&other);
            let row = SubmitDeniedRow {
                deny_wire_code: format!("multicall.{}", other.wire_code()),
                refusal_phase: phase,
            };
            let wrapped = match other {
                SaError::MulticallFailed { .. } => other,
                _ => SaError::MulticallFailed {
                    phase,
                    redacted_reason: redact_decision_reason(&format!(
                        "submit error: {}: {other}",
                        other.wire_code()
                    )),
                    post_submit_kind: None,
                },
            };
            (Some(row), wrapped)
        }
    }
}

/// Maps a `SaError` wire-code to the closest `MulticallFailed` phase string.
///
/// Phase mappings:
/// - [`SaError::DeploymentFailed`] with `phase = "submit"` → `"submit"`; any
///   other phase → `"simulate"`.
/// - `"sa.auth_entry_construction_failed"` at a rule-check stage (`rule_lock`,
///   `rule_lock_missing`, `rule_locks_without_pin_check`, `baseline_read`,
///   `signer_set_compare`) → `"policy_gate"`; at any other stage → `"sign"`
///   (auth-entry assembly failure).
/// - `"sa.rule_id_mismatch"` and [`SaError::SimulationDivergence`] under every
///   `simulation.divergence.*` sub-code → `"sign"` (the signed-tree and
///   context-rule divergence checks after simulation, before signing).
/// - `"sa.submit_check_missing"` → `"build"` (programming-gate; fires before any I/O).
/// - `"sa.horizon_exceeded"` / `"sa.rule_expired"` → `"policy_gate"`.
/// - `"sa.verifier_hash_drift"` / `"sa.policy_hash_drift"` / `"sa.pinned_policy_absent"` /
///   `"sa.pinned_verifier_absent"` / `"sa.policy_pin_missing"` /
///   `"sa.wasm_pin_incomplete"` /
///   `"sa.verifier_wasm_revoked"` / `"sa.verifier_wasm_retired"` /
///   `"sa.pin_check_unavailable"` → `"policy_gate"` (the pinned-hash drift
///   check and its verifier status gate).
/// - `"sa.signer_set_missing_baseline"` / `"sa.signer_set_baseline_legacy"` /
///   `"sa.signer_set_diverged"` / `"sa.audit_log"` / `"network.rpc_divergence"` /
///   `"sa.threshold_policy_not_installed"` /
///   `"sa.threshold_policy_identification_failed"` / `"sa.threshold_read_failed"`
///   → `"policy_gate"` (the signer-set check of the authorizing rule).
/// - `"sa.multicall_failed"` (nested) keeps its own phase.
/// - Other (unrecognized) → `"submit"` as last resort.
fn map_sa_error_to_multicall_phase(err: &SaError) -> &'static str {
    if let SaError::MulticallFailed { phase, .. } = err {
        return phase;
    }
    // A divergence's wire code names its sub-code
    // (`simulation.divergence.auth_contexts`, ...), so the variant decides.
    if let SaError::SimulationDivergence { .. } = err {
        return "sign";
    }
    // A deployment failure routes by its own phase: submit-phase errors map to
    // "submit", and every other phase to "simulate".
    if let SaError::DeploymentFailed { phase, .. } = err {
        return match *phase {
            "submit" => "submit",
            _ => "simulate",
        };
    }
    match err.wire_code() {
        "sa.auth_entry_construction_failed"
            if matches!(
                err,
                SaError::AuthEntryConstructionFailed { stage, .. }
                    if RULE_CHECK_STAGES.contains(stage)
            ) =>
        {
            // The rule locks and the signer-set steps of the authorizing
            // rule refuse before simulation, as the pin check does.
            "policy_gate"
        }
        "sa.auth_entry_construction_failed" | "sa.rule_id_mismatch" => {
            // Auth-entry construction and context-rule divergence checks fire at the
            // sign stage (after simulate, before submit).
            "sign"
        }
        "sa.submit_check_missing" => {
            // SubmitCheckMissing fires BEFORE any I/O (fail-CLOSED programming gate).
            "build"
        }
        "sa.verifier_hash_drift"
        | "sa.policy_hash_drift"
        | "sa.pinned_policy_absent"
        | "sa.pinned_verifier_absent"
        | "sa.policy_pin_missing"
        | "sa.wasm_pin_incomplete"
        | "sa.verifier_wasm_revoked"
        | "sa.verifier_wasm_retired"
        | "sa.pin_check_unavailable" => {
            // The pinned-hash drift check refuses before simulation: a wallet
            // security gate on the authorizing rule, not a network failure.
            "policy_gate"
        }
        "sa.signer_set_missing_baseline"
        | "sa.signer_set_baseline_legacy"
        | "sa.signer_set_diverged"
        | "sa.audit_log"
        | "network.rpc_divergence"
        | "sa.threshold_policy_not_installed"
        | "sa.threshold_policy_identification_failed"
        | "sa.threshold_read_failed" => {
            // The signer-set check of the authorizing rule refuses before
            // simulation: a wallet security gate, like the pin check.
            "policy_gate"
        }
        "sa.horizon_exceeded" | "sa.rule_expired" => {
            // Session-rule horizon + expiry checks fire at the policy-gate stage
            // (after simulate, before signing). They are session-policy checks,
            // not network submission failures.
            "policy_gate"
        }
        _ => {
            // Refine catch-all mapping as new SaError variants land.
            "submit"
        }
    }
}

/// Extracts a wire-code-style short label from a `DenyReason`.
///
/// The closed set of recognized variants mirrors `DenyReason` in
/// `stellar_agent_core::policy`. Unknown future variants fall through to the
/// `_` wildcard which emits `"policy_denied"`, a safe fallback that does not
/// leak internal discriminant names.
fn deny_reason_wire_code(reason: &DenyReason) -> String {
    use stellar_agent_core::policy::DenyReason;
    match reason {
        DenyReason::UnsizableValueEffect { .. } => "unsizable_value_effect".to_owned(),
        DenyReason::AssetNotAllowlisted => "asset_not_allowlisted".to_owned(),
        DenyReason::PerTxCapExceeded { .. } => "per_tx_cap_exceeded".to_owned(),
        DenyReason::PerPeriodCapExceeded { .. } => "per_period_cap_exceeded".to_owned(),
        DenyReason::RateLimitExceeded { .. } => "rate_limit_exceeded".to_owned(),
        DenyReason::CounterpartyDenied { .. } => "counterparty_denied".to_owned(),
        DenyReason::MinimumReserveBreached { .. } => "minimum_reserve_breached".to_owned(),
        DenyReason::OwnerSignatureStale { .. } => "owner_signature_stale".to_owned(),
        DenyReason::NoMatchingRule => "no_matching_rule".to_owned(),
        DenyReason::ExplicitRuleDeny => "explicit_rule_deny".to_owned(),
        DenyReason::CounterpartyKindUnsupported { .. } => {
            "counterparty_kind_unsupported".to_owned()
        }
        DenyReason::EvaluationError { .. } => "evaluation_error".to_owned(),
        DenyReason::InnerInvocationCountCapExceeded { .. } => {
            "inner_invocation_count_cap_exceeded".to_owned()
        }
        DenyReason::BundleAggregateCapExceeded { .. } => "bundle_aggregate_cap_exceeded".to_owned(),
        DenyReason::BundleContainsGenericKind { .. } => "bundle_contains_generic_kind".to_owned(),
        DenyReason::BundleDenied { deny_reason, .. } => deny_reason_wire_code(deny_reason),
        _ => "policy_denied".to_owned(),
    }
}

/// The three multicall audit rows, each built by its typed constructor in
/// `stellar_agent_core::audit_log::entry`.
enum MulticallRow {
    BundleSubmitted(AuditEntry),
    InnerExecuted(AuditEntry),
    BundleDenied(AuditEntry),
}

/// Writes the multicall audit row `row` to `writer`; returns `Ok(())` or
/// `Err(())` if emission fails.
fn emit_audit_event(
    writer: &Option<Arc<Mutex<AuditWriter>>>,
    row: MulticallRow,
    request_id: &str,
) -> Result<(), ()> {
    let Some(writer) = writer else {
        return Ok(());
    };

    // The event kind label travels with the entry, so a row that is not
    // written is logged with the kind it was built as.
    let (entry, event_kind) = match row {
        MulticallRow::BundleSubmitted(entry) => (entry, "sa_multicall_bundle_submitted"),
        MulticallRow::InnerExecuted(entry) => (entry, "sa_multicall_inner_executed"),
        MulticallRow::BundleDenied(entry) => (entry, "sa_multicall_bundle_denied"),
    };

    // Callers on the denied paths discard the result, so a row that is not
    // written is logged here, at `error`, with its event kind.
    let Ok(mut guard) = writer.lock() else {
        tracing::error!(
            event_kind,
            request_id,
            "multicall: audit writer mutex poisoned; the row was not written"
        );
        return Err(());
    };
    guard.write_entry(entry).map_err(|e| {
        tracing::error!(
            event_kind,
            request_id,
            error = %e,
            "multicall: audit write failed; the row was not written"
        );
    })
}

/// Checks that the two minimum resource fees are within ±5% tolerance.
///
/// The refusal names the minimum resource fee and carries neither estimate.
fn check_numeric_tolerance(primary: u64, secondary: u64) -> Result<(), SaError> {
    if beyond_five_percent(primary, secondary) {
        return Err(SaError::MulticallFailed {
            phase: "rpc_divergence",
            redacted_reason:
                "min resource fee diverges between primary and secondary RPC beyond the tolerance"
                    .to_owned(),
            post_submit_kind: None,
        });
    }
    Ok(())
}

/// Reports whether two estimates differ by more than 5 percent of the larger one.
///
/// The tolerance is the larger estimate divided by 20 and rounded down, so a
/// difference equal to it passes. Both zero is within the tolerance.
fn beyond_five_percent(primary: u64, secondary: u64) -> bool {
    let max = primary.max(secondary);
    let min = primary.min(secondary);
    max.saturating_sub(min) > max / 20
}

/// Validates whether `s` is a valid 64-char lowercase hex SHA-256.
fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Derives a URL-safe "network safename" from a network passphrase.
///
/// Replaces characters that are not ASCII alphanumeric or `-_` with `-`,
/// and lowercases the result. Used as TOML section keys in the registry TOML
/// and as network identifiers in audit rows.
///
/// Exposed as `pub` so CLI subcommands (`register-multicall`,
/// `unregister-multicall`) can import a single canonical copy.
pub fn network_safename_from_passphrase(passphrase: &str) -> String {
    passphrase
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_owned()
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(clippy::expect_used, reason = "test-only")]
    #![allow(clippy::panic, reason = "test-only")]

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn networks_override_outside_a_sandbox_is_ignored() {
        const EXPECTED: &str = "STELLAR_AGENT_TEST_OVERRIDE_EXPECTED";
        const SUPPLIED: &str = "STELLAR_AGENT_TEST_OVERRIDE_SUPPLIED";
        if let Some(expected) = std::env::var_os(EXPECTED) {
            let supplied = PathBuf::from(std::env::var_os(SUPPLIED).unwrap());
            assert_eq!(
                MulticallRegistry::load(&supplied).unwrap().config_path,
                PathBuf::from(expected),
                "override must remain inside a marked sandbox"
            );
            return;
        }
        let temporary = TempDir::new().unwrap();
        let supplied = temporary.path().join("supplied.toml");
        let override_path = temporary.path().join("override.toml");
        std::fs::write(&supplied, "").unwrap();
        std::fs::write(&override_path, "").unwrap();
        let probe = |selected: &Path, expected: &Path| {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "multicall::tests::networks_override_outside_a_sandbox_is_ignored",
                    "--nocapture",
                ])
                .env(STELLAR_AGENT_MULTICALL_REGISTRY_TOML_ENV, selected)
                .env(EXPECTED, expected)
                .env(SUPPLIED, &supplied)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        };
        probe(&override_path, &supplied);
        stellar_agent_test_support::sandbox::mark_sandbox(temporary.path()).unwrap();
        probe(&override_path, &override_path);
        probe(&temporary.path().join("child/../override.toml"), &supplied);
        #[cfg(unix)]
        {
            let link = temporary.path().join("linked.toml");
            std::os::unix::fs::symlink(&override_path, &link).unwrap();
            probe(&link, &supplied);
        }
    }

    // ── Verifier status phase, unsizable calls and argument forms ────────────

    #[test]
    fn muxed_contract_argument_refuses_before_policy() {
        use stellar_xdr::{ContractId, Hash, Limits, MuxedContract, WriteXdr};
        let value = ScVal::Address(ScAddress::MuxedContract(MuxedContract {
            contract_id: ContractId(Hash([3; 32])),
            id: 7,
        }));
        let json = serde_json::json!([{ "scval": value.to_xdr_base64(Limits::none()).unwrap() }]);
        let error = json_args_to_scval_vec(&json, 0).unwrap_err();
        assert_eq!(
            error,
            "inner[0] arg[0]: a muxed contract address (W) is not accepted on this path"
        );
    }

    /// An unsizable call's denial records `unsizable_value_effect`.
    #[test]
    fn deny_reason_wire_code_unsizable_value_effect() {
        assert_eq!(
            deny_reason_wire_code(&DenyReason::UnsizableValueEffect {
                detail: "unsized".to_owned()
            }),
            "unsizable_value_effect"
        );
    }

    /// The `scval` form decodes to the value its XDR encodes.
    #[test]
    fn json_args_scval_form_encodes_any_value() {
        use stellar_xdr::{ContractId, Hash, Int128Parts, Limits, ScMap, WriteXdr};
        for value in [
            ScVal::Address(ScAddress::Contract(ContractId(Hash([0x44; 32])))),
            ScVal::I128(Int128Parts { hi: 1, lo: 30 }),
            ScVal::Map(Some(ScMap::default())),
        ] {
            let json =
                serde_json::json!([{ "scval": value.to_xdr_base64(Limits::none()).unwrap() }]);
            assert_eq!(
                json_args_to_scval_vec(&json, 0).unwrap().as_slice(),
                &[value]
            );
        }
    }

    /// Every object other than one string `scval` member holding a contract
    /// argument refuses, naming the argument index.
    #[test]
    fn json_args_scval_form_is_exact() {
        use stellar_xdr::{Limits, ScNonceKey, WriteXdr};
        let encoded = ScVal::Void.to_xdr_base64(Limits::none()).unwrap();
        let nonce = ScVal::LedgerKeyNonce(ScNonceKey { nonce: 1 })
            .to_xdr_base64(Limits::none())
            .unwrap();
        let key = ScVal::LedgerKeyContractInstance
            .to_xdr_base64(Limits::none())
            .unwrap();
        for object in [
            serde_json::json!({"scval": encoded, "extra": 1}),
            serde_json::json!({"scval": 1}),
            serde_json::json!({"other": encoded}),
            serde_json::json!({"scval": "!"}),
            serde_json::json!({"scval": "AQIDBA=="}),
            serde_json::json!({"scval": nonce}),
            serde_json::json!({"scval": key}),
        ] {
            let error = json_args_to_scval_vec(&serde_json::json!([null, object]), 2).unwrap_err();
            assert!(error.contains("inner[2] arg[1]"), "{error}");
        }
    }

    /// A refused argument names the `scval` form the encoder accepts.
    #[test]
    fn json_args_refusal_names_the_accepted_forms() {
        let error = json_args_to_scval_vec(&serde_json::json!([true]), 0).unwrap_err();
        assert!(error.contains("{\"scval\""), "{error}");
        assert!(!error.contains("pre-serialised"));
    }

    // ── A denied-path row that is not written is logged ──────────────────────

    /// An `scval` value that is neither base64 nor XDR is refused with one
    /// text at the computed position, holding no decoder diagnostic.
    #[test]
    fn invalid_scval_stays_out_of_the_refusal() {
        for encoded in ["~", "AAAA"] {
            let error = json_args_to_scval_vec(&serde_json::json!([null, { "scval": encoded }]), 3)
                .unwrap_err();
            assert_eq!(error, "inner[3] arg[1]: scval must be a base64 XDR string");
        }
    }

    /// The denied-path callers discard the emitter's result, so a row that is
    /// not written is logged at `error` with its event kind, and the emitter
    /// reports `Err`. Each of the three rows logs its own kind.
    #[test]
    fn a_row_behind_a_poisoned_writer_is_logged_at_error_with_its_kind() {
        let dir = TempDir::new().unwrap();
        let writer = std::sync::Arc::new(std::sync::Mutex::new(
            AuditWriter::open(dir.path().join("audit.jsonl"), None).unwrap(),
        ));
        let held = std::sync::Arc::clone(&writer);
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the audit writer mutex");
        })
        .join();
        let account = || RedactedStrkey::from_already_redacted("CAAAA...AAAAA");
        let submitted =
            MulticallRow::BundleSubmitted(AuditEntry::new_sa_multicall_bundle_submitted(
                account(),
                1,
                "abcd1234...abcd1234",
                2,
                "stellar:testnet",
                "req-submitted",
            ));
        let executed = MulticallRow::InnerExecuted(AuditEntry::new_sa_multicall_inner_executed(
            "abcd1234...abcd1234",
            0,
            account(),
            "transfer",
            None,
            "stellar:testnet",
            "req-executed",
        ));
        let denied = MulticallRow::BundleDenied(AuditEntry::new_sa_multicall_bundle_denied(
            account(),
            1,
            2,
            None,
            None,
            "multicall.bundle_empty".to_owned(),
            "build".to_owned(),
            None,
            "stellar:testnet",
            "req-denied",
        ));

        for (row, kind, request_id) in [
            (submitted, "sa_multicall_bundle_submitted", "req-submitted"),
            (executed, "sa_multicall_inner_executed", "req-executed"),
            (denied, "sa_multicall_bundle_denied", "req-denied"),
        ] {
            let mut result = Ok(());
            let logs = stellar_agent_test_support::with_captured_logs(|| {
                result = emit_audit_event(&Some(std::sync::Arc::clone(&writer)), row, request_id);
            });
            assert_eq!(result, Err(()), "{kind}");
            assert!(logs.contains("ERROR"), "{logs}");
            assert!(logs.contains(kind), "{logs}");
            assert!(logs.contains(request_id), "{logs}");
            assert!(logs.contains("mutex poisoned"), "{logs}");
        }
    }

    // ── MULTICALL_FAILED_PHASES closed-7-set ──────────────────────────────────

    /// Asserts `MULTICALL_FAILED_PHASES` has exactly 7 entries.
    ///
    /// The phase inventory is a closed set. This test and
    /// `multicall_failed_phases_contains_canonical_names` hold its length and
    /// members; review keeps production emit sites inside the set.
    #[test]
    fn multicall_failed_phases_closed_set_has_seven_entries() {
        assert_eq!(
            MULTICALL_FAILED_PHASES.len(),
            7,
            "MULTICALL_FAILED_PHASES must have exactly 7 entries"
        );
    }

    /// Verifies the 7 canonical phase names are present in the closed set.
    #[test]
    fn multicall_failed_phases_contains_canonical_names() {
        let required = [
            "build",
            "policy_gate",
            "rpc_divergence",
            "simulate",
            "sign",
            "submit",
            "post_submit_verification",
        ];
        for name in &required {
            assert!(
                MULTICALL_FAILED_PHASES.contains(name),
                "missing phase '{name}' from MULTICALL_FAILED_PHASES"
            );
        }
    }

    // ── build_exec_invocations ────────────────────────────────────────────────

    /// Happy path: a single valid invocation encodes successfully.
    #[test]
    fn build_exec_invocations_single_invocation_ok() {
        let bundle = vec![MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "transfer".to_owned(),
            args_json: serde_json::json!(["1000000"]),
        }];
        let result = build_exec_invocations(&bundle).expect("build_exec_invocations failed");
        assert_eq!(result.len(), 1, "expected 1 ScVal entry");
        // Each result is a ScVal::Vec (the tuple).
        assert!(
            matches!(result[0], ScVal::Vec(_)),
            "expected ScVal::Vec for the tuple"
        );
    }

    /// Empty bundle returns an empty vec (not an error; length validation is in Step 1).
    #[test]
    fn build_exec_invocations_empty_bundle_returns_empty() {
        let result = build_exec_invocations(&[]).expect("empty bundle should not error");
        assert!(result.is_empty());
    }

    /// Redaction-shape sentinel used by `build_inner_results` tests.
    /// Real tx hashes flow through `stellar_agent_network::redact_tx_hash`
    /// to produce `first8...last8` shape.
    const FAKE_REDACTED_HASH: &str = "abcdef12...34567890";

    #[test]
    fn build_inner_results_success_preserves_order_and_return_xdr() {
        use stellar_xdr::{Limits, ScVal, VecM, WriteXdr};

        let bundle = vec![
            MulticallInvocation {
                target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
                    .to_owned(),
                fn_name: "first".to_owned(),
                args_json: serde_json::Value::Null,
            },
            MulticallInvocation {
                target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
                    .to_owned(),
                fn_name: "second".to_owned(),
                args_json: serde_json::Value::Null,
            },
        ];
        let inner_vals = vec![ScVal::U32(7), ScVal::Bool(true)];
        let return_val = ScVal::Vec(Some(VecM::try_from(inner_vals.clone()).unwrap().into()));

        let results = build_inner_results(&bundle, &return_val, FAKE_REDACTED_HASH)
            .expect("router return vector should parse");

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].inner_index, 0);
        assert_eq!(results[0].fn_name, "first");
        assert_eq!(results[1].inner_index, 1);
        assert_eq!(results[1].fn_name, "second");
        assert_eq!(
            results[0].return_scval_b64,
            inner_vals[0].to_xdr_base64(Limits::none()).unwrap()
        );
        assert_eq!(
            results[1].return_scval_b64,
            inner_vals[1].to_xdr_base64(Limits::none()).unwrap()
        );
    }

    #[test]
    fn build_inner_results_rejects_non_vec_with_typed_xdr_parse_kind() {
        let err = build_inner_results(&[], &ScVal::U32(7), FAKE_REDACTED_HASH).unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                post_submit_kind:
                    Some(PostSubmitVerificationKind::XdrUnexpectedShape {
                        observed_discriminant,
                    }),
                ..
            } => {
                assert_eq!(phase, "post_submit_verification");
                assert_eq!(observed_discriminant, "U32");
            }
            other => panic!("expected typed post-submit XDR parse failure, got {other:?}"),
        }
    }

    #[test]
    fn build_inner_results_rejects_count_mismatch_with_observed_count() {
        use stellar_xdr::{ScVal, VecM};

        let bundle = vec![MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "first".to_owned(),
            args_json: serde_json::Value::Null,
        }];
        let return_val = ScVal::Vec(Some(
            VecM::try_from(vec![ScVal::U32(1), ScVal::U32(2)])
                .unwrap()
                .into(),
        ));

        let err = build_inner_results(&bundle, &return_val, FAKE_REDACTED_HASH).unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                post_submit_kind:
                    Some(PostSubmitVerificationKind::InnerCountMismatch {
                        observed_inner_count,
                    }),
                ..
            } => {
                assert_eq!(phase, "post_submit_verification");
                assert_eq!(observed_inner_count, 2);
            }
            other => panic!("expected typed post-submit count mismatch, got {other:?}"),
        }
    }

    const POST_SUBMIT_VERIFICATION_KIND_CASES: &[PostSubmitVerificationKind] = &[
        PostSubmitVerificationKind::XdrEmptyVec,
        PostSubmitVerificationKind::XdrUnexpectedShape {
            observed_discriminant: "Bytes",
        },
        PostSubmitVerificationKind::InnerCountMismatch {
            observed_inner_count: 2,
        },
    ];

    #[test]
    fn post_submit_verification_failures_keep_redacted_shape_for_every_kind() {
        for kind in POST_SUBMIT_VERIFICATION_KIND_CASES {
            // COMPILE-CHECK: this match intentionally enumerates the closed
            // post-submit kind set so a new variant must be added to this
            // redaction-shape regression.
            let reason = match kind {
                PostSubmitVerificationKind::XdrEmptyVec => {
                    "router return value is ScVal::Vec(None)".to_owned()
                }
                PostSubmitVerificationKind::XdrUnexpectedShape {
                    observed_discriminant,
                } => {
                    format!("router return discriminant was {observed_discriminant}")
                }
                PostSubmitVerificationKind::InnerCountMismatch {
                    observed_inner_count,
                } => {
                    format!("inner-count mismatch: observed {observed_inner_count}")
                }
            };
            let err = SaError::MulticallFailed {
                phase: "post_submit_verification",
                redacted_reason: reason,
                post_submit_kind: Some(*kind),
            };
            let rendered = serde_json::to_string(&err).unwrap();
            assert!(
                !contains_full_strkey_shape(&rendered),
                "post-submit error leaked a full strkey-shaped value: {rendered}"
            );
            assert!(
                !contains_hex_run(&rendered, 64),
                "post-submit error leaked a full 32-byte hex-shaped value: {rendered}"
            );
        }
    }

    fn contains_full_strkey_shape(s: &str) -> bool {
        let bytes = s.as_bytes();
        bytes.windows(56).any(|window| {
            matches!(window[0], b'G' | b'C')
                && window
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
    }

    fn contains_hex_run(s: &str, len: usize) -> bool {
        let mut run = 0;
        for b in s.bytes() {
            if b.is_ascii_hexdigit() {
                run += 1;
                if run >= len {
                    return true;
                }
            } else {
                run = 0;
            }
        }
        false
    }

    /// Invalid C-strkey in `target_contract` returns `MulticallFailed { phase: "build" }`.
    #[test]
    fn build_exec_invocations_invalid_target_contract_fails_closed() {
        let bundle = vec![MulticallInvocation {
            target_contract: "NOT_A_STRKEY".to_owned(),
            fn_name: "transfer".to_owned(),
            args_json: serde_json::json!([]),
        }];
        let err = build_exec_invocations(&bundle).unwrap_err();
        assert_eq!(err.wire_code(), "sa.multicall_failed");
        if let SaError::MulticallFailed { phase, .. } = err {
            assert_eq!(phase, "build");
        } else {
            panic!("expected MulticallFailed");
        }
    }

    /// Invalid symbol (too long) returns `MulticallFailed { phase: "build" }`.
    #[test]
    fn build_exec_invocations_invalid_fn_name_fails_closed() {
        let bundle = vec![MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "a".repeat(33), // 33 bytes, beyond the 32-byte symbol limit.
            args_json: serde_json::json!([]),
        }];
        let err = build_exec_invocations(&bundle).unwrap_err();
        if let SaError::MulticallFailed { phase, .. } = err {
            assert_eq!(phase, "build");
        } else {
            panic!("expected MulticallFailed");
        }
    }

    /// The build step of `submit_multicall_bundle` refuses an invalid
    /// invocation with the deny code and the reason of the check that fails.
    #[test]
    fn the_build_step_refusal_names_the_failing_check() {
        const TARGET: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        for (target_contract, fn_name, args_json, code, reason) in [
            (
                "NOT_A_STRKEY",
                "transfer",
                serde_json::json!([]),
                "multicall.invalid_target_contract",
                "inner[2]: invalid C-strkey target_contract",
            ),
            (
                TARGET,
                "fn-name",
                serde_json::json!([]),
                "multicall.invalid_fn_name",
                "fn_name must be a non-empty Soroban symbol of at most 32 bytes using only \
                 [A-Za-z0-9_]; correct the bundle function name.",
            ),
            (
                TARGET,
                "transfer",
                serde_json::json!("x"),
                "multicall.invalid_args_json",
                "inner[2]: args_json must be a JSON array or null",
            ),
            (
                TARGET,
                "transfer",
                serde_json::json!([{"scval": 1}]),
                "multicall.invalid_args_json",
                "inner[2]: args encoding failed: inner[2] arg[0]: scval must be a base64 XDR \
                 string",
            ),
        ] {
            let invocation = MulticallInvocation {
                target_contract: target_contract.to_owned(),
                fn_name: fn_name.to_owned(),
                args_json,
            };
            let (check, error) = bundle_call(2, &invocation).unwrap_err();
            let (deny_wire_code, error) = invalid_call_refusal(2, check, error);
            assert_eq!(deny_wire_code, code, "{check:?}");
            match error {
                SaError::MulticallFailed {
                    phase: "build",
                    redacted_reason,
                    post_submit_kind: None,
                } => assert_eq!(redacted_reason, reason, "{check:?}"),
                other => panic!("expected a build refusal, got {other:?}"),
            }
        }
    }

    // ── MulticallRegistry ─────────────────────────────────────────────────────

    /// `register` accepts an entry with the correct `MULTICALL_WASM_SHA256`.
    #[test]
    fn registry_register_accepts_correct_sha() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let entry = MulticallRegistryEntry {
            network_passphrase: "Test SDF Network ; September 2015".to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        };
        reg.register(entry).expect("register should succeed");
        let looked_up = reg
            .lookup("Test SDF Network ; September 2015")
            .expect("lookup ok")
            .expect("entry present");
        assert_eq!(looked_up.wasm_sha256, MULTICALL_WASM_SHA256);
    }

    /// `register` refuses an entry with a wrong SHA (binary-const trust-anchor).
    #[test]
    fn registry_register_refuses_wrong_sha() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let entry = MulticallRegistryEntry {
            network_passphrase: "Test SDF Network ; September 2015".to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
                .to_owned(),
        };
        let err = reg.register(entry).unwrap_err();
        assert_eq!(err.wire_code(), "sa.multicall_sha256_drift");
    }

    /// `lookup` returns `None` for an unregistered network.
    #[test]
    fn registry_lookup_none_for_unknown_network() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let reg = MulticallRegistry::load(&path).expect("load");
        let result = reg.lookup("Unknown Network").expect("lookup ok");
        assert!(result.is_none());
    }

    /// `lookup` returns `Err(MulticallSha256Drift)` when stored SHA != binary const.
    #[test]
    fn registry_lookup_refuses_sha_drift() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");

        // Manually insert an entry with wrong SHA (bypassing register-time check
        // to simulate a post-registration binary upgrade scenario).
        reg.entries.push(MulticallRegistryEntry {
            network_passphrase: "Test SDF Network ; September 2015".to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
                .to_owned(),
        });

        let err = reg.lookup("Test SDF Network ; September 2015").unwrap_err();
        assert_eq!(err.wire_code(), "sa.multicall_sha256_drift");
    }

    /// `unregister` removes the entry and returns it.
    #[test]
    fn registry_unregister_returns_entry() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let passphrase = "Test SDF Network ; September 2015";
        reg.entries.push(MulticallRegistryEntry {
            network_passphrase: passphrase.to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        });
        let removed = reg.unregister(passphrase).expect("unregister ok");
        assert_eq!(removed.network_passphrase, passphrase);
        assert!(reg.lookup(passphrase).expect("lookup ok").is_none());
    }

    /// `unregister` returns `MulticallRegistryEntryNotFound` for a missing network.
    #[test]
    fn registry_unregister_missing_entry_fails() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let err = reg
            .unregister("Test SDF Network ; September 2015")
            .unwrap_err();
        assert_eq!(err.wire_code(), "sa.multicall_registry_entry_not_found");
    }

    /// `load` tolerates malformed entries and accumulates `partial_load_warnings`.
    #[test]
    fn registry_load_tolerates_malformed_entries() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");

        // Write a TOML with one valid and one invalid entry. Both carry the
        // pinned digest, so the invalid address is the only cause of a warning.
        std::fs::write(
            &path,
            format!(
                r#"
[multicall.testnet]
network_passphrase = "Test SDF Network ; September 2015"
address = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
wasm_sha256 = "{MULTICALL_WASM_SHA256}"

[multicall.bad-entry]
network_passphrase = "Bad Network"
address = "CREDMARKER7"
wasm_sha256 = "{MULTICALL_WASM_SHA256}"
"#
            ),
        )
        .expect("write toml");

        let reg = MulticallRegistry::load(&path).expect("load should not fail");
        // One valid entry loaded, one warning for the bad entry.
        assert_eq!(reg.entries.len(), 1, "expected 1 valid entry");
        assert_eq!(
            reg.partial_load_warnings.len(),
            1,
            "expected 1 load warning"
        );
        let warning = &reg.partial_load_warnings[0];
        assert_eq!(warning.network_safename, "bad-entry");
        assert_eq!(warning.reason, "address must be a C-strkey");
        assert!(!format!("{warning:?}").contains("CREDMARKER7"));
    }

    // ── cross_rpc_compare_simulate_responses ──────────────────────────────────

    fn simulated_auth_entry(nonce: i64, expiration: u32) -> stellar_xdr::SorobanAuthorizationEntry {
        simulated_auth_entry_at(1, nonce, expiration)
    }

    /// An address-credential entry whose credential address is the contract
    /// with every id byte equal to `address`.
    fn simulated_auth_entry_at(
        address: u8,
        nonce: i64,
        expiration: u32,
    ) -> stellar_xdr::SorobanAuthorizationEntry {
        use stellar_xdr::{
            ContractId, Hash, InvokeContractArgs, ScAddress, SorobanAddressCredentials,
            SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
            SorobanCredentials,
        };
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: ScAddress::Contract(ContractId(Hash([address; 32]))),
                nonce,
                signature_expiration_ledger: expiration,
                signature: ScVal::Void,
            }),
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([2; 32]))),
                    function_name: "exec".try_into().unwrap(),
                    args: vec![ScVal::U32(1)].try_into().unwrap(),
                }),
                sub_invocations: vec![].try_into().unwrap(),
            },
        }
    }

    fn simulated_response(
        auth: &[stellar_xdr::SorobanAuthorizationEntry],
        data: &stellar_xdr::SorobanTransactionData,
    ) -> stellar_rpc_client::SimulateTransactionResponse {
        simulated_response_with_fee(auth, data, 1000)
    }

    fn simulated_response_with_fee(
        auth: &[stellar_xdr::SorobanAuthorizationEntry],
        data: &stellar_xdr::SorobanTransactionData,
        min_resource_fee: u64,
    ) -> stellar_rpc_client::SimulateTransactionResponse {
        use stellar_xdr::{Limits, WriteXdr};
        let auth: Vec<_> = auth
            .iter()
            .map(|entry| entry.to_xdr_base64(Limits::none()).unwrap())
            .collect();
        serde_json::from_value(serde_json::json!({
            "latestLedger": 100,
            "minResourceFee": min_resource_fee.to_string(),
            "transactionData": data.to_xdr_base64(Limits::none()).unwrap(),
            "results": [{"auth": auth, "xdr": ScVal::Void.to_xdr_base64(Limits::none()).unwrap()}],
        }))
        .unwrap()
    }

    /// The temporary nonce key the host records for an address credential.
    fn simulated_nonce_key(
        entry: &stellar_xdr::SorobanAuthorizationEntry,
    ) -> stellar_xdr::LedgerKey {
        use stellar_xdr::{
            ContractDataDurability, LedgerKey, LedgerKeyContractData, ScNonceKey,
            SorobanCredentials,
        };
        let SorobanCredentials::Address(credentials) = &entry.credentials else {
            panic!("fixture requires address credentials");
        };
        LedgerKey::ContractData(LedgerKeyContractData {
            contract: credentials.address.clone(),
            key: ScVal::LedgerKeyNonce(ScNonceKey {
                nonce: credentials.nonce,
            }),
            durability: ContractDataDurability::Temporary,
        })
    }

    /// Transaction data whose read-write footprint holds `keys` in order.
    fn simulated_read_write_data(
        keys: Vec<stellar_xdr::LedgerKey>,
    ) -> stellar_xdr::SorobanTransactionData {
        let mut data = stellar_xdr::SorobanTransactionData::default();
        data.resources.footprint.read_write = keys.try_into().unwrap();
        data
    }

    fn simulated_nonce_data(
        entry: &stellar_xdr::SorobanAuthorizationEntry,
    ) -> stellar_xdr::SorobanTransactionData {
        simulated_read_write_data(vec![simulated_nonce_key(entry)])
    }

    fn assert_rpc_divergence(
        primary: &stellar_rpc_client::SimulateTransactionResponse,
        secondary: &stellar_rpc_client::SimulateTransactionResponse,
        reason_fragment: &str,
    ) {
        let error = cross_rpc_compare_simulate_responses(primary, secondary).unwrap_err();
        assert!(
            matches!(
                error,
                SaError::MulticallFailed { phase: "rpc_divergence", ref redacted_reason, .. }
                    if redacted_reason.contains(reason_fragment)
            ),
            "{error:?}"
        );
    }

    /// Simulation nonces and expiration ledgers vary independently of the invocation tree.
    #[test]
    fn cross_rpc_simulation_nonce_and_expiration_agree() {
        let primary_entry = simulated_auth_entry(123, 200);
        let secondary_entry = simulated_auth_entry(456, 300);
        let data = stellar_xdr::SorobanTransactionData::default();
        let primary = simulated_response(std::slice::from_ref(&primary_entry), &data);
        let secondary = simulated_response(std::slice::from_ref(&secondary_entry), &data);
        assert!(cross_rpc_compare_simulate_responses(&primary, &secondary).is_ok());
        assert_eq!(primary.results().unwrap()[0].auth, vec![primary_entry]);
        assert_eq!(secondary.results().unwrap()[0].auth, vec![secondary_entry]);
    }

    /// Signature placeholders are excluded from the simulation comparison.
    #[test]
    fn cross_rpc_simulation_signature_placeholders_agree() {
        let primary_entry = simulated_auth_entry(123, 200);
        let mut secondary_entry = primary_entry.clone();
        if let stellar_xdr::SorobanCredentials::Address(credentials) =
            &mut secondary_entry.credentials
        {
            credentials.signature = ScVal::Bytes(vec![1, 2, 3].try_into().unwrap());
        }
        let data = stellar_xdr::SorobanTransactionData::default();
        let primary = simulated_response(&[primary_entry], &data);
        let secondary = simulated_response(&[secondary_entry], &data);
        assert!(cross_rpc_compare_simulate_responses(&primary, &secondary).is_ok());
    }

    /// Every root argument remains bound by the comparison.
    #[test]
    fn cross_rpc_simulation_root_argument_diverges() {
        let primary_entry = simulated_auth_entry(123, 200);
        let mut secondary_entry = primary_entry.clone();
        let stellar_xdr::SorobanAuthorizedFunction::ContractFn(function) =
            &mut secondary_entry.root_invocation.function
        else {
            panic!("fixture requires contract invocation");
        };
        function.args = vec![ScVal::U32(2)].try_into().unwrap();
        let data = stellar_xdr::SorobanTransactionData::default();
        let primary = simulated_response(&[primary_entry], &data);
        let secondary = simulated_response(&[secondary_entry], &data);
        assert_rpc_divergence(&primary, &secondary, "tree disagreement");
    }

    /// Each sub-invocation remains bound by the comparison.
    #[test]
    fn cross_rpc_simulation_extra_sub_invocation_diverges() {
        let primary_entry = simulated_auth_entry(123, 200);
        let mut secondary_entry = primary_entry.clone();
        secondary_entry.root_invocation.sub_invocations =
            vec![primary_entry.root_invocation.clone()]
                .try_into()
                .unwrap();
        let data = stellar_xdr::SorobanTransactionData::default();
        let primary = simulated_response(&[primary_entry], &data);
        let secondary = simulated_response(&[secondary_entry], &data);
        assert_rpc_divergence(&primary, &secondary, "tree disagreement");
    }

    /// Credential addresses and credential types remain exact.
    #[test]
    fn cross_rpc_simulation_credential_address_and_type_diverge() {
        use stellar_xdr::{ContractId, Hash, ScAddress, SorobanCredentials};
        let primary_entry = simulated_auth_entry(123, 200);
        let mut secondary_entry = primary_entry.clone();
        if let SorobanCredentials::Address(credentials) = &mut secondary_entry.credentials {
            credentials.address = ScAddress::Contract(ContractId(Hash([3; 32])));
        }
        let data = stellar_xdr::SorobanTransactionData::default();
        let primary = simulated_response(&[primary_entry], &data);
        let secondary = simulated_response(std::slice::from_ref(&secondary_entry), &data);
        assert_rpc_divergence(&primary, &secondary, "tree disagreement");
        secondary_entry.credentials = SorobanCredentials::SourceAccount;
        let secondary = simulated_response(&[secondary_entry], &data);
        assert_rpc_divergence(&primary, &secondary, "tree disagreement");
    }

    /// Entry ordering is irrelevant, and source-account invocation trees remain exact.
    #[test]
    fn cross_rpc_simulation_source_account_tree_and_entry_order() {
        let address = simulated_auth_entry(123, 200);
        let mut source = address.clone();
        source.credentials = stellar_xdr::SorobanCredentials::SourceAccount;
        let data = stellar_xdr::SorobanTransactionData::default();
        let primary = simulated_response(&[address.clone(), source.clone()], &data);
        let secondary = simulated_response(&[source.clone(), address.clone()], &data);
        assert!(cross_rpc_compare_simulate_responses(&primary, &secondary).is_ok());
        source.root_invocation.sub_invocations =
            vec![address.root_invocation.clone()].try_into().unwrap();
        let secondary = simulated_response(&[source, address], &data);
        assert_rpc_divergence(&primary, &secondary, "tree disagreement");
    }

    /// The host's temporary nonce footprint varies with the recorded credential nonce.
    #[test]
    fn cross_rpc_simulation_consumed_nonce_footprints_agree() {
        let primary_entry = simulated_auth_entry(123, 200);
        let secondary_entry = simulated_auth_entry(456, 300);
        let primary_data = simulated_nonce_data(&primary_entry);
        let secondary_data = simulated_nonce_data(&secondary_entry);
        let primary = simulated_response(&[primary_entry], &primary_data);
        let secondary = simulated_response(&[secondary_entry], &secondary_data);
        assert!(cross_rpc_compare_simulate_responses(&primary, &secondary).is_ok());
        assert_eq!(primary.transaction_data().unwrap(), primary_data);
        assert_eq!(secondary.transaction_data().unwrap(), secondary_data);
    }

    /// Transaction resources and ordinary footprint keys remain byte-exact.
    #[test]
    fn cross_rpc_simulation_transaction_data_diverges() {
        use stellar_xdr::{Hash, LedgerKey, LedgerKeyContractCode};
        let entry = simulated_auth_entry(123, 200);
        let data = simulated_nonce_data(&entry);
        let primary = simulated_response(std::slice::from_ref(&entry), &data);
        let mut resource_change = data.clone();
        resource_change.resources.instructions += 1;
        let mut fee_change = data.clone();
        fee_change.resource_fee += 1;
        let mut footprint_change = data;
        footprint_change.resources.footprint.read_only =
            vec![LedgerKey::ContractCode(LedgerKeyContractCode {
                hash: Hash([9; 32]),
            })]
            .try_into()
            .unwrap();
        for changed in [resource_change, fee_change, footprint_change] {
            let secondary = simulated_response(std::slice::from_ref(&entry), &changed);
            assert_rpc_divergence(&primary, &secondary, "transaction_data");
        }
    }

    /// The divergence refusal for one changed part of the transaction data.
    ///
    /// The primary and secondary simulations share the authorization entry and
    /// differ only in what `change` alters.
    fn transaction_data_divergence(
        change: impl FnOnce(&mut stellar_xdr::SorobanTransactionData),
    ) -> String {
        let entry = simulated_auth_entry(123, 200);
        let data = simulated_nonce_data(&entry);
        let primary = simulated_response(std::slice::from_ref(&entry), &data);
        let mut changed = data;
        change(&mut changed);
        let secondary = simulated_response(std::slice::from_ref(&entry), &changed);
        divergence_reason(&primary, &secondary)
    }

    fn divergence_reason(
        primary: &stellar_rpc_client::SimulateTransactionResponse,
        secondary: &stellar_rpc_client::SimulateTransactionResponse,
    ) -> String {
        match cross_rpc_compare_simulate_responses(primary, secondary) {
            Err(SaError::MulticallFailed {
                phase: "rpc_divergence",
                redacted_reason,
                ..
            }) => {
                assert!(
                    !redacted_reason.chars().any(|c| c.is_ascii_digit()),
                    "the refusal carries no value: {redacted_reason}"
                );
                redacted_reason
            }
            other => panic!("expected an rpc_divergence refusal, got {other:?}"),
        }
    }

    const TRANSACTION_DATA_DIVERGES: &str =
        "transaction_data diverges between primary and secondary RPC: ";

    /// A differing footprint key is named `footprint`.
    #[test]
    fn cross_rpc_divergence_names_the_footprint() {
        use stellar_xdr::{Hash, LedgerKey, LedgerKeyContractCode};
        let reason = transaction_data_divergence(|data| {
            data.resources.footprint.read_only =
                vec![LedgerKey::ContractCode(LedgerKeyContractCode {
                    hash: Hash([9; 32]),
                })]
                .try_into()
                .unwrap();
        });
        assert_eq!(reason, format!("{TRANSACTION_DATA_DIVERGES}footprint"));
    }

    /// A differing archived-entry extension indexes the footprint and is named
    /// `footprint`.
    #[test]
    fn cross_rpc_divergence_names_the_archived_entries_as_the_footprint() {
        use stellar_xdr::{SorobanResourcesExtV0, SorobanTransactionDataExt};
        let reason = transaction_data_divergence(|data| {
            data.ext = SorobanTransactionDataExt::V1(SorobanResourcesExtV0 {
                archived_soroban_entries: vec![0].try_into().unwrap(),
            });
        });
        assert_eq!(reason, format!("{TRANSACTION_DATA_DIVERGES}footprint"));
    }

    /// A differing instruction budget is named `instructions`.
    #[test]
    fn cross_rpc_divergence_names_the_instructions() {
        let reason = transaction_data_divergence(|data| data.resources.instructions += 1);
        assert_eq!(reason, format!("{TRANSACTION_DATA_DIVERGES}instructions"));
    }

    /// A differing disk read budget is named `read bytes`.
    #[test]
    fn cross_rpc_divergence_names_the_read_bytes() {
        let reason = transaction_data_divergence(|data| data.resources.disk_read_bytes += 1);
        assert_eq!(reason, format!("{TRANSACTION_DATA_DIVERGES}read bytes"));
    }

    /// A differing write budget is named `write bytes`.
    #[test]
    fn cross_rpc_divergence_names_the_write_bytes() {
        let reason = transaction_data_divergence(|data| data.resources.write_bytes += 1);
        assert_eq!(reason, format!("{TRANSACTION_DATA_DIVERGES}write bytes"));
    }

    /// A resource fee beyond the tolerance is named `resource fee`.
    #[test]
    fn cross_rpc_divergence_names_the_resource_fee() {
        let reason = transaction_data_divergence(|data| {
            data.resource_fee = data.resource_fee.saturating_mul(2).saturating_add(1_000);
        });
        assert_eq!(reason, format!("{TRANSACTION_DATA_DIVERGES}resource fee"));
    }

    /// The transaction-data comparison for two resource fees under one
    /// authorization entry and one footprint.
    fn resource_fee_comparison(
        primary_fee: i64,
        secondary_fee: i64,
    ) -> (
        stellar_rpc_client::SimulateTransactionResponse,
        stellar_rpc_client::SimulateTransactionResponse,
    ) {
        let entry = simulated_auth_entry(123, 200);
        let mut primary_data = simulated_nonce_data(&entry);
        primary_data.resource_fee = primary_fee;
        let mut secondary_data = simulated_nonce_data(&entry);
        secondary_data.resource_fee = secondary_fee;
        (
            simulated_response(std::slice::from_ref(&entry), &primary_data),
            simulated_response(std::slice::from_ref(&entry), &secondary_data),
        )
    }

    /// A resource fee 4 percent apart passes, since its rent component depends
    /// on the ledger at which each endpoint simulates.
    #[test]
    fn cross_rpc_resource_fee_within_the_tolerance_passes() {
        let (primary, secondary) = resource_fee_comparison(10_000, 10_400);
        assert!(cross_rpc_compare_simulate_responses(&primary, &secondary).is_ok());
    }

    /// A resource fee 6 percent apart is named `resource fee`.
    #[test]
    fn cross_rpc_resource_fee_beyond_the_tolerance_is_named() {
        let (primary, secondary) = resource_fee_comparison(10_000, 10_600);
        assert_eq!(
            divergence_reason(&primary, &secondary),
            format!("{TRANSACTION_DATA_DIVERGES}resource fee")
        );
    }

    /// Every differing part is named, in the fixed order.
    #[test]
    fn cross_rpc_divergence_names_every_differing_part() {
        use stellar_xdr::{Hash, LedgerKey, LedgerKeyContractCode};
        let reason = transaction_data_divergence(|data| {
            data.resources.footprint.read_only =
                vec![LedgerKey::ContractCode(LedgerKeyContractCode {
                    hash: Hash([9; 32]),
                })]
                .try_into()
                .unwrap();
            data.resources.instructions += 1;
            data.resources.disk_read_bytes += 1;
            data.resources.write_bytes += 1;
            data.resource_fee = data.resource_fee.saturating_mul(2).saturating_add(1_000);
        });
        assert_eq!(
            reason,
            format!(
                "{TRANSACTION_DATA_DIVERGES}footprint, instructions, read bytes, write bytes, resource fee"
            )
        );
    }

    /// A minimum resource fee beyond the tolerance is named `min resource fee`.
    #[test]
    fn cross_rpc_divergence_names_the_min_resource_fee() {
        let entry = simulated_auth_entry(123, 200);
        let data = simulated_nonce_data(&entry);
        let primary = simulated_response_with_fee(std::slice::from_ref(&entry), &data, 1000);
        let secondary = simulated_response_with_fee(std::slice::from_ref(&entry), &data, 2000);
        assert_eq!(
            divergence_reason(&primary, &secondary),
            "min resource fee diverges between primary and secondary RPC beyond the tolerance"
        );
    }

    /// A nonce key must match its simulation's credential address, nonce, and durability.
    #[test]
    fn cross_rpc_simulation_unmatched_nonce_footprints_diverge() {
        use stellar_xdr::{ContractDataDurability, ContractId, Hash, LedgerKey, ScAddress};
        let entry = simulated_auth_entry(123, 200);
        let data = simulated_nonce_data(&entry);
        let primary = simulated_response(std::slice::from_ref(&entry), &data);
        let mut changed_address = data.resources.footprint.read_write[0].clone();
        if let LedgerKey::ContractData(key) = &mut changed_address {
            key.contract = ScAddress::Contract(ContractId(Hash([3; 32])));
        }
        let mut changed_durability = data.resources.footprint.read_write[0].clone();
        if let LedgerKey::ContractData(key) = &mut changed_durability {
            key.durability = ContractDataDurability::Persistent;
        }
        let mut changed_nonce = data.resources.footprint.read_write[0].clone();
        if let LedgerKey::ContractData(key) = &mut changed_nonce {
            key.key = ScVal::LedgerKeyNonce(stellar_xdr::ScNonceKey { nonce: 0 });
        }
        for key in [changed_address, changed_durability, changed_nonce] {
            let mut changed = data.clone();
            changed.resources.footprint.read_write = vec![key].try_into().unwrap();
            let secondary = simulated_response(std::slice::from_ref(&entry), &changed);
            assert_rpc_divergence(&primary, &secondary, "nonce key");
        }
    }

    /// Nonce-key counts and access modes remain exact after normalization.
    #[test]
    fn cross_rpc_simulation_nonce_key_count_and_access_mode_diverge() {
        let entry = simulated_auth_entry(123, 200);
        let data = simulated_nonce_data(&entry);
        let primary = simulated_response(std::slice::from_ref(&entry), &data);
        let mut missing = data.clone();
        missing.resources.footprint.read_write = vec![].try_into().unwrap();
        let mut extra = data.clone();
        extra.resources.footprint.read_write = vec![
            data.resources.footprint.read_write[0].clone(),
            data.resources.footprint.read_write[0].clone(),
        ]
        .try_into()
        .unwrap();
        let mut read_only = missing.clone();
        read_only.resources.footprint.read_only = data.resources.footprint.read_write;
        for changed in [missing, extra, read_only] {
            let secondary = simulated_response(std::slice::from_ref(&entry), &changed);
            assert_rpc_divergence(&primary, &secondary, "transaction_data");
        }
    }

    /// An authorization entry added on one side, or removed from it, diverges.
    #[test]
    fn cross_rpc_simulation_added_or_removed_auth_entry_diverges() {
        let entry = simulated_auth_entry(123, 200);
        let other = simulated_auth_entry_at(3, 456, 200);
        let data = stellar_xdr::SorobanTransactionData::default();
        let one = simulated_response(std::slice::from_ref(&entry), &data);
        let two = simulated_response(&[entry, other], &data);
        let none = simulated_response(&[], &data);
        assert_rpc_divergence(&one, &two, "tree disagreement");
        assert_rpc_divergence(&two, &one, "tree disagreement");
        assert_rpc_divergence(&one, &none, "tree disagreement");
    }

    /// An ordinary read-write contract-data key stays byte-exact while the
    /// nonce keys beside it normalize.
    #[test]
    fn cross_rpc_simulation_ordinary_read_write_key_diverges() {
        use stellar_xdr::{
            ContractDataDurability, ContractId, Hash, LedgerKey, LedgerKeyContractData, ScAddress,
        };
        let balance_key = |value: u32| {
            LedgerKey::ContractData(LedgerKeyContractData {
                contract: ScAddress::Contract(ContractId(Hash([5; 32]))),
                key: ScVal::U32(value),
                durability: ContractDataDurability::Temporary,
            })
        };
        let primary_entry = simulated_auth_entry(123, 200);
        let secondary_entry = simulated_auth_entry(456, 300);
        let primary = simulated_response(
            std::slice::from_ref(&primary_entry),
            &simulated_read_write_data(vec![simulated_nonce_key(&primary_entry), balance_key(1)]),
        );
        let data_with = |value: u32| {
            simulated_read_write_data(vec![
                simulated_nonce_key(&secondary_entry),
                balance_key(value),
            ])
        };
        let agreeing = simulated_response(std::slice::from_ref(&secondary_entry), &data_with(1));
        assert!(cross_rpc_compare_simulate_responses(&primary, &agreeing).is_ok());
        let changed = simulated_response(std::slice::from_ref(&secondary_entry), &data_with(2));
        assert_rpc_divergence(&primary, &changed, "transaction_data");
    }

    /// Each nonce key matches its own credential by address and nonce together.
    #[test]
    fn cross_rpc_simulation_two_credentials_match_their_own_nonce_keys() {
        let nonce_data = |auth: &[stellar_xdr::SorobanAuthorizationEntry]| {
            simulated_read_write_data(auth.iter().map(simulated_nonce_key).collect())
        };
        let primary_auth = [
            simulated_auth_entry_at(1, 11, 200),
            simulated_auth_entry_at(3, 22, 200),
        ];
        let secondary_auth = [
            simulated_auth_entry_at(1, 33, 300),
            simulated_auth_entry_at(3, 44, 300),
        ];
        let primary = simulated_response(&primary_auth, &nonce_data(&primary_auth));
        let secondary = simulated_response(&secondary_auth, &nonce_data(&secondary_auth));
        assert!(cross_rpc_compare_simulate_responses(&primary, &secondary).is_ok());

        // The first credential's key carries the second credential's nonce.
        let crossed = simulated_read_write_data(vec![
            simulated_nonce_key(&simulated_auth_entry_at(1, 44, 300)),
            simulated_nonce_key(&secondary_auth[1]),
        ]);
        let secondary = simulated_response(&secondary_auth, &crossed);
        assert_rpc_divergence(&primary, &secondary, "nonce key");
    }

    // ── cross_rpc_compare_wasm_hashes ─────────────────────────────────────────

    /// All four legs agreeing on the binary const returns `Ok(())`.
    #[test]
    fn cross_rpc_compare_wasm_hashes_all_agree_ok() {
        let result = cross_rpc_compare_wasm_hashes(
            MULTICALL_WASM_SHA256,
            MULTICALL_WASM_SHA256,
            MULTICALL_WASM_SHA256,
        );
        assert!(result.is_ok(), "four legs agreeing should be Ok");
    }

    /// Registry leg disagreeing returns `MulticallFailed { phase: "rpc_divergence" }`.
    #[test]
    fn cross_rpc_compare_wasm_hashes_registry_drift_fails() {
        let err = cross_rpc_compare_wasm_hashes(
            "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234",
            MULTICALL_WASM_SHA256,
            MULTICALL_WASM_SHA256,
        )
        .unwrap_err();
        if let SaError::MulticallFailed { phase, .. } = err {
            assert_eq!(phase, "rpc_divergence");
        } else {
            panic!("expected MulticallFailed");
        }
    }

    // ── validate_soroban_symbol ───────────────────────────────────────────────

    #[test]
    fn validate_soroban_symbol_valid_names_accepted() {
        assert!(validate_soroban_symbol("transfer").is_ok());
        assert!(validate_soroban_symbol("exec").is_ok());
        assert!(validate_soroban_symbol("my_fn_01").is_ok());
    }

    #[test]
    fn validate_soroban_symbol_empty_rejected() {
        assert!(validate_soroban_symbol("").is_err());
    }

    #[test]
    fn validate_soroban_symbol_too_long_rejected() {
        assert!(validate_soroban_symbol(&"a".repeat(33)).is_err());
    }

    #[test]
    fn validate_soroban_symbol_special_chars_rejected() {
        assert!(validate_soroban_symbol("fn-name").is_err()); // hyphen not allowed
        assert!(validate_soroban_symbol("fn name").is_err()); // space not allowed
    }

    // ── From<&MulticallRegistryEntry> for RawMulticallEntry ───────────────────

    /// `From<&MulticallRegistryEntry>` produces a `RawMulticallEntry` with
    /// identical field values: the conversion is a field-wise clone.
    #[test]
    fn raw_multicall_entry_from_registry_entry_copies_fields() {
        let entry = MulticallRegistryEntry {
            network_passphrase: "Test SDF Network ; September 2015".to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        };
        let raw = RawMulticallEntry::from(&entry);
        assert_eq!(raw.network_passphrase, entry.network_passphrase);
        assert_eq!(raw.address, entry.address);
        assert_eq!(raw.wasm_sha256, entry.wasm_sha256);
    }

    /// An unreadable registry path is refused with the check; the refusal
    /// keeps the I/O source and holds the path in no rendered form.
    #[test]
    fn registry_io_refusal_holds_no_path() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("credmarker7");
        std::fs::create_dir(&path).expect("directory");

        let Err(error) = MulticallRegistry::load(&path) else {
            panic!("a directory must be refused");
        };

        assert_eq!(
            error.to_string(),
            "networks.toml must be a readable file with a writable parent directory; correct \
             the registry path and retry."
        );
        assert!(
            std::error::Error::source(&error).is_some(),
            "the I/O source stays attached"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&error, "credmarker7");
        let json = serde_json::to_string(&error).unwrap();
        assert!(!json.contains("credmarker7"), "{json}");
    }

    /// A registry hash other than the binary pin is refused at lookup and at
    /// registration with the check, holding the hash in no rendered form.
    #[test]
    fn multicall_pin_refusals_hold_no_registry_hash() {
        const REFUSED: &str = "6372656463726564637265646372656463726564637265646372656463726564";
        const NETWORK: &str = "Test SDF Network ; September 2015";
        const ADDRESS: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let entry = || MulticallRegistryEntry {
            network_passphrase: NETWORK.to_owned(),
            address: ADDRESS.to_owned(),
            wasm_sha256: REFUSED.to_owned(),
        };

        let mut lookup_registry = MulticallRegistry::load(&path).expect("load");
        lookup_registry.entries.push(entry());
        let lookup_error = lookup_registry.lookup(NETWORK).unwrap_err();
        let mut register_registry = MulticallRegistry::load(&path).expect("load");
        let register_error = register_registry.register(entry()).unwrap_err();

        for error in [lookup_error, register_error] {
            assert_eq!(
                error.to_string(),
                "wasm_sha256 must match MULTICALL_WASM_SHA256; verify the router deployment and \
                 correct the registry hash."
            );
            let forms = format!("{error:?}\n{}", serde_json::to_string(&error).unwrap());
            assert!(!forms.contains(REFUSED), "{forms}");
        }
    }

    // ── load: TOML parse error ────────────────────────────────────────────────

    /// A file that is not valid TOML returns `SaError::NetworksTomlParse`.
    #[test]
    fn registry_load_invalid_toml_returns_parse_error() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        std::fs::write(&path, "not valid [ toml !! \x00").expect("write");
        let err = MulticallRegistry::load(&path).unwrap_err();
        assert_eq!(err.wire_code(), "sa.networks_toml_parse");
    }

    // ── load: invalid SHA-256 hex entry (not 64 hex chars) ───────────────────

    /// An entry with invalid hex wasm_sha256 is skipped and produces a warning.
    #[test]
    fn registry_load_invalid_sha256_hex_skipped_with_warning() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        std::fs::write(
            &path,
            r#"
[multicall.badsha]
network_passphrase = "Bad SHA Network"
address = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
wasm_sha256 = "CREDMARKER7"
"#,
        )
        .expect("write");
        let reg = MulticallRegistry::load(&path).expect("load should succeed");
        assert!(reg.entries.is_empty(), "invalid-sha entry must be skipped");
        assert_eq!(
            reg.partial_load_warnings.len(),
            1,
            "expected exactly 1 warning for invalid sha256 hex"
        );
        assert!(
            reg.partial_load_warnings[0]
                .reason
                .contains("wasm_sha256 must be 64 hex characters"),
            "warning reason must state the expected SHA-256 form"
        );
        assert!(!format!("{:?}", reg.partial_load_warnings).contains("CREDMARKER7"));
    }

    // ── load: sha drift (valid 64-char hex but != MULTICALL_WASM_SHA256) ─────

    /// An entry with a syntactically valid 64-char hex SHA that differs from
    /// `MULTICALL_WASM_SHA256` is LOADED (lookup will refuse) with a warning.
    #[test]
    fn registry_load_sha_drift_entry_loaded_with_warning_and_lookup_refuses() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let drifted_sha = "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234";
        std::fs::write(
            &path,
            format!(
                r#"
[multicall.driftnet]
network_passphrase = "Drift Network"
address = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
wasm_sha256 = "{drifted_sha}"
"#
            ),
        )
        .expect("write");
        let reg = MulticallRegistry::load(&path).expect("load should succeed");
        // Entry must be loaded (not skipped) despite SHA drift.
        assert_eq!(reg.entries.len(), 1, "sha-drift entry must still be loaded");
        // A warning must be produced.
        assert_eq!(
            reg.partial_load_warnings.len(),
            1,
            "expected exactly 1 warning for sha drift"
        );
        assert!(
            reg.partial_load_warnings[0]
                .reason
                .contains("lookup will refuse"),
            "warning must indicate lookup will refuse"
        );
        // lookup must refuse with MulticallSha256Drift.
        let err = reg.lookup("Drift Network").unwrap_err();
        assert_eq!(err.wire_code(), "sa.multicall_sha256_drift");
    }

    // ── register: idempotent re-register with same SHA ────────────────────────

    /// Re-registering an entry with the correct SHA and same network passphrase
    /// is idempotent: the entry count stays at 1 and the operation returns `Ok`.
    #[test]
    fn registry_register_idempotent_same_sha_does_not_duplicate() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let passphrase = "Test SDF Network ; September 2015";
        let entry = MulticallRegistryEntry {
            network_passphrase: passphrase.to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        };
        reg.register(entry.clone()).expect("first register ok");
        reg.register(entry)
            .expect("second register ok (idempotent)");
        assert_eq!(
            reg.entries.len(),
            1,
            "idempotent re-register must not duplicate the entry"
        );
    }

    // ── unregister_force: passphrase match ───────────────────────────────────

    /// `unregister_force` locates an entry via the derived safename and returns
    /// a `RawEntry` with the correct fields.
    #[test]
    fn registry_unregister_force_by_safename_returns_raw_entry() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let passphrase = "Test SDF Network ; September 2015";
        let addr = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        reg.entries.push(MulticallRegistryEntry {
            network_passphrase: passphrase.to_owned(),
            address: addr.to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        });
        // The safename derived from the passphrase is what `unregister_force` expects.
        let safename = network_safename_from_passphrase(passphrase);
        let raw = reg
            .unregister_force(&safename)
            .expect("unregister_force ok");
        assert_eq!(raw.network_safename, safename);
        assert_eq!(raw.address, addr);
        assert_eq!(raw.network_passphrase, passphrase);
        assert!(reg.entries.is_empty(), "entry must be removed");
    }

    /// `unregister_force` on a missing entry returns
    /// `SaError::MulticallRegistryEntryNotFound`.
    #[test]
    fn registry_unregister_force_missing_entry_fails() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let err = reg.unregister_force("nonexistent-safename").unwrap_err();
        assert_eq!(err.wire_code(), "sa.multicall_registry_entry_not_found");
    }

    // ── save + load round-trip ────────────────────────────────────────────────

    /// `save` followed by `load` on the same path round-trips the entry without
    /// data loss. On Unix, `save` creates the missing parent directory with
    /// mode `0700` and writes the file with mode `0600`.
    #[test]
    fn registry_save_and_load_round_trip() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("nested-config").join("networks.toml");
        let passphrase = "Test SDF Network ; September 2015";
        let addr = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

        let mut reg = MulticallRegistry::load(&path).expect("initial load of absent file");
        reg.entries.push(MulticallRegistryEntry {
            network_passphrase: passphrase.to_owned(),
            address: addr.to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        });
        reg.save().expect("save ok");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &std::path::Path| {
                std::fs::metadata(p).expect("metadata").permissions().mode() & 0o777
            };
            let parent = path.parent().expect("parent");
            assert_eq!(
                mode(parent),
                0o700,
                "save creates the parent with mode 0700"
            );
            assert_eq!(
                mode(&path),
                0o600,
                "save writes the registry with mode 0600"
            );
        }

        let reg2 = MulticallRegistry::load(&path).expect("reload after save");
        assert_eq!(reg2.entries.len(), 1, "one entry after round-trip");
        let e = &reg2.entries[0];
        assert_eq!(e.network_passphrase, passphrase);
        assert_eq!(e.address, addr);
        assert_eq!(e.wasm_sha256, MULTICALL_WASM_SHA256);
    }

    // ── config_path() ─────────────────────────────────────────────────────────

    /// `config_path()` returns the path the registry was loaded from.
    #[test]
    fn registry_config_path_returns_load_path() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let reg = MulticallRegistry::load(&path).expect("load");
        assert_eq!(reg.config_path(), path.as_path());
    }

    // ── MulticallRegistryHook impl ────────────────────────────────────────────

    /// `MulticallRegistryHook::lookup` returns `Some(())` for a registered network
    /// with a matching SHA and `None` for an absent network or SHA-drift entry.
    #[test]
    fn multicall_registry_hook_lookup_present_returns_some_absent_returns_none() {
        use stellar_agent_core::profile::loader::MulticallRegistryHook;

        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let passphrase = "Test SDF Network ; September 2015";
        reg.entries.push(MulticallRegistryEntry {
            network_passphrase: passphrase.to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        });

        // Present + correct SHA → Some(()).
        let hook_result = MulticallRegistryHook::lookup(&reg, passphrase);
        assert_eq!(
            hook_result,
            Some(()),
            "registered network with correct SHA must return Some(())"
        );

        // Absent network → None.
        let absent = MulticallRegistryHook::lookup(&reg, "Unknown Network");
        assert!(absent.is_none(), "absent network must return None");
    }

    /// `MulticallRegistryHook::lookup` returns `None` when the stored entry has
    /// a drifted SHA (drift is folded to None per the trait contract).
    #[test]
    fn multicall_registry_hook_lookup_sha_drift_folds_to_none() {
        use stellar_agent_core::profile::loader::MulticallRegistryHook;

        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        let passphrase = "Drift Network";
        reg.entries.push(MulticallRegistryEntry {
            network_passphrase: passphrase.to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: "abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234"
                .to_owned(),
        });

        // Drift (lookup returns Err) → hook folds to None.
        let result = MulticallRegistryHook::lookup(&reg, passphrase);
        assert!(
            result.is_none(),
            "sha-drift must fold to None in the hook (no Err propagation)"
        );
    }

    // ── cross_rpc_compare_wasm_hashes: primary and secondary drift ────────────

    /// Primary-RPC leg with wrong SHA returns `MulticallFailed { phase: "rpc_divergence" }`.
    #[test]
    fn cross_rpc_compare_wasm_hashes_primary_drift_fails() {
        let drifted = "0000000000000000000000000000000000000000000000000000000000000000";
        let err =
            cross_rpc_compare_wasm_hashes(MULTICALL_WASM_SHA256, drifted, MULTICALL_WASM_SHA256)
                .unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                ref redacted_reason,
                ..
            } => {
                assert_eq!(phase, "rpc_divergence");
                assert!(
                    redacted_reason.contains("primary-RPC"),
                    "error must mention primary-RPC: {redacted_reason}"
                );
            }
            other => panic!("expected MulticallFailed, got {other:?}"),
        }
    }

    /// Secondary-RPC leg with wrong SHA returns `MulticallFailed { phase: "rpc_divergence" }`.
    #[test]
    fn cross_rpc_compare_wasm_hashes_secondary_drift_fails() {
        let drifted = "ffff000000000000000000000000000000000000000000000000000000000000";
        let err =
            cross_rpc_compare_wasm_hashes(MULTICALL_WASM_SHA256, MULTICALL_WASM_SHA256, drifted)
                .unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                ref redacted_reason,
                ..
            } => {
                assert_eq!(phase, "rpc_divergence");
                assert!(
                    redacted_reason.contains("secondary-RPC"),
                    "error must mention secondary-RPC: {redacted_reason}"
                );
            }
            other => panic!("expected MulticallFailed, got {other:?}"),
        }
    }

    /// Each leg's refusal names the leg and the pinned hash's first eight hex
    /// characters, and no channel holds the refused hash, whole, as its first
    /// eight bytes or as its first eight hex characters: not the Display,
    /// Debug and source chain, the serialized form, or the MCP error envelope.
    /// The comparison emits no event.
    #[test]
    fn cross_rpc_compare_wasm_hashes_refusals_hold_no_refused_hash() {
        let refused: [u8; 32] = std::array::from_fn(|i| 0x3c ^ u8::try_from(i).unwrap());
        let refused = hex::encode(refused);
        let expected8 = &MULTICALL_WASM_SHA256[..8];
        for (leg, registry, primary, secondary) in [
            (
                "registry",
                refused.as_str(),
                MULTICALL_WASM_SHA256,
                MULTICALL_WASM_SHA256,
            ),
            (
                "primary-RPC",
                MULTICALL_WASM_SHA256,
                refused.as_str(),
                MULTICALL_WASM_SHA256,
            ),
            (
                "secondary-RPC",
                MULTICALL_WASM_SHA256,
                MULTICALL_WASM_SHA256,
                refused.as_str(),
            ),
        ] {
            let error = cross_rpc_compare_wasm_hashes(registry, primary, secondary).unwrap_err();
            let SaError::MulticallFailed {
                phase,
                redacted_reason,
                post_submit_kind: None,
            } = &error
            else {
                panic!("{leg}: expected MulticallFailed, got {error:?}");
            };
            assert_eq!(*phase, "rpc_divergence", "{leg}");
            assert_eq!(
                redacted_reason,
                &format!("{leg} leg must report the multicall router hash {expected8}")
            );
            let serialized = serde_json::to_string(&error).expect("the refusal serializes");
            let envelope =
                stellar_agent_core::Envelope::<()>::err_raw(error.wire_code(), error.to_string())
                    .to_json_pretty()
                    .expect("the MCP error envelope serializes");
            for marker in [&refused[..], &refused[..16], &refused[..8]] {
                stellar_agent_test_support::rejected_value::assert_no_marker(&error, marker);
                stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
                    &serialized,
                    marker,
                );
                stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
                    &envelope, marker,
                );
            }
        }
    }

    // ── check_numeric_tolerance ───────────────────────────────────────────────

    /// Both zero is always within tolerance (common for write_bytes in read-only ops).
    #[test]
    fn check_numeric_tolerance_both_zero_ok() {
        assert!(
            check_numeric_tolerance(0, 0).is_ok(),
            "both-zero must be Ok"
        );
    }

    /// Values differing by more than 5% produce `rpc_divergence`.
    /// primary=100, secondary=200 → diff=100, max=200, tolerance=10 → fails.
    #[test]
    fn check_numeric_tolerance_beyond_five_percent_fails() {
        let err = check_numeric_tolerance(100, 200).unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                ref redacted_reason,
                ..
            } => {
                assert_eq!(phase, "rpc_divergence");
                assert!(
                    redacted_reason.contains("min resource fee"),
                    "error must mention 'min resource fee': {redacted_reason}"
                );
            }
            other => panic!("expected MulticallFailed, got {other:?}"),
        }
    }

    /// Values differing by exactly 5% (at the tolerance boundary) pass.
    /// primary=100, secondary=105 → diff=5, max=105, tolerance=floor(105/20)=5 → ok.
    #[test]
    fn check_numeric_tolerance_at_boundary_passes() {
        // 105 - 100 = 5 = floor(105/20) = 5 → not strictly greater, so passes.
        assert!(
            check_numeric_tolerance(100, 105).is_ok(),
            "5% boundary case must pass"
        );
    }

    // ── is_valid_sha256_hex ───────────────────────────────────────────────────

    /// Valid 64-char lowercase hex passes.
    #[test]
    fn is_valid_sha256_hex_correct_lowercase_passes() {
        assert!(is_valid_sha256_hex(
            "267e94a092df01fa02ad4edf8320a98bd65e4d4d6575254ac9521cb65727f3d4"
        ));
    }

    /// A 64-char string containing uppercase hex letters passes (hex digits
    /// include A-F per `char::is_ascii_hexdigit`).
    #[test]
    fn is_valid_sha256_hex_uppercase_hex_passes() {
        assert!(is_valid_sha256_hex(
            "267E94A092DF01FA02AD4EDF8320A98BD65E4D4D6575254AC9521CB65727F3D4"
        ));
    }

    /// Wrong length (63 chars) fails.
    #[test]
    fn is_valid_sha256_hex_wrong_length_fails() {
        assert!(!is_valid_sha256_hex(
            "267e94a092df01fa02ad4edf8320a98bd65e4d4d6575254ac9521cb65727f3d"
        ));
    }

    /// Contains non-hex character fails.
    #[test]
    fn is_valid_sha256_hex_non_hex_char_fails() {
        assert!(!is_valid_sha256_hex(
            "267e94a092df01fa02ad4edf8320a98bd65e4d4d6575254ac9521cb65727xxxx"
        ));
    }

    // ── network_safename_from_passphrase ──────────────────────────────────────

    /// Standard testnet passphrase produces the expected safename.
    /// "Test SDF Network ; September 2015" → all non-alnum/-/_ become '-',
    /// then lowercased, then leading/trailing '-' trimmed.
    #[test]
    fn network_safename_from_passphrase_testnet_passphrase() {
        let safename = network_safename_from_passphrase("Test SDF Network ; September 2015");
        // Spaces and ';' become '-'; letters lowercased; leading/trailing '-' trimmed.
        assert_eq!(safename, "test-sdf-network---september-2015");
    }

    /// A passphrase consisting only of special characters produces an empty string
    /// after trim (all '-' trimmed away).
    #[test]
    fn network_safename_from_passphrase_all_special_chars_trims_to_empty() {
        let safename = network_safename_from_passphrase(";;;");
        assert_eq!(safename, "");
    }

    /// Alphanumeric characters and allowed '-'/'_' are preserved as-is (lowercased).
    #[test]
    fn network_safename_from_passphrase_alphanumeric_preserved() {
        let safename = network_safename_from_passphrase("My-Net_work");
        assert_eq!(safename, "my-net_work");
    }

    // ── map_sa_error_to_multicall_phase ───────────────────────────────────────

    /// Maps `SaError` variants, deployment phases, simulation-divergence sub-codes,
    /// auth-entry stages, and verifier or pin refusals to their multicall phases.
    #[test]
    fn map_sa_error_to_multicall_phase_maps_every_case() {
        use crate::error::SimulationDivergenceSubCode;
        use stellar_agent_core::audit_log::schema::WasmHashPin;
        use stellar_agent_core::observability::RedactedStrkey;

        let redacted_a = || RedactedStrkey::from_already_redacted("CAAAA...AAAAA");
        let redacted_z = || RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ");

        let cases = [
            (
                "verifier_wasm_revoked",
                SaError::VerifierWasmRevoked {
                    rule_id: None,
                    smart_account_redacted: redacted_a(),
                    revoked_reason: "problem".to_owned(),
                    request_id: "status".to_owned(),
                },
                "policy_gate",
            ),
            (
                "verifier_wasm_retired",
                SaError::VerifierWasmRetired {
                    rule_id: Some(1),
                    smart_account_redacted: redacted_a(),
                    request_id: "status".to_owned(),
                },
                "policy_gate",
            ),
            (
                "deployment_failed_simulate",
                SaError::DeploymentFailed {
                    phase: "simulate",
                    redacted_reason: "test".to_owned(),
                },
                "simulate",
            ),
            (
                "deployment_failed_submit",
                SaError::DeploymentFailed {
                    phase: "submit",
                    redacted_reason: "test".to_owned(),
                },
                "submit",
            ),
            (
                "deployment_failed_unknown_build",
                SaError::DeploymentFailed {
                    phase: "build",
                    redacted_reason: "test".to_owned(),
                },
                "simulate",
            ),
            (
                "auth_entry_construction_failed_sign",
                SaError::AuthEntryConstructionFailed {
                    stage: "sign",
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "rule_id_mismatch",
                SaError::RuleIdMismatch {
                    expected_len: 1,
                    observed_len: 0,
                },
                "sign",
            ),
            (
                "simulation_divergence_context_rule_ids",
                SaError::SimulationDivergence {
                    sub_code: SimulationDivergenceSubCode::ContextRuleIds,
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "simulation_divergence_auth_contexts",
                SaError::SimulationDivergence {
                    sub_code: SimulationDivergenceSubCode::AuthContexts,
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "simulation_divergence_network",
                SaError::SimulationDivergence {
                    sub_code: SimulationDivergenceSubCode::Network,
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "simulation_divergence_sequence",
                SaError::SimulationDivergence {
                    sub_code: SimulationDivergenceSubCode::Sequence,
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "simulation_divergence_fee_envelope",
                SaError::SimulationDivergence {
                    sub_code: SimulationDivergenceSubCode::FeeEnvelope,
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "submit_check_missing",
                SaError::SubmitCheckMissing {
                    required_check: "multicall",
                    host_function_kind: "InvokeContract",
                },
                "build",
            ),
            (
                "horizon_exceeded",
                SaError::HorizonExceeded {
                    rule_id_or_pending: None,
                    requested_horizon: 2000,
                    max_horizon: 1000,
                },
                "policy_gate",
            ),
            (
                "rule_expired",
                SaError::RuleExpired {
                    rule_id: 1,
                    valid_until: 100,
                    current: 200,
                },
                "policy_gate",
            ),
            (
                "verifier_hash_drift",
                SaError::VerifierHashDrift {
                    rule_id: 2,
                    smart_account_redacted: redacted_z(),
                    deploy_address_redacted: redacted_z(),
                    pinned_hash: WasmHashPin::new([0xaa; 32]),
                    request_id: "req".to_owned(),
                },
                "policy_gate",
            ),
            (
                "policy_hash_drift",
                SaError::PolicyHashDrift {
                    rule_id: 2,
                    smart_account_redacted: redacted_z(),
                    deploy_address_redacted: redacted_z(),
                    pinned_hash: WasmHashPin::new([0xaa; 32]),
                    request_id: "req".to_owned(),
                },
                "policy_gate",
            ),
            (
                "pinned_policy_absent",
                SaError::PinnedPolicyAbsent {
                    rule_id: 2,
                    pinned_count: 1,
                    smart_account_redacted: redacted_z(),
                    request_id: "req".to_owned(),
                },
                "policy_gate",
            ),
            (
                "pinned_verifier_absent",
                SaError::PinnedVerifierAbsent {
                    rule_id: 2,
                    verifier_redacted: redacted_z(),
                    smart_account_redacted: redacted_z(),
                    request_id: "req".to_owned(),
                },
                "policy_gate",
            ),
            (
                "policy_pin_missing",
                SaError::PolicyPinMissing {
                    rule_id: 2,
                    policy_redacted: redacted_z(),
                    smart_account_redacted: redacted_z(),
                    request_id: "req".to_owned(),
                },
                "policy_gate",
            ),
            (
                "wasm_pin_incomplete",
                SaError::WasmPinIncomplete {
                    rule_id: 2,
                    smart_account_redacted: redacted_z(),
                    request_id: "req".to_owned(),
                },
                "policy_gate",
            ),
            (
                "pin_check_unavailable",
                SaError::PinCheckUnavailable {
                    rule_id: 2,
                    smart_account_redacted: redacted_z(),
                    reason: "sa.deployment_failed: rpc unreachable".to_owned(),
                    request_id: "req".to_owned(),
                },
                "policy_gate",
            ),
            (
                "auth_entry_stage_rule_lock",
                SaError::AuthEntryConstructionFailed {
                    stage: "rule_lock",
                    redacted_reason: "test".to_owned(),
                },
                "policy_gate",
            ),
            (
                "auth_entry_stage_rule_lock_missing",
                SaError::AuthEntryConstructionFailed {
                    stage: "rule_lock_missing",
                    redacted_reason: "test".to_owned(),
                },
                "policy_gate",
            ),
            (
                "auth_entry_stage_rule_locks_without_pin_check",
                SaError::AuthEntryConstructionFailed {
                    stage: "rule_locks_without_pin_check",
                    redacted_reason: "test".to_owned(),
                },
                "policy_gate",
            ),
            (
                "auth_entry_stage_baseline_read",
                SaError::AuthEntryConstructionFailed {
                    stage: "baseline_read",
                    redacted_reason: "test".to_owned(),
                },
                "policy_gate",
            ),
            (
                "auth_entry_stage_signer_set_compare",
                SaError::AuthEntryConstructionFailed {
                    stage: "signer_set_compare",
                    redacted_reason: "test".to_owned(),
                },
                "policy_gate",
            ),
            (
                "auth_entry_stage_auth_payload",
                SaError::AuthEntryConstructionFailed {
                    stage: "auth_payload",
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "auth_entry_stage_pin_check_required",
                SaError::AuthEntryConstructionFailed {
                    stage: "pin_check_required",
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "auth_entry_stage_quorum_signatures",
                SaError::AuthEntryConstructionFailed {
                    stage: "quorum_signatures",
                    redacted_reason: "test".to_owned(),
                },
                "sign",
            ),
            (
                "multicall_failed_nested_build",
                SaError::MulticallFailed {
                    phase: "build",
                    redacted_reason: "nested".to_owned(),
                    post_submit_kind: None,
                },
                "build",
            ),
            (
                "unrecognised_registry_entry_not_found",
                SaError::MulticallRegistryEntryNotFound {
                    network_safename: "testnet".to_owned(),
                },
                "submit",
            ),
        ];

        for (case, err, expected_phase) in cases {
            assert_eq!(
                map_sa_error_to_multicall_phase(&err),
                expected_phase,
                "case {case} ({})",
                err.wire_code()
            );
        }
    }

    /// A mainnet refusal returns unwrapped, after a denied row at phase
    /// `policy_gate` with the canonical code under the `multicall.` prefix.
    #[test]
    fn classify_submit_failure_returns_the_mainnet_refusal_unwrapped_with_a_denied_row() {
        let (row, returned) = classify_submit_failure(SaError::MainnetWriteForbidden);
        assert_eq!(
            row,
            Some(SubmitDeniedRow {
                deny_wire_code: "multicall.network.mainnet_write_forbidden".to_owned(),
                refusal_phase: "policy_gate",
            })
        );
        assert!(
            matches!(returned, SaError::MainnetWriteForbidden),
            "the mainnet refusal must return unwrapped, got {returned:?}"
        );
    }

    /// A witness refusal returns unwrapped with its own code and writes a
    /// denied row under it.
    #[test]
    fn classify_submit_failure_keeps_a_witness_refusal_with_a_denied_row() {
        for (error, code) in [
            (
                SaError::LedgerWitnessUnavailable { reason: "fixed" },
                "smart_account.ledger_witness_unavailable",
            ),
            (
                SaError::LedgerWitnessMismatch { reason: "fixed" },
                "simulation.divergence.ledger_skew",
            ),
        ] {
            let (row, returned) = classify_submit_failure(error);
            assert_eq!(
                row,
                Some(SubmitDeniedRow {
                    deny_wire_code: format!("multicall.{code}"),
                    refusal_phase: "policy_gate",
                })
            );
            assert_eq!(returned.wire_code(), code, "{returned:?}");
        }
    }

    /// Another submit failure still writes a row at its mapped phase and
    /// returns wrapped in `MulticallFailed`, which names its code and message
    /// with each address shortened.
    #[test]
    fn classify_submit_failure_still_wraps_another_failure() {
        let failure = SaError::DeploymentFailed {
            phase: "submit",
            redacted_reason: format!("endpoint refused the bytes of {ROUTER_UNDER_TEST}"),
        };
        let wire = serde_json::to_value(&failure).unwrap();
        let signed = failure.after_signed_request(Some(456));
        assert_eq!(serde_json::to_value(&signed).unwrap(), wire);
        let (row, returned) = classify_submit_failure(signed);
        assert!(returned.to_string().contains("ledger 456"), "{returned}");
        assert_eq!(
            row,
            Some(SubmitDeniedRow {
                deny_wire_code: "multicall.sa.deployment_failed".to_owned(),
                refusal_phase: "submit",
            })
        );
        assert!(
            matches!(
                returned.inner(),
                SaError::MulticallFailed {
                    phase: "submit",
                    redacted_reason,
                    ..
                } if redacted_reason
                    == "submit error: sa.deployment_failed: smart-account operation failed at \
                        phase submit: endpoint refused the bytes of CAAAA...AD2KM"
            ),
            "another failure must return wrapped, got {returned:?}"
        );
    }

    /// Nested multicall failures retain every error field and their denied-row phase.
    #[test]
    fn classify_submit_failure_preserves_nested_multicall_error() {
        for (phase, kind) in [
            ("rpc_divergence", None),
            (
                "post_submit_verification",
                Some(PostSubmitVerificationKind::XdrEmptyVec),
            ),
        ] {
            let (row, returned) = classify_submit_failure(SaError::MulticallFailed {
                phase,
                redacted_reason: "x".to_owned(),
                post_submit_kind: kind,
            });
            assert_eq!(
                row,
                Some(SubmitDeniedRow {
                    deny_wire_code: "multicall.sa.multicall_failed".to_owned(),
                    refusal_phase: phase,
                })
            );
            let SaError::MulticallFailed {
                phase: returned_phase,
                redacted_reason,
                post_submit_kind,
            } = returned
            else {
                panic!("expected nested multicall failure");
            };
            assert_eq!(returned_phase, phase);
            assert_eq!(redacted_reason, "x");
            assert_eq!(post_submit_kind, kind);
        }
    }

    /// Admission refusals carry their codes and one policy gate row.
    #[test]
    fn classify_submit_failure_writes_a_policy_gate_row_for_a_policy_denial() {
        for error in [
            SaError::PolicyDenied {
                reason: Box::new(stellar_agent_core::policy::DenyReason::NoMatchingRule),
            },
            SaError::IntentRecordUnavailable {
                class: "window_unavailable",
            },
            SaError::IntentBindingMismatch { field: "signers" },
        ] {
            let code = error.wire_code();
            let (row, returned) = classify_submit_failure(error);
            assert_eq!(
                row,
                Some(SubmitDeniedRow {
                    deny_wire_code: format!("multicall.{code}"),
                    refusal_phase: "policy_gate"
                })
            );
            assert_eq!(returned.wire_code(), code);
        }
    }

    /// The signer-set refusals of the authorizing rule map to
    /// `"policy_gate"`: each refuses before simulation.
    #[test]
    fn map_sa_error_to_phase_signer_set_refusals_map_to_policy_gate() {
        use stellar_agent_core::audit_log::AuditLogIntegrityError;
        use stellar_agent_core::audit_log::signer_set::{SignerSetSnapshotV2, SignerSetView};
        use stellar_agent_core::observability::RedactedStrkey;

        let redacted = || RedactedStrkey::from_already_redacted("CAAAA...ZZZZZ");
        let view = || {
            SignerSetView::V2(SignerSetSnapshotV2 {
                signers: vec![],
                threshold: None,
            })
        };
        let refusals = [
            SaError::SignerSetMissingBaseline {
                smart_account_redacted: redacted(),
                request_id: "req".to_owned(),
            },
            SaError::SignerSetBaselineLegacy {
                rule_id: 2,
                smart_account_redacted: redacted(),
                request_id: "req".to_owned(),
            },
            SaError::SignerSetDiverged {
                rule_id: 2,
                expected: view(),
                observed: view(),
                tx_hash: None,
                smart_account_redacted: redacted(),
                request_id: "req".to_owned(),
            },
            SaError::AuditLog(AuditLogIntegrityError::ParseError {
                line: 3,
                detail: "malformed row".to_owned(),
            }),
            SaError::NetworkRpcDivergence {
                rule_id: Some(2),
                smart_account_redacted: redacted(),
                primary_view_digest_first8: "11111111".to_owned(),
                secondary_view_digest_first8: "22222222".to_owned(),
                request_id: "req".to_owned(),
            },
            SaError::ThresholdPolicyNotInstalled {
                rule_id: 2,
                smart_account_redacted: redacted(),
                request_id: "req".to_owned(),
            },
            SaError::ThresholdPolicyIdentificationFailed {
                rule_id: 2,
                smart_account_redacted: redacted(),
                observed_policy_count: 0,
                request_id: "req".to_owned(),
            },
            SaError::ThresholdReadFailed {
                rule_id: 2,
                smart_account_redacted: redacted(),
                source_kind: "primary",
                request_id: "req".to_owned(),
            },
        ];
        let codes: Vec<&str> = refusals.iter().map(SaError::wire_code).collect();
        assert_eq!(
            codes,
            [
                "sa.signer_set_missing_baseline",
                "sa.signer_set_baseline_legacy",
                "sa.signer_set_diverged",
                "sa.audit_log",
                "network.rpc_divergence",
                "sa.threshold_policy_not_installed",
                "sa.threshold_policy_identification_failed",
                "sa.threshold_read_failed",
            ]
        );
        for err in &refusals {
            assert_eq!(
                map_sa_error_to_multicall_phase(err),
                "policy_gate",
                "{}",
                err.wire_code()
            );
        }
    }

    // ── deny_reason_wire_code ─────────────────────────────────────────────────

    /// All `DenyReason` variants produce the correct wire-code string.
    #[test]
    fn deny_reason_wire_code_per_tx_cap_exceeded() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::PerTxCapExceeded {
            asset: "XLM".to_owned(),
            max_stroops: 100,
            attempted_stroops: 200,
        };
        assert_eq!(deny_reason_wire_code(&r), "per_tx_cap_exceeded");
    }

    #[test]
    fn deny_reason_wire_code_per_period_cap_exceeded() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::PerPeriodCapExceeded {
            asset: "XLM".to_owned(),
            window: "rolling_24h".to_owned(),
            max_stroops: 1000,
            attempted_stroops: 2000,
            period_used_stroops: 500,
        };
        assert_eq!(deny_reason_wire_code(&r), "per_period_cap_exceeded");
    }

    #[test]
    fn deny_reason_wire_code_rate_limit_exceeded() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::RateLimitExceeded {
            window: "rolling_1h".to_owned(),
            max_calls: 5,
            calls_in_window: 10,
        };
        assert_eq!(deny_reason_wire_code(&r), "rate_limit_exceeded");
    }

    #[test]
    fn deny_reason_wire_code_counterparty_denied() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::CounterpartyDenied {
            kind: "ADDRESS".to_owned(),
            value: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
        };
        assert_eq!(deny_reason_wire_code(&r), "counterparty_denied");
    }

    #[test]
    fn deny_reason_wire_code_minimum_reserve_breached() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::MinimumReserveBreached {
            reserve_required_stroops: 10_000_000,
            balance_stroops: 5_000_000,
        };
        assert_eq!(deny_reason_wire_code(&r), "minimum_reserve_breached");
    }

    #[test]
    fn deny_reason_wire_code_no_matching_rule() {
        use stellar_agent_core::policy::DenyReason;
        assert_eq!(
            deny_reason_wire_code(&DenyReason::NoMatchingRule),
            "no_matching_rule"
        );
    }

    #[test]
    fn deny_reason_wire_code_explicit_rule_deny() {
        use stellar_agent_core::policy::DenyReason;
        assert_eq!(
            deny_reason_wire_code(&DenyReason::ExplicitRuleDeny),
            "explicit_rule_deny"
        );
    }

    #[test]
    fn deny_reason_wire_code_inner_invocation_count_cap_exceeded() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::InnerInvocationCountCapExceeded {
            max: 10,
            attempted: 15,
        };
        assert_eq!(
            deny_reason_wire_code(&r),
            "inner_invocation_count_cap_exceeded"
        );
    }

    #[test]
    fn deny_reason_wire_code_bundle_aggregate_cap_exceeded() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::BundleAggregateCapExceeded {
            asset: Some("XLM".to_owned()),
            max: 1000,
            sum: 2000,
        };
        assert_eq!(deny_reason_wire_code(&r), "bundle_aggregate_cap_exceeded");
    }

    #[test]
    fn deny_reason_wire_code_bundle_contains_generic_kind() {
        use stellar_agent_core::policy::DenyReason;
        let r = DenyReason::BundleContainsGenericKind { inner_index: 2 };
        assert_eq!(deny_reason_wire_code(&r), "bundle_contains_generic_kind");
    }

    /// `BundleDenied` delegates recursively to the inner reason.
    #[test]
    fn deny_reason_wire_code_bundle_denied_delegates_to_inner() {
        use stellar_agent_core::policy::DenyReason;
        let inner = DenyReason::NoMatchingRule;
        let r = DenyReason::BundleDenied {
            inner_index: 0,
            deny_reason: Box::new(inner),
        };
        assert_eq!(deny_reason_wire_code(&r), "no_matching_rule");
    }

    // ── policy_gate_refusal ───────────────────────────────────────────────────

    /// `Allow` is the only decision that reaches submission.
    #[test]
    fn policy_gate_admits_only_allow() {
        assert_eq!(policy_gate_refusal(&Decision::Allow), None);
    }

    /// A rule's explicit deny keeps its reason code and names no inner.
    #[test]
    fn policy_gate_refuses_explicit_deny_with_its_reason_code() {
        let refusal = policy_gate_refusal(&Decision::Deny(DenyReason::ExplicitRuleDeny))
            .expect("a deny refuses");
        assert_eq!(
            refusal,
            PolicyGateRefusal {
                denied_inner_index: None,
                deny_wire_code: "multicall.explicit_rule_deny".to_owned(),
                redacted_reason: "policy denied the multicall bundle",
            }
        );
    }

    /// A bundle denial names the inner that tipped it and the inner reason.
    #[test]
    fn policy_gate_refuses_bundle_denial_at_its_inner() {
        let refusal = policy_gate_refusal(&Decision::Deny(DenyReason::BundleDenied {
            inner_index: 2,
            deny_reason: Box::new(DenyReason::RateLimitExceeded {
                window: "1h".to_owned(),
                max_calls: 3,
                calls_in_window: 3,
            }),
        }))
        .expect("a bundle denial refuses");
        assert_eq!(refusal.denied_inner_index, Some(2));
        assert_eq!(refusal.deny_wire_code, "multicall.rate_limit_exceeded");
    }

    /// An approval requirement refuses: the multicall path has no approval
    /// route.
    #[test]
    fn policy_gate_refuses_require_approval() {
        let refusal = policy_gate_refusal(&Decision::RequireApproval(
            stellar_agent_core::policy::ApprovalRequest::new("nonce".to_owned(), 300),
        ))
        .expect("an approval requirement refuses");
        assert_eq!(refusal.denied_inner_index, None);
        assert_eq!(refusal.deny_wire_code, "multicall.approval_required");
        assert!(
            refusal.redacted_reason.contains("requires approval")
                && refusal
                    .redacted_reason
                    .contains("this submission path has no approval route"),
            "{}",
            refusal.redacted_reason
        );
    }

    // ── json_args_to_scval_vec ────────────────────────────────────────────────

    /// A JSON array with a positive integer encodes as `ScVal::I128` with `hi=0`.
    #[test]
    fn json_args_positive_integer_encodes_as_i128_hi_zero() {
        use stellar_xdr::Int128Parts;
        let invocation = MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "transfer".to_owned(),
            args_json: serde_json::json!([42u64]),
        };
        let result = build_exec_invocations(&[invocation]).expect("ok");
        // The outer ScVal is the 3-tuple Vec; element[2] is the args Vec.
        let ScVal::Vec(Some(ref tuple)) = result[0] else {
            panic!("expected ScVal::Vec for tuple");
        };
        let ScVal::Vec(Some(ref args)) = tuple[2] else {
            panic!("expected ScVal::Vec for args at index 2");
        };
        assert_eq!(args.len(), 1, "one argument");
        match &args[0] {
            ScVal::I128(Int128Parts { hi, lo }) => {
                assert_eq!(*hi, 0, "hi must be 0 for positive int");
                assert_eq!(*lo, 42, "lo must equal the value");
            }
            other => panic!("expected ScVal::I128, got {other:?}"),
        }
    }

    /// A negative integer encodes as `ScVal::I128` with `hi=-1` (two's complement).
    #[test]
    fn json_args_negative_integer_encodes_as_i128_hi_minus_one() {
        use stellar_xdr::Int128Parts;
        let invocation = MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "transfer".to_owned(),
            // serde_json represents -1 as a negative number (as_u64 fails, as_i64 succeeds).
            args_json: serde_json::json!([-1i64]),
        };
        let result = build_exec_invocations(&[invocation]).expect("ok");
        let ScVal::Vec(Some(ref tuple)) = result[0] else {
            panic!("expected ScVal::Vec for tuple");
        };
        let ScVal::Vec(Some(ref args)) = tuple[2] else {
            panic!("expected ScVal::Vec for args at index 2");
        };
        assert_eq!(args.len(), 1);
        match &args[0] {
            ScVal::I128(Int128Parts { hi, lo }) => {
                // -1 in two's complement 128-bit: hi = -1 (all 1-bits), lo = 0xffff...ffff.
                assert_eq!(*hi, -1_i64, "hi must be -1 for negative integer");
                assert_eq!(
                    *lo,
                    (-1i64) as u64,
                    "lo must be the two's-complement bit pattern"
                );
            }
            other => panic!("expected ScVal::I128, got {other:?}"),
        }
    }

    /// Null at argument level encodes as `ScVal::Void`.
    #[test]
    fn json_args_null_element_encodes_as_void() {
        let invocation = MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "noop".to_owned(),
            args_json: serde_json::json!([null]),
        };
        let result = build_exec_invocations(&[invocation]).expect("ok");
        let ScVal::Vec(Some(ref tuple)) = result[0] else {
            panic!("expected ScVal::Vec for tuple");
        };
        let ScVal::Vec(Some(ref args)) = tuple[2] else {
            panic!("expected ScVal::Vec for args at index 2");
        };
        assert_eq!(args.len(), 1);
        assert!(
            matches!(args[0], ScVal::Void),
            "null arg element must encode as ScVal::Void"
        );
    }

    /// A JSON boolean argument is refused with a `build` phase error.
    #[test]
    fn json_args_bool_element_is_refused() {
        let invocation = MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "noop".to_owned(),
            args_json: serde_json::json!([true]),
        };
        let err = build_exec_invocations(&[invocation]).unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                ref redacted_reason,
                ..
            } => {
                assert_eq!(phase, "build");
                assert!(
                    redacted_reason.contains("Bool"),
                    "error must mention 'Bool': {redacted_reason}"
                );
            }
            other => panic!("expected MulticallFailed, got {other:?}"),
        }
    }

    /// A JSON object argument is refused with a `build` phase error.
    #[test]
    fn json_args_object_element_is_refused() {
        let invocation = MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "noop".to_owned(),
            args_json: serde_json::json!([{"key": "val"}]),
        };
        let err = build_exec_invocations(&[invocation]).unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                ref redacted_reason,
                ..
            } => {
                assert_eq!(phase, "build");
                assert!(
                    redacted_reason.contains("Object"),
                    "error must mention 'Object': {redacted_reason}"
                );
            }
            other => panic!("expected MulticallFailed, got {other:?}"),
        }
    }

    /// A nested JSON array argument is refused with a `build` phase error.
    #[test]
    fn json_args_nested_array_element_is_refused() {
        let invocation = MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "noop".to_owned(),
            args_json: serde_json::json!([[1, 2, 3]]),
        };
        let err = build_exec_invocations(&[invocation]).unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                ref redacted_reason,
                ..
            } => {
                assert_eq!(phase, "build");
                assert!(
                    redacted_reason.contains("Array"),
                    "error must mention 'Array': {redacted_reason}"
                );
            }
            other => panic!("expected MulticallFailed, got {other:?}"),
        }
    }

    /// A top-level non-array, non-null `args_json` (e.g. a string) causes a
    /// `build` phase error in `json_args_to_scval_vec`.
    #[test]
    fn json_args_top_level_string_is_refused() {
        let invocation = MulticallInvocation {
            target_contract: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            fn_name: "noop".to_owned(),
            // This passes Step 1 validation (args_json.is_array() || args_json.is_null() passes
            // because is_null() is false and is_array() is false → rejected at Step 1 as invalid_args_json).
            // Actually Step 1 checks !is_array() && !is_null() → both false → err at step 1.
            // So we verify the Step 1 rejection path, not json_args_to_scval_vec internal.
            args_json: serde_json::json!("not_an_array"),
        };
        let err = build_exec_invocations(&[invocation]).unwrap_err();
        match err {
            SaError::MulticallFailed { phase, .. } => {
                assert_eq!(
                    phase, "build",
                    "top-level string args must be refused at build phase"
                );
            }
            other => panic!("expected MulticallFailed, got {other:?}"),
        }
    }

    // ── fetch_wasm_hash_via_rpc ───────────────────────────────────────────────

    /// A router whose instance executable is an external reference is refused
    /// with the module's RPC error naming the redacted owner and bounded tag.
    #[tokio::test]
    async fn fetch_wasm_hash_via_rpc_refuses_external_ref_router() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        const ROUTER: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        const OWNER: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let responder = KeyedLedgerEntriesResponder::new().with_entry(
            xdr_fixtures::ledger_entry_from_response_json(
                &xdr_fixtures::external_ref_instance_ledger_entries_json(
                    ROUTER,
                    OWNER,
                    b"router\ttag",
                ),
            ),
        );
        let server = responder.serve().await;

        let result =
            fetch_wasm_hash_via_rpc(&server.uri(), ROUTER, std::time::Duration::from_secs(10))
                .await;

        let Err(SaError::MulticallFailed {
            phase,
            redacted_reason,
            post_submit_kind,
        }) = result
        else {
            panic!("expected MulticallFailed; got {result:?}");
        };
        assert_eq!(phase, "rpc_divergence");
        assert_eq!(post_submit_kind, None);
        assert_eq!(
            redacted_reason,
            "multicall router executable is an external reference managed by GAAAA...AAWHF \
             under tag \"router\\ttag\"; the wallet does not route through owner-managed code"
        );
    }

    const ROUTER_UNDER_TEST: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    /// The base64 instance ledger key of `ROUTER_UNDER_TEST`.
    fn router_instance_key_b64() -> String {
        use stellar_agent_test_support::xdr_fixtures;
        xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_instance_ledger_entries_json(ROUTER_UNDER_TEST, [0x11; 32]),
        )["key"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    /// An instance entry returned under the requested key yields its hash.
    #[tokio::test]
    async fn fetch_wasm_hash_via_rpc_reads_the_entry_under_the_requested_key() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        let server = KeyedLedgerEntriesResponder::new()
            .with_entry(xdr_fixtures::ledger_entry_from_response_json(
                &xdr_fixtures::contract_instance_ledger_entries_json(ROUTER_UNDER_TEST, [0x11; 32]),
            ))
            .serve()
            .await;

        let hash = fetch_wasm_hash_via_rpc(
            &server.uri(),
            ROUTER_UNDER_TEST,
            std::time::Duration::from_secs(10),
        )
        .await
        .unwrap();
        assert_eq!(hash, "11".repeat(32));
    }

    /// An instance entry whose own key names another contract is ignored even
    /// when the endpoint returns it for the requested key, and the fetch
    /// refuses.
    #[tokio::test]
    async fn fetch_wasm_hash_via_rpc_ignores_an_entry_returned_under_another_key() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        const OTHER: &str = "CAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC526";
        let foreign_entry = xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_instance_ledger_entries_json(OTHER, [0x22; 32]),
        );
        assert_ne!(
            foreign_entry["key"].as_str().unwrap(),
            router_instance_key_b64()
        );
        let server = KeyedLedgerEntriesResponder::new()
            .with_entry_for_key(router_instance_key_b64(), foreign_entry)
            .serve()
            .await;

        let result = fetch_wasm_hash_via_rpc(
            &server.uri(),
            ROUTER_UNDER_TEST,
            std::time::Duration::from_secs(10),
        )
        .await;

        let Err(SaError::MulticallFailed {
            phase,
            redacted_reason,
            post_submit_kind,
        }) = result
        else {
            panic!("expected MulticallFailed; got {result:?}");
        };
        assert_eq!(phase, "rpc_divergence");
        assert_eq!(post_submit_kind, None);
        assert_eq!(
            redacted_reason,
            "RPC returned no contract-instance entry for multicall router address"
        );
    }

    /// A returned entry whose key is not base64 `LedgerKey` XDR refuses the
    /// fetch.
    #[tokio::test]
    async fn fetch_wasm_hash_via_rpc_refuses_an_undecodable_returned_key() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        let mut entry = xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_instance_ledger_entries_json(ROUTER_UNDER_TEST, [0x11; 32]),
        );
        entry["key"] = serde_json::json!("!!!INVALID-XDR-BASE64!!!");
        let server = KeyedLedgerEntriesResponder::new()
            .with_entry_for_key(router_instance_key_b64(), entry)
            .serve()
            .await;

        let result = fetch_wasm_hash_via_rpc(
            &server.uri(),
            ROUTER_UNDER_TEST,
            std::time::Duration::from_secs(10),
        )
        .await;

        let Err(SaError::MulticallFailed {
            phase,
            redacted_reason,
            ..
        }) = result
        else {
            panic!("expected MulticallFailed; got {result:?}");
        };
        assert_eq!(phase, "rpc_divergence");
        assert_eq!(redacted_reason, "RPC returned a malformed ledger key");
    }

    /// A JSON-RPC error from the endpoint reaches the refusal with every URL
    /// reduced to its authority and every strkey to its first and last five
    /// characters.
    #[tokio::test]
    async fn fetch_wasm_hash_via_rpc_redacts_the_endpoint_error() {
        const ACCOUNT: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(|request: &wiremock::Request| {
                let id = serde_json::from_slice::<serde_json::Value>(&request.body)
                    .ok()
                    .and_then(|body| body.get("id").cloned())
                    .unwrap_or_else(|| serde_json::json!(1));
                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32603,
                        "message": format!(
                            "upstream https://user:SECRET@archive.example.com:8443/rpc?token=SECRET \
                             refused {ACCOUNT}"
                        ),
                    },
                }))
            })
            .mount(&server)
            .await;

        let result = fetch_wasm_hash_via_rpc(
            &server.uri(),
            ROUTER_UNDER_TEST,
            std::time::Duration::from_secs(10),
        )
        .await;

        let Err(SaError::MulticallFailed {
            phase,
            redacted_reason,
            post_submit_kind,
        }) = result
        else {
            panic!("expected MulticallFailed; got {result:?}");
        };
        assert_eq!(phase, "rpc_divergence");
        assert_eq!(post_submit_kind, None);
        assert!(
            redacted_reason.starts_with("get_ledger_entries failed for contract instance fetch: "),
            "{redacted_reason}"
        );
        assert!(
            redacted_reason.contains("upstream archive.example.com:8443 refused GAQAA...QSTVY"),
            "{redacted_reason}"
        );
        assert!(!redacted_reason.contains("SECRET"), "{redacted_reason}");
        assert!(!redacted_reason.contains("https://"), "{redacted_reason}");
        assert!(
            !contains_full_strkey_shape(&redacted_reason),
            "{redacted_reason}"
        );
    }

    // ── rpc_client_divergence ─────────────────────────────────────────────────

    /// A refusal built from an RPC client error at each call site quotes the
    /// error once and keeps only the endpoint authority of every URL and the
    /// first and last five characters of every strkey.
    #[test]
    fn rpc_client_divergence_redacts_urls_and_strkeys_at_every_site() {
        const ACCOUNT: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let error = format!(
            "error sending request for url \
             (https://user:SECRET@rpc.example.com:8443/soroban/rpc?token=SECRET) \
             for {ACCOUNT} at {ROUTER_UNDER_TEST}"
        );
        for context in [
            "secondary RPC simulate failed",
            "Server construction failed for wasm-hash fetch",
            "get_ledger_entries failed for contract instance fetch",
        ] {
            let SaError::MulticallFailed {
                phase,
                redacted_reason,
                post_submit_kind,
            } = rpc_client_divergence(context, &error)
            else {
                panic!("expected MulticallFailed");
            };
            assert_eq!(phase, "rpc_divergence");
            assert_eq!(post_submit_kind, None);
            assert_eq!(
                redacted_reason,
                format!(
                    "{context}: \"error sending request for url (rpc.example.com:8443) \
                     for GAQAA...QSTVY at CAAAA...AD2KM\""
                )
            );
        }
    }

    // ── build_inner_results: ScVal::Vec(None) path ────────────────────────────

    /// `ScVal::Vec(None)` return value fires `XdrEmptyVec` post-submit error.
    #[test]
    fn build_inner_results_rejects_vec_none_with_xdr_empty_vec_kind() {
        let err = build_inner_results(&[], &ScVal::Vec(None), FAKE_REDACTED_HASH).unwrap_err();
        match err {
            SaError::MulticallFailed {
                phase,
                post_submit_kind: Some(PostSubmitVerificationKind::XdrEmptyVec),
                ..
            } => {
                assert_eq!(phase, "post_submit_verification");
            }
            other => panic!("expected MulticallFailed with XdrEmptyVec kind, got {other:?}"),
        }
    }

    // ── unregister_force: direct passphrase match (fallback arm) ─────────────

    /// `unregister_force` also matches when the stored `network_passphrase` equals
    /// the supplied `network_safename` verbatim (the fallback `||` arm in the
    /// position predicate). This covers entries whose passphrase was stored as
    /// a raw safename due to a partial-load from a corrupted TOML file.
    #[test]
    fn registry_unregister_force_direct_passphrase_match_succeeds() {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join("networks.toml");
        let mut reg = MulticallRegistry::load(&path).expect("load");
        // Insert an entry where the passphrase IS the safename (simulating a
        // corruption-recovery scenario where the TOML had a raw safename as passphrase).
        let raw_safename = "my-corrupt-network";
        reg.entries.push(MulticallRegistryEntry {
            network_passphrase: raw_safename.to_owned(),
            address: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        });
        // The derived safename of "my-corrupt-network" is "my-corrupt-network"
        // (all chars are already alnum/-). The direct passphrase match arm fires.
        let raw = reg
            .unregister_force(raw_safename)
            .expect("unregister_force via direct match");
        assert_eq!(raw.network_passphrase, raw_safename);
        assert!(reg.entries.is_empty(), "entry must be removed");
    }
    #[test]
    fn deny_reason_wire_code_asset_not_allowlisted() {
        assert_eq!(
            deny_reason_wire_code(&DenyReason::AssetNotAllowlisted),
            "asset_not_allowlisted"
        );
    }

    /// `MulticallRegistry::save` keeps the `[networks.*]` tables written by
    /// `VerifierRegistry` when it writes its own `[multicall.*]` table to the
    /// same `networks.toml`.
    #[test]
    fn save_keeps_verifier_tables() {
        use crate::ed25519_verifier::ED25519_VERIFIER_WASM_SHA256;
        use crate::verifiers::{
            VerifierRegistry,
            tests::{append_foreign_table, assert_saved_layout},
        };
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use stellar_agent_test_support::verifier_registry::fresh_verifier_registry_tempdir;

        let (_dir, path) = fresh_verifier_registry_tempdir("save_keeps_verifier_tables");
        let passphrase = TESTNET_PASSPHRASE;
        let address = ROUTER_UNDER_TEST;

        let mut verifier_reg = VerifierRegistry::open_at(path.clone()).expect("open");
        verifier_reg
            .record_ed25519_verifier(
                passphrase,
                address.to_owned(),
                ED25519_VERIFIER_WASM_SHA256.to_owned(),
            )
            .expect("record");
        verifier_reg.persist().expect("persist");

        let mut reg = MulticallRegistry::load(&path).expect("load");
        reg.register(MulticallRegistryEntry {
            network_passphrase: passphrase.to_owned(),
            address: address.to_owned(),
            wasm_sha256: MULTICALL_WASM_SHA256.to_owned(),
        })
        .expect("register");
        let before = append_foreign_table(&path);
        reg.save().expect("save");

        let safename = network_safename_from_passphrase(passphrase);
        assert_saved_layout(&path, &before, &format!("[multicall.{safename}]"));
        let verifier_reg2 = VerifierRegistry::open_at(path.clone()).expect("re-open");
        let entry = verifier_reg2
            .ed25519_verifier_for(passphrase)
            .expect("verifier table must survive multicall save");
        assert_eq!(entry.address, address);
        assert_eq!(entry.wasm_sha256, ED25519_VERIFIER_WASM_SHA256);

        let reg2 = MulticallRegistry::load(&path).expect("re-load");
        assert_eq!(reg2.entries.len(), 1);
        assert_eq!(reg2.entries[0].network_passphrase, passphrase);
        assert_eq!(reg2.entries[0].address, address);
        assert_eq!(reg2.entries[0].wasm_sha256, MULTICALL_WASM_SHA256);
    }
}
