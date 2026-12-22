//! OZ smart-account deployment via Soroban `CreateContractV2` host function.
//!
//! Implements the full deployment flow: WASM pre-flight check, optional
//! `UploadContractWasm`, `CreateContractV2` with `__constructor` args,
//! simulation + assembly + signing + submission, and post-deploy WASM-hash
//! verification.
//!
//! The deployed contract exposes
//! `pub fn __constructor(e: &Env, signers: Vec<Signer>, policies: Map<Address, Val>)`.
//!
//! # Security
//!
//! - Malformed-XDR insulation: ledger-entry XDR returned by the RPC is decoded
//!   with `LedgerEntryData::from_xdr_base64`, which returns `Err` on malformed
//!   input rather than panicking, so a malicious 200-OK cannot crash the deploy path.
//! - Post-deploy WASM-hash verification closes the RPC-substitution-via-pre-flight-lie vector.

use std::time::Duration;

use sha2::{Digest, Sha256};
use stellar_agent_core::audit_log::entry::AuditEntry;
use stellar_agent_core::audit_log::schema::SaInvocationResult;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::error::WalletError;
use stellar_agent_core::profile::caip2::{Caip2, FUTURENET_PASSPHRASE};
use stellar_agent_network::Signer;
#[cfg(any(test, feature = "test-helpers"))]
use stellar_agent_network::SoftwareSigningKey;
use stellar_rpc_client::LedgerEntryResult;
use stellar_xdr::{
    AccountId, ContractExecutable, Hash, LedgerEntryData, PublicKey as XdrPublicKey, ReadXdr,
    ScAddress, ScMap, ScSymbol, ScVal, ScVec, Uint256, VecM,
};
use tracing::info;

use crate::SaError;
use crate::deployment::address::derive_smart_account_address;
use crate::deployment::pipeline::{
    CreateContractParams, DeployClients, DeployTxProfile, UploadWasmParams, ensure_wasm_uploaded,
    execute_create_contract_v2, fetch_deployer_account, verify_deployed_instance,
};
use crate::submit::refuse_mainnet_sa;

#[cfg(any(test, feature = "test-helpers"))]
use crate::deployment::address::derive_interop_deployer_seed;

// ── Vendored WASM ─────────────────────────────────────────────────────────────

/// The deployable OZ smart-account multisig contract WASM.
///
/// Embedded at compile time from `vendor/oz-smart-account-multisig/v0.7.2/multisig_account_example.wasm`.
/// SHA-256 verified by `build.rs` at compile time and at `cargo test` by
/// `tests::multisig_account_wasm_sha256_matches_provenance`.
///
/// Do NOT rename the file without re-running the build.sh step and updating PROVENANCE.md.
///
/// The embedded contract exposes
/// `pub fn __constructor(e: &Env, signers: Vec<Signer>, policies: Map<Address, Val>)`.
///
/// New smart-account deployments use these v0.7.2 bytes. Accounts already deployed
/// on-chain from the v0.7.1 bytes remain valid and recognised (the ABI is unchanged).
pub const MULTISIG_ACCOUNT_WASM: &[u8] =
    include_bytes!("../../vendor/oz-smart-account-multisig/v0.7.2/multisig_account_example.wasm");

/// SHA-256 of [`MULTISIG_ACCOUNT_WASM`], as 64-char lowercase hex.
///
/// Pinned here, in the `multisig_account_example.wasm` row of `WASM_PINS` in
/// `build.rs`, and in `vendor/oz-smart-account-multisig/v0.7.2/PROVENANCE.md`.
///
/// # Security
///
/// - `build.rs` fails every build of the crate unless the vendored file hashes
///   to its `WASM_PINS` row.
/// - The `multisig_account_wasm_sha256_matches_provenance` test fails unless
///   [`MULTISIG_ACCOUNT_WASM`] hashes to this constant, and the tests in
///   `src/vendored_wasm_tests.rs` fail unless both equal the vendored file.
/// - [`deploy_smart_account`] refuses, in every build profile and before any
///   network request, unless [`MULTISIG_ACCOUNT_WASM`] hashes to this constant.
/// - The `vendored-wasm` workflow rebuilds the vendored file from its pinned
///   source and fails unless the rebuilt bytes equal it.
pub const MULTISIG_ACCOUNT_WASM_SHA256: &str =
    "5bc710da20f401665f0b48ceb008c4cd313c933dbb4aeb7b54d2aacd5646e286";

// ── Public types ──────────────────────────────────────────────────────────────

/// The deployer keypair source for `wallet accounts deploy-c`.
///
/// All three variants expose the same `Box<dyn Signer + Send + Sync>` dispatch
/// shape so the signing call site is uniform across modes. Variant-specific
/// metadata (var_name, account_index) is retained alongside for tracing and
/// audit-log purposes.
#[non_exhaustive]
pub enum DeployerKeypair {
    /// Branded deployer from `--deployer-secret-env <VAR>` (production).
    ///
    /// The signer is constructed via `stellar_agent_network::signer_from_env` at the
    /// CLI handler boundary and erased to the trait object here.
    SecretEnv {
        /// Environment-variable name that held the secret (for tracing/diagnostics).
        var_name: String,
        /// Erased signer for uniform dispatch.
        signer: Box<dyn Signer + Send + Sync>,
    },

    /// Ledger-resident deployer from `--sign-with-ledger` (production hardware-secured).
    ///
    /// The signer is a `HardwareSigningKey` erased to the trait object.
    Ledger {
        /// BIP-44 account index for the Ledger device derivation path.
        account_index: u32,
        /// Erased signer for uniform dispatch.
        signer: Box<dyn Signer + Send + Sync>,
    },

    /// In-process deployer constructed from an arbitrary signer (test / integration code).
    ///
    /// Used by `DeployerKeypair::from_signer` to wrap an in-process signer without
    /// conflating it with the `SecretEnv` variant (which semantically asserts that the
    /// secret was loaded from an environment variable). The `label` field is a
    /// caller-supplied diagnostic string (e.g. `"test-key"` or `"integration-signer"`).
    ///
    /// Using `InProcess` (not `SecretEnv`) makes the signer origin explicit and
    /// avoids `var_name` being misread as a real environment-variable name.
    InProcess {
        /// Caller-supplied diagnostic label (not a real env-var name).
        label: String,
        /// Erased signer for uniform dispatch.
        signer: Box<dyn Signer + Send + Sync>,
    },
}

impl DeployerKeypair {
    /// Wraps an arbitrary in-process signer as an `InProcess` deployer.
    ///
    /// Used in integration tests where the signing key is constructed in-process
    /// rather than loaded from an environment variable. Using `InProcess` (not
    /// `SecretEnv`) makes the origin explicit and avoids `var_name` being misread
    /// as a real environment-variable name in diagnostics.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let deployer = DeployerKeypair::from_signer("test-key".into(), signer_box);
    /// ```
    ///
    #[must_use]
    pub fn from_signer(label: String, signer: Box<dyn Signer + Send + Sync>) -> Self {
        Self::InProcess { label, signer }
    }

    /// Returns a reference to the underlying signer.
    ///
    /// The deployment pipeline uses this signer to attach signatures.
    pub(super) fn signer(&self) -> &dyn Signer {
        match self {
            Self::SecretEnv { signer, .. }
            | Self::Ledger { signer, .. }
            | Self::InProcess { signer, .. } => signer.as_ref(),
        }
    }

    /// Returns the deployer's G-strkey by calling `public_key()` on the signer.
    pub(super) async fn deployer_pubkey(&self) -> Result<String, WalletError> {
        self.signer().public_key().await.map(|pk| format!("{pk}"))
    }

    /// Returns a short description for tracing (does not carry secret material).
    pub(super) fn description(&self) -> &str {
        match self {
            Self::SecretEnv { var_name, .. } => var_name.as_str(),
            Self::Ledger { .. } => "ledger",
            Self::InProcess { label, .. } => label.as_str(),
        }
    }
}

/// Constructs a `DeployerKeypair` from the well-known interop seed.
///
/// Test-only: the well-known deployer is a publicly-reproducible keypair used
/// for testnet cross-tool address matching, not a production deployer.
#[cfg(any(test, feature = "test-helpers"))]
#[must_use]
pub fn interop_deployer() -> DeployerKeypair {
    let seed = derive_interop_deployer_seed();
    let signer: Box<dyn Signer + Send + Sync> =
        Box::new(SoftwareSigningKey::new_from_zeroizing(seed));
    DeployerKeypair::from_signer("interop".to_owned(), signer)
}

/// Pre-resolved fee for the deployment transaction.
///
/// Populated by the CLI caller via `resolve_classic_fee_selection` from
/// `stellar-agent-network`; carried into `DeploymentArgs` to avoid a second
/// RPC round-trip inside the body.
#[derive(Debug, Clone)]
pub struct ResolvedFeePerOp {
    /// Fee in stroops per operation.
    pub stroops: u32,
    /// Selection label for the `selected_fee_percentile` result field.
    ///
    /// One of `"explicit"`, `"built_in_default"`, or a percentile label like `"p95"`.
    pub percentile_label: String,
}

/// Arguments for `deploy_smart_account`.
pub struct DeploymentArgs {
    /// The deployer keypair source (determines signing and account-id).
    pub deployer: DeployerKeypair,
    /// The initial signer G-strkey installed by `__constructor`.
    ///
    /// Encodes the signers argument as a single-element vec.
    /// Installs exactly one `Signer::Delegated(Address)`.
    pub initial_signer: String,
    /// 32-byte salt for contract-id derivation.
    ///
    /// For WebAuthn deployment, the salt is `SHA256(credential_id)`.
    /// For ed25519-only deployment, the salt is fresh-random.
    pub salt: [u8; 32],
    /// Network passphrase (e.g. `"Test SDF Network ; September 2015"`).
    pub network_passphrase: String,
    /// Soroban RPC URL.
    pub rpc_url: String,
    /// Polling timeout for `submit_transaction_and_wait`.
    pub timeout: Duration,
    /// Pre-resolved base fee per operation in stroops.
    pub fee: ResolvedFeePerOp,
    /// If `true`, compute and return the derived address without any network access.
    pub dry_run: bool,
    /// Pre-built genesis-signer `ScVal` override.
    ///
    /// When `Some`, used DIRECTLY as the sole element of the constructor's
    /// `signers: Vec<Signer>` argument instead of building
    /// `Signer::Delegated(Address)` from `initial_signer`. Set this to swap
    /// in an External-shaped genesis signer (WebAuthn passkey, first-class
    /// Ed25519, or the raw External escape hatch) built via the canonical
    /// [`crate::managers::signers::build_external_signer_scval`]; the OZ
    /// constructor accepts any `Signer` variant
    /// (`examples/multisig-smart-account/account/src/contract.rs:32`,
    /// `storage.rs:96-102`, SHA `a9c4216`).
    ///
    /// `initial_signer` remains the result envelope's display field
    /// regardless of which mode is used.
    pub genesis_signer_scval_override: Option<ScVal>,
}

/// Result of a successful `deploy_smart_account` call.
///
/// All fields are JSON-serialisable. The `smart_account` field carries the FULL
/// C-strkey (not redacted); callers that emit to logs or table-mode output MUST
/// apply `redact_strkey_first5_last5` before printing.
#[derive(Debug, Clone, serde::Serialize)]
#[non_exhaustive]
pub struct DeploymentResult {
    /// The deployed smart-account C-strkey (full, not redacted).
    pub smart_account: String,
    /// Salt used for derivation, 64-char lowercase hex (full, not redacted in JSON).
    pub salt_hex: String,
    /// Deployer G-strkey (full, not redacted in JSON).
    pub deployer_pubkey: String,
    /// SHA-256 of the deployed WASM, 64-char lowercase hex.
    pub wasm_hash: String,
    /// Whether the WASM was uploaded by THIS invocation (`true`) or was already on-chain.
    pub wasm_uploaded: bool,
    /// Transaction hash of the WASM upload transaction, 64-char lowercase hex.
    ///
    /// `None` when the WASM was already on-chain (no upload transaction was submitted),
    /// or in dry-run mode.
    ///
    /// When `wasm_uploaded` is `true` this carries the upload tx hash; the deploy
    /// transaction hash is in `tx_hash`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_tx_hash: Option<String>,
    /// Transaction hash of the `CreateContractV2` deploy transaction, 64-char lowercase hex.
    ///
    /// `None` in dry-run mode.
    pub tx_hash: Option<String>,
    /// Confirmed ledger sequence of the deploy transaction. `None` in dry-run mode.
    pub ledger: Option<u32>,
    /// Selected fee per op in stroops.
    pub selected_fee_per_op_stroops: u32,
    /// Fee selection label (`"explicit"`, `"built_in_default"`, or `"p50"`/`"p95"` etc.).
    pub selected_fee_percentile: String,
    /// Initial signer G-strkey installed by `__constructor`.
    pub initial_signer: String,
}

// ── Private helpers ───────────────────────────────────────────────────────────

// ── Hex helpers (delegated to stellar-agent-core::hex) ───────────────────────

/// Encodes `bytes` as lowercase hex.
///
/// Thin wrapper for naming clarity: internal callers read as
/// `to_hex(bytes)` rather than the fully-qualified path. Delegates to
/// `stellar_agent_core::hex::encode`.
///
/// Shared by sibling deployment modules.
pub(super) fn to_hex(bytes: &[u8]) -> String {
    stellar_agent_core::hex::encode(bytes)
}

/// Extracts `min_resource_fee` from a simulation response as u32.
///
/// stellar-rpc-client exposes `min_resource_fee` as u64 (default 0 when absent).
/// Deployment transactions fit within u32 range; a cast failure indicates an
/// unexpected RPC response.
pub(super) fn parse_min_resource_fee_deploy(
    sim: &stellar_rpc_client::SimulateTransactionResponse,
    reason_prefix: &str,
) -> Result<u32, SaError> {
    u32::try_from(sim.min_resource_fee).map_err(|e| SaError::DeploymentFailed {
        phase: "simulate",
        redacted_reason: format!("{reason_prefix}: {e}"),
    })
}

/// Decodes a 64-char hex string into exactly 32 bytes.
///
/// Adapts the typed `HexDecodeError` from
/// `stellar_agent_core::hex::decode_hex32` to the `()` error type expected
/// by call sites that map errors directly to `SaError::DeploymentFailed`
/// without needing the typed error detail.
///
/// Shared by deployment verification and pipeline tests.
pub(super) fn decode_hex32(hex: &str) -> Result<[u8; 32], ()> {
    stellar_agent_core::hex::decode_hex32(hex).map_err(|_| ())
}

/// Returns the CAIP-2 chain identifier for a Stellar network passphrase.
/// Known networks use their canonical identifiers; other passphrases return
/// `"stellar:unknown"`. Audit-log entries use this chain identifier.
pub(super) fn caip2_chain_id_for_passphrase(passphrase: &str) -> String {
    Caip2::from_passphrase(passphrase)
        .map(|chain| chain.caip2_str().to_owned())
        .unwrap_or_else(|| match passphrase {
            FUTURENET_PASSPHRASE => "stellar:futurenet".to_owned(),
            _ => "stellar:unknown".to_owned(),
        })
}

/// Maps a deployment outcome to the `SaInvocationResult` wire enum.
///
/// Phase semantics:
/// - `phase ∈ {"upload", "deploy", "submit", "post_deploy_verification"}` → `OnChainRejected`:
///   the transaction reached the network layer (or post-submission check) and was refused.
///   `"upload"` failures occur after the upload transaction is submitted to the network,
///   so they are network-layer failures.
/// - All other phases (`"build"`, `"simulate"`, `"constructor"`) →
///   `PreSubmissionRefused`: client-side validation failure; no transaction was submitted.
/// - Non-`DeploymentFailed` `SaError` variants → `PreSubmissionRefused`.
/// - `Ok(_)` → `Success`.
///
/// Extracted as a named helper so the mapping is unit-tested independently of the async
/// emission path (the phase literals of [`super::failed_invocation_result`] must stay a
/// subset of `crate::deployment::ON_CHAIN_REJECTED_PHASES`).
pub(super) fn map_sa_invocation_result<T>(outcome: &Result<T, SaError>) -> SaInvocationResult {
    match outcome {
        Ok(_) => SaInvocationResult::Success,
        Err(e) => super::failed_invocation_result(e),
    }
}

/// Generates a 16-character random lowercase hex request identifier (8 bytes
/// from `OsRng`) for correlating audit-log entries of a single deployment.
pub(super) fn random_request_id_hex() -> String {
    use rand_core::RngCore as _;
    let mut bytes = [0u8; 8];
    rand_core::OsRng.fill_bytes(&mut bytes);
    stellar_agent_core::hex::encode(&bytes)
}

/// Redacts a WASM hash hex string to first-8-last-8 for tracing/table output.
///
/// The `post_deploy_verification` mismatch error names only the expected
/// hash's first eight bytes and the redacted contract address.
///
/// Delegates to `stellar_agent_core::hex::redact_hex_first8_last8`.
pub(super) fn redact_wasm_hash(wasm_hash_hex: &str) -> String {
    stellar_agent_core::hex::redact_hex_first8_last8(wasm_hash_hex)
}

/// Builds the `ScVal` encoding for `Signer::Delegated(addr)` per the OZ `#[contracttype]`
/// wire format.
///
/// The `Signer` enum is defined by the OpenZeppelin smart-account contract as a
/// `#[contracttype]` with `Delegated(Address)` and `External(Address, Bytes)`
/// variants. The `#[contracttype]` proc-macro serialises enum variants as a 2-element vec:
/// `[Symbol("VariantName"), payload_ScVal]`.
///
/// The canonical multi-signer auth payload produces this exact 2-element structure.
fn build_signer_delegated_scval(g_strkey: &str) -> Result<ScVal, SaError> {
    let pk = stellar_strkey::ed25519::PublicKey::from_string(g_strkey).map_err(|_| {
        SaError::DeploymentFailed {
            phase: "constructor",
            redacted_reason: "initial_signer is not a valid G-strkey".to_owned(),
        }
    })?;

    let sc_address =
        ScAddress::Account(AccountId(XdrPublicKey::PublicKeyTypeEd25519(Uint256(pk.0))));

    // Signer::Delegated(Address) serialised as ScVal::Vec([Symbol("Delegated"), ScAddress]).
    let variant_name = ScSymbol::try_from("Delegated").map_err(|e| SaError::DeploymentFailed {
        phase: "constructor",
        redacted_reason: format!("ScSymbol::try_from('Delegated') failed: {e:?}"),
    })?;

    let inner_vec: VecM<ScVal> = vec![ScVal::Symbol(variant_name), ScVal::Address(sc_address)]
        .try_into()
        .map_err(|_| SaError::DeploymentFailed {
            phase: "constructor",
            redacted_reason: "VecM conversion for Signer::Delegated failed".to_owned(),
        })?;

    Ok(ScVal::Vec(Some(ScVec(inner_vec))))
}

/// Verifies that a post-deploy `LedgerEntryResult` carries a `ContractInstance` whose
/// `ContractExecutable::Wasm(Hash)` byte-matches `expected_hash_hex`.
///
/// This helper is factored out to provide a test seam.
/// `LedgerEntryResult` has private fields and no public constructor; the only external
/// construction path is `serde_json::from_value(...)`.
///
/// `derived_smart_account` is the C-strkey of the deployed account. On hash mismatch it
/// is included in `redacted_reason` (first-5-last-5) for operator triage.
///
/// Returns `Ok(())` on byte-match. Returns
/// `Err(SaError::DeploymentFailed { phase: "post_deploy_verification", .. })` on:
/// - malformed ledger-entry XDR (decoded via `from_xdr_base64`, returns `Err`);
/// - `LedgerEntryData` discriminant other than `ContractData`;
/// - `ScVal` discriminant other than `ContractInstance`;
/// - `ContractExecutable::StellarAsset` (deployed contract is not a WASM contract);
/// - `ContractExecutable::ExternalRef` (deployed contract runs an owner-managed
///   executable, not the uploaded Wasm);
/// - `expected_hash_hex` not parseable as 32-byte hex (programmer error);
/// - hash mismatch (the substantive substitution check; `redacted_reason` carries
///   the redacted C-strkey and the expected hash's first-8 hex, and no part of
///   the observed hash, which failed the comparison).
///
/// # Errors
///
/// Returns `DeploymentFailed` when the ledger-entry XDR is malformed. The XDR is
/// decoded with `LedgerEntryData::from_xdr_base64`, which returns `Err` rather than
/// panicking, so a malicious 200-OK carrying invalid XDR is rejected as a typed error.
pub(super) fn verify_post_deploy_wasm_hash(
    entry: &LedgerEntryResult,
    expected_hash_hex: &str,
    derived_smart_account: &str,
) -> Result<(), SaError> {
    // Decode the XDR from the LedgerEntryResult. stellar-rpc-client exposes
    // `entry.xdr: String` (base64); decode via LedgerEntryData::from_xdr_base64.
    // A malicious 200-OK carrying invalid base64/malformed XDR returns Err (not panic).
    let entry_data = LedgerEntryData::from_xdr_base64(
        &entry.xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(entry.xdr.len()),
    )
    .map_err(|_| SaError::DeploymentFailed {
        phase: "post_deploy_verification",
        redacted_reason: "rpc_returned_malformed_ledger_entry_xdr".to_owned(),
    })?;

    let LedgerEntryData::ContractData(contract_data_entry) = entry_data else {
        return Err(SaError::DeploymentFailed {
            phase: "post_deploy_verification",
            redacted_reason: "ledger entry was not ContractData".to_owned(),
        });
    };

    let observed_wasm_hash: [u8; 32] = match &contract_data_entry.val {
        ScVal::ContractInstance(instance) => match &instance.executable {
            ContractExecutable::Wasm(Hash(bytes)) => *bytes,
            ContractExecutable::StellarAsset => {
                return Err(SaError::DeploymentFailed {
                    phase: "post_deploy_verification",
                    redacted_reason: "deployed executable was StellarAsset, not Wasm".to_owned(),
                });
            }
            // The deployed instance names an owner-managed executable, not
            // the Wasm the wallet uploaded; the owner can repoint it at any
            // time, so it is never accepted as the deployed smart account.
            ContractExecutable::ExternalRef(external) => {
                let external = stellar_agent_network::ExternalRefExecutable::from_xdr(external);
                return Err(SaError::DeploymentFailed {
                    phase: "post_deploy_verification",
                    redacted_reason: format!(
                        "deployed executable is an external reference managed by {} under tag \
                         \"{}\", not the uploaded Wasm",
                        external.owner_redacted(),
                        external.tag_display(),
                    ),
                });
            }
        },
        _ => {
            return Err(SaError::DeploymentFailed {
                phase: "post_deploy_verification",
                redacted_reason: "ledger entry val was not ContractInstance".to_owned(),
            });
        }
    };

    let expected_wasm_hash: [u8; 32] =
        decode_hex32(expected_hash_hex).map_err(|()| SaError::DeploymentFailed {
            phase: "post_deploy_verification",
            redacted_reason: "expected_hash_hex not parseable as 32-byte hex".to_owned(),
        })?;

    if observed_wasm_hash != expected_wasm_hash {
        // The observed hash failed the comparison, so the reason names only the
        // expected hash, as first-8 hex, and the C-strkey, redacted
        // first-5-last-5.
        let expected_first8 = stellar_agent_core::hex::wasm_hash_first8_hex(&expected_wasm_hash);
        let sa_redacted =
            stellar_agent_core::observability::redact_strkey_first5_last5(derived_smart_account);
        return Err(SaError::DeploymentFailed {
            phase: "post_deploy_verification",
            redacted_reason: format!(
                "post-deploy WASM-hash mismatch on {sa_redacted}: the deployed executable must \
                 be the uploaded Wasm, expected first-8 hex {expected_first8}"
            ),
        });
    }

    Ok(())
}

// ── Public entry point ────────────────────────────────────────────────────────

/// Deploys a new OZ smart-account contract instance via Soroban `CreateContractV2`.
///
/// # Flow
///
/// 1. Hash [`MULTISIG_ACCOUNT_WASM`] and refuse unless the hash equals
///    [`MULTISIG_ACCOUNT_WASM_SHA256`], in every build profile and before any
///    network request.
/// 2. Derive the deployer G-strkey and the pre-derived C-strkey.
/// 3. If `args.dry_run`, return immediately with the derived address (no network access).
/// 4. Check whether the WASM is already on-chain via `getLedgerEntries`.
/// 5. If WASM not on-chain: build + simulate + sign + submit an `UploadContractWasm`
///    single-op transaction; re-fetch the deployer account sequence number afterward.
/// 6. Build + simulate + sign + submit a `CreateContractV2` single-op transaction
///    with `__constructor` args.
/// 7. Post-deploy WASM-hash verification via `verify_post_deploy_wasm_hash`.
/// 8. Emit audit-log events (`SaRawInvocation` always; `SmartAccountDeployed` on success).
/// 9. Return `DeploymentResult`.
///
/// # Two-transaction design
///
/// The Soroban RPC endpoint requires exactly one `InvokeHostFunction` operation
/// per transaction. A combined `UploadContractWasm + CreateContractV2` two-op
/// transaction is rejected by the simulate call. The design uses two sequential
/// single-op transactions with a deployer-account sequence re-fetch between them.
///
/// # Audit-log emission
///
/// If `audit_writer` is `Some(writer)`, two entries MAY be emitted:
///
/// - **Always (non-dry-run):** `EventKind::SaRawInvocation { wire_code,
///   auth_digest_prefix: None, context_rule_ids_count: 0, result }`. The `wire_code`
///   is `"sa.ok"` on success or the `SaError::wire_code()` on failure.
///   `result` is `Success` on success; `PreSubmissionRefused` for errors whose `phase`
///   is one of `"build" | "simulate" | "constructor"`; `OnChainRejected` for errors
///   at `phase ∈ {"upload", "deploy", "submit", "post_deploy_verification"}`.
/// - **On success only (non-dry-run):** `EventKind::SmartAccountDeployed { smart_account,
///   deployer, wasm_hash_prefix, wasm_uploaded, tx_hash_redacted, ledger }`, with all fields
///   pre-redacted. `tx_hash_redacted` carries the deploy tx hash (not the
///   upload tx hash); the upload tx hash is in `DeploymentResult::upload_tx_hash`.
///
/// Both entries share the same `request_id` for forensic correlation.
/// Dry-run invocations skip all audit emission.
/// Write failures are logged at `warn` level; they do NOT abort the return value.
///
/// # Errors
///
/// Refuses with [`SaError::MainnetWriteForbidden`] when
/// `args.network_passphrase` names mainnet or `args.rpc_url` is a
/// mainnet-pattern endpoint, at entry: before the deployer key is read, any
/// request and any audit row, dry runs included.
///
/// Returns `SaError::DeploymentFailed { phase, redacted_reason }` where `phase` is one of
/// the 7-value canonical set: `"build"`, `"simulate"`, `"upload"`, `"deploy"`,
/// `"constructor"`, `"submit"`, `"post_deploy_verification"`.
///
/// Returns `SaError::DeploymentFailed { phase: "build", .. }` when
/// [`MULTISIG_ACCOUNT_WASM`] does not hash to [`MULTISIG_ACCOUNT_WASM_SHA256`],
/// in every build profile and before any network request.
///
/// # Panics
///
/// Panics only on a broken internal invariant: a successful non-dry-run
/// deployment always carries the deploy transaction hash and ledger that the
/// `SmartAccountDeployed` audit entry records.
pub async fn deploy_smart_account(
    args: DeploymentArgs,
    audit_writer: Option<&mut AuditWriter>,
) -> Result<DeploymentResult, SaError> {
    refuse_mainnet_sa(&args.network_passphrase, &args.rpc_url)?;

    // Capture chain_id and dry_run before args is consumed.
    let chain_id = caip2_chain_id_for_passphrase(&args.network_passphrase);
    let is_dry_run = args.dry_run;

    // Pre-derive the C-strkey before consuming args so it is available on the failure
    // audit path. Failures before this point use "unknown" as a fallback; that case
    // covers only keypair-resolve failures which have no computable C-strkey.
    //
    // Gate on audit_writer presence and non-dry-run so that Ledger deployers don't pay
    // an extra USB roundtrip when no audit entry will be emitted.
    let pre_derived_smart_account: Option<String> = if audit_writer.is_some() && !is_dry_run {
        match args.deployer.deployer_pubkey().await {
            Ok(pk) => derive_smart_account_address(&pk, &args.salt, &args.network_passphrase)
                .ok()
                .map(|c| stellar_agent_core::observability::redact_strkey_first5_last5(&c)),
            Err(_) => None,
        }
    } else {
        None
    };

    // Run the inner deployment body (audit emission is handled here).
    let outcome =
        deploy_smart_account_body(args, MULTISIG_ACCOUNT_WASM, MULTISIG_ACCOUNT_WASM_SHA256).await;

    // Audit-log emission. Emits on both success and error paths.
    //
    // SaRawInvocation: always emitted with the operation wire_code and outcome.
    // SmartAccountDeployed: emitted on success AND non-dry-run only.
    //
    // Dry-run is developer-only; no audit emission on dry-run paths.
    // Both entries share one request_id for forensic correlation.
    //
    // A write failure is logged at warn level and does NOT affect the return value:
    // on success the deployment is already confirmed on-chain; on error the error is
    // propagated regardless of audit write success.
    if let Some(writer) = audit_writer {
        // Skip audit emission on dry-run paths.
        if is_dry_run {
            return outcome;
        }

        // Single request_id shared across both entries from this operation.
        let request_id = random_request_id_hex();

        // Delegate phase-to-result mapping to the named helper.
        // See `map_sa_invocation_result` doc for the 7-phase rule.
        let sa_result = map_sa_invocation_result(&outcome);
        let (wire_code, smart_account_for_audit) = match &outcome {
            Ok(result) => (
                "sa.ok",
                stellar_agent_core::observability::redact_strkey_first5_last5(
                    &result.smart_account,
                ),
            ),
            Err(e) => {
                // Use pre-derived C-strkey when available.
                let sa = pre_derived_smart_account
                    .clone()
                    .unwrap_or_else(|| "unknown".to_owned());
                (e.wire_code(), sa)
            }
        };

        let ra_entry = AuditEntry::new_sa_raw_invocation(
            smart_account_for_audit,
            wire_code,
            None, // auth_digest_prefix: None (deployer's source-account sig)
            0,    // context_rule_ids_count: 0 (no context rules at deploy time)
            sa_result,
            &chain_id,
            &request_id,
        );
        if let Err(e) = writer.write_entry(ra_entry) {
            tracing::warn!(error = %e, "deploy_smart_account: SaRawInvocation audit write failed");
        }

        // SmartAccountDeployed: emitted on success only (dry-run already guarded above).
        if let Ok(result) = &outcome {
            // Delegate wasm_hash_prefix to the existing redact_wasm_hash helper.
            let wasm_hash_prefix = redact_wasm_hash(&result.wasm_hash);
            // The dry-run guard at the top of this block ensures tx_hash is Some on the
            // non-dry-run success path. Fail fast on programming-invariant violation.
            #[allow(
                clippy::expect_used,
                reason = "programming invariant: non-dry-run success path always \
                          has tx_hash from deploy_smart_account_body"
            )]
            let tx_hash_redacted = stellar_agent_network::redact_tx_hash(
                result
                    .tx_hash
                    .as_deref()
                    .expect("invariant: non-dry-run success path always has tx_hash from submit"),
            );
            // ledger is always Some(submission.ledger) on the success path; fail fast on
            // invariant violation.
            #[allow(
                clippy::expect_used,
                reason = "programming invariant: non-dry-run success path always \
                          has ledger from deploy_smart_account_body"
            )]
            let ledger = result
                .ledger
                .expect("invariant: non-dry-run success path always has ledger from submit");
            let deployed_entry = AuditEntry::new_smart_account_deployed(
                stellar_agent_core::observability::redact_strkey_first5_last5(
                    &result.smart_account,
                ),
                stellar_agent_core::observability::redact_strkey_first5_last5(
                    &result.deployer_pubkey,
                ),
                wasm_hash_prefix,
                result.wasm_uploaded,
                tx_hash_redacted,
                ledger,
                &chain_id,
                // Same request_id as the SaRawInvocation entry above.
                &request_id,
            );
            if let Err(e) = writer.write_entry(deployed_entry) {
                tracing::warn!(
                    error = %e,
                    "deploy_smart_account: SmartAccountDeployed audit write failed (deployment already confirmed)"
                );
            }
        }
    }

    outcome
}

/// Core deployment body (no audit-log writes).
///
/// All audit-log emission is handled by the public `deploy_smart_account` wrapper
/// after this function returns, so the `audit_writer` borrow is not held during
/// the async RPC calls. This avoids lifetime conflicts between the `&mut AuditWriter`
/// reference and the `await` points inside the body.
///
/// `wasm` is the contract the deployment uploads, and `wasm_sha256` the digest
/// it pins. Step 1 refuses unless `wasm` hashes to `wasm_sha256`, so the
/// `CreateContractV2` executable and the post-deploy verification both name
/// the pinned digest.
async fn deploy_smart_account_body(
    args: DeploymentArgs,
    wasm: &[u8],
    wasm_sha256: &str,
) -> Result<DeploymentResult, SaError> {
    // Step 1: the uploaded bytes hash to the pinned digest, in every build
    // profile, before the first deployer call and before any RPC request.
    // Past this check, `wasm_hash_bytes` and `wasm_hash_hex` are the digest
    // that `wasm_sha256` names.
    let wasm_hash_bytes: [u8; 32] = Sha256::digest(wasm).into();
    let wasm_hash_hex = to_hex(&wasm_hash_bytes);
    if wasm_hash_hex != wasm_sha256 {
        return Err(SaError::DeploymentFailed {
            phase: "build",
            redacted_reason: format!(
                "smart-account WASM SHA256 mismatch: expected {wasm_sha256}, got {wasm_hash_hex}"
            ),
        });
    }

    // Step 2: resolve the deployer G-strkey.
    let deployer_pubkey =
        args.deployer
            .deployer_pubkey()
            .await
            .map_err(|e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("failed to obtain deployer pubkey: {e}"),
            })?;

    // Step 3: derive the expected C-strkey (pure, no network).
    let derived_smart_account =
        derive_smart_account_address(&deployer_pubkey, &args.salt, &args.network_passphrase)
            .map_err(|e| SaError::DeploymentFailed {
                phase: "build",
                redacted_reason: format!("address derivation failed: {e}"),
            })?;

    let salt_hex = to_hex(&args.salt);

    // Dry-run: return without any network access.
    if args.dry_run {
        return Ok(DeploymentResult {
            smart_account: derived_smart_account,
            salt_hex,
            deployer_pubkey,
            wasm_hash: wasm_hash_hex,
            wasm_uploaded: false,
            upload_tx_hash: None,
            tx_hash: None,
            ledger: None,
            selected_fee_per_op_stroops: args.fee.stroops,
            selected_fee_percentile: args.fee.percentile_label,
            initial_signer: args.initial_signer,
        });
    }

    // Step 4: construct RPC clients with one shared wall-clock budget,
    // fetch deployer account sequence, and upload WASM if not already on-chain.
    let clients = DeployClients::new(&args.rpc_url, args.timeout)?;
    let mut deployer_account = fetch_deployer_account(&clients, &deployer_pubkey, false).await?;
    let base_fee = args.fee.stroops;

    async {
        let upload_outcome = ensure_wasm_uploaded(
            &mut deployer_account,
            UploadWasmParams {
                profile: DeployTxProfile::SMART_ACCOUNT,
                clients: &clients,
                deployer: &args.deployer,
                deployer_pubkey: &deployer_pubkey,
                network_passphrase: &args.network_passphrase,
                timeout: args.timeout,
                base_fee,
                wasm,
                wasm_hash_bytes,
                wasm_hash_hex: &wasm_hash_hex,
            },
        )
        .await?;

        // Step 5: build constructor arguments and submit CreateContractV2.
        let signer_scval = match &args.genesis_signer_scval_override {
            Some(scval) => scval.clone(),
            None => build_signer_delegated_scval(&args.initial_signer)?,
        };

        // signers: Vec<Signer> (wrap the single signer in an ScVec).
        let signers_vec: VecM<ScVal> =
            vec![signer_scval]
                .try_into()
                .map_err(|_| SaError::DeploymentFailed {
                    phase: "constructor",
                    redacted_reason: "VecM conversion for signers arg failed".to_owned(),
                })?;

        // policies: Map<Address, Val> (empty map).
        let constructor_args: VecM<ScVal> = vec![
            ScVal::Vec(Some(ScVec(signers_vec))),
            ScVal::Map(Some(ScMap::default())),
        ]
        .try_into()
        .map_err(|_| SaError::DeploymentFailed {
            phase: "constructor",
            redacted_reason: "VecM conversion for constructor_args failed".to_owned(),
        })?;

        let submission = execute_create_contract_v2(
            &mut deployer_account,
            CreateContractParams {
                profile: DeployTxProfile::SMART_ACCOUNT,
                clients: &clients,
                deployer: &args.deployer,
                deployer_pubkey: &deployer_pubkey,
                network_passphrase: &args.network_passphrase,
                timeout: args.timeout,
                base_fee,
                salt: args.salt,
                salt_hex: &salt_hex,
                wasm_hash_bytes,
                wasm_hash_hex: &wasm_hash_hex,
                constructor_args,
            },
        )
        .await?;

        // Step 6: post-deploy WASM-hash verification.
        verify_deployed_instance(
            &clients,
            &derived_smart_account,
            wasm_sha256,
            DeployTxProfile::SMART_ACCOUNT,
        )
        .await?;

        // Step 7: log and return result.
        // Audit-log emission is handled by the public `deploy_smart_account` wrapper.
        info!(
            smart_account = %stellar_agent_core::observability::redact_strkey_first5_last5(&derived_smart_account),
            deployer = %stellar_agent_core::observability::redact_strkey_first5_last5(&deployer_pubkey),
            tx_hash = %stellar_agent_network::redact_tx_hash(&submission.tx_hash),
            ledger = submission.ledger,
            wasm_hash = %redact_wasm_hash(&wasm_hash_hex),
            wasm_uploaded = !upload_outcome.wasm_already_on_chain,
            "deploy_smart_account: smart-account deployed successfully"
        );

        Ok(DeploymentResult {
            smart_account: derived_smart_account,
            salt_hex,
            deployer_pubkey,
            wasm_hash: wasm_hash_hex,
            wasm_uploaded: !upload_outcome.wasm_already_on_chain,
            upload_tx_hash: upload_outcome.upload_tx_hash,
            tx_hash: Some(submission.tx_hash),
            ledger: Some(submission.ledger),
            selected_fee_per_op_stroops: args.fee.stroops,
            selected_fee_percentile: args.fee.percentile_label,
            initial_signer: args.initial_signer,
        })
    }.await.map_err(|error| clients.failure(error))
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]

    // All XDR types in tests MUST come from `stellar_xdr` so that the encoded
    // bytes are decodable by `LedgerEntryData::from_xdr_base64(...)` from the same
    // crate version used at runtime, ensuring the post-deploy verification gate
    // operates on consistent XDR encoding.
    use serde_json::json;
    use sha2::Sha256;
    use stellar_agent_core::error::WalletError;
    use stellar_agent_core::rpc_budget::SequentialRpcBudgetElapsed;
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ContractId, ExtensionPoint,
        LedgerEntryData as SorobanLedgerEntryData, Limits, WriteXdr,
    };

    use super::*;
    use crate::deployment::map_budget_elapsed;

    #[test]
    fn caip2_chain_id_for_passphrase_maps_all_networks() {
        use stellar_agent_core::profile::caip2::{
            FUTURENET_PASSPHRASE, MAINNET_PASSPHRASE, TESTNET_PASSPHRASE,
        };
        for (passphrase, expected) in [
            (TESTNET_PASSPHRASE, "stellar:testnet"),
            (MAINNET_PASSPHRASE, "stellar:mainnet"),
            (FUTURENET_PASSPHRASE, "stellar:futurenet"),
            ("unknown", "stellar:unknown"),
        ] {
            assert_eq!(caip2_chain_id_for_passphrase(passphrase), expected);
        }
    }

    #[test]
    fn parse_min_resource_fee_deploy_accepts_u32_and_refuses_overflow() {
        let mut sim: stellar_rpc_client::SimulateTransactionResponse =
            serde_json::from_value(json!({ "minResourceFee": "1000", "latestLedger": 1 }))
                .expect("valid SimulateTransactionResponse");
        assert_eq!(
            parse_min_resource_fee_deploy(&sim, "deploy min_resource_fee overflow").unwrap(),
            1000
        );
        sim.min_resource_fee = u64::from(u32::MAX) + 1;
        let err =
            parse_min_resource_fee_deploy(&sim, "upload min_resource_fee overflow").unwrap_err();
        assert!(
            matches!(
                err,
                SaError::DeploymentFailed {
                    phase: "simulate",
                    ref redacted_reason,
                } if redacted_reason.starts_with("upload min_resource_fee overflow: ")
            ),
            "{err:?}"
        );
    }

    /// Asserts that `SHA256(MULTISIG_ACCOUNT_WASM)` equals `MULTISIG_ACCOUNT_WASM_SHA256`.
    ///
    /// The record check of `rebuild-vendored-wasm.sh --check-tree` holds the
    /// vendored file to its `PROVENANCE.md`, and the tests in
    /// `src/vendored_wasm_tests.rs` bind both constants to that file.
    #[test]
    fn multisig_account_wasm_sha256_matches_provenance() {
        let mut hasher = Sha256::new();
        hasher.update(MULTISIG_ACCOUNT_WASM);
        let actual_hex = to_hex(&hasher.finalize());
        assert_eq!(
            actual_hex, MULTISIG_ACCOUNT_WASM_SHA256,
            "SHA-256 of embedded MULTISIG_ACCOUNT_WASM must match MULTISIG_ACCOUNT_WASM_SHA256 const"
        );
    }

    /// A signer that records each method call and delegates to a software key,
    /// so a test sees whether a deployment reached its deployer.
    struct RecordingSigner {
        calls: std::sync::Arc<std::sync::Mutex<Vec<&'static str>>>,
        key: SoftwareSigningKey,
    }

    impl RecordingSigner {
        fn record(&self, call: &'static str) {
            self.calls.lock().unwrap().push(call);
        }
    }

    #[async_trait::async_trait]
    impl Signer for RecordingSigner {
        async fn sign_tx_payload(
            &self,
            payload: &stellar_agent_network::signing::TxSigningPayload,
        ) -> Result<[u8; 64], WalletError> {
            self.record("sign_tx_payload");
            self.key.sign_tx_payload(payload).await
        }
        async fn sign_auth_digest(
            &self,
            digest: &stellar_agent_network::signing::SmartAccountAuthDigest,
        ) -> Result<[u8; 64], WalletError> {
            self.record("sign_auth_digest");
            self.key.sign_auth_digest(digest).await
        }
        async fn sign_soroban_address_auth_payload(
            &self,
            payload: &stellar_agent_network::signing::SorobanAuthPayload,
        ) -> Result<[u8; 64], WalletError> {
            self.record("sign_soroban_address_auth_payload");
            self.key.sign_soroban_address_auth_payload(payload).await
        }
        async fn sign_message(
            &self,
            payload: &stellar_agent_network::signing::MessagePayload,
        ) -> Result<[u8; 64], WalletError> {
            self.record("sign_message");
            self.key.sign_message(payload).await
        }
        async fn sign_webauthn_assertion(
            &self,
            auth_digest: &stellar_agent_network::signing::SmartAccountAuthDigest,
            credential_id: &[u8],
        ) -> Result<stellar_agent_network::WebAuthnAssertion, WalletError> {
            self.record("sign_webauthn_assertion");
            self.key
                .sign_webauthn_assertion(auth_digest, credential_id)
                .await
        }
        async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
            self.record("public_key");
            self.key.public_key().await
        }
    }

    /// Dry-run arguments whose RPC URL no test may reach.
    fn dry_run_args(deployer: DeployerKeypair) -> DeploymentArgs {
        DeploymentArgs {
            deployer,
            initial_signer: "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N".to_owned(),
            salt: [0x5au8; 32],
            network_passphrase: stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.to_owned(),
            rpc_url: "http://127.0.0.1:9".to_owned(),
            timeout: Duration::from_secs(1),
            fee: ResolvedFeePerOp {
                stroops: 100,
                percentile_label: "profile_default".to_owned(),
            },
            dry_run: true,
            genesis_signer_scval_override: None,
        }
    }

    pub(crate) enum MockContractDataBehavior {
        Empty,
        Entry(String),
        RpcError,
    }

    pub(crate) enum MockSimBehavior {
        Normal {
            busy: usize,
            delayed: bool,
            auth_b64: Option<String>,
            calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        },
        EmptyResult,
        OverflowMinResourceFee,
    }

    pub(crate) enum MockSendBehavior {
        Pending,
        /// `sendTransaction` answers `PENDING`, then `getTransaction` answers
        /// `FAILED` with this base64 `TransactionResult`.
        PendingThenFailed {
            result_xdr: String,
        },
        ErrorResult {
            delayed: bool,
            error_result_xdr: String,
            sent_tx: std::sync::Arc<std::sync::Mutex<Option<String>>>,
        },
    }

    pub(crate) struct DeployRpcMockConfig {
        pub(crate) wasm_on_chain: bool,
        pub(crate) contract_data: MockContractDataBehavior,
        pub(crate) simulate: MockSimBehavior,
        pub(crate) send: MockSendBehavior,
    }

    /// Mounts a shared Soroban JSON-RPC mock responder covering the methods
    /// exercised by the offline deployment unit tests.
    pub(crate) async fn mount_deploy_rpc_mock(
        server: &wiremock::MockServer,
        config: DeployRpcMockConfig,
    ) {
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use stellar_xdr::{LedgerKey, ReadXdr, ScVal, SorobanTransactionData};

        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = request.body_json().unwrap();
                let method = body["method"].as_str().unwrap();
                let mut delay: Option<Duration> = None;
                let result = match method {
                    "getLedgerEntries" => {
                        let key_b64 = body["params"]["keys"][0].as_str().unwrap();
                        let key = LedgerKey::from_xdr_base64(key_b64, Limits::none()).unwrap();
                        match key {
                            LedgerKey::Account(_) => {
                                let source =
                                    stellar_agent_test_support::signed_envelope::account_id_for_seed(
                                        [0x61; 32],
                                    );
                                stellar_agent_test_support::signed_envelope::ledger_entries_result_for(
                                    &[&source],
                                )
                            }
                            LedgerKey::ContractCode(_) => {
                                if config.wasm_on_chain {
                                    let source =
                                        stellar_agent_test_support::signed_envelope::account_id_for_seed(
                                            [0x61; 32],
                                        );
                                    stellar_agent_test_support::signed_envelope::ledger_entries_result_for(
                                        &[&source],
                                    )
                                } else {
                                    serde_json::json!({"entries": [], "latestLedger": 100})
                                }
                            }
                            LedgerKey::ContractData(_) => match &config.contract_data {
                                MockContractDataBehavior::Empty => {
                                    serde_json::json!({"entries": [], "latestLedger": 1001})
                                }
                                MockContractDataBehavior::Entry(instance_xdr) => {
                                    serde_json::json!({
                                        "entries": [{
                                            "key": key_b64,
                                            "xdr": instance_xdr,
                                            "lastModifiedLedgerSeq": 1001,
                                            "liveUntilLedgerSeq": 99999
                                        }],
                                        "latestLedger": 1001
                                    })
                                }
                                MockContractDataBehavior::RpcError => {
                                    return wiremock::ResponseTemplate::new(200).set_body_json(
                                        serde_json::json!({
                                            "jsonrpc": "2.0",
                                            "id": body["id"],
                                            "error": {
                                                "code": -32000,
                                                "message": "mock contract-instance rpc error"
                                            }
                                        }),
                                    );
                                }
                            },
                            other => panic!("unexpected ledger key {other:?}"),
                        }
                    }
                    "getNetwork" => {
                        stellar_agent_test_support::signed_envelope::get_network_result(
                            TESTNET_PASSPHRASE,
                        )
                    }
                    "simulateTransaction" => match &config.simulate {
                        MockSimBehavior::Normal {
                            busy,
                            delayed,
                            auth_b64,
                            calls,
                        } => {
                            let n = calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            if n < *busy {
                                return wiremock::ResponseTemplate::new(200).set_body_json(
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": body["id"],
                                        "error": {"code": -32004, "message": "preflight queue full"}
                                    }),
                                );
                            }
                            if *delayed {
                                delay = Some(Duration::from_secs(3));
                            }
                            let auth: Vec<&str> = auth_b64.iter().map(String::as_str).collect();
                            serde_json::json!({
                                "latestLedger": 100,
                                "minResourceFee": "1000",
                                "transactionData": SorobanTransactionData::default()
                                    .to_xdr_base64(Limits::none())
                                    .unwrap(),
                                "results": [{
                                    "auth": auth,
                                    "xdr": ScVal::Void.to_xdr_base64(Limits::none()).unwrap()
                                }]
                            })
                        }
                        MockSimBehavior::EmptyResult => serde_json::json!({
                            "latestLedger": 100,
                            "transactionData": SorobanTransactionData::default()
                                .to_xdr_base64(Limits::none())
                                .unwrap()
                        }),
                        MockSimBehavior::OverflowMinResourceFee => serde_json::json!({
                            "latestLedger": 100,
                            "minResourceFee": (u64::from(u32::MAX) + 1).to_string(),
                            "transactionData": SorobanTransactionData::default()
                                .to_xdr_base64(Limits::none())
                                .unwrap(),
                            "results": [{
                                "auth": [],
                                "xdr": ScVal::Void.to_xdr_base64(Limits::none()).unwrap()
                            }]
                        }),
                    },
                    "sendTransaction" => match &config.send {
                        MockSendBehavior::Pending
                        | MockSendBehavior::PendingThenFailed { .. } => serde_json::json!({
                            "status": "PENDING",
                            "hash": stellar_agent_test_support::send_transaction_hash_hex(
                                &body,
                                TESTNET_PASSPHRASE,
                            ),
                            "latestLedger": 1001,
                            "latestLedgerCloseTime": "1234567890"
                        }),
                        MockSendBehavior::ErrorResult {
                            delayed,
                            error_result_xdr,
                            sent_tx,
                        } => {
                            if *delayed {
                                delay = Some(Duration::from_secs(3));
                            }
                            *sent_tx.lock().unwrap() = body["params"]["transaction"]
                                .as_str()
                                .map(str::to_owned);
                            serde_json::json!({
                                "status": "ERROR",
                                "hash": "00".repeat(32),
                                "latestLedger": 100,
                                "latestLedgerCloseTime": "1234567890",
                                "errorResultXdr": error_result_xdr,
                                "diagnosticEventsXdr": []
                            })
                        }
                    },
                    "getTransaction" => match &config.send {
                        MockSendBehavior::PendingThenFailed { result_xdr } => serde_json::json!({
                            "status": "FAILED",
                            "latestLedger": 1001,
                            "latestLedgerCloseTime": "1234567890",
                            "oldestLedger": 1,
                            "oldestLedgerCloseTime": "1234000000",
                            "createdAt": "1234567890",
                            "ledger": 1001,
                            "resultXdr": result_xdr
                        }),
                        _ => serde_json::json!({
                            "status": "SUCCESS",
                            "latestLedger": 1001,
                            "latestLedgerCloseTime": "1234567890",
                            "oldestLedger": 1,
                            "oldestLedgerCloseTime": "1234000000",
                            "createdAt": "1234567890",
                            "ledger": 1001
                        }),
                    },
                    other => panic!("unexpected method {other}"),
                };
                let response = wiremock::ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "result": result
                    }),
                );
                if let Some(d) = delay {
                    response.set_delay(d)
                } else {
                    response
                }
            })
            .mount(server)
            .await;
    }

    /// Exercises both simulation stages through a deployment entry point,
    /// pinning busy retries, budget expiry, send-error phase classification
    /// (`expected_send_phases = (upload_phase, deploy_phase)`), and deploy
    /// authorization-entry attachment.
    pub(crate) async fn check_deployment_busy<F, Fut>(
        expected_send_phases: (&'static str, &'static str),
        mut deploy: F,
    ) where
        F: FnMut(String, Duration) -> Fut,
        Fut: std::future::Future<Output = Result<(), SaError>>,
    {
        use stellar_xdr::{
            ContractId, InvokeContractArgs, OperationBody, ReadXdr, SorobanAuthorizationEntry,
            SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials,
            TransactionEnvelope, TransactionResult, TransactionResultExt, TransactionResultResult,
            WriteXdr,
        };
        let expected_auth = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([0xAB; 32]))),
                    function_name: ScSymbol::try_from("auth_probe").unwrap(),
                    args: VecM::default(),
                }),
                sub_invocations: VecM::default(),
            },
        };
        let expected_auth_b64 = expected_auth.to_xdr_base64(Limits::none()).unwrap();
        let tx_malformed_xdr = TransactionResult {
            fee_charged: 0,
            result: TransactionResultResult::TxMalformed,
            ext: TransactionResultExt::V0,
        }
        .to_xdr_base64(Limits::none())
        .unwrap();
        for upload in [true, false] {
            for (busy, delayed, slow_send) in [
                (1, false, false),
                (4, false, false),
                (1, true, false),
                (1, false, true),
            ] {
                let server = wiremock::MockServer::start().await;
                let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let sent_tx_xdr: std::sync::Arc<std::sync::Mutex<Option<String>>> =
                    std::sync::Arc::new(std::sync::Mutex::new(None));
                mount_deploy_rpc_mock(
                    &server,
                    DeployRpcMockConfig {
                        wasm_on_chain: !upload,
                        contract_data: MockContractDataBehavior::Empty,
                        simulate: MockSimBehavior::Normal {
                            busy,
                            delayed,
                            auth_b64: Some(expected_auth_b64.clone()),
                            calls: calls.clone(),
                        },
                        send: MockSendBehavior::ErrorResult {
                            delayed: slow_send,
                            error_result_xdr: tx_malformed_xdr.clone(),
                            sent_tx: sent_tx_xdr.clone(),
                        },
                    },
                )
                .await;
                let timeout = Duration::from_secs(if delayed || slow_send { 2 } else { 30 });
                let error = deploy(server.uri(), timeout).await.unwrap_err();
                assert_eq!(
                    calls.load(std::sync::atomic::Ordering::SeqCst),
                    if busy == 4 { 4 } else { 2 },
                    "{error:?}"
                );
                if delayed || slow_send {
                    let (stage, phase) = match (upload, slow_send) {
                        (true, false) => ("upload_simulate", "simulate"),
                        (false, false) => ("deploy_simulate", "simulate"),
                        (true, true) => ("upload_submit_and_wait", "upload"),
                        (false, true) => ("deploy_submit_and_wait", "deploy"),
                    };
                    let expected = map_budget_elapsed(
                        SequentialRpcBudgetElapsed {
                            stage,
                            total_secs: 2,
                        },
                        phase,
                    );
                    assert_eq!(
                        serde_json::to_value(&error).unwrap(),
                        serde_json::to_value(expected).unwrap()
                    );
                    if delayed {
                        assert!(error.signed_request().is_none());
                        continue;
                    }
                }
                if busy == 4 {
                    assert!(
                        matches!(
                            error,
                            SaError::DeploymentFailed {
                                phase: "simulate",
                                ..
                            }
                        ),
                        "{error:?}"
                    );
                } else {
                    assert_eq!(
                        stellar_agent_test_support::rpc_request_count(&server, "sendTransaction")
                            .await,
                        1,
                        "{error:?}"
                    );
                    if !slow_send {
                        let expected_phase = if upload {
                            expected_send_phases.0
                        } else {
                            expected_send_phases.1
                        };
                        assert!(
                            matches!(
                                error.inner(),
                                SaError::DeploymentFailed { phase, .. } if *phase == expected_phase
                            ),
                            "expected send-error phase {expected_phase:?}, got {error:?}"
                        );
                    }
                    let raw_tx = sent_tx_xdr
                        .lock()
                        .unwrap()
                        .clone()
                        .expect("sendTransaction must carry a transaction envelope");
                    assert_eq!(
                        error
                            .signed_request()
                            .and_then(|r| r.envelope_hash.as_ref()),
                        Some(&stellar_agent_network::envelope_hash_hex(&raw_tx))
                    );
                    assert!(error.to_string().contains("A signed object left"));
                    let env = TransactionEnvelope::from_xdr_base64(&raw_tx, Limits::none())
                        .expect("sent envelope must decode as TransactionEnvelope");
                    let TransactionEnvelope::Tx(tx_env) = env else {
                        panic!("expected v1 TransactionEnvelope::Tx");
                    };
                    let OperationBody::InvokeHostFunction(ihf) = &tx_env.tx.operations[0].body
                    else {
                        panic!("expected InvokeHostFunction operation");
                    };
                    if upload {
                        assert!(
                            ihf.auth.is_empty(),
                            "upload envelope must not attach simulation auth entries"
                        );
                    } else {
                        assert_eq!(
                            ihf.auth.as_slice(),
                            std::slice::from_ref(&expected_auth),
                            "deploy envelope must carry the simulation auth entry"
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn deployment_simulates_retry_busy() {
        check_deployment_busy(("submit", "submit"), |url, timeout| async move {
            let signer =
                stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
            let mut args = dry_run_args(DeployerKeypair::from_signer(
                "counting".to_owned(),
                Box::new(signer),
            ));
            args.rpc_url = url;
            args.timeout = timeout;
            args.dry_run = false;
            deploy_smart_account(args, None).await.map(|_| ())
        })
        .await;
    }

    /// Bytes that are a valid empty Wasm module and hash to another digest
    /// than `MULTISIG_ACCOUNT_WASM_SHA256`.
    const MISMATCHED_WASM: &[u8] = b"\0asm\x01\0\0\0";

    /// The body refuses bytes that do not hash to the pinned digest, in every
    /// build profile, before it calls the deployer or any RPC endpoint.
    #[tokio::test]
    async fn body_refuses_wasm_that_differs_from_the_pinned_digest_before_the_deployer() {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let signer = RecordingSigner {
            calls: std::sync::Arc::clone(&calls),
            key: SoftwareSigningKey::new_from_bytes([0x31u8; 32]),
        };
        let deployer = DeployerKeypair::from_signer("recording".to_owned(), Box::new(signer));

        let result = deploy_smart_account_body(
            dry_run_args(deployer),
            MISMATCHED_WASM,
            MULTISIG_ACCOUNT_WASM_SHA256,
        )
        .await;

        let deployer_calls = calls.lock().unwrap().clone();
        assert!(
            matches!(
                result,
                Err(SaError::DeploymentFailed { phase: "build", .. })
            ) && deployer_calls.is_empty(),
            "expected DeploymentFailed at phase build before any deployer call; \
             got {result:?} after deployer calls {deployer_calls:?}"
        );
        let observed = to_hex(&Sha256::digest(MISMATCHED_WASM));
        assert!(
            matches!(
                &result,
                Err(SaError::DeploymentFailed { redacted_reason, .. })
                    if *redacted_reason == format!(
                        "smart-account WASM SHA256 mismatch: expected \
                         {MULTISIG_ACCOUNT_WASM_SHA256}, got {observed}"
                    )
            ),
            "the refusal names both digests; got {result:?}"
        );
    }

    /// The embedded Wasm passes the check, and a dry run derives the address
    /// from the deployer and the salt.
    #[tokio::test]
    async fn body_accepts_the_embedded_wasm_and_derives_the_address() {
        let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let key = SoftwareSigningKey::new_from_bytes([0x31u8; 32]);
        let deployer_pubkey = format!("{}", key.public_key().await.unwrap());
        let signer = RecordingSigner {
            calls: std::sync::Arc::clone(&calls),
            key,
        };
        let deployer = DeployerKeypair::from_signer("recording".to_owned(), Box::new(signer));
        let args = dry_run_args(deployer);
        let expected_address =
            derive_smart_account_address(&deployer_pubkey, &args.salt, &args.network_passphrase)
                .unwrap();

        let result =
            deploy_smart_account_body(args, MULTISIG_ACCOUNT_WASM, MULTISIG_ACCOUNT_WASM_SHA256)
                .await
                .unwrap();

        assert_eq!(result.smart_account, expected_address);
        assert_eq!(result.deployer_pubkey, deployer_pubkey);
        assert_eq!(result.wasm_hash, MULTISIG_ACCOUNT_WASM_SHA256);
        assert!(result.tx_hash.is_none() && result.upload_tx_hash.is_none());
        assert_eq!(*calls.lock().unwrap(), vec!["public_key"]);
    }

    /// Regression gate: a `LedgerEntryResult` with malformed `xdr` field does NOT panic the
    /// wallet; the typed-error path is taken via `from_xdr_base64` returning `Err`
    /// inside `verify_post_deploy_wasm_hash`.
    ///
    /// Architecture: `LedgerEntryResult` has private fields and no public constructor; the only
    /// external construction path is `serde_json::from_value(...)`.
    ///
    /// NOTE: the `extXdr` field is omitted from this JSON shape.
    /// `LedgerEntryResult.ext_xdr` is typed `Option<String>` WITHOUT a `#[serde(default)]`
    /// attribute. serde-derive's impl special-cases `Option<T>` to deserialize a missing field as
    /// `None` automatically, so the omission is sound; do NOT add `"extXdr": null` defensively
    /// (it would conflate "absent" with "explicitly null" if the upstream type ever switches to a
    /// non-Option representation).
    #[test]
    fn post_deploy_verification_aborts_on_malformed_ledger_entry_xdr() {
        let synthetic: LedgerEntryResult = serde_json::from_value(json!({
            "key": "AAAABgAAAAAA",
            "xdr": "INVALID-MALFORMED-XDR-BASE64",
            "lastModifiedLedgerSeq": 1,
            "liveUntilLedgerSeq": 1
        }))
        .expect("constructed via Deserialize impl");

        let result = verify_post_deploy_wasm_hash(
            &synthetic,
            // Synthetic non-matching expected hash; the value is irrelevant because
            // decode fails before any hash comparison.
            "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        );

        assert!(
            matches!(
                result,
                Err(SaError::DeploymentFailed {
                    phase: "post_deploy_verification",
                    ref redacted_reason
                }) if redacted_reason == "rpc_returned_malformed_ledger_entry_xdr"
            ),
            "expected post_deploy_verification error for malformed xdr; got: {result:?}"
        );
    }

    /// Regression gate: a `LedgerEntryResult` with a valid XDR field but a non-matching WASM hash
    /// causes `verify_post_deploy_wasm_hash` to return a typed mismatch error. The mismatch error
    /// names only the expected hash's first eight bytes and the redacted contract address.
    #[test]
    fn post_deploy_verification_aborts_on_wasm_hash_mismatch() {
        // Build a synthetic ContractData entry with a non-matching wasm hash.
        // All types from stellar_xdr so the encoded bytes are decodable by
        // LedgerEntryData::from_xdr_base64 at runtime.
        let bogus_hash = [0u8; 32];
        use stellar_xdr::ScContractInstance as SorobanScContractInstance;
        let instance = SorobanScContractInstance {
            executable: ContractExecutable::Wasm(Hash(bogus_hash)),
            storage: Some(ScMap::default()),
        };
        let contract_data = ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(instance),
        };
        let led = SorobanLedgerEntryData::ContractData(contract_data);
        let xdr_b64 = led.to_xdr_base64(Limits::none()).unwrap();

        let synthetic: LedgerEntryResult = serde_json::from_value(json!({
            "key": "AAAABgAAAAAA",
            "xdr": xdr_b64,
            "lastModifiedLedgerSeq": 1,
            "liveUntilLedgerSeq": 1
        }))
        .expect("constructed via Deserialize impl");

        // Use the all-zeros C-strkey as the derived_smart_account for this test.
        // Its first-5-last-5 redacted form is "CAAAA...AD2KM" (from the all-zeros
        // contract ID, which encodes to "CAAAA...AD2KM").
        let test_c_strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

        let result = verify_post_deploy_wasm_hash(
            &synthetic,
            // A synthetic expected hash that differs from the observed all-zeros hash
            // (and from MULTISIG_ACCOUNT_WASM_SHA256, which starts with "5bc7...").
            "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            test_c_strkey,
        );

        let Err(SaError::DeploymentFailed {
            phase,
            redacted_reason,
        }) = result
        else {
            panic!("expected mismatch error; got: {result:?}");
        };
        assert_eq!(phase, "post_deploy_verification");
        // The reason names the redacted C-strkey and the expected hash's
        // first-8 hex; the observed all-zeros hash failed the comparison and
        // appears in no form.
        let redacted_sa =
            stellar_agent_core::observability::redact_strkey_first5_last5(test_c_strkey);
        assert_eq!(
            redacted_reason,
            format!(
                "post-deploy WASM-hash mismatch on {redacted_sa}: the deployed executable must \
                 be the uploaded Wasm, expected first-8 hex 1234567890abcdef"
            )
        );
        assert!(!redacted_reason.contains("00000000"), "{redacted_reason}");
    }

    /// A deployed instance whose executable is a CAP-85 external reference is
    /// refused at post-deploy verification with a reason naming the redacted
    /// owner and the bounded tag, even though no Wasm hash is compared.
    #[test]
    fn post_deploy_verification_refuses_external_ref_executable() {
        use stellar_xdr::{ContractExecutableExternalRef, ScContractInstance, ScString};

        let owner = ScAddress::Contract(ContractId(Hash([0u8; 32])));
        let mut tag = b"acct\x07".to_vec();
        tag.extend(std::iter::repeat_n(b'q', 300));
        let instance = ScContractInstance {
            executable: ContractExecutable::ExternalRef(ContractExecutableExternalRef {
                executable_owner: owner,
                tag: ScString(tag.try_into().unwrap()),
            }),
            storage: None,
        };
        let led = SorobanLedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash([1u8; 32]))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::ContractInstance(instance),
        });
        let synthetic: LedgerEntryResult = serde_json::from_value(json!({
            "key": "AAAABgAAAAAA",
            "xdr": led.to_xdr_base64(Limits::none()).unwrap(),
            "lastModifiedLedgerSeq": 1,
            "liveUntilLedgerSeq": 1
        }))
        .expect("constructed via Deserialize impl");

        let result = verify_post_deploy_wasm_hash(
            &synthetic,
            "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        );

        let Err(SaError::DeploymentFailed {
            phase,
            redacted_reason,
        }) = result
        else {
            panic!("expected DeploymentFailed; got: {result:?}");
        };
        assert_eq!(phase, "post_deploy_verification");
        assert!(
            redacted_reason.starts_with(
                "deployed executable is an external reference managed by CAAAA...ABSC4 \
                 under tag \"acct\\u{7}qqq"
            ),
            "{redacted_reason}"
        );
        assert!(
            redacted_reason.ends_with("...\", not the uploaded Wasm"),
            "{redacted_reason}"
        );
        assert!(
            !redacted_reason.chars().any(char::is_control),
            "{redacted_reason}"
        );
    }

    // ── map_sa_invocation_result unit tests ──
    //
    // One test per canonical phase value + the success arm.
    // Each constructs the appropriate `Result`, calls the helper, and asserts the
    // expected `SaInvocationResult` variant.

    fn deployment_err(phase: &'static str) -> Result<DeploymentResult, SaError> {
        Err(SaError::DeploymentFailed {
            phase,
            redacted_reason: "test".to_owned(),
        })
    }

    fn deployment_ok() -> Result<DeploymentResult, SaError> {
        Ok(DeploymentResult {
            smart_account: "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            salt_hex: "00".repeat(32),
            deployer_pubkey: "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N".to_owned(),
            wasm_hash: MULTISIG_ACCOUNT_WASM_SHA256.to_owned(),
            wasm_uploaded: false,
            upload_tx_hash: None,
            tx_hash: Some("aa".repeat(32)),
            ledger: Some(100_000),
            selected_fee_per_op_stroops: 100,
            selected_fee_percentile: "profile_default".to_owned(),
            initial_signer: "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N".to_owned(),
        })
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_build_to_pre_submission_refused() {
        assert!(matches!(
            map_sa_invocation_result(&deployment_err("build")),
            SaInvocationResult::PreSubmissionRefused
        ));
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_simulate_to_pre_submission_refused() {
        assert!(matches!(
            map_sa_invocation_result(&deployment_err("simulate")),
            SaInvocationResult::PreSubmissionRefused
        ));
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_upload_to_on_chain_rejected() {
        // The upload transaction is submitted to the network before this phase can fail.
        // An upload-phase failure is therefore `OnChainRejected`, not `PreSubmissionRefused`.
        assert!(matches!(
            map_sa_invocation_result(&deployment_err("upload")),
            SaInvocationResult::OnChainRejected
        ));
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_constructor_to_pre_submission_refused() {
        assert!(matches!(
            map_sa_invocation_result(&deployment_err("constructor")),
            SaInvocationResult::PreSubmissionRefused
        ));
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_deploy_to_on_chain_rejected() {
        assert!(matches!(
            map_sa_invocation_result(&deployment_err("deploy")),
            SaInvocationResult::OnChainRejected
        ));
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_submit_to_on_chain_rejected() {
        assert!(matches!(
            map_sa_invocation_result(&deployment_err("submit")),
            SaInvocationResult::OnChainRejected
        ));
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_post_deploy_verification_to_on_chain_rejected() {
        assert!(matches!(
            map_sa_invocation_result(&deployment_err("post_deploy_verification")),
            SaInvocationResult::OnChainRejected
        ));
    }

    #[test]
    fn phase_to_sa_invocation_result_maps_success_to_success() {
        assert!(matches!(
            map_sa_invocation_result(&deployment_ok()),
            SaInvocationResult::Success
        ));
    }

    /// Every phase in `ON_CHAIN_REJECTED_PHASES` must also appear in `ALL_EMITTED_PHASES`.
    /// Catches a drift where a new on-chain-rejected phase is added to the mapping but not
    /// registered in the closed-phase inventory.
    #[test]
    fn on_chain_rejected_phases_subset_of_all_emitted_phases() {
        use crate::deployment::{ALL_EMITTED_PHASES, ON_CHAIN_REJECTED_PHASES};
        for phase in ON_CHAIN_REJECTED_PHASES {
            assert!(
                ALL_EMITTED_PHASES.contains(phase),
                "ON_CHAIN_REJECTED_PHASES entry '{phase}' is not in ALL_EMITTED_PHASES"
            );
        }
    }

    // ── Mainnet refusal before the deployer and the endpoint ────────────────

    /// Runs the deployment for `network_passphrase` with a counting deployer
    /// and a mock endpoint that answers nothing. Returns the result, the
    /// deployer's key accesses and the requests the endpoint received.
    async fn deploy_on(
        network_passphrase: &str,
        dry_run: bool,
    ) -> (Result<DeploymentResult, SaError>, usize, usize) {
        let server = wiremock::MockServer::start().await;
        let signer = stellar_agent_network::signing::test_doubles::CountingSigner::new([0x61; 32]);
        let mut args = dry_run_args(DeployerKeypair::from_signer(
            "counting".to_owned(),
            Box::new(signer.clone()),
        ));
        args.network_passphrase = network_passphrase.to_owned();
        args.rpc_url = server.uri();
        args.dry_run = dry_run;
        let result = deploy_smart_account(args, None).await;
        let requests = server.received_requests().await.unwrap().len();
        (result, signer.key_accesses(), requests)
    }

    #[tokio::test]
    async fn a_testnet_dry_run_reads_the_deployer_key_and_sends_nothing() {
        let (result, key_accesses, requests) =
            deploy_on(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE, true).await;

        assert!(result.unwrap().tx_hash.is_none(), "a dry run sends nothing");
        assert_eq!(
            key_accesses, 1,
            "the dry run reads the deployer's public key"
        );
        assert_eq!(requests, 0);
    }

    #[tokio::test]
    async fn a_mainnet_deployment_is_refused_before_the_deployer_and_the_endpoint() {
        let (result, key_accesses, requests) = deploy_on(
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            false,
        )
        .await;

        assert!(
            matches!(result, Err(SaError::MainnetWriteForbidden)),
            "{result:?}"
        );
        assert_eq!(key_accesses, 0);
        assert_eq!(requests, 0);
    }
}
