//! Owner-signed policy file loader and document types.
//!
//! The loader provides:
//!
//! - Stable document types ([`crate::policy::v1::loader::PolicyDocument`],
//!   [`crate::policy::v1::loader::PolicyRule`],
//!   [`crate::policy::v1::loader::RuleMatch`],
//!   [`crate::policy::v1::loader::ScopeId`],
//!   [`crate::policy::v1::loader::PolicySignature`]) consumed by
//!   `PolicyEngineV1` and the criteria layer.
//! - [`crate::policy::v1::loader::load_signed_policy`]: loads a TOML policy
//!   file from disk, verifies the owner ed25519 signature, and returns a
//!   ready-to-use [`crate::policy::v1::loader::PolicyDocument`].
//! - [`crate::policy::v1::loader::validate_unsigned_policy`]: applies the
//!   same body checks to a policy that is about to be signed.
//!
//! ## Closed key sets
//!
//! A key outside the policy schema refuses the file with
//! [`crate::policy::PolicyError::PolicyFileParseFailed`] before the signature
//! is verified (see [`crate::policy::v1::schema::validate_policy_keys`]).
//! Every accepted key outside the `[signature]` table is in the signed
//! canonical form, so no key the loader reads can change without breaking the
//! signature.
//!
//! ## Owner-key contract
//!
//! `stellar-agent-core` must not depend on `stellar-agent-network` (the
//! network crate already depends on `stellar-agent-core`, and a reverse dep
//! would create a cycle).  Therefore the owner public key is NOT fetched from
//! the keyring by this module.  Instead,
//! [`crate::policy::v1::loader::load_signed_policy`] accepts the
//! raw `owner_pubkey` bytes as a parameter.
//!
//! The dispatch site is responsible for:
//!
//! 1. Fetching the owner public key from the keyring entry
//!    `stellar-agent-owner-<profile_name>` (stored as a G-strkey).
//! 2. Decoding the G-strkey to `[u8; 32]`.
//! 3. Passing it to `load_signed_policy`.
//!
//! If the keyring entry is absent, the dispatch site maps the absence to
//! [`crate::policy::PolicyError::MissingOwnerKey`] before calling
//! `load_signed_policy`.
//!
//! ## Criteria instantiation
//!
//! The `[[rules]]` TOML array contains inline criterion definitions.  Each
//! element must carry a `kind` field that names one of the supported criterion
//! types (see `parse_criterion` for the full dispatch table).  Unknown or
//! malformed criterion definitions are fail-closed: the loader returns
//! [`crate::policy::PolicyError::PolicyFileParseFailed`] rather than silently
//! skipping the criterion.
//!
//! ## Version range
//!
//! Accepted policy file versions are `[MIN_POLICY_VERSION, MAX_POLICY_VERSION]`
//! (currently `[1, 2]`).  Files with a version outside this range are rejected
//! with [`crate::policy::PolicyError::PolicyFileParseFailed`] to prevent
//! downgrade-replay attacks.

use std::path::Path;
use std::str::FromStr as _;

use serde::{Deserialize, Serialize};
use toml_edit::{DocumentMut, Item, TableLike, Value};

use crate::counterparty::is_valid_ldh_home_domain;
use crate::policy::v1::asset_equivalence::assets_equivalent;
use crate::policy::v1::canonical::{OPTIONAL_RULE_KEYS, canonical_bytes};
use crate::policy::v1::criteria::counterparty_allowlist::{
    ACCEPTED_KINDS, CounterpartyKind, UnlistedBudget, UnlistedMode,
};
use crate::policy::v1::criteria::memo_binding::{
    MAX_MEMO_BINDINGS, MemoBinding, MemoBindingCriterion, MemoRequirement,
};
use crate::policy::v1::criteria::per_period_cap::Window;
use crate::policy::v1::criteria::{
    ApprovalAboveCriterion, BalanceFloorCriterion, BundleAggregateCapCriterion,
    BundlePerPeriodCapCriterion, BundlePerTxCapCriterion, BundleRateLimitCriterion,
    CounterpartyAllowlistCriterion, Criterion, InnerInvocationCountCapCriterion,
    MinimumReserveCriterion, PerPeriodCapCriterion, PerTxCapCriterion, RateLimitCriterion,
    RestrictBundleToRecognisedKindsCriterion, TotalBudgetCriterion,
};
use crate::policy::v1::schema::validate_policy_keys;
use crate::policy::v1::signature::{digest, verify};
use crate::policy::{Decision, DenyReason, PolicyError};
use crate::profile::name::sign_policy_command;

// ─────────────────────────────────────────────────────────────────────────────
// Version range constants (downgrade-replay prevention)
// ─────────────────────────────────────────────────────────────────────────────

/// Minimum accepted policy file version.
///
/// Files with `version < MIN_POLICY_VERSION` are rejected by [`extract_version`]
/// to prevent downgrade-replay attacks.
const MIN_POLICY_VERSION: u32 = 1;

/// Maximum accepted policy file version.
///
/// Files with `version > MAX_POLICY_VERSION` are rejected by [`extract_version`].
/// Bump this constant when a new policy schema version is introduced.
const MAX_POLICY_VERSION: u32 = 2;

/// Default approval time-to-live for `require_approval` policy decisions, in seconds.
pub(super) const DEFAULT_APPROVAL_TTL_SECONDS: u32 =
    (crate::approval::store::DEFAULT_TTL_MS / 1_000) as u32;

/// Longest accepted `require_approval` lifetime, in seconds (seven days).
const MAX_APPROVAL_TTL_SECONDS: u32 = 604_800;

/// Longest accepted `require_approval` reason, in Unicode scalar values.
const MAX_APPROVAL_REASON_CHARS: usize = 512;

// ─────────────────────────────────────────────────────────────────────────────
// PolicySignature
// ─────────────────────────────────────────────────────────────────────────────

/// Verified `[signature]` table from the owner-signed policy file.
///
/// This type is populated from the on-disk TOML `[signature]` table after the
/// signature has been cryptographically verified by [`load_signed_policy`].
/// Constructing a `PolicySignature` outside the loader is technically possible
/// but does not carry the same "already verified" guarantee; callers that
/// build `PolicyDocument` structs in tests MUST verify signatures themselves
/// before depending on the signature field's semantic guarantees.
///
/// `owner_id` is unverified metadata copied from the `[signature]` table
/// without strkey validation or comparison against the verified
/// `owner_pubkey`. `sig` is the hex-encoded ed25519 signature over
/// `blake3(`[`crate::policy::v1::canonical::canonical_bytes`]`)`, which
/// covers every accepted key outside `[signature]`.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::loader::PolicySignature;
///
/// let sig = PolicySignature {
///     owner_id: "GABCDE".into(),
///     sig: "deadbeef".into(),
/// };
/// assert_eq!(sig.owner_id, "GABCDE");
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySignature {
    /// Unverified owner identifier copied from the `[signature]` table.
    pub owner_id: String,
    /// Hex-encoded ed25519 signature over `blake3(canonical_bytes)`.
    pub sig: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// PolicyDocument
// ─────────────────────────────────────────────────────────────────────────────

/// A loaded, scope-resolved policy document with instantiated criteria.
///
/// Produced by [`load_signed_policy`] after signature verification and
/// criterion deserialisation.  The `rules` field holds
/// `Box<dyn Criterion>` objects; this prevents deriving `Clone`,
/// `Serialize`, or `Deserialize` on this type.
///
/// `signature` is `Some` when the document was loaded via
/// [`load_signed_policy`] (the signature was verified before the field was
/// populated).  Test-constructed documents may carry `None`.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::loader::{PolicyDocument, ScopeId};
///
/// let doc = PolicyDocument {
///     version: 1,
///     scope: ScopeId::AllProfiles,
///     rules: vec![],
///     signature: None,
/// };
/// assert_eq!(doc.version, 1);
/// assert!(doc.rules.is_empty());
/// assert!(doc.signature.is_none());
/// ```
#[derive(Debug)]
pub struct PolicyDocument {
    /// Schema version for forward-compatible loading.
    pub version: u32,
    /// The scope this document applies to.
    pub scope: ScopeId,
    /// Ordered list of rules; first match wins.
    pub rules: Vec<PolicyRule>,
    /// The verified owner signature.  `None` for test-constructed documents.
    pub signature: Option<PolicySignature>,
}

// ─────────────────────────────────────────────────────────────────────────────
// ScopeId
// ─────────────────────────────────────────────────────────────────────────────

/// Identifies the profile / project scope a [`PolicyDocument`] applies to.
///
/// Most-specific-wins ordering: `ProfileProject` > `Profile` > `AllProfiles`.
/// See [`ScopeId::specificity`] and [`ScopeId::matches`].
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::loader::ScopeId;
///
/// let s = ScopeId::Profile("alice".into());
/// assert!(s.matches("alice", None));
/// assert!(!s.matches("bob", None));
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ScopeId {
    /// Applies to all operations from the named profile.
    Profile(String),
    /// Applies only to the named (profile, project) pair.
    ProfileProject {
        /// Profile name.
        profile: String,
        /// Project identifier.
        project: String,
    },
    /// Applies to all profiles (operator-level default).
    AllProfiles,
}

impl ScopeId {
    /// Returns a numeric specificity for most-specific-wins resolution.
    ///
    /// `ProfileProject` = 3, `Profile` = 2, `AllProfiles` = 1.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::loader::ScopeId;
    ///
    /// assert_eq!(ScopeId::AllProfiles.specificity(), 1);
    /// assert_eq!(ScopeId::Profile("alice".into()).specificity(), 2);
    /// assert_eq!(
    ///     ScopeId::ProfileProject { profile: "alice".into(), project: "p1".into() }.specificity(),
    ///     3,
    /// );
    /// ```
    #[must_use]
    pub fn specificity(&self) -> u8 {
        match self {
            Self::ProfileProject { .. } => 3,
            Self::Profile(_) => 2,
            Self::AllProfiles => 1,
        }
    }

    /// Returns `true` if this scope matches `(profile_name, project_id)`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::loader::ScopeId;
    ///
    /// let s = ScopeId::ProfileProject { profile: "alice".into(), project: "p1".into() };
    /// assert!(s.matches("alice", Some("p1")));
    /// assert!(!s.matches("alice", None));
    /// assert!(!s.matches("alice", Some("p2")));
    ///
    /// let all = ScopeId::AllProfiles;
    /// assert!(all.matches("any", None));
    /// assert!(all.matches("any", Some("proj")));
    /// ```
    #[must_use]
    pub fn matches(&self, profile_name: &str, project_id: Option<&str>) -> bool {
        match self {
            Self::ProfileProject { profile, project } => {
                profile == profile_name && project_id == Some(project.as_str())
            }
            Self::Profile(p) => p == profile_name,
            Self::AllProfiles => true,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// PolicyRule
// ─────────────────────────────────────────────────────────────────────────────

/// A single rule in a [`PolicyDocument`].
///
/// Rules are evaluated in declaration order; the first rule whose
/// [`RuleMatch`] matches the tool call wins.  If all criteria in the rule
/// pass, `decision` is returned.  If any criterion fails, the call is denied.
/// An escalation requires approval when no criterion fails.
#[derive(Debug)]
pub struct PolicyRule {
    /// The tool + chain-id match clause.
    pub r#match: RuleMatch,
    /// Criteria evaluated in order; first failing criterion denies.
    pub criteria: Vec<Box<dyn Criterion>>,
    /// The decision to return when all criteria pass.
    pub decision: Decision,
    /// Operator opt-in that this rule may match an `OpaqueSign` tool whose value
    /// effect cannot be sized.
    ///
    /// Value criteria deny an opaque-signing call fail-closed
    /// ([`crate::policy::DenyReason::UnsizableValueEffect`]) by default. Setting
    /// `allow_opaque_signing = true` on a rule that matches such a tool is the
    /// explicit, auditable exemption: the engine treats the
    /// opaque value as not-applicable for that rule so the rule's own
    /// `decision` governs. It has no effect on non-opaque calls.
    pub allow_opaque_signing: bool,
}

impl PolicyRule {
    /// The amount limits of this rule's criteria, in criterion order.
    #[must_use]
    pub fn descriptors(&self) -> Vec<crate::policy::v1::criteria::descriptor::BucketDescriptor> {
        self.criteria
            .iter()
            .flat_map(|criterion| criterion.descriptors())
            .collect()
    }

    /// Returns `true` if this rule's [`RuleMatch`] clause matches `tool`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::loader::{PolicyRule, RuleMatch};
    /// use stellar_agent_core::policy::{Decision, McpToolRegistration, ToolDescriptor};
    ///
    /// let rule = PolicyRule {
    ///     r#match: RuleMatch { tool: "stellar_pay".into(), chain: "*".into() },
    ///     criteria: vec![],
    ///     decision: Decision::Allow,
    ///     allow_opaque_signing: false,
    /// };
    /// let tool = ToolDescriptor::from_registration(&McpToolRegistration {
    ///     name: "stellar_pay",
    ///     destructive_hint: true,
    ///     read_only_hint: false,
    ///     chain_id_required: true,
    ///     value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
    /// });
    /// assert!(rule.matches_tool(&tool));
    /// ```
    #[must_use]
    pub fn matches_tool(&self, tool: &crate::policy::ToolDescriptor) -> bool {
        self.r#match.matches(tool)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RuleMatch
// ─────────────────────────────────────────────────────────────────────────────

/// The tool-name and chain-id match clause of a [`PolicyRule`].
///
/// Wildcards (`"*"`) match any tool name or any chain ID respectively.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::loader::RuleMatch;
/// use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor};
///
/// let m = RuleMatch { tool: "*".into(), chain: "*".into() };
/// let tool = ToolDescriptor::from_registration(&McpToolRegistration {
///     name: "stellar_pay",
///     destructive_hint: true,
///     read_only_hint: false,
///     chain_id_required: true,
///     value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
/// });
/// assert!(m.matches(&tool));
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Tool name filter; `"*"` matches any tool.
    pub tool: String,
    /// Chain-ID filter (CAIP-2); `"*"` matches any chain.
    pub chain: String,
}

impl RuleMatch {
    /// Returns `true` when this match clause applies to `tool`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::loader::RuleMatch;
    /// use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor};
    ///
    /// let exact = RuleMatch { tool: "stellar_pay".into(), chain: "stellar:mainnet".into() };
    /// let td = ToolDescriptor::from_registration(&McpToolRegistration {
    ///     name: "stellar_pay",
    ///     destructive_hint: true,
    ///     read_only_hint: false,
    ///     chain_id_required: true,
    ///     value_kind: stellar_agent_core::policy::ToolValueKind::ReadOnly,
    /// });
    /// // Dispatch binds the descriptor to the profile's chain.
    /// let mut bound = td.clone();
    /// bound.chain_id = "stellar:mainnet".into();
    /// assert!(exact.matches(&bound));
    /// assert!(!exact.matches(&td));
    /// // A wildcard matches every chain.
    /// let wild = RuleMatch { tool: "*".into(), chain: "*".into() };
    /// assert!(wild.matches(&td));
    /// ```
    #[must_use]
    pub fn matches(&self, tool: &crate::policy::ToolDescriptor) -> bool {
        let tool_match = self.tool == "*" || self.tool == tool.name;
        let chain_match = self.chain == "*" || self.chain == tool.chain_id;
        tool_match && chain_match
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// load_signed_policy
// ─────────────────────────────────────────────────────────────────────────────

/// Loads and verifies a signed policy file from disk.
///
/// ## Steps
///
/// 1. Read the file at `path`.
/// 2. Compute canonical bytes (excluding the `[signature]` table).
/// 3. Compute a BLAKE3 digest of the canonical bytes.
/// 4. Read `owner_id` and `sig` from the `[signature]` table.
/// 5. Refuse any key outside the policy schema
///    ([`crate::policy::v1::schema::validate_policy_keys`]).
/// 6. Verify the ed25519 signature against the digest using `owner_pubkey`.
/// 7. Parse `version`, `scope`, and `[[rules]]` into runtime form.
///
/// `network_passphrase` is the passphrase of the profile the policy governs.
/// Rule checks that compare assets use it to match a classic asset with its
/// Stellar Asset Contract address, as evaluation does for that profile.
///
/// ## Owner-key contract
///
/// This function does NOT fetch the owner public key from the keyring.
/// `stellar-agent-core` must not depend on `stellar-agent-network` (circular
/// dep).  The dispatch site is responsible for:
///
/// 1. Fetching the keyring entry `stellar-agent-owner-<profile_name>`.
/// 2. Decoding the G-strkey to `[u8; 32]`.
/// 3. Passing it to this function as `owner_pubkey`.
///
/// If the keyring entry is absent, the dispatch site maps the absence to
/// [`crate::policy::PolicyError::MissingOwnerKey`] and does NOT call this
/// function.
///
/// # Errors
///
/// - [`PolicyError::PolicyFileLoadFailed`]: the file could not be read
///   (I/O error, path does not exist, permission denied).
/// - [`PolicyError::PolicyFileParseFailed`]: the file contains invalid TOML,
///   is missing required fields (`version`, `scope`), the `[signature]`
///   table is absent or malformed, or the file holds a key outside the policy
///   schema (reported before the signature is checked).
/// - [`PolicyError::OwnerSignatureInvalid`]: the signature in the
///   `[signature]` table does not verify against `owner_pubkey` and the
///   canonical form of the document. When the digest does not verify, its
///   `rules_with_signed_optional_keys` lists the rules that carry `reason`,
///   `ttl_secs` or `allow_opaque_signing`.
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use stellar_agent_core::policy::v1::loader::load_signed_policy;
///
/// // In production: owner_pubkey comes from the keyring.
/// let owner_pubkey = [0u8; 32];
/// let doc = load_signed_policy(
///     Path::new("/home/user/.local/share/stellar-agent/policies/alice.toml"),
///     "alice",
///     &owner_pubkey,
///     "Test SDF Network ; September 2015",
/// );
/// ```
pub fn load_signed_policy(
    path: &Path,
    profile_name: &str,
    owner_pubkey: &[u8; 32],
    network_passphrase: &str,
) -> Result<PolicyDocument, PolicyError> {
    let raw = read_policy_file(path)?;

    load_signed_policy_text(&raw, profile_name, owner_pubkey, network_passphrase)
}

/// Reads a policy file, naming its file name and the I/O cause on failure.
///
/// The detail carries the base name only, never the directory, so a refusal
/// does not disclose the state-directory layout.
pub(super) fn read_policy_file(path: &Path) -> Result<String, PolicyError> {
    std::fs::read_to_string(path).map_err(|e| {
        let basename = path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("<unknown>");
        PolicyError::PolicyFileLoadFailed {
            detail: format!("{basename}: {e}"),
        }
    })
}

/// Verifies and parses one in-memory policy using the file loader's checks.
///
/// Callers can apply further authorization checks to these same bytes.
/// `network_passphrase` is the governed profile's passphrase, as for
/// [`load_signed_policy`].
///
/// # Errors
/// Returns the signature, scope, and schema errors of [`load_signed_policy`].
pub fn load_signed_policy_text(
    raw: &str,
    profile_name: &str,
    owner_pubkey: &[u8; 32],
    network_passphrase: &str,
) -> Result<PolicyDocument, PolicyError> {
    let canon = canonical_bytes(raw)?;
    let d = digest(&canon);
    let doc = DocumentMut::from_str(raw).map_err(|e| PolicyError::toml_syntax(raw, &e))?;

    // Extract `[signature]` before validating schema keys and verifying the signature.
    let sig_item = doc
        .get("signature")
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!(
                "policy file has no `[signature]` table; sign it with \
                 `{}`",
                sign_policy_command(profile_name)
            ),
        })?;
    let (owner_id, sig_hex) = extract_signature_fields(sig_item)?;

    // The loader refuses keys outside the policy schema before it decodes and
    // verifies the signature, so an unknown key is reported with its location
    // even when the signature also fails.
    validate_policy_keys(&doc)?;

    // A failed digest verification names the rules whose signed optional keys
    // the operator should review before re-signing.
    let sig_bytes = decode_hex_sig(&sig_hex, profile_name)?;
    verify(&d, &sig_bytes, owner_pubkey, profile_name).map_err(|err| match err {
        PolicyError::OwnerSignatureInvalid { profile, .. } => PolicyError::OwnerSignatureInvalid {
            profile,
            rules_with_signed_optional_keys: rules_with_signed_optional_keys(&doc),
        },
        other => other,
    })?;

    let PolicyBody {
        version,
        scope,
        rules,
    } = parse_policy_body(&doc, profile_name, network_passphrase)?;

    Ok(PolicyDocument {
        version,
        scope,
        rules,
        signature: Some(PolicySignature {
            owner_id,
            sig: sig_hex,
        }),
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// validate_unsigned_policy
// ─────────────────────────────────────────────────────────────────────────────

/// Checks that [`load_signed_policy`] would accept the body of the policy
/// document `raw` for the profile `profile_name`, given a valid owner
/// signature.
///
/// Applies every check the loader applies to the body: the canonical form,
/// the closed key sets ([`crate::policy::v1::schema::validate_policy_keys`]),
/// `version`, `scope` against `profile_name`, and each rule with its criteria,
/// decision, and bounds. Any `[signature]` table is ignored: it is outside the
/// signed body, and signing replaces it whole, so a stale or malformed
/// signature never blocks re-signing.
///
/// `profile_name` is the resolved profile name the loader compares the scope
/// against, and `network_passphrase` is that profile's passphrase.
/// `stellar-agent profile sign-policy` calls this before it signs, so it never
/// signs a body the loader refuses.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] with the loader's detail
/// when the loader would refuse the body.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::validate_unsigned_policy;
/// use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
///
/// let body = "version = 1\nscope = \"profile:alice\"\n\n[[rules]]\n\
///             match = { tool = \"stellar_balances\", chain = \"*\" }\n\
///             criteria = []\ndecision = \"allow\"\n";
/// assert!(validate_unsigned_policy(body, "alice", TESTNET_PASSPHRASE).is_ok());
/// // The scope names another profile.
/// assert!(validate_unsigned_policy(body, "bob", TESTNET_PASSPHRASE).is_err());
/// ```
pub fn validate_unsigned_policy(
    raw: &str,
    profile_name: &str,
    network_passphrase: &str,
) -> Result<(), PolicyError> {
    validate_unsigned_policy_document(raw, profile_name, network_passphrase).map(|_| ())
}

/// Validates an unsigned V1 policy body and returns the parsed document with
/// any `[signature]` table removed.
///
/// Applies the same checks as [`validate_unsigned_policy`] and avoids a second
/// TOML parse when the caller summarizes or inspects the validated document.
///
/// # Errors
///
/// Returns the same [`PolicyError`] variants as [`validate_unsigned_policy`].
pub fn validate_unsigned_policy_document(
    raw: &str,
    profile_name: &str,
    network_passphrase: &str,
) -> Result<DocumentMut, PolicyError> {
    canonical_bytes(raw)?;
    let mut doc = DocumentMut::from_str(raw).map_err(|e| PolicyError::toml_syntax(raw, &e))?;
    doc.remove("signature");
    validate_policy_keys(&doc)?;
    parse_policy_body(&doc, profile_name, network_passphrase)?;
    Ok(doc)
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal parsing helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Runtime projection (`version`, `scope`, `rules`) of a parsed policy body.
/// Other signed fields are validated separately during canonicalization and
/// loading.
struct PolicyBody {
    version: u32,
    scope: ScopeId,
    rules: Vec<PolicyRule>,
}

/// Parses `version`, `scope` (refusing a scope that names a profile other
/// than `profile_name`), a present `[owner_rotation]` table, and the rules of
/// `doc`.
///
/// The one body parser of the signed and the unsigned path, so both refuse
/// the same bodies.
fn parse_policy_body(
    doc: &DocumentMut,
    profile_name: &str,
    network_passphrase: &str,
) -> Result<PolicyBody, PolicyError> {
    let version = extract_version(doc)?;
    if version == 2 {
        super::verified::sequence(doc)?;
    }
    super::signature::parse_owner_rotation(doc)?;
    if let Some(table) = super::schema::protections_item(doc)?.and_then(Item::as_table_like) {
        super::approval_origin::parse_fields(table)?;
    }
    let scope = extract_scope(doc)?;
    reject_scope_profile_mismatch(&scope, profile_name)?;
    let rules = extract_rules(doc, network_passphrase, version)?;
    Ok(PolicyBody {
        version,
        scope,
        rules,
    })
}

/// Returns the indexes of the rules in `doc` that carry `reason`, `ttl_secs`
/// or `allow_opaque_signing`, in either rule syntax the canonical form signs.
fn rules_with_signed_optional_keys(doc: &DocumentMut) -> Vec<usize> {
    let carries =
        |rule: &dyn TableLike| OPTIONAL_RULE_KEYS.iter().any(|key| rule.contains_key(key));
    super::schema::indexed_tables(doc.get("rules"))
        .into_iter()
        .filter(|(_, rule)| carries(*rule))
        .map(|(idx, _)| idx)
        .collect()
}

fn reject_scope_profile_mismatch(scope: &ScopeId, profile_name: &str) -> Result<(), PolicyError> {
    let matches_profile = match scope {
        ScopeId::AllProfiles => true,
        ScopeId::Profile(profile) => profile == profile_name,
        ScopeId::ProfileProject { profile, .. } => profile == profile_name,
    };

    if !matches_profile {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: "policy scope does not match the selected profile".into(),
        });
    }

    Ok(())
}

/// Extracts `(owner_id, sig)` strings from the `[signature]` item.
fn extract_signature_fields(item: &Item) -> Result<(String, String), PolicyError> {
    let table = match item {
        Item::Table(t) => t,
        _ => {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: "`[signature]` must be a TOML table".into(),
            });
        }
    };

    let owner_id = table
        .get("owner_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: "`[signature].owner_id` must be a string".into(),
        })?
        .to_owned();

    let sig = table
        .get("sig")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: "`[signature].sig` must be a string".into(),
        })?
        .to_owned();

    Ok((owner_id, sig))
}

/// Decodes a hex-encoded ed25519 signature string into a 64-byte array.
fn decode_hex_sig(hex: &str, profile_name: &str) -> Result<[u8; 64], PolicyError> {
    let bytes = hex_to_bytes(hex).ok_or_else(|| PolicyError::OwnerSignatureInvalid {
        profile: profile_name.to_owned(),
        rules_with_signed_optional_keys: Vec::new(),
    })?;
    bytes
        .try_into()
        .map_err(|_| PolicyError::OwnerSignatureInvalid {
            profile: profile_name.to_owned(),
            rules_with_signed_optional_keys: Vec::new(),
        })
}

/// Decodes a hex string to bytes.  Returns `None` on invalid hex.
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Extracts and validates the `version` field.
///
/// Accepts only values in `[MIN_POLICY_VERSION, MAX_POLICY_VERSION]`.  Values
/// outside that range are rejected to prevent downgrade-replay attacks.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when:
/// - `version` is absent or is not an integer.
/// - The value does not fit in `u32`.
/// - The value is below `MIN_POLICY_VERSION` or above `MAX_POLICY_VERSION`.
fn extract_version(doc: &DocumentMut) -> Result<u32, PolicyError> {
    let v = doc
        .get("version")
        .and_then(|i| i.as_integer())
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: "`version` must be a positive integer".into(),
        })?;

    let version = u32::try_from(v).map_err(|_| PolicyError::PolicyFileParseFailed {
        detail: "`version` must fit in u32".into(),
    })?;

    if version < MIN_POLICY_VERSION {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!(
                "`version` is below the minimum supported version \
                 {MIN_POLICY_VERSION}; policy files older than version \
                 {MIN_POLICY_VERSION} are not accepted (downgrade replay prevention)"
            ),
        });
    }

    if version > MAX_POLICY_VERSION {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!(
                "`version` is above the maximum supported version \
                 {MAX_POLICY_VERSION}; upgrade the agent to a version that \
                 supports the policy schema"
            ),
        });
    }

    Ok(version)
}

/// Extracts and parses the `scope` field.
fn extract_scope(doc: &DocumentMut) -> Result<ScopeId, PolicyError> {
    let s = doc.get("scope").and_then(|i| i.as_str()).ok_or_else(|| {
        PolicyError::PolicyFileParseFailed {
            detail: "`scope` must be a string".into(),
        }
    })?;

    parse_scope_string(s)
}

/// Parses a scope string into a [`ScopeId`].
///
/// Accepted formats:
/// - `"profile:<name>"` → `ScopeId::Profile`
/// - `"profile:<name>,project:<id>"` → `ScopeId::ProfileProject`
/// - `"profile:*"` → `ScopeId::AllProfiles`
fn parse_scope_string(s: &str) -> Result<ScopeId, PolicyError> {
    let parts: Vec<&str> = s.splitn(2, ',').collect();
    let profile_part = parts[0].trim();
    let project_part = parts.get(1).map(|p| p.trim());

    let profile_name = profile_part.strip_prefix("profile:").ok_or_else(|| {
        PolicyError::PolicyFileParseFailed {
            detail:
                "invalid scope format; expected `profile:<name>` or `profile:<name>,project:<id>`"
                    .into(),
        }
    })?;

    if profile_name == "*" && project_part.is_none() {
        return Ok(ScopeId::AllProfiles);
    }

    if let Some(proj_str) = project_part {
        let project_name = proj_str.strip_prefix("project:").ok_or_else(|| {
            PolicyError::PolicyFileParseFailed {
                detail: "invalid scope project segment; expected `project:<id>`".into(),
            }
        })?;
        return Ok(ScopeId::ProfileProject {
            profile: profile_name.to_owned(),
            project: project_name.to_owned(),
        });
    }

    Ok(ScopeId::Profile(profile_name.to_owned()))
}

/// Extracts and parses the `[[rules]]` array.
///
/// Returns an empty vec when no `rules` key is present. `version` is the
/// document's policy version; criteria and keys of version 2 refuse in a
/// version 1 document. A rule carries at most one `unlisted` table, and
/// every table of the policy equals the first.
fn extract_rules(
    doc: &DocumentMut,
    network_passphrase: &str,
    version: u32,
) -> Result<Vec<PolicyRule>, PolicyError> {
    let rules_item = match doc.get("rules") {
        Some(item) => item,
        None => return Ok(vec![]),
    };

    let aot = match rules_item {
        Item::ArrayOfTables(aot) => aot,
        _ => {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: "`rules` must be an array of tables (`[[rules]]`)".into(),
            });
        }
    };

    let mut rules = Vec::with_capacity(aot.len());
    for (i, table) in aot.iter().enumerate() {
        rules.push(parse_rule(table, i, network_passphrase, version)?);
    }
    reject_unequal_unlisted(&rules)?;
    Ok(rules)
}

/// Refuses a policy whose `unlisted` tables differ, or whose rule carries
/// more than one table.
///
/// The tables are walked in document order. A rule carries at most one
/// table. Every table equals the policy's first table as parsed: mode,
/// asset after its default, both bounds, and window. Equal budget tables
/// share one counter per asset across the rules that carry them. A rule
/// without a table, its allow list, and its caps are unaffected.
fn reject_unequal_unlisted(rules: &[PolicyRule]) -> Result<(), PolicyError> {
    let mut first: Option<(usize, usize, &UnlistedMode)> = None;
    for (rule_idx, rule) in rules.iter().enumerate() {
        let mut rule_first: Option<usize> = None;
        for (criterion_idx, criterion) in rule.criteria.iter().enumerate() {
            let Some(mode) = (criterion.as_ref() as &dyn std::any::Any)
                .downcast_ref::<CounterpartyAllowlistCriterion>()
                .and_then(CounterpartyAllowlistCriterion::unlisted)
            else {
                continue;
            };
            if let Some(rule_first_criterion) = rule_first {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "rule[{rule_idx}].criteria[{criterion_idx}]: a rule carries at most \
                         one `unlisted` table; rule[{rule_idx}].criteria[{rule_first_criterion}] \
                         carries the first"
                    ),
                });
            }
            rule_first = Some(criterion_idx);
            match first {
                Some((first_rule, first_criterion, first_mode)) if first_mode != mode => {
                    return Err(PolicyError::PolicyFileParseFailed {
                        detail: format!(
                            "rule[{rule_idx}].criteria[{criterion_idx}]: every `unlisted` table \
                             of a policy must equal the first; \
                             rule[{first_rule}].criteria[{first_criterion}] carries the first"
                        ),
                    });
                }
                Some(_) => {}
                None => first = Some((rule_idx, criterion_idx, mode)),
            }
        }
    }
    Ok(())
}

/// Parses a single rule table.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when the table is missing
/// required keys, a criterion is unrecognised or malformed, or the decision
/// value is unknown.
fn parse_rule(
    table: &toml_edit::Table,
    idx: usize,
    network_passphrase: &str,
    version: u32,
) -> Result<PolicyRule, PolicyError> {
    let match_item = table
        .get("match")
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("rule[{idx}] missing required `match` key"),
        })?;
    let rule_match = parse_rule_match(match_item, idx)?;

    let criteria_item =
        table
            .get("criteria")
            .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                detail: format!("rule[{idx}] missing required `criteria` key"),
            })?;
    let criteria = parse_criteria(criteria_item, idx, version)?;

    let decision_str = table
        .get("decision")
        .and_then(|v| v.as_str())
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("rule[{idx}] `decision` must be a string"),
        })?;

    let reason = parse_optional_reason(table, idx)?;
    let ttl_secs = parse_optional_ttl_secs(table, idx)?;
    let decision = parse_decision(decision_str, idx, reason, ttl_secs)?;
    validate_approval_above(&criteria, idx, &decision, network_passphrase)?;
    validate_unlisted(&criteria, idx, &decision, network_passphrase)?;
    validate_total_budget(&criteria, idx, &decision)?;

    // Optional opaque-signing exemption. Absent -> false; present but not a
    // boolean -> parse error (fail-closed on a malformed exemption).
    let allow_opaque_signing = match table.get("allow_opaque_signing") {
        None => false,
        Some(item) => item
            .as_bool()
            .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                detail: format!("rule[{idx}] `allow_opaque_signing` must be a boolean"),
            })?,
    };

    Ok(PolicyRule {
        r#match: rule_match,
        criteria,
        decision,
        allow_opaque_signing,
    })
}

/// Validates approval thresholds against the decision and hard ceilings.
///
/// A threshold must be below every `per_tx_cap` of the same asset in its
/// rule. Asset identity is the one evaluation applies on the governed
/// profile's network: native aliases match, and a classic asset matches its
/// Stellar Asset Contract address under `network_passphrase`.
fn validate_approval_above(
    criteria: &[Box<dyn Criterion>],
    rule_idx: usize,
    decision: &Decision,
    network_passphrase: &str,
) -> Result<(), PolicyError> {
    for (criterion_idx, criterion) in criteria.iter().enumerate() {
        let Some(threshold) =
            (criterion.as_ref() as &dyn std::any::Any).downcast_ref::<ApprovalAboveCriterion>()
        else {
            continue;
        };
        let loc = format!("rule[{rule_idx}].criteria[{criterion_idx}]: `approval_above`");
        if !matches!(decision, Decision::Allow) {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: format!("{loc} requires decision = \"allow\""),
            });
        }
        for criterion in criteria {
            let Some(cap) =
                (criterion.as_ref() as &dyn std::any::Any).downcast_ref::<PerTxCapCriterion>()
            else {
                continue;
            };
            if assets_equivalent(&threshold.asset, cap.asset(), network_passphrase)
                && threshold.max_stroops >= cap.max_stroops()
            {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!("{loc} threshold must be less than the `per_tx_cap` bound"),
                });
            }
        }
    }
    Ok(())
}

/// Validates an `unlisted` table against the decision and the hard caps of
/// its rule.
///
/// `approval` and `budget` require `decision = "allow"`. A budget bound must be
/// strictly below every matching hard cap of its rule. `per_tx_stroops` stays
/// below each equivalent-asset `per_tx_cap`. `per_period_stroops` stays below
/// each equivalent-asset `per_period_cap` of the same window. Both stay below
/// each equivalent-asset `total_budget`. Asset identity is the one evaluation
/// applies on the governed profile's network.
fn validate_unlisted(
    criteria: &[Box<dyn Criterion>],
    rule_idx: usize,
    decision: &Decision,
    network_passphrase: &str,
) -> Result<(), PolicyError> {
    for (criterion_idx, criterion) in criteria.iter().enumerate() {
        let Some(mode) = (criterion.as_ref() as &dyn std::any::Any)
            .downcast_ref::<CounterpartyAllowlistCriterion>()
            .and_then(CounterpartyAllowlistCriterion::unlisted)
        else {
            continue;
        };
        let loc = format!("rule[{rule_idx}].criteria[{criterion_idx}].unlisted");
        let budget = match mode {
            UnlistedMode::Deny => continue,
            UnlistedMode::Approval => None,
            UnlistedMode::Budget(budget) => Some(budget),
        };
        if !matches!(decision, Decision::Allow) {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: format!("{loc}: this mode requires decision = \"allow\""),
            });
        }
        let Some(budget) = budget else {
            continue;
        };
        let equivalent = |asset: &str| assets_equivalent(budget.asset(), asset, network_passphrase);
        for cap in criteria.iter().map(|c| c.as_ref() as &dyn std::any::Any) {
            if let Some(cap) = cap.downcast_ref::<PerTxCapCriterion>()
                && equivalent(cap.asset())
                && budget.per_tx_stroops() >= cap.max_stroops()
            {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "{loc}: `per_tx_stroops` must be less than the `per_tx_cap` bound"
                    ),
                });
            }
            if let Some(cap) = cap.downcast_ref::<PerPeriodCapCriterion>()
                && equivalent(cap.asset())
                && cap.window() == budget.window()
                && budget.per_period_stroops() >= cap.max_stroops()
            {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "{loc}: `per_period_stroops` must be less than the `per_period_cap` \
                         bound of the same window"
                    ),
                });
            }
            if let Some(total) = cap.downcast_ref::<TotalBudgetCriterion>()
                && equivalent(total.asset())
                && (budget.per_tx_stroops() >= total.max_stroops()
                    || budget.per_period_stroops() >= total.max_stroops())
            {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "{loc}: `per_tx_stroops` and `per_period_stroops` must be less than \
                         the `total_budget` bound"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Refuses a `total_budget` criterion on a rule whose decision is not `allow`.
fn validate_total_budget(
    criteria: &[Box<dyn Criterion>],
    rule_idx: usize,
    decision: &Decision,
) -> Result<(), PolicyError> {
    for (criterion_idx, criterion) in criteria.iter().enumerate() {
        if criterion.kind() == "total_budget" && !matches!(decision, Decision::Allow) {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: format!(
                    "rule[{rule_idx}].criteria[{criterion_idx}]: `total_budget` requires \
                     decision = \"allow\""
                ),
            });
        }
    }
    Ok(())
}

/// Iterates the required `criteria` TOML array and instantiates each criterion.
///
/// An empty array returns an empty vector.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when:
/// - `criteria` is not a TOML array.
/// - Any criterion element cannot be parsed (see [`parse_criterion`]).
fn parse_criteria(
    item: &Item,
    rule_idx: usize,
    version: u32,
) -> Result<Vec<Box<dyn Criterion>>, PolicyError> {
    let array = match item {
        Item::Value(toml_edit::Value::Array(a)) => a,
        _ => {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: format!("rule[{rule_idx}] `criteria` must be an array"),
            });
        }
    };

    let mut criteria: Vec<Box<dyn Criterion>> = Vec::with_capacity(array.len());
    for (criterion_idx, elem) in array.iter().enumerate() {
        let item = Item::Value(elem.clone());
        criteria.push(parse_criterion(&item, rule_idx, criterion_idx, version)?);
    }
    Ok(criteria)
}

/// Parses a single criterion element from the `criteria` array and instantiates
/// the corresponding concrete [`Criterion`] implementation.
///
/// `item` must be a TOML inline table with at least a `kind` string field.
/// The dispatcher is **fail-closed**: any `item` the dispatcher cannot fully
/// understand returns [`PolicyError::PolicyFileParseFailed`] rather than
/// silently skipping.
///
/// ## Supported `kind` values
///
/// Supports every criterion kind defined in
/// [`crate::policy::v1::schema::CRITERION_KEY_SETS`], dispatching each to its
/// corresponding [`Criterion`] implementation.
///
/// `total_budget`, `balance_floor`, `memo_binding`, and the `unlisted` table
/// of `counterparty_allowlist` require policy version 2; `version` is the
/// document's version.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when:
/// - `item` is not an inline table.
/// - The `kind` field is absent.
/// - The `kind` value is not one of the recognised strings.
/// - A required field for the matched kind is absent.
/// - A field has an incompatible type (e.g. `max_stroops` is not an integer).
/// - An integer field is out of range (e.g. negative `max_stroops`).
/// - A `window` string is not one of the accepted values.
/// - A `CounterpartyKind` string is not one of the accepted values.
///
/// Most `detail` strings include `rule[{rule_idx}].criteria[{criterion_idx}]`
/// for diagnostic locality. `asset_allowlist` validation errors from
/// [`crate::policy::v1::criteria::asset_allowlist::AssetAllowlistCriterion::new`]
/// propagate without that prefix.
fn parse_criterion(
    item: &Item,
    rule_idx: usize,
    criterion_idx: usize,
    version: u32,
) -> Result<Box<dyn Criterion>, PolicyError> {
    let loc = format!("rule[{rule_idx}].criteria[{criterion_idx}]");

    let table = match item {
        Item::Value(toml_edit::Value::InlineTable(t)) => t,
        _ => {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: format!(
                    "{loc}: each criterion must be an inline table `{{ kind = \"...\", ... }}`"
                ),
            });
        }
    };

    let kind = table.get("kind").and_then(|v| v.as_str()).ok_or_else(|| {
        PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: missing required `kind` field"),
        }
    })?;

    let v2_only = match kind {
        "total_budget" | "balance_floor" | "memo_binding" => Some(kind),
        "counterparty_allowlist" if table.contains_key("unlisted") => {
            Some("counterparty_allowlist.unlisted")
        }
        _ => None,
    };
    if let Some(feature) = v2_only
        && version < 2
    {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: {feature} requires policy version 2"),
        });
    }

    match kind {
        "asset_allowlist" => {
            let assets = table
                .get("assets")
                .and_then(Value::as_array)
                .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                    detail: format!("{loc}: assets must be an array"),
                })?;
            let assets = assets
                .iter()
                .map(|asset| {
                    asset.as_str().map(str::to_owned).ok_or_else(|| {
                        PolicyError::PolicyFileParseFailed {
                            detail: format!("{loc}: assets must contain strings"),
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Box::new(
                super::criteria::asset_allowlist::AssetAllowlistCriterion::new(assets)?,
            ))
        }
        "approval_above" => {
            let asset = require_str(table, "asset", &loc)?;
            let max_stroops = require_i128(table, "max_stroops", &loc)?;
            if max_stroops <= 0 {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!("{loc}: `approval_above` `max_stroops` must be positive"),
                });
            }
            Ok(Box::new(ApprovalAboveCriterion::new(asset, max_stroops)))
        }
        "per_tx_cap" => {
            let asset = require_str(table, "asset", &loc)?;
            let max_stroops = require_nonnegative_i128(table, "max_stroops", &loc)?;
            Ok(Box::new(PerTxCapCriterion::new(asset, max_stroops)))
        }
        "per_period_cap" => {
            let asset = require_str(table, "asset", &loc)?;
            let window = require_window(table, &loc)?;
            let max_stroops = require_nonnegative_i128(table, "max_stroops", &loc)?;
            Ok(Box::new(PerPeriodCapCriterion::new(
                asset,
                window,
                max_stroops,
            )))
        }
        "rate_limit" => {
            let window = require_window(table, &loc)?;
            let max_calls = require_u32(table, "max_calls", &loc)?;
            Ok(Box::new(RateLimitCriterion::new(window, max_calls)))
        }
        "counterparty_allowlist" => {
            let kinds_raw = require_array_of_str(table, "kinds", &loc)?;
            if kinds_raw.is_empty() {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "{loc}: `kinds` is empty, so the criterion would check no recipient; \
                         accepted: {ACCEPTED_KINDS}"
                    ),
                });
            }
            let mut kinds: Vec<CounterpartyKind> = Vec::with_capacity(kinds_raw.len());
            let mut has_home_domain = false;
            for s in &kinds_raw {
                let k =
                    CounterpartyKind::parse(s).map_err(|_| PolicyError::PolicyFileParseFailed {
                        detail: format!(
                            "{loc}: unknown counterparty kind; accepted: {ACCEPTED_KINDS}"
                        ),
                    })?;
                if matches!(k, CounterpartyKind::HomeDomain) {
                    has_home_domain = true;
                }
                kinds.push(k);
            }
            let allowlist = require_array_of_str(table, "allowlist", &loc)?;
            // HOME_DOMAIN entries must use the same lowercase LDH validator as
            // the SEP-1 fetch path and on-chain projection.  This rejects
            // non-ASCII, uppercase, underscores, separators at either end,
            // empty or oversized labels, and values longer than the DNS
            // hostname boundary accepted by the fetch path.
            //
            // This validation applies to ALL allowlist entries when `kinds`
            // includes `HOME_DOMAIN`, because the allowlist is shared across all
            // configured kinds for this criterion instance.
            if has_home_domain {
                for (i, entry) in allowlist.iter().enumerate() {
                    if !is_valid_ldh_home_domain(entry) {
                        return Err(PolicyError::PolicyFileParseFailed {
                            detail: format!(
                                "{loc}: `allowlist[{i}]` is not a valid HOME_DOMAIN; \
                                 entries must be lowercase RFC 1035 LDH \
                                 (ASCII a-z, 0-9, hyphen, dot), 1..=255 bytes, \
                                 each label 1..=63 bytes, contain no uppercase \
                                 or non-ASCII bytes, and must not start or end \
                                 with '-' or '.'"
                            ),
                        });
                    }
                }
            }
            // `gate_inflows`: KNOWN_ISSUER-only opt-in; defaults to `false`.
            let gate_inflows = match table.get("gate_inflows") {
                None => false,
                Some(item) => item
                    .as_bool()
                    .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                        detail: format!("{loc}: `gate_inflows` must be a boolean"),
                    })?,
            };
            let criterion = CounterpartyAllowlistCriterion::new(kinds, allowlist)
                .with_gate_inflows(gate_inflows);
            Ok(Box::new(match table.get("unlisted") {
                None => criterion,
                Some(unlisted) => criterion.with_unlisted(parse_unlisted(unlisted, &loc)?),
            }))
        }
        "minimum_reserve" => {
            let margin_stroops = require_i64(table, "margin_stroops", &loc)?;
            if margin_stroops < 0 {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!("{loc}: `margin_stroops` must be non-negative"),
                });
            }
            Ok(Box::new(MinimumReserveCriterion::new(margin_stroops)))
        }
        "inner_invocation_count_cap" => {
            let max_count = require_u32(table, "max_count", &loc)?;
            Ok(Box::new(InnerInvocationCountCapCriterion { max_count }))
        }
        "bundle_aggregate_cap" => {
            let asset = match table.get("asset") {
                None => None,
                Some(value) => Some(value.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                    PolicyError::PolicyFileParseFailed {
                        detail: format!("{loc}: `asset` must be a string"),
                    }
                })?),
            };
            // `max_amount` is string-encoded to allow values that exceed TOML's
            // i64 range (i128 can represent sums of many inner transfers).
            let max_amount_str = require_str(table, "max_amount", &loc)?;
            let max_amount =
                max_amount_str
                    .parse::<i128>()
                    .map_err(|_| PolicyError::PolicyFileParseFailed {
                        detail: format!("{loc}: `max_amount` must be a valid i128 decimal"),
                    })?;
            if max_amount < 0 {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!("{loc}: `max_amount` must be non-negative"),
                });
            }
            Ok(Box::new(BundleAggregateCapCriterion { asset, max_amount }))
        }
        "restrict_bundle_to_recognised_kinds" => {
            let enabled = require_bool(table, "enabled", &loc)?;
            Ok(Box::new(RestrictBundleToRecognisedKindsCriterion {
                enabled,
            }))
        }
        // Bundle-level criteria for multicall rules.
        "bundle_per_period_cap" => {
            let asset = require_str(table, "asset", &loc)?;
            let window = require_window(table, &loc)?;
            let max_stroops = require_nonnegative_i128(table, "max_stroops", &loc)?;
            Ok(Box::new(BundlePerPeriodCapCriterion::new(
                asset,
                window,
                max_stroops,
            )))
        }
        "bundle_per_tx_cap" => {
            let asset = require_str(table, "asset", &loc)?;
            let max_stroops = require_nonnegative_i128(table, "max_stroops", &loc)?;
            Ok(Box::new(BundlePerTxCapCriterion::new(asset, max_stroops)))
        }
        "bundle_rate_limit" => {
            let window = require_window(table, &loc)?;
            let max_calls = require_u32(table, "max_calls", &loc)?;
            Ok(Box::new(BundleRateLimitCriterion::new(window, max_calls)))
        }
        "quorum_satisfied" => Ok(Box::new(
            crate::policy::v1::criteria::quorum_satisfied::QuorumSatisfiedCriterion::new(),
        )),
        "home_domain_resolved" => Ok(Box::new(
            crate::policy::v1::criteria::home_domain_resolved::HomeDomainResolvedCriterion::new(),
        )),
        "sep10_session_active" => Ok(Box::new(
            crate::policy::v1::criteria::sep10_session_active::Sep10SessionActiveCriterion::new(),
        )),
        "sep45_session_active" => Ok(Box::new(
            crate::policy::v1::criteria::sep45_session_active::Sep45SessionActiveCriterion::new(),
        )),
        "total_budget" => {
            let asset = require_str(table, "asset", &loc)?;
            let max_stroops = require_nonnegative_i128(table, "max_stroops", &loc)?;
            Ok(Box::new(TotalBudgetCriterion::new(asset, max_stroops)))
        }
        "balance_floor" => {
            let min_stroops = require_nonnegative_i128(table, "min_stroops", &loc)?;
            Ok(Box::new(BalanceFloorCriterion::new(min_stroops)))
        }
        "memo_binding" => Ok(Box::new(MemoBindingCriterion::new(parse_memo_bindings(
            table, &loc,
        )?))),
        _ => Err(unknown_criterion_kind(&loc)),
    }
}

/// Parses the `unlisted` table of a `counterparty_allowlist` criterion at
/// `loc`.
///
/// `mode` is `deny` (also when omitted), `approval`, or `budget`. `budget`
/// requires `per_tx_stroops`, `per_period_stroops`, and `window`, and takes
/// `asset`, `native` by default. Both bounds are nonnegative integers or
/// decimal strings.
fn parse_unlisted(item: &Value, loc: &str) -> Result<UnlistedMode, PolicyError> {
    let loc = format!("{loc}.unlisted");
    let table = item
        .as_inline_table()
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: must be an inline table"),
        })?;
    let mode = match table.get("mode") {
        None => "deny",
        Some(mode) => mode
            .as_str()
            .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                detail: format!("{loc}: `mode` must be a string"),
            })?,
    };
    match mode {
        "deny" | "approval" => {
            if table.iter().any(|(key, _)| key != "mode") {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!("{loc}: mode `{mode}` accepts no key other than `mode`"),
                });
            }
            Ok(if mode == "deny" {
                UnlistedMode::Deny
            } else {
                UnlistedMode::Approval
            })
        }
        "budget" => {
            let per_tx_stroops = require_nonnegative_i128(table, "per_tx_stroops", &loc)?;
            let per_period_stroops = require_nonnegative_i128(table, "per_period_stroops", &loc)?;
            let window = require_window(table, &loc)?;
            let asset = match table.get("asset") {
                None => "native".to_owned(),
                Some(asset) => asset.as_str().map(ToOwned::to_owned).ok_or_else(|| {
                    PolicyError::PolicyFileParseFailed {
                        detail: format!("{loc}: `asset` must be a string"),
                    }
                })?,
            };
            Ok(UnlistedMode::Budget(UnlistedBudget::new(
                asset,
                per_tx_stroops,
                per_period_stroops,
                window,
            )))
        }
        _ => Err(PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: `mode` must be deny, approval, or budget"),
        }),
    }
}

/// Parses the `bindings` array of a `memo_binding` criterion at `loc`.
///
/// Requires 1 to 64 inline tables with distinct G-strkey destinations; the
/// kind and value rules are those of [`MemoRequirement::parse`].
fn parse_memo_bindings(
    table: &toml_edit::InlineTable,
    loc: &str,
) -> Result<Vec<MemoBinding>, PolicyError> {
    let array = table
        .get("bindings")
        .and_then(Value::as_array)
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: missing or non-array required field `bindings`"),
        })?;
    if array.is_empty() || array.len() > MAX_MEMO_BINDINGS {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: `bindings` holds 1 to {MAX_MEMO_BINDINGS} bindings"),
        });
    }
    let mut bindings: Vec<MemoBinding> = Vec::with_capacity(array.len());
    for (idx, element) in array.iter().enumerate() {
        let at = format!("{loc}.bindings[{idx}]");
        let binding =
            element
                .as_inline_table()
                .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                    detail: format!("{at}: must be an inline table"),
                })?;
        let destination = require_str(binding, "destination", &at)?;
        let kind = require_str(binding, "kind", &at)?;
        let value = match binding.get("value") {
            None => None,
            Some(value) => {
                Some(
                    value
                        .as_str()
                        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                            detail: format!("{at}: `value` must be a string"),
                        })?,
                )
            }
        };
        let requirement = MemoRequirement::parse(&kind, value).map_err(|detail| {
            PolicyError::PolicyFileParseFailed {
                detail: format!("{at}: {detail}"),
            }
        })?;
        let parsed = MemoBinding::new(&destination, requirement).map_err(|detail| {
            PolicyError::PolicyFileParseFailed {
                detail: format!("{at}: {detail}"),
            }
        })?;
        if bindings
            .iter()
            .any(|existing| existing.destination() == parsed.destination())
        {
            return Err(PolicyError::PolicyFileParseFailed {
                detail: format!("{at}: `destination` repeats an earlier binding"),
            });
        }
        bindings.push(parsed);
    }
    Ok(bindings)
}

/// The refusal of a criterion `kind` the loader does not support, at `loc`.
fn unknown_criterion_kind(loc: &str) -> PolicyError {
    PolicyError::PolicyFileParseFailed {
        detail: format!(
            "{loc}: unknown criterion kind; accepted kinds: \
             asset_allowlist, per_tx_cap, approval_above, per_period_cap, rate_limit, \
             counterparty_allowlist, minimum_reserve, inner_invocation_count_cap, \
             bundle_aggregate_cap, restrict_bundle_to_recognised_kinds, \
             bundle_per_period_cap, bundle_per_tx_cap, bundle_rate_limit, \
             quorum_satisfied, home_domain_resolved, sep10_session_active, \
             sep45_session_active, total_budget, balance_floor, memo_binding"
        ),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Criterion field extraction helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Extracts a required string field from a criterion inline table.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when the field is absent or
/// is not a string.
fn require_str(
    table: &toml_edit::InlineTable,
    key: &str,
    loc: &str,
) -> Result<String, PolicyError> {
    table
        .get(key)
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: missing or non-string required field `{key}`"),
        })
}

/// Extracts a required integer field (as `i64`) from a criterion inline table.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when the field is absent or
/// is not an integer.
fn require_i64(table: &toml_edit::InlineTable, key: &str, loc: &str) -> Result<i64, PolicyError> {
    table
        .get(key)
        .and_then(|v| v.as_integer())
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: missing or non-integer required field `{key}`"),
        })
}

/// Extracts a required `u32` count field from a criterion inline table.
fn require_u32(table: &toml_edit::InlineTable, key: &str, loc: &str) -> Result<u32, PolicyError> {
    let raw = require_i64(table, key, loc)?;
    u32::try_from(raw).map_err(|_| PolicyError::PolicyFileParseFailed {
        detail: format!("{loc}: `{key}` must fit in u32"),
    })
}

/// Extracts and parses a required `window` string field from a criterion inline table.
fn require_window(table: &toml_edit::InlineTable, loc: &str) -> Result<Window, PolicyError> {
    let window_str = require_str(table, "window", loc)?;
    Window::parse(&window_str).map_err(|_| PolicyError::PolicyFileParseFailed {
        detail: format!("{loc}: `window` is not accepted; valid values: 1m, 5m, 1h, 1d, 1w"),
    })
}

/// Extracts a required integer field (as `i128`) from a criterion inline
/// table.
///
/// Accepts either TOML's native integer type (bounded to `i64`, widened
/// losslessly) or a decimal string, so a cap that must exceed `i64::MAX`
/// (e.g. an i128 token quantity) can still be expressed; TOML has no native
/// i128 integer literal.  This mirrors the `bundle_aggregate_cap` /
/// `max_amount` convention already used for i128 fields in this loader.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when the field is absent,
/// is neither an integer nor a string, or a string value does not parse as a
/// valid i128 decimal.
fn require_i128(table: &toml_edit::InlineTable, key: &str, loc: &str) -> Result<i128, PolicyError> {
    let Some(value) = table.get(key) else {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: missing or non-integer required field `{key}`"),
        });
    };
    if let Some(n) = value.as_integer() {
        return Ok(i128::from(n));
    }
    if let Some(s) = value.as_str() {
        return s
            .parse::<i128>()
            .map_err(|_| PolicyError::PolicyFileParseFailed {
                detail: format!("{loc}: `{key}` must be a valid i128 decimal"),
            });
    }
    Err(PolicyError::PolicyFileParseFailed {
        detail: format!("{loc}: missing or non-integer required field `{key}`"),
    })
}

/// Extracts a required nonnegative amount field, as [`require_i128`] reads
/// it. Zero is accepted.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when the field is absent,
/// unparseable, or negative.
fn require_nonnegative_i128(
    table: &toml_edit::InlineTable,
    key: &str,
    loc: &str,
) -> Result<i128, PolicyError> {
    let value = require_i128(table, key, loc)?;
    if value < 0 {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: `{key}` must be non-negative"),
        });
    }
    Ok(value)
}

/// Extracts a required boolean field from a criterion inline table.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when the field is absent or
/// is not a boolean.
fn require_bool(table: &toml_edit::InlineTable, key: &str, loc: &str) -> Result<bool, PolicyError> {
    table
        .get(key)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: missing or non-boolean required field `{key}`"),
        })
}

/// Extracts a required array-of-strings field from a criterion inline table.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when the field is absent, is
/// not an array, or any element is not a string.
fn require_array_of_str(
    table: &toml_edit::InlineTable,
    key: &str,
    loc: &str,
) -> Result<Vec<String>, PolicyError> {
    let arr = table.get(key).and_then(|v| v.as_array()).ok_or_else(|| {
        PolicyError::PolicyFileParseFailed {
            detail: format!("{loc}: missing or non-array required field `{key}`"),
        }
    })?;

    arr.iter()
        .enumerate()
        .map(|(i, v)| {
            v.as_str()
                .map(ToOwned::to_owned)
                .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                    detail: format!("{loc}: `{key}[{i}]` must be a string"),
                })
        })
        .collect()
}

/// Parses the `match` inline-table or table into a [`RuleMatch`].
fn parse_rule_match(item: &Item, idx: usize) -> Result<RuleMatch, PolicyError> {
    let tool = extract_str_field_from_item(item, "tool", idx)?;
    let chain = extract_str_field_from_item(item, "chain", idx)?;
    reject_empty_match_field(&tool, "tool", idx)?;
    reject_empty_match_field(&chain, "chain", idx)?;
    Ok(RuleMatch { tool, chain })
}

/// Extracts a string field from an inline `match = {}` table or accepted `[rules.match]` table.
fn extract_str_field_from_item(item: &Item, key: &str, idx: usize) -> Result<String, PolicyError> {
    let table = item
        .as_table_like()
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("rule[{idx}] `match` must be an inline table"),
        })?;
    table
        .get(key)
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .ok_or_else(|| PolicyError::PolicyFileParseFailed {
            detail: format!("rule[{idx}] `match.{key}` must be a string"),
        })
}

fn reject_empty_match_field(value: &str, key: &str, idx: usize) -> Result<(), PolicyError> {
    if value.is_empty() {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!("rule[{idx}] `match.{key}` must not be empty"),
        });
    }
    Ok(())
}

fn parse_optional_reason(
    table: &toml_edit::Table,
    idx: usize,
) -> Result<Option<String>, PolicyError> {
    match table.get("reason") {
        None => Ok(None),
        Some(v) => {
            let reason = v
                .as_str()
                .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                    detail: format!("rule[{idx}] `reason` must be a string"),
                })?;
            if reason.chars().count() > MAX_APPROVAL_REASON_CHARS {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "rule[{idx}] `reason` must contain at most {MAX_APPROVAL_REASON_CHARS} characters"
                    ),
                });
            }
            Ok(Some(reason.to_owned()))
        }
    }
}

fn parse_optional_ttl_secs(
    table: &toml_edit::Table,
    idx: usize,
) -> Result<Option<u32>, PolicyError> {
    match table.get("ttl_secs") {
        None => Ok(None),
        Some(v) => {
            let raw = v
                .as_integer()
                .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                    detail: format!("rule[{idx}] `ttl_secs` must be an integer between 1 and {MAX_APPROVAL_TTL_SECONDS}"),
                })?;
            u32::try_from(raw)
                .ok()
                .filter(|ttl| (1..=MAX_APPROVAL_TTL_SECONDS).contains(ttl))
                .map(Some)
                .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "rule[{idx}] `ttl_secs` must be between 1 and {MAX_APPROVAL_TTL_SECONDS}"
                    ),
                })
        }
    }
}

/// Parses a `decision` string into a [`Decision`] variant.
///
/// The `"deny"` keyword maps to [`DenyReason::ExplicitRuleDeny`], an
/// operator-explicit deny that is distinct from the engine's default-deny
/// fallback ([`DenyReason::NoMatchingRule`]).  The distinction matters at the
/// wire layer: the dispatch gate emits different wire codes for each.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] for any unrecognised value.
fn parse_decision(
    s: &str,
    idx: usize,
    reason: Option<String>,
    ttl_secs: Option<u32>,
) -> Result<Decision, PolicyError> {
    match s {
        "allow" => {
            reject_approval_fields_for_non_approval_decision(idx, &reason, ttl_secs)?;
            Ok(Decision::Allow)
        }
        "deny" => {
            reject_approval_fields_for_non_approval_decision(idx, &reason, ttl_secs)?;
            Ok(Decision::Deny(DenyReason::ExplicitRuleDeny))
        }
        "require_approval" => {
            let mut req = crate::policy::ApprovalRequest::new(
                String::new(),
                ttl_secs.unwrap_or(DEFAULT_APPROVAL_TTL_SECONDS),
            );
            if let Some(reason) = reason {
                req = req.with_reason(reason);
            }
            Ok(Decision::RequireApproval(req))
        }
        _ => Err(PolicyError::PolicyFileParseFailed {
            detail: format!(
                "rule[{idx}] `decision` is not recognised; \
                 expected `allow`, `deny`, or `require_approval`"
            ),
        }),
    }
}

fn reject_approval_fields_for_non_approval_decision(
    idx: usize,
    reason: &Option<String>,
    ttl_secs: Option<u32>,
) -> Result<(), PolicyError> {
    if reason.is_some() || ttl_secs.is_some() {
        return Err(PolicyError::PolicyFileParseFailed {
            detail: format!(
                "rule[{idx}] `reason` / `ttl_secs` are only valid for \
                 `decision = \"require_approval\"`"
            ),
        });
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use ed25519_dalek::Signer;
    use rand_core::OsRng;
    use serde_json::json;
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn contract_fee_root_accepts_only_optional_u32_in_both_versions() {
        let (key, public) = make_keypair();
        let owner = stellar_strkey::ed25519::PublicKey(public).to_string();
        for version in [1, 2] {
            let sequence = if version == 2 { "sequence = 1\n" } else { "" };
            let base = format!("version = {version}\nscope = \"profile:fee-test\"\n{sequence}");
            for field in [
                "",
                "contract_transfer_max_fee_stroops = 0\n",
                "contract_transfer_max_fee_stroops = 4294967295\n",
            ] {
                let body = format!("{field}{base}");
                assert!(validate_unsigned_policy(&body, "fee-test", TESTNET_PASSPHRASE).is_ok());
                let signed = make_signed_toml(&body, &key, &owner);
                assert!(
                    load_signed_policy_text(&signed, "fee-test", &public, TESTNET_PASSPHRASE)
                        .is_ok()
                );
            }
            let signed = make_signed_toml(&base, &key, &owner);
            for value in ["-1", "4294967296", "\"100\"", "1.5", "true", "{}", "[]"] {
                for body in [&base, &signed] {
                    let invalid = format!("contract_transfer_max_fee_stroops = {value}\n{body}");
                    let error = if body == &base {
                        validate_unsigned_policy(&invalid, "fee-test", TESTNET_PASSPHRASE)
                            .unwrap_err()
                    } else {
                        load_signed_policy_text(&invalid, "fee-test", &public, TESTNET_PASSPHRASE)
                            .unwrap_err()
                    };
                    assert!(
                        matches!(error, PolicyError::PolicyFileParseFailed { ref detail }
                        if detail == "contract_transfer_max_fee_stroops must be an integer in the u32 range"),
                        "{version}: {value}: {error:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn policy_semantic_numeric_inputs_are_not_echoed() {
        use stellar_agent_test_support::rejected_value::assert_no_marker;
        let mut cases = Vec::new();
        for version in ["-987654321", "987654321", "9876543210"] {
            cases.push((
                format!("version = {version}\nscope = \"profile:alice\"\n"),
                version,
            ));
        }
        for criterion in [
            r#"{kind = "per_tx_cap", asset = "native", max_stroops = -987654321}"#,
            r#"{kind = "approval_above", asset = "native", max_stroops = -987654321}"#,
            r#"{kind = "per_period_cap", asset = "native", window = "1d", max_stroops = -987654321}"#,
            r#"{kind = "minimum_reserve", margin_stroops = -987654321}"#,
            r#"{kind = "bundle_aggregate_cap", max_amount = "-987654321"}"#,
            r#"{kind = "bundle_per_tx_cap", asset = "native", max_stroops = -987654321}"#,
            r#"{kind = "bundle_per_period_cap", asset = "native", window = "1d", max_stroops = -987654321}"#,
        ] {
            cases.push((body_with_criterion(criterion), "-987654321"));
        }
        for criterion in [
            r#"{kind = "rate_limit", window = "1d", max_calls = 9876543210}"#,
            r#"{kind = "bundle_rate_limit", window = "1d", max_calls = 9876543210}"#,
            r#"{kind = "inner_invocation_count_cap", max_count = 9876543210}"#,
        ] {
            cases.push((body_with_criterion(criterion), "9876543210"));
        }
        for (body, rejected) in cases {
            let doc = DocumentMut::from_str(&body).unwrap();
            let error = parse_policy_body(&doc, "alice", TESTNET_PASSPHRASE)
                .err()
                .expect("policy refuses");
            assert_no_marker(&error, rejected);
            assert!(matches!(error, PolicyError::PolicyFileParseFailed { .. }));
        }
    }

    #[test]
    fn policy_semantic_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{assert_no_marker, seed_marker};
        for marker in ["CREDMARKER7".to_owned(), seed_marker()] {
            assert_no_marker(&Window::parse(&marker).unwrap_err(), &marker);
            assert_no_marker(&CounterpartyKind::parse(&marker).unwrap_err(), &marker);
            let criteria = [
                format!(r#"{{kind = "{marker}"}}"#),
                format!(
                    r#"{{kind = "per_period_cap", asset = "native", window = "{marker}", max_stroops = 1}}"#
                ),
                format!(r#"{{kind = "rate_limit", window = "{marker}", max_calls = 1}}"#),
                format!(
                    r#"{{kind = "counterparty_allowlist", kinds = ["{marker}"], allowlist = []}}"#
                ),
                format!(r#"{{kind = "bundle_aggregate_cap", max_amount = "{marker}"}}"#),
                format!(r#"{{kind = "per_tx_cap", asset = "native", max_stroops = "{marker}"}}"#),
                format!(r#"{{kind = "bundle_rate_limit", window = "{marker}", max_calls = 1}}"#),
                format!(
                    r#"{{kind = "bundle_per_period_cap", asset = "native", window = "{marker}", max_stroops = 1}}"#
                ),
            ];
            let mut bodies: Vec<String> = criteria
                .iter()
                .map(|criterion| body_with_criterion(criterion))
                .collect();
            bodies.push(format!("version = 1\nscope = \"{marker}\"\n"));
            bodies.push(format!(
                "version = 1\nscope = \"profile:fixture,{marker}\"\n"
            ));
            bodies.push(format!("version = 1\nscope = \"profile:{marker}\"\n"));
            bodies.push(
                body_with_criterion("")
                    .replace("decision = \"allow\"", &format!("decision = \"{marker}\"")),
            );
            for body in bodies {
                let doc = DocumentMut::from_str(&body).unwrap();
                let error = parse_policy_body(&doc, "alice", TESTNET_PASSPHRASE)
                    .err()
                    .expect("policy refuses");
                assert_no_marker(&error, &marker);
                let json = serde_json::to_string(&crate::envelope::Envelope::<()>::err_raw(
                    error.wire_code(),
                    error.to_string(),
                ))
                .unwrap();
                assert!(!json.contains(&marker));
                assert!(json.contains("policy.policy_file_parse_failed"));
            }
        }
    }

    /// A policy key the schema rejects is operator input: the refusal names
    /// its location and the accepted keys, never the key. Each body reaches
    /// the schema check through the unsigned validation entry point, and each
    /// refusal carries the exact detail of its container.
    #[test]
    fn policy_key_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{assert_no_marker, seed_marker};
        const RULE_ACCEPTS: &str =
            "a rule accepts match, criteria, decision, reason, ttl_secs, allow_opaque_signing";
        for marker in ["CREDMARKER7".to_owned(), seed_marker()] {
            let rule = |extra: &str| {
                format!(
                    "version = 1\nscope = \"profile:alice\"\n\n[[rules]]\n\
                     match = {{ tool = \"stellar_pay\", chain = \"*\" }}\n\
                     criteria = [{{ kind = \"rate_limit\", window = \"1d\", max_calls = 1 }}]\n\
                     decision = \"allow\"\n{extra}"
                )
            };
            let v2_mainnet = |table: &str| {
                format!(
                    "version = 2\nscope = \"profile:alice\"\nsequence = 1\n\n{table}\n\
                     \"{marker}\" = 1\n"
                )
            };
            let cases = [
                (
                    format!("version = 1\nscope = \"profile:alice\"\n\"{marker}\" = 1\n"),
                    "unknown key; the policy file accepts version, scope, contract_transfer_max_fee_stroops, rules, signature, \
                     owner_rotation"
                        .to_owned(),
                ),
                (
                    rule(&format!("\"{marker}\" = 1\n")),
                    format!("rule[0]: unknown key; {RULE_ACCEPTS}"),
                ),
                (
                    rule("").replace(
                        "chain = \"*\" }",
                        &format!("chain = \"*\", \"{marker}\" = 1 }}"),
                    ),
                    "rule[0].match: unknown key; match accepts tool, chain".to_owned(),
                ),
                (
                    rule("").replace(
                        "max_calls = 1 }",
                        &format!("max_calls = 1, \"{marker}\" = 1 }}"),
                    ),
                    "rule[0].criteria[0]: unknown key; a `rate_limit` criterion accepts kind, \
                     window, max_calls"
                        .to_owned(),
                ),
                (
                    v2_mainnet("[mainnet]"),
                    format!(
                        "unknown key; the [protections] or [mainnet] table accepts {}",
                        crate::policy::v1::schema::PROTECTIONS_KEYS.join(", ")
                    ),
                ),
                (
                    v2_mainnet("[mainnet.cross_check_thresholds]"),
                    "cross_check_thresholds: unknown key; the thresholds table accepts \
                     native and asset identities"
                        .to_owned(),
                ),
                (
                    format!(
                        "version = 1\nscope = \"profile:alice\"\n\n[owner_rotation]\n\
                         previous_owner = \"G\"\nnew_owner = \"G\"\nsig = \"00\"\n\
                         \"{marker}\" = 1\n"
                    ),
                    "owner_rotation: unknown key; the owner rotation table accepts \
                     previous_owner, new_owner, sig"
                        .to_owned(),
                ),
            ];
            for (body, expected) in cases {
                let error = validate_unsigned_policy(&body, "alice", TESTNET_PASSPHRASE)
                    .expect_err("an unknown key refuses");
                assert!(
                    matches!(
                        &error,
                        PolicyError::PolicyFileParseFailed { detail } if *detail == expected
                    ),
                    "expected detail {expected:?}, got {error:?}"
                );
                assert_no_marker(&error, &marker);
            }
        }
    }

    use crate::policy::v1::criteria::PolicyStateStore;
    use crate::policy::v1::schema::refuse_unmeetable_criteria;
    use crate::policy::v1::{AccountReserveLookupError, AccountReservesView, EvalContext};
    use crate::policy::{DenyReason, McpToolRegistration, ToolDescriptor};
    use crate::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
    use crate::profile::schema::Profile;

    // ── helpers ───────────────────────────────────────────────────────────────

    fn make_keypair() -> (ed25519_dalek::SigningKey, [u8; 32]) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    /// Builds a signed policy TOML string for the given policy body (which must
    /// NOT contain a `[signature]` table).  The signature is computed over the
    /// canonical bytes of the full document (signature table excluded).
    fn make_signed_toml(
        policy_body: &str,
        sk: &ed25519_dalek::SigningKey,
        owner_id: &str,
    ) -> String {
        let canon = canonical_bytes(policy_body)
            .expect("canonical_bytes must succeed for well-formed policy");
        let d = digest(&canon);
        let sig: [u8; 64] = sk.sign(&d).to_bytes();
        let sig_hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        format!("{policy_body}\n[signature]\nowner_id = \"{owner_id}\"\nsig = \"{sig_hex}\"\n")
    }

    fn write_policy(dir: &TempDir, name: &str, content: &str) -> std::path::PathBuf {
        let path = dir.path().join(name);
        std::fs::write(&path, content).expect("write must succeed");
        path
    }

    struct LoaderTestAccountView {
        balance: i64,
        reserves: i64,
    }

    impl AccountReservesView for LoaderTestAccountView {
        fn unspendable_native_stroops(
            &self,
            _base_reserve_stroops: i64,
        ) -> Result<i128, AccountReserveLookupError> {
            Ok(i128::from(self.reserves))
        }

        fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
            Ok(self.balance)
        }
    }

    fn test_tool(name: &'static str) -> ToolDescriptor {
        ToolDescriptor::from_registration(&McpToolRegistration {
            name,
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: crate::policy::ToolValueKind::ReadOnly,
        })
    }

    fn test_profile() -> Profile {
        Profile::builder_testnet("alice", "acct", "n-svc", "n-acct").build()
    }

    fn eval_first_criterion(
        doc: &PolicyDocument,
        tool: &ToolDescriptor,
        args: &serde_json::Value,
        store: &PolicyStateStore,
        account_view: Option<&dyn AccountReservesView>,
    ) -> Option<DenyReason> {
        let profile = test_profile();
        let ctx = EvalContext {
            tool,
            args,
            profile_name: "alice",
            profile: &profile,
            // This helper emulates the dispatch gate for criterion tests, so it
            // derives the value descriptor exactly as the gate does. Non-value
            // criteria (rate limits, session guards) and tools this derivation
            // does not recognise resolve to ReadOnly and are unaffected.
            value: crate::policy::v1::value::derive_value_class(tool.name.as_str(), args),
            account_view,
            identity_view: None,
            quorum: None,
            counterparty_cache: None,
            sep10_sessions: None,
            sep45_sessions: None,
            state_store: store,
            bundle: None,
            policy_digest: [0; 32],
            provisional: false,
            now_ms: 1_700_000_000_000,
        };
        doc.rules[0].criteria[0]
            .evaluate(&ctx)
            .expect("criterion evaluation must succeed")
    }

    const MINIMAL_BODY: &str = "version = 1\nscope = \"profile:alice\"\n";

    fn single_rule_body(criteria: &str, decision_lines: &str) -> String {
        format!(
            "version = 1\nscope = \"profile:alice\"\n\n[[rules]]\nmatch = {{ tool = \"stellar_pay\", chain = \"*\" }}\ncriteria = [{criteria}]\n{decision_lines}\n"
        )
    }

    fn body_with_rules() -> String {
        single_rule_body("", "decision = \"allow\"")
    }

    // ── load_signed_policy_success ────────────────────────────────────────────

    #[test]
    fn load_signed_policy_success() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_rules();
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.version, 1);
        assert!(doc.signature.is_some());
        assert_eq!(doc.rules.len(), 1);
        assert_eq!(doc.rules[0].r#match.tool, "stellar_pay");
    }

    // ── load_signed_policy_invalid_signature_rejected ─────────────────────────

    #[test]
    fn load_signed_policy_invalid_signature_rejected() {
        let (sk, _pk) = make_keypair();
        let (_sk2, pk2) = make_keypair();
        let dir = TempDir::new().unwrap();
        let toml = make_signed_toml(MINIMAL_BODY, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        // Use the wrong public key so verification fails.
        let err = load_signed_policy(&path, "alice", &pk2, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::OwnerSignatureInvalid { ref profile, .. } if profile == "alice"
            ),
            "expected OwnerSignatureInvalid, got {err:?}"
        );
    }

    // ── load_signed_policy_missing_signature_rejected ─────────────────────────

    #[test]
    fn load_signed_policy_missing_signature_rejected() {
        let (_sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // Policy without a [signature] table.
        let path = write_policy(&dir, "alice.toml", MINIMAL_BODY);

        assert_parse_failure(
            load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE),
            "policy file has no `[signature]` table; sign it with \
             `stellar-agent profile sign-policy --profile alice --secret-env OWNER_SEED`",
        );
    }

    // ── load_signed_policy_corrupted_toml_rejected ────────────────────────────

    #[test]
    fn load_signed_policy_corrupted_toml_rejected() {
        let (_sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let path = write_policy(&dir, "alice.toml", "not valid toml [[[");

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { .. }),
            "invalid TOML must produce PolicyFileParseFailed, got {err:?}"
        );
    }

    /// A policy file whose malformed line holds a credential is refused by the
    /// position of the failure through every reader of the policy body; the
    /// line is not repeated.
    #[test]
    fn a_malformed_policy_line_is_reported_by_position_only() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};

        let (_sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            format!("version = 2\nscope = \"profile:alice\"\nsecret = {CREDENTIAL_MARKER} here\n");
        let path = write_policy(&dir, "alice.toml", &body);

        let refusals = [
            load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err(),
            validate_unsigned_policy(&body, "alice", TESTNET_PASSPHRASE).unwrap_err(),
            crate::policy::v1::canonical::canonical_bytes(&body).unwrap_err(),
            crate::policy::v1::canonical::owner_rotation_bytes(&body).unwrap_err(),
            crate::policy::v1::signature::verify_owner_rotation(&body, &pk, &pk).unwrap_err(),
        ];
        for err in refusals {
            assert_no_marker(&err, CREDENTIAL_MARKER);
            assert!(
                matches!(
                    &err,
                    PolicyError::PolicyFileParseFailed { detail }
                        if detail.starts_with("not valid TOML: line 3, column ")
                ),
                "{err:?}"
            );
        }
    }

    // ── load_signed_policy_missing_file_rejected ──────────────────────────────

    #[test]
    fn load_signed_policy_missing_file_rejected() {
        let (_sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("does_not_exist.toml");

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileLoadFailed { .. }),
            "missing file must produce PolicyFileLoadFailed, got {err:?}"
        );
    }

    #[test]
    fn policy_file_load_failed_redacts_full_path() -> Result<(), String> {
        let (_sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let parent = dir.path().join("operator-pii-parent");
        let path = parent.join("alice.toml");

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        let detail = match err {
            PolicyError::PolicyFileLoadFailed { detail } => detail,
            other => return Err(format!("expected PolicyFileLoadFailed, got {other:?}")),
        };

        assert!(
            detail.contains("alice.toml"),
            "basename should remain available for debugging"
        );
        assert!(
            !detail.contains(parent.to_string_lossy().as_ref()),
            "full parent directory must be redacted from load error detail"
        );
        Ok(())
    }

    // ── load_signed_policy_zero_rules_accepted ────────────────────────────────

    #[test]
    fn load_signed_policy_zero_rules_accepted() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let toml = make_signed_toml(MINIMAL_BODY, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert!(doc.rules.is_empty(), "zero-rule document must be accepted");
        assert_eq!(doc.version, 1);
    }

    // ── parse_scope_string tests ──────────────────────────────────────────────

    #[test]
    fn parse_scope_profile_default() {
        let s = parse_scope_string("profile:default").unwrap();
        assert!(matches!(s, ScopeId::Profile(p) if p == "default"));
    }

    #[test]
    fn parse_scope_all_profiles() {
        let s = parse_scope_string("profile:*").unwrap();
        assert!(matches!(s, ScopeId::AllProfiles));
    }

    #[test]
    fn parse_scope_profile_project() {
        let s = parse_scope_string("profile:alice,project:payments").unwrap();
        assert!(
            matches!(s, ScopeId::ProfileProject { ref profile, ref project }
                if profile == "alice" && project == "payments")
        );
    }

    #[test]
    fn parse_scope_invalid_prefix_rejected() {
        let err = parse_scope_string("user:alice").unwrap_err();
        assert!(matches!(err, PolicyError::PolicyFileParseFailed { .. }));
    }

    // ── scope_id_specificity ──────────────────────────────────────────────────

    #[test]
    fn scope_id_specificity_all_profiles_returns_1() {
        assert_eq!(ScopeId::AllProfiles.specificity(), 1);
    }

    #[test]
    fn scope_id_specificity_profile_returns_2() {
        assert_eq!(ScopeId::Profile("alice".into()).specificity(), 2);
    }

    #[test]
    fn scope_id_specificity_profile_project_returns_3() {
        let s = ScopeId::ProfileProject {
            profile: "alice".into(),
            project: "p1".into(),
        };
        assert_eq!(s.specificity(), 3);
    }

    // ── scope_id_matches ──────────────────────────────────────────────────────

    #[test]
    fn scope_id_all_profiles_matches_any_profile_and_any_project() {
        let s = ScopeId::AllProfiles;
        assert!(s.matches("alice", None));
        assert!(s.matches("alice", Some("proj")));
        assert!(s.matches("bob", Some("other")));
    }

    #[test]
    fn scope_id_profile_matches_correct_profile_no_project() {
        let s = ScopeId::Profile("alice".into());
        assert!(s.matches("alice", None));
        assert!(!s.matches("bob", None));
    }

    #[test]
    fn scope_id_profile_does_not_require_no_project() {
        // Profile scope matches alice even with a project set.
        let s = ScopeId::Profile("alice".into());
        assert!(s.matches("alice", Some("p1")));
        assert!(!s.matches("bob", Some("p1")));
    }

    #[test]
    fn scope_id_profile_project_requires_both_matching() {
        let s = ScopeId::ProfileProject {
            profile: "alice".into(),
            project: "p1".into(),
        };
        assert!(s.matches("alice", Some("p1")));
        assert!(!s.matches("alice", None));
        assert!(!s.matches("alice", Some("p2")));
        assert!(!s.matches("bob", Some("p1")));
    }

    #[test]
    fn load_signed_policy_rejects_cross_profile_scope_replay() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = "version = 1\nscope = \"profile:bob\"\n";
        let toml = make_signed_toml(body, &sk, "GABCDE");
        let path = write_policy(&dir, "bob.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail == "policy scope does not match the selected profile"
            ),
            "cross-profile replay must fail at scope check, got {err:?}"
        );
    }

    #[test]
    fn load_signed_policy_accepts_profile_project_for_same_profile() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = "version = 1\nscope = \"profile:alice,project:p1\"\n";
        let toml = make_signed_toml(body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice-p1.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert!(
            matches!(
                doc.scope,
                ScopeId::ProfileProject { ref profile, ref project }
                    if profile == "alice" && project == "p1"
            ),
            "same-profile project-scoped policy must load"
        );
    }

    // ── rule_match tests ──────────────────────────────────────────────────────

    #[test]
    fn rule_match_wildcard_tool_matches_any_tool() {
        let m = RuleMatch {
            tool: "*".into(),
            chain: "stellar:testnet".into(),
        };
        let mut td =
            crate::policy::ToolDescriptor::from_registration(&crate::policy::McpToolRegistration {
                name: "stellar_pay",
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: crate::policy::ToolValueKind::ReadOnly,
            });
        td.chain_id = "stellar:testnet".into();
        assert!(m.matches(&td));
    }

    #[test]
    fn rule_match_exact_name_and_chain_matches() {
        let m = RuleMatch {
            tool: "stellar_pay".into(),
            chain: "stellar:mainnet".into(),
        };
        let mut td =
            crate::policy::ToolDescriptor::from_registration(&crate::policy::McpToolRegistration {
                name: "stellar_pay",
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: crate::policy::ToolValueKind::ReadOnly,
            });
        td.chain_id = "stellar:mainnet".into();
        assert!(m.matches(&td));
    }

    #[test]
    fn rule_match_wrong_tool_name_does_not_match() {
        let m = RuleMatch {
            tool: "stellar_pay".into(),
            chain: "*".into(),
        };
        let td =
            crate::policy::ToolDescriptor::from_registration(&crate::policy::McpToolRegistration {
                name: "stellar_balances",
                destructive_hint: false,
                read_only_hint: true,
                chain_id_required: true,
                value_kind: crate::policy::ToolValueKind::ReadOnly,
            });
        assert!(!m.matches(&td));
    }

    #[test]
    fn policy_rule_matches_tool_rejects_wrong_tool() {
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: "stellar_pay".into(),
                chain: "*".into(),
            },
            criteria: vec![],
            decision: Decision::Allow,
            allow_opaque_signing: false,
        };
        let tool =
            crate::policy::ToolDescriptor::from_registration(&crate::policy::McpToolRegistration {
                name: "stellar_create_account",
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: crate::policy::ToolValueKind::ReadOnly,
            });

        assert!(
            !rule.matches_tool(&tool),
            "PolicyRule::matches_tool must delegate to RuleMatch instead of accepting every tool"
        );
    }

    #[test]
    fn policy_rule_matches_tool_accepts_correct_tool() {
        let rule = PolicyRule {
            r#match: RuleMatch {
                tool: "stellar_pay".into(),
                chain: "*".into(),
            },
            criteria: vec![],
            decision: Decision::Allow,
            allow_opaque_signing: false,
        };
        let tool =
            crate::policy::ToolDescriptor::from_registration(&crate::policy::McpToolRegistration {
                name: "stellar_pay",
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: crate::policy::ToolValueKind::ReadOnly,
            });

        assert!(
            rule.matches_tool(&tool),
            "PolicyRule::matches_tool must accept a matching tool name"
        );
    }

    // ── hex_to_bytes ──────────────────────────────────────────────────────────

    #[test]
    fn hex_to_bytes_valid_even_length() {
        let b = hex_to_bytes("deadbeef").unwrap();
        assert_eq!(b, vec![0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn hex_to_bytes_odd_length_returns_none() {
        assert!(hex_to_bytes("abc").is_none());
    }

    #[test]
    fn hex_to_bytes_invalid_chars_returns_none() {
        assert!(hex_to_bytes("gg").is_none());
    }

    // ── version range tests ───────────────────────────────────────────────────

    #[test]
    fn version_below_min_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = "version = 0\nscope = \"profile:alice\"\n";
        let toml = make_signed_toml(body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("minimum")),
            "version 0 should be rejected with PolicyFileParseFailed (minimum version), got {err:?}"
        );
    }

    #[test]
    fn version_above_max_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = "version = 3\nscope = \"profile:alice\"\n";
        let toml = make_signed_toml(body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("maximum")),
            "version 3 should be rejected with PolicyFileParseFailed (maximum version), got {err:?}"
        );
    }

    // ── criterion success tests (one per kind) ────────────────────────────────

    fn body_with_criterion(criterion_toml: &str) -> String {
        single_rule_body(criterion_toml, "decision = \"allow\"")
    }

    fn body_with_decision(decision_toml: &str) -> String {
        single_rule_body("", decision_toml)
    }

    #[test]
    fn criterion_per_tx_cap_loads_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "per_tx_cap", asset = "native", max_stroops = 1000000000 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules.len(), 1);
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "per_tx_cap");
    }

    #[test]
    #[serial_test::serial]
    fn criterion_per_tx_cap_allows_zero_max_stroops() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_criterion(r#"{ kind = "per_tx_cap", asset = "native", max_stroops = 0 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria[0].kind(), "per_tx_cap");

        let tool = test_tool("stellar_pay");
        let args = json!({ "amount": "0.0000001 XLM", "asset": "native" });
        let store = PolicyStateStore::new();
        let deny = eval_first_criterion(&doc, &tool, &args, &store, None);
        assert!(
            matches!(deny, Some(DenyReason::PerTxCapExceeded { .. })),
            "zero per_tx_cap must deny any positive spend"
        );
    }

    /// `per_tx_cap`'s `max_stroops` accepts a decimal-string value beyond
    /// `i64::MAX`: TOML has no native i128 integer literal, so a cap exceeding
    /// `i64::MAX` (such as an i128 token quantity) is expressed as a decimal
    /// string, mirroring `bundle_aggregate_cap`'s `max_amount` convention.
    #[test]
    fn criterion_per_tx_cap_max_stroops_accepts_decimal_string_beyond_i64_max() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let beyond_i64_max: i128 = i128::from(i64::MAX) + 1;
        let body = body_with_criterion(&format!(
            r#"{{ kind = "per_tx_cap", asset = "native", max_stroops = "{beyond_i64_max}" }}"#
        ));
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria[0].kind(), "per_tx_cap");
    }

    /// The `require_i128` loader helper accepts a native TOML integer,
    /// widening it losslessly, and a decimal string beyond `i64::MAX`; it
    /// rejects a non-numeric string.
    #[test]
    fn require_i128_accepts_native_integer_and_decimal_string_rejects_garbage() {
        let toml_str = r#"
[t]
native_int = 42
big_string = "170141183460469231731687303715884105727"
garbage = "not-a-number"
"#;
        let doc: toml_edit::DocumentMut = toml_str.parse().unwrap();
        let table = doc["t"].as_table().unwrap();
        let inline = table.clone().into_inline_table();

        assert_eq!(require_i128(&inline, "native_int", "loc").unwrap(), 42_i128);
        assert_eq!(
            require_i128(&inline, "big_string", "loc").unwrap(),
            i128::MAX
        );
        assert!(require_i128(&inline, "garbage", "loc").is_err());
        assert!(require_i128(&inline, "missing_key", "loc").is_err());
    }

    #[test]
    fn criterion_per_period_cap_loads_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 5000000000 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "per_period_cap");
    }

    #[test]
    #[serial_test::serial]
    fn criterion_per_period_cap_allows_zero_max_stroops() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 0 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria[0].kind(), "per_period_cap");

        let tool = test_tool("stellar_pay");
        let args = json!({ "amount": "0.0000001 XLM", "asset": "native" });
        let store = PolicyStateStore::new();
        let deny = eval_first_criterion(&doc, &tool, &args, &store, None);
        assert!(
            matches!(deny, Some(DenyReason::PerPeriodCapExceeded { .. })),
            "zero per_period_cap must deny any positive spend"
        );
    }

    #[test]
    fn criterion_rate_limit_loads_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(r#"{ kind = "rate_limit", window = "1h", max_calls = 10 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "rate_limit");
    }

    #[test]
    fn criterion_counterparty_allowlist_loads_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // Use a valid G-strkey in the allowlist.
        let body = body_with_criterion(
            r#"{ kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"] }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "counterparty_allowlist");
    }

    /// Constructs an `EvalContext` carrying a single inflow (`LendWithdraw`,
    /// non-debit) leg with `asset`, for the `gate_inflows` loader tests below.
    /// A bespoke context (rather than `eval_first_criterion`, which derives
    /// the value descriptor from `(tool.name, args)`) is required because no
    /// classic-tool name derives an inflow leg; the descriptor is supplied
    /// directly, mirroring the DeFi dispatch sites.
    fn eval_first_criterion_with_inflow_leg(
        doc: &PolicyDocument,
        asset: &str,
    ) -> Option<DenyReason> {
        use crate::policy::v1::value::{ActionKind, ValueClass, ValueEffects, ValueLeg};

        let tool = test_tool("stellar_dex_trade");
        let profile = test_profile();
        let args = serde_json::json!({});
        let store = PolicyStateStore::new();
        let leg = ValueLeg {
            kind: ActionKind::LendWithdraw,
            amount: Some(1),
            asset: Some(asset.to_owned()),
            destination: Some("CAAA".to_owned()),
        };
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Value(ValueEffects::single(leg)));
        doc.rules[0].criteria[0]
            .evaluate(&ctx)
            .expect("criterion evaluation must succeed")
    }

    /// `gate_inflows` absent from the TOML criterion table parses to `false`:
    /// an inflow leg from an issuer not on the allowlist is allowed.
    #[test]
    #[serial_test::serial]
    fn criterion_counterparty_allowlist_gate_inflows_absent_defaults_false() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "counterparty_allowlist", kinds = ["KNOWN_ISSUER"], allowlist = ["USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"] }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        let result = eval_first_criterion_with_inflow_leg(
            &doc,
            "MYTOKEN:GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
        );
        assert!(
            result.is_none(),
            "gate_inflows absent must default to false and not gate the inflow leg, \
             got {result:?}"
        );
    }

    /// `gate_inflows = true` round-trips through the TOML parser: an inflow
    /// leg from an issuer not on the allowlist now denies.
    #[test]
    #[serial_test::serial]
    fn criterion_counterparty_allowlist_gate_inflows_true_round_trips() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "counterparty_allowlist", kinds = ["KNOWN_ISSUER"], allowlist = ["USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"], gate_inflows = true }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        let result = eval_first_criterion_with_inflow_leg(
            &doc,
            "MYTOKEN:GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
        );
        assert!(
            matches!(result, Some(DenyReason::CounterpartyDenied { ref kind, .. }) if kind == "KNOWN_ISSUER"),
            "gate_inflows = true in TOML must round-trip to true and gate the inflow leg, \
             got {result:?}"
        );
    }

    /// `gate_inflows` present but non-boolean is a parse error (fail-closed).
    #[test]
    fn criterion_counterparty_allowlist_gate_inflows_non_bool_fails_to_load() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "counterparty_allowlist", kinds = ["KNOWN_ISSUER"], allowlist = ["USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"], gate_inflows = "yes" }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let result = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE);
        assert!(
            matches!(result, Err(PolicyError::PolicyFileParseFailed { .. })),
            "a non-boolean gate_inflows must fail to load, got {result:?}"
        );
    }

    #[test]
    fn criterion_minimum_reserve_loads_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_criterion(r#"{ kind = "minimum_reserve", margin_stroops = 10000000 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "minimum_reserve");
    }

    #[test]
    #[serial_test::serial]
    fn criterion_minimum_reserve_allows_zero_margin_stroops() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(r#"{ kind = "minimum_reserve", margin_stroops = 0 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria[0].kind(), "minimum_reserve");

        let tool = test_tool("stellar_pay");
        let args = json!({
            "amount": "1 XLM",
            "asset": "native",
            "total_fee_stroops": 0
        });
        let store = PolicyStateStore::new();
        let view = LoaderTestAccountView {
            balance: 10_000_000,
            reserves: 10_000_000,
        };
        let deny = eval_first_criterion(&doc, &tool, &args, &store, Some(&view));
        assert!(
            matches!(deny, Some(DenyReason::MinimumReserveBreached { .. })),
            "zero minimum_reserve margin still enforces the protocol reserve floor"
        );
    }

    /// Standard-table `match` syntax is intentionally accepted as an alternate to inline tables.
    #[test]
    fn extract_str_field_from_standard_table_match_item() {
        let doc = DocumentMut::from_str(
            r#"
[match]
tool = "stellar_pay"
chain = "*"
"#,
        )
        .unwrap();
        let item = doc.get("match").unwrap();

        assert_eq!(
            extract_str_field_from_item(item, "tool", 0).unwrap(),
            "stellar_pay"
        );
        assert_eq!(extract_str_field_from_item(item, "chain", 0).unwrap(), "*");
    }

    #[test]
    fn parse_rule_match_rejects_empty_tool() {
        let doc = DocumentMut::from_str(r#"match = { tool = "", chain = "*" }"#).unwrap();
        let item = doc.get("match").unwrap();

        let err = parse_rule_match(item, 7).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail.contains("rule[7]")
                        && detail.contains("match.tool")
                        && detail.contains("must not be empty")
            ),
            "empty match.tool must fail closed with field-specific detail, got {err:?}"
        );
    }

    #[test]
    fn parse_rule_match_rejects_empty_chain() {
        let doc = DocumentMut::from_str(r#"match = { tool = "stellar_pay", chain = "" }"#).unwrap();
        let item = doc.get("match").unwrap();

        let err = parse_rule_match(item, 3).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail.contains("rule[3]")
                        && detail.contains("match.chain")
                        && detail.contains("must not be empty")
            ),
            "empty match.chain must fail closed with field-specific detail, got {err:?}"
        );
    }

    #[test]
    fn parse_rule_match_accepts_wildcard_tool_and_non_empty_chain() {
        let doc =
            DocumentMut::from_str(r#"match = { tool = "*", chain = "stellar:testnet" }"#).unwrap();
        let item = doc.get("match").unwrap();

        let parsed = parse_rule_match(item, 0).unwrap();
        assert_eq!(parsed.tool, "*");
        assert_eq!(parsed.chain, "stellar:testnet");
    }

    // ── criterion failure tests ───────────────────────────────────────────────

    #[test]
    fn unknown_criterion_kind_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(r#"{ kind = "made_up_thing", foo = 1 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("unknown criterion kind") && !detail.contains("made_up_thing")),
            "unknown criterion kind should produce PolicyFileParseFailed, got {err:?}"
        );
    }

    #[test]
    fn soroban_resource_fee_cap_kind_is_rejected_as_unknown_criterion() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // `soroban_resource_fee_cap` is not a registered criterion kind, so a
        // policy file that references it must fail to load with the
        // unknown-criterion error rather than silently ignoring the rule.
        let body = body_with_criterion(
            r#"{ kind = "soroban_resource_fee_cap", max_resource_fee_stroops = 100000000, max_footprint_entries = 50 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("unknown criterion kind") && !detail.contains("soroban_resource_fee_cap")),
            "a policy referencing soroban_resource_fee_cap must be rejected as an \
             unknown criterion, got {err:?}"
        );
    }

    #[test]
    fn missing_required_criterion_field_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // per_tx_cap missing `max_stroops`.
        let body = body_with_criterion(r#"{ kind = "per_tx_cap", asset = "native" }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("max_stroops")),
            "missing max_stroops should produce PolicyFileParseFailed mentioning the field, got {err:?}"
        );
    }

    #[test]
    fn negative_max_stroops_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_criterion(r#"{ kind = "per_tx_cap", asset = "native", max_stroops = -1 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { .. }),
            "negative max_stroops should produce PolicyFileParseFailed, got {err:?}"
        );
    }

    #[test]
    fn invalid_window_string_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_criterion(r#"{ kind = "rate_limit", window = "never", max_calls = 5 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail == "rule[0].criteria[0]: `window` is not accepted; valid values: 1m, 5m, 1h, 1d, 1w" && !detail.contains("never")),
            "invalid window string should produce PolicyFileParseFailed, got {err:?}"
        );
    }

    #[test]
    fn unknown_counterparty_kind_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "counterparty_allowlist", kinds = ["address"], allowlist = [] }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { .. }),
            "unknown counterparty kind should produce PolicyFileParseFailed, got {err:?}"
        );
    }

    /// A `HOME_DOMAIN` allowlist entry that contains non-ASCII bytes (Cyrillic
    /// 'с' U+0441 encoded as two UTF-8 bytes) must be rejected at parse time
    /// with `PolicyFileParseFailed`.  This prevents silent-deny scenarios where
    /// an operator pastes a visually-similar but byte-different domain.
    #[test]
    fn home_domain_allowlist_entry_with_non_ascii_bytes_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // The allowlist entry "\u{0441}ircle.com" starts with Cyrillic 'с'
        // (U+0441), encoded as 0xD1 0x81 in UTF-8.  The TOML string is valid
        // UTF-8 but contains non-ASCII bytes.
        let body = body_with_criterion(
            "{ kind = \"counterparty_allowlist\", kinds = [\"HOME_DOMAIN\"], allowlist = [\"\u{0441}ircle.com\"] }",
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail.contains("non-ASCII")
            ),
            "non-ASCII HOME_DOMAIN allowlist entry should produce \
             PolicyFileParseFailed mentioning non-ASCII, got {err:?}"
        );
    }

    /// A `HOME_DOMAIN` kind with a mixed allowlist where one entry is ASCII and
    /// one is not.  The second (non-ASCII) entry must trigger the rejection
    /// regardless of the position of the invalid entry.
    #[test]
    fn home_domain_allowlist_second_entry_non_ascii_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // First entry is valid ASCII; second contains a non-ASCII byte.
        let body = body_with_criterion(
            "{ kind = \"counterparty_allowlist\", kinds = [\"HOME_DOMAIN\"], allowlist = [\"circle.com\", \"caf\u{00e9}.com\"] }",
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail.contains("non-ASCII")
            ),
            "second non-ASCII HOME_DOMAIN entry should produce \
             PolicyFileParseFailed, got {err:?}"
        );
    }

    /// A `HOME_DOMAIN` allowlist entry with uppercase ASCII letters must be
    /// rejected at policy-load time.
    #[test]
    fn home_domain_allowlist_entry_with_uppercase_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // "Circle.com" contains uppercase 'C'.
        let body = body_with_criterion(
            r#"{ kind = "counterparty_allowlist", kinds = ["HOME_DOMAIN"], allowlist = ["Circle.com"] }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail.contains("uppercase")
            ),
            "uppercase HOME_DOMAIN entry should produce PolicyFileParseFailed mentioning uppercase, \
             got {err:?}"
        );
    }

    /// `HOME_DOMAIN` allowlist entries route through the shared LDH
    /// helper, which rejects underscores and other printable ASCII that are
    /// invalid in RFC 1035 LDH hostnames.
    #[test]
    fn home_domain_allowlist_entry_with_underscore_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "counterparty_allowlist", kinds = ["HOME_DOMAIN"], allowlist = ["circle_pay.com"] }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail.contains("HOME_DOMAIN")
            ),
            "underscore HOME_DOMAIN entry should produce PolicyFileParseFailed, got {err:?}"
        );
    }

    #[test]
    fn approval_ttl_bounds_are_enforced_at_load() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        for (ttl, accepted) in [(0, false), (1, true), (604_800, true), (604_801, false)] {
            let body = format!(
                "{}\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = []\ndecision = \"require_approval\"\nttl_secs = {ttl}\n",
                body_with_decision("decision = \"allow\"")
            );
            let signed = make_signed_toml(&body, &sk, "GABCDE");
            let path = write_policy(&dir, "alice.toml", &signed);
            let result = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE);
            if accepted {
                let doc = result.expect("bounded TTL must load");
                assert!(matches!(
                    &doc.rules[1].decision,
                    Decision::RequireApproval(request) if request.ttl_seconds == ttl
                ));
            } else {
                let error = result.expect_err("out-of-range TTL must refuse");
                assert!(
                    matches!(
                        error,
                        PolicyError::PolicyFileParseFailed { ref detail }
                            if detail.contains("rule[1]") && detail.contains("`ttl_secs`")
                    ),
                    "{error:?}"
                );
            }
        }
    }

    #[test]
    fn approval_reason_limit_counts_characters_at_load() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        for count in [512, 513] {
            let reason = "é".repeat(count);
            let body = format!(
                "{}\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = []\ndecision = \"require_approval\"\nreason = \"{reason}\"\n",
                body_with_decision("decision = \"allow\"")
            );
            let signed = make_signed_toml(&body, &sk, "GABCDE");
            let path = write_policy(&dir, "alice.toml", &signed);
            let result = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE);
            if count == 512 {
                let doc = result.expect("512 characters must load");
                assert!(matches!(
                    &doc.rules[1].decision,
                    Decision::RequireApproval(request) if request.reason.as_ref() == Some(&reason)
                ));
            } else {
                let error = result.expect_err("513 characters must refuse");
                assert!(
                    matches!(
                        error,
                        PolicyError::PolicyFileParseFailed { ref detail }
                            if detail.contains("rule[1]") && detail.contains("`reason`")
                    ),
                    "{error:?}"
                );
            }
        }
    }

    #[test]
    fn require_approval_with_reason_and_ttl_secs_propagates_both() -> Result<(), String> {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_decision(
            "decision = \"require_approval\"\nreason = \"high-value\"\nttl_secs = 600",
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        let req = match &doc.rules[0].decision {
            Decision::RequireApproval(req) => req,
            other => return Err(format!("expected RequireApproval, got {other:?}")),
        };
        assert_eq!(req.nonce, "");
        assert_eq!(req.reason.as_deref(), Some("high-value"));
        assert_eq!(req.ttl_seconds, 600);
        Ok(())
    }

    #[test]
    fn require_approval_with_only_reason_uses_default_ttl() -> Result<(), String> {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_decision("decision = \"require_approval\"\nreason = \"manual-review\"");
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        let req = match &doc.rules[0].decision {
            Decision::RequireApproval(req) => req,
            other => return Err(format!("expected RequireApproval, got {other:?}")),
        };
        assert_eq!(req.nonce, "");
        assert_eq!(req.reason.as_deref(), Some("manual-review"));
        assert_eq!(req.ttl_seconds, DEFAULT_APPROVAL_TTL_SECONDS);
        Ok(())
    }

    #[test]
    fn require_approval_with_only_ttl_uses_empty_reason() -> Result<(), String> {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_decision("decision = \"require_approval\"\nttl_secs = 600");
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        let req = match &doc.rules[0].decision {
            Decision::RequireApproval(req) => req,
            other => return Err(format!("expected RequireApproval, got {other:?}")),
        };
        assert_eq!(req.nonce, "");
        assert!(req.reason.is_none());
        assert_eq!(req.ttl_seconds, 600);
        Ok(())
    }

    #[test]
    fn allow_with_reason_field_is_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_decision("decision = \"allow\"\nreason = \"manual-review\"");
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("only valid")),
            "allow rule with reason should produce PolicyFileParseFailed, got {err:?}"
        );
    }

    #[test]
    fn require_approval_with_invalid_ttl_secs_is_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_decision("decision = \"require_approval\"\nttl_secs = -1");
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("ttl_secs")),
            "invalid ttl_secs should produce PolicyFileParseFailed, got {err:?}"
        );
    }

    // ── bundle-criterion loader tests ────────────────────────────────────────

    /// `inner_invocation_count_cap` with valid `max_count` parses and round-trips
    /// through `kind()`.
    #[test]
    fn inner_invocation_count_cap_parses_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_criterion(r#"{ kind = "inner_invocation_count_cap", max_count = 25 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(
            doc.rules[0].criteria[0].kind(),
            "inner_invocation_count_cap"
        );
    }

    /// `inner_invocation_count_cap` with a value that overflows `u32` is rejected.
    #[test]
    fn inner_invocation_count_cap_out_of_u32_range_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        // 2^32 overflows u32.
        let body = body_with_criterion(
            r#"{ kind = "inner_invocation_count_cap", max_count = 4294967296 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("max_count")),
            "out-of-u32-range max_count must be rejected with PolicyFileParseFailed, got {err:?}"
        );
    }

    /// `bundle_aggregate_cap` with valid fields parses and round-trips.
    #[test]
    fn bundle_aggregate_cap_parses_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_aggregate_cap", asset = "native", max_amount = "10000000000" }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "bundle_aggregate_cap");
    }

    /// `bundle_aggregate_cap` with `asset` omitted (wildcard) parses correctly.
    #[test]
    fn bundle_aggregate_cap_without_asset_parses_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_criterion(r#"{ kind = "bundle_aggregate_cap", max_amount = "999999" }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria[0].kind(), "bundle_aggregate_cap");
    }

    /// `bundle_aggregate_cap` with a non-i128-parseable `max_amount` is rejected.
    #[test]
    fn bundle_aggregate_cap_invalid_max_amount_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_aggregate_cap", max_amount = "not-a-number" }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("max_amount")),
            "non-parseable max_amount must be rejected, got {err:?}"
        );
    }

    /// `bundle_aggregate_cap` with a negative `max_amount` is rejected.
    #[test]
    fn bundle_aggregate_cap_negative_max_amount_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(r#"{ kind = "bundle_aggregate_cap", max_amount = "-1" }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { .. }),
            "negative max_amount must be rejected, got {err:?}"
        );
    }

    /// `restrict_bundle_to_recognised_kinds` with valid `enabled = true` parses.
    #[test]
    fn restrict_bundle_to_recognised_kinds_parses_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "restrict_bundle_to_recognised_kinds", enabled = true }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(
            doc.rules[0].criteria[0].kind(),
            "restrict_bundle_to_recognised_kinds"
        );
    }

    /// `restrict_bundle_to_recognised_kinds` with missing `enabled` field is rejected.
    #[test]
    fn restrict_bundle_to_recognised_kinds_missing_enabled_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(r#"{ kind = "restrict_bundle_to_recognised_kinds" }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("enabled")),
            "missing enabled field must be rejected mentioning 'enabled', got {err:?}"
        );
    }

    // ── bundle-variant criteria loader tests ────────────────────────────────

    /// `bundle_per_period_cap` with valid fields parses and round-trips.
    #[test]
    fn bundle_per_period_cap_parses_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_per_period_cap", asset = "native", window = "1h", max_stroops = 5000000000 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "bundle_per_period_cap");
    }

    /// `bundle_per_period_cap` with a negative `max_stroops` is rejected.
    #[test]
    fn bundle_per_period_cap_negative_max_stroops_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_per_period_cap", asset = "native", window = "1h", max_stroops = -1 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("max_stroops")),
            "negative max_stroops must be rejected, got {err:?}"
        );
    }

    /// `bundle_per_period_cap` with unsupported window string is rejected.
    #[test]
    fn bundle_per_period_cap_unsupported_window_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_per_period_cap", asset = "native", window = "2h", max_stroops = 100 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("window")),
            "unsupported window must be rejected mentioning 'window', got {err:?}"
        );
    }

    /// `bundle_per_tx_cap` with valid fields parses and round-trips.
    #[test]
    fn bundle_per_tx_cap_parses_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_per_tx_cap", asset = "native", max_stroops = 1000000000 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "bundle_per_tx_cap");
    }

    /// `bundle_per_tx_cap` with a negative `max_stroops` is rejected.
    #[test]
    fn bundle_per_tx_cap_negative_max_stroops_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_per_tx_cap", asset = "native", max_stroops = -1 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("max_stroops")),
            "negative max_stroops must be rejected, got {err:?}"
        );
    }

    /// `bundle_rate_limit` with valid fields parses and round-trips.
    #[test]
    fn bundle_rate_limit_parses_correctly() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body =
            body_with_criterion(r#"{ kind = "bundle_rate_limit", window = "1m", max_calls = 5 }"#);
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules[0].criteria.len(), 1);
        assert_eq!(doc.rules[0].criteria[0].kind(), "bundle_rate_limit");
    }

    /// `bundle_rate_limit` with unsupported window is rejected.
    #[test]
    fn bundle_rate_limit_unsupported_window_rejected() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = body_with_criterion(
            r#"{ kind = "bundle_rate_limit", window = "never", max_calls = 5 }"#,
        );
        let toml = make_signed_toml(&body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let err = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail } if detail.contains("window")),
            "unsupported window must be rejected mentioning 'window', got {err:?}"
        );
    }

    // ── deny decision uses ExplicitRuleDeny ───────────────────────────────────

    #[test]
    fn deny_decision_uses_explicit_rule_deny() {
        let (sk, pk) = make_keypair();
        let dir = TempDir::new().unwrap();
        let body = r#"version = 1
scope = "profile:alice"

[[rules]]
match = { tool = "*", chain = "*" }
criteria = []
decision = "deny"
"#;
        let toml = make_signed_toml(body, &sk, "GABCDE");
        let path = write_policy(&dir, "alice.toml", &toml);

        let doc = load_signed_policy(&path, "alice", &pk, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(doc.rules.len(), 1);
        assert!(
            matches!(
                doc.rules[0].decision,
                Decision::Deny(DenyReason::ExplicitRuleDeny)
            ),
            "deny decision should carry ExplicitRuleDeny, got {:?}",
            doc.rules[0].decision
        );
    }

    // ── signed optional rule keys ─────────────────────────────────────────────

    /// One `require_approval` rule without optional keys.
    const APPROVAL_BODY: &str = r#"version = 1
scope = "profile:alice"

[[rules]]
match = { tool = "stellar_sep43_sign_transaction", chain = "*" }
criteria = []
decision = "require_approval"
"#;

    /// The unsigned entry point checks canonical shape and policy keys while
    /// allowing a signature table that signing will replace.
    #[test]
    fn unsigned_validator_checks_the_body_and_ignores_the_previous_signature() {
        let unknown_key = format!("foo = 1\n{APPROVAL_BODY}");
        let err = validate_unsigned_policy(&unknown_key, "alice", TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::PolicyFileParseFailed { ref detail }
                if detail == "unknown key; the policy file accepts version, scope, contract_transfer_max_fee_stroops, rules, \
                              signature, owner_rotation"),
            "an unknown top-level key is refused with the accepted keys: {err:?}"
        );

        let missing_criteria = APPROVAL_BODY.replace("criteria = []\n", "");
        assert!(
            matches!(
                validate_unsigned_policy(&missing_criteria, "alice", TESTNET_PASSPHRASE),
                Err(PolicyError::PolicyFileParseFailed { ref detail })
                    if detail == "rule missing required `criteria` key"
            ),
            "a rule without criteria must fail the canonical check"
        );

        let stale_signature = format!(
            "{APPROVAL_BODY}\n[signature]\nowner_id = \"GOLD\"\n\
             sig = \"stale\"\nnote = \"replace this table\"\n"
        );
        assert!(validate_unsigned_policy(&stale_signature, "alice", TESTNET_PASSPHRASE).is_ok());
    }

    /// One `require_approval` rule carrying all three signed optional keys.
    const APPROVAL_BODY_WITH_OPTIONAL_KEYS: &str = r#"version = 1
scope = "profile:alice"

[[rules]]
match = { tool = "stellar_sep43_sign_transaction", chain = "*" }
criteria = []
decision = "require_approval"
reason = "bounded review"
ttl_secs = 600
allow_opaque_signing = true

[[rules]]
match = { tool = "*", chain = "*" }
criteria = []
decision = "deny"
"#;

    /// The written body with a `[signature]` over the canonical bytes of
    /// `signed_body`, which may differ from it.
    fn with_signature_over(
        written_body: &str,
        signed_body: &str,
        sk: &ed25519_dalek::SigningKey,
    ) -> String {
        let signature = make_signed_toml(signed_body, sk, "GABCDE");
        let table = &signature[signature.find("[signature]").unwrap()..];
        format!("{written_body}\n{table}")
    }

    /// Writes `toml` and loads it for profile `alice` under `pk`.
    fn load_alice(toml: &str, pk: &[u8; 32]) -> Result<PolicyDocument, PolicyError> {
        load_alice_on(toml, pk, TESTNET_PASSPHRASE)
    }

    /// Loads `toml` for `alice` on the network of `network_passphrase`.
    fn load_alice_on(
        toml: &str,
        pk: &[u8; 32],
        network_passphrase: &str,
    ) -> Result<PolicyDocument, PolicyError> {
        let dir = TempDir::new().unwrap();
        let path = write_policy(&dir, "alice.toml", toml);
        load_signed_policy(&path, "alice", pk, network_passphrase)
    }

    /// Asserts that `result` is an owner-signature failure for `alice`.
    fn assert_owner_signature_invalid(result: Result<PolicyDocument, PolicyError>, case: &str) {
        let err = result.expect_err(case);
        assert!(
            matches!(
                err,
                PolicyError::OwnerSignatureInvalid { ref profile, .. } if profile == "alice"
            ),
            "{case}: expected OwnerSignatureInvalid, got {err:?}"
        );
        assert_eq!(err.wire_code(), "policy.owner_signature_invalid", "{case}");
    }

    /// Adding `allow_opaque_signing`, an in-range `ttl_secs`, or a bounded
    /// `reason` to a signed approval rule breaks the signature.
    #[test]
    fn adding_a_signed_optional_rule_key_after_signing_breaks_the_signature() {
        let (sk, pk) = make_keypair();
        let signed = make_signed_toml(APPROVAL_BODY, &sk, "GABCDE");
        load_alice(&signed, &pk).expect("the untouched signed policy must load");

        let default_ttl_addition = format!("ttl_secs = {DEFAULT_APPROVAL_TTL_SECONDS}");
        for addition in [
            "allow_opaque_signing = true",
            "ttl_secs = 600",
            default_ttl_addition.as_str(),
            "reason = \"bounded review\"",
        ] {
            let tampered = signed.replacen(
                "decision = \"require_approval\"\n",
                &format!("decision = \"require_approval\"\n{addition}\n"),
                1,
            );
            assert_ne!(tampered, signed, "{addition}: the edit must apply");
            assert_owner_signature_invalid(load_alice(&tampered, &pk), addition);
        }
    }

    /// Changing or removing each signed optional rule key breaks the
    /// signature.
    #[test]
    fn changing_or_removing_a_signed_optional_rule_key_breaks_the_signature() {
        let (sk, pk) = make_keypair();
        let signed = make_signed_toml(APPROVAL_BODY_WITH_OPTIONAL_KEYS, &sk, "GABCDE");
        load_alice(&signed, &pk).expect("the untouched signed policy must load");

        for (from, to) in [
            (
                "allow_opaque_signing = true\n",
                "allow_opaque_signing = false\n",
            ),
            ("allow_opaque_signing = true\n", ""),
            ("ttl_secs = 600\n", "ttl_secs = 601\n"),
            ("ttl_secs = 600\n", ""),
            (
                "reason = \"bounded review\"\n",
                "reason = \"other review\"\n",
            ),
            ("reason = \"bounded review\"\n", ""),
        ] {
            let case = format!("{from:?} -> {to:?}");
            let tampered = signed.replacen(from, to, 1);
            assert_ne!(tampered, signed, "{case}: the edit must apply");
            assert_owner_signature_invalid(load_alice(&tampered, &pk), &case);
        }

        let default_ttl_line = format!("ttl_secs = {DEFAULT_APPROVAL_TTL_SECONDS}\n");
        let default_ttl_body = format!("{APPROVAL_BODY}{default_ttl_line}");
        let signed = make_signed_toml(&default_ttl_body, &sk, "GABCDE");
        load_alice(&signed, &pk).expect("the signed policy with the default TTL must load");
        let tampered = signed.replacen(&default_ttl_line, "", 1);
        assert_ne!(tampered, signed, "removing the default TTL must apply");
        assert_owner_signature_invalid(
            load_alice(&tampered, &pk),
            &format!("removing ttl_secs = {DEFAULT_APPROVAL_TTL_SECONDS}"),
        );
    }

    /// A policy signed over its optional rule keys loads them.
    #[test]
    fn a_policy_signed_with_its_optional_rule_keys_loads_them() -> Result<(), String> {
        let (sk, pk) = make_keypair();
        let signed = make_signed_toml(APPROVAL_BODY_WITH_OPTIONAL_KEYS, &sk, "GABCDE");
        let doc = load_alice(&signed, &pk).map_err(|e| format!("must load: {e:?}"))?;

        let rule = &doc.rules[0];
        assert!(rule.allow_opaque_signing);
        let Decision::RequireApproval(request) = &rule.decision else {
            return Err(format!("expected RequireApproval, got {:?}", rule.decision));
        };
        assert_eq!(request.reason.as_deref(), Some("bounded review"));
        assert_eq!(request.ttl_seconds, 600);
        assert!(!doc.rules[1].allow_opaque_signing);
        Ok(())
    }

    // ── unknown keys ──────────────────────────────────────────────────────────

    /// Signs `body` under a fresh owner key and loads it, applying `edit` to
    /// the signed file first.
    fn load_signed_body_after(
        body: &str,
        edit: impl FnOnce(String) -> String,
    ) -> Result<PolicyDocument, PolicyError> {
        let (sk, pk) = make_keypair();
        let edited = edit(make_signed_toml(body, &sk, "GABCDE"));
        load_alice(&edited, &pk)
    }

    /// Asserts that `result` is the parse failure with exactly `detail`.
    fn assert_parse_failure<T: std::fmt::Debug>(result: Result<T, PolicyError>, detail: &str) {
        let err = result.expect_err(detail);
        assert_eq!(
            err.wire_code(),
            "policy.policy_file_parse_failed",
            "{err:?}"
        );
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { detail: ref actual } if actual == detail
            ),
            "expected detail {detail:?}, got {err:?}"
        );
    }

    #[test]
    fn unknown_top_level_key_refuses_a_validly_signed_policy() {
        let base = body_with_rules();
        let body = base.replacen(
            "scope = \"profile:alice\"\n",
            "scope = \"profile:alice\"\ndefault_decision = \"allow\"\n",
            1,
        );
        assert_ne!(body, base);
        assert_parse_failure(
            load_signed_body_after(&body, |signed| signed),
            "unknown key; the policy file accepts version, scope, contract_transfer_max_fee_stroops, rules, \
             signature, owner_rotation",
        );
    }

    #[test]
    fn unknown_signature_key_refuses_a_validly_signed_policy() {
        assert_parse_failure(
            load_signed_body_after(&body_with_rules(), |signed| {
                format!("{signed}algorithm = \"ed25519\"\n")
            }),
            "signature: unknown key; the signature table accepts owner_id, sig",
        );
    }

    #[test]
    fn unknown_rule_key_refuses_a_validly_signed_policy() {
        let body = format!(
            "{}\n[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\n\
             criteria = []\ndecision = \"require_approval\"\nttl = 600\n",
            body_with_rules(),
        );
        assert_parse_failure(
            load_signed_body_after(&body, |signed| signed),
            "rule[1]: unknown key; a rule accepts match, criteria, decision, reason, \
             ttl_secs, allow_opaque_signing",
        );
    }

    #[test]
    fn unknown_match_key_refuses_a_validly_signed_policy_in_both_match_syntaxes() {
        let base = body_with_rules();
        let inline_match = base.replacen(
            "chain = \"*\" }",
            "chain = \"*\", network = \"testnet\" }",
            1,
        );
        assert_ne!(inline_match, base);
        let table_match = "version = 1\nscope = \"profile:alice\"\n\n[[rules]]\ncriteria = []\n\
                           decision = \"allow\"\n\n[rules.match]\ntool = \"stellar_pay\"\n\
                           chain = \"*\"\nnetwork = \"testnet\"\n";
        for body in [inline_match.as_str(), table_match] {
            assert_parse_failure(
                load_signed_body_after(body, |signed| signed),
                "rule[0].match: unknown key; match accepts tool, chain",
            );
        }
    }

    /// `window` is a key of `per_period_cap` and `rate_limit`, never of
    /// `per_tx_cap`: each kind has its own key set.
    #[test]
    fn key_of_another_kind_refuses_a_parameterized_criterion() {
        let body = body_with_criterion(concat!(
            r#"{ kind = "minimum_reserve", margin_stroops = 0 }, "#,
            r#"{ kind = "per_tx_cap", asset = "native", max_stroops = 100, window = "1d" }"#,
        ));
        assert_parse_failure(
            load_signed_body_after(&body, |signed| signed),
            "rule[0].criteria[1]: unknown key; a `per_tx_cap` criterion accepts kind, \
             asset, max_stroops",
        );
    }

    /// A parameterless kind accepts only `kind`; `max_calls` belongs to
    /// `rate_limit`.
    #[test]
    fn key_of_another_kind_refuses_a_parameterless_criterion() {
        let body = body_with_criterion(r#"{ kind = "quorum_satisfied", max_calls = 1 }"#);
        assert_parse_failure(
            load_signed_body_after(&body, |signed| signed),
            "rule[0].criteria[0]: unknown key; a `quorum_satisfied` criterion \
             accepts kind",
        );
    }

    /// An inline `rules = [...]` array is signed, so its rule keys are checked
    /// before the loader's refusal of the inline syntax.
    #[test]
    fn unknown_key_in_an_inline_rule_refuses_a_validly_signed_policy() {
        let body = "version = 1\nscope = \"profile:alice\"\nrules = [{ match = { tool = \"*\", \
                    chain = \"*\" }, criteria = [], decision = \"allow\", note = \"x\" }]\n";
        assert_parse_failure(
            load_signed_body_after(body, |signed| signed),
            "rule[0]: unknown key; a rule accepts match, criteria, decision, reason, \
             ttl_secs, allow_opaque_signing",
        );
    }

    /// Criterion members are signed, so a key added inside a criterion after
    /// signing breaks the signature too. The unknown key is reported, not the
    /// signature failure.
    #[test]
    fn unknown_criterion_key_added_after_signing_is_reported_before_the_signature() {
        let body =
            body_with_criterion(r#"{ kind = "per_tx_cap", asset = "native", max_stroops = 100 }"#);
        assert_parse_failure(
            load_signed_body_after(&body, |signed| {
                let edited =
                    signed.replacen("max_stroops = 100 }", "max_stroops = 100, foo = 1 }", 1);
                assert_ne!(edited, signed, "the edit must apply");
                edited
            }),
            "rule[0].criteria[0]: unknown key; a `per_tx_cap` criterion accepts kind, \
             asset, max_stroops",
        );
    }

    /// Every key of every criterion key set loads in a valid criterion, so the
    /// closed sets refuse no key the loader parses. A criterion or key of
    /// version 2 loads in a version 2 document.
    #[test]
    fn every_key_of_each_criterion_key_set_loads() {
        let criteria = [
            r#"{ kind = "asset_allowlist", assets = ["native"] }"#,
            r#"{ kind = "per_tx_cap", asset = "native", max_stroops = 100 }"#,
            r#"{ kind = "approval_above", asset = "native", max_stroops = 100 }"#,
            r#"{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 100 }"#,
            r#"{ kind = "rate_limit", window = "1h", max_calls = 5 }"#,
            concat!(
                r#"{ kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], "#,
                r#"allowlist = ["GAAAA"], gate_inflows = true, unlisted = { mode = "budget", "#,
                r#"per_tx_stroops = 10, per_period_stroops = 20, asset = "native", "#,
                r#"window = "1d" } }"#,
            ),
            r#"{ kind = "minimum_reserve", margin_stroops = 0 }"#,
            r#"{ kind = "inner_invocation_count_cap", max_count = 3 }"#,
            r#"{ kind = "bundle_aggregate_cap", asset = "native", max_amount = "100" }"#,
            r#"{ kind = "restrict_bundle_to_recognised_kinds", enabled = true }"#,
            concat!(
                r#"{ kind = "bundle_per_period_cap", asset = "native", "#,
                r#"window = "1d", max_stroops = 100 }"#,
            ),
            r#"{ kind = "bundle_per_tx_cap", asset = "native", max_stroops = 100 }"#,
            r#"{ kind = "bundle_rate_limit", window = "1h", max_calls = 5 }"#,
            r#"{ kind = "quorum_satisfied" }"#,
            r#"{ kind = "home_domain_resolved" }"#,
            r#"{ kind = "sep10_session_active" }"#,
            r#"{ kind = "sep45_session_active" }"#,
            r#"{ kind = "total_budget", asset = "native", max_stroops = 100 }"#,
            r#"{ kind = "balance_floor", min_stroops = 0 }"#,
            concat!(
                r#"{ kind = "memo_binding", bindings = [{ destination = ""#,
                "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
                r#"", kind = "id", value = "7" }] }"#,
            ),
        ];
        assert_eq!(
            criteria.len(),
            crate::policy::v1::schema::CRITERION_KEY_SETS.len(),
            "one criterion per supported kind"
        );
        for (criterion, (kind, keys)) in criteria
            .iter()
            .zip(crate::policy::v1::schema::CRITERION_KEY_SETS)
        {
            let inline = DocumentMut::from_str(&format!("c = {criterion}")).unwrap();
            let table = inline["c"].as_inline_table().unwrap();
            let present: Vec<&str> = table.iter().map(|(key, _)| key).collect();
            assert_eq!(
                present.as_slice(),
                *keys,
                "{kind}: the criterion must carry every key of its set"
            );
            let v2_only = matches!(
                *kind,
                "counterparty_allowlist" | "total_budget" | "balance_floor" | "memo_binding"
            );
            let body = if v2_only {
                body_with_criterion(criterion).replacen(
                    "version = 1\n",
                    "version = 2\nsequence = 1\n",
                    1,
                )
            } else {
                body_with_criterion(criterion)
            };
            let loaded = load_signed_body_after(&body, |signed| signed);
            assert!(
                loaded.is_ok(),
                "{kind}: a criterion with every key must load: {:?}",
                loaded.err()
            );
        }
    }

    /// A session criterion refuses before signing, whatever the decision of the
    /// rule, the version, and the table syntax. A signed body with it loads; of
    /// the three syntaxes, only inline criteria in `[[rules]]` can be signed and
    /// loaded.
    #[test]
    fn a_session_criterion_is_refused_before_signing_and_loads_signed() {
        for kind in ["sep10_session_active", "sep45_session_active"] {
            let detail = format!(
                "rule[0].criteria[0]: {kind} can never be met, because this wallet keeps no login \
                 session; remove the criterion"
            );
            for decision in ["allow", "require_approval", "deny"] {
                for version in ["version = 1", "version = 2\nsequence = 1"] {
                    let head = format!("{version}\nscope = \"profile:alice\"\n");
                    let rule_match = "match = { tool = \"*\", chain = \"*\" }";
                    let inline_criteria = format!(
                        "{head}[[rules]]\n{rule_match}\ncriteria = [{{ kind = \"{kind}\" }}]\n\
                         decision = \"{decision}\"\n"
                    );
                    let criteria_tables = format!(
                        "{head}[[rules]]\n{rule_match}\ndecision = \"{decision}\"\n\
                         [[rules.criteria]]\nkind = \"{kind}\"\n"
                    );
                    let inline_rules = format!(
                        "{head}rules = [{{ {rule_match}, criteria = [{{ kind = \"{kind}\" }}], \
                         decision = \"{decision}\" }}]\n"
                    );
                    for body in [&inline_criteria, &criteria_tables, &inline_rules] {
                        assert_parse_failure(
                            refuse_unmeetable_criteria(&body.parse().unwrap()),
                            &detail,
                        );
                    }
                    load_signed_body_after(&inline_criteria, |signed| signed)
                        .expect(&inline_criteria);
                }
            }
        }
    }

    /// The first criterion that no call can meet is named by its place in the
    /// document. `quorum_satisfied` is not one of them.
    #[test]
    fn the_first_session_criterion_in_document_order_is_named() {
        let rule = |criteria: &str| {
            format!(
                "[[rules]]\nmatch = {{ tool = \"*\", chain = \"*\" }}\ncriteria = [{criteria}]\n\
                 decision = \"allow\"\n"
            )
        };
        let valid = format!(
            "version = 1\nscope = \"profile:alice\"\n{}{}",
            rule(""),
            rule("{ kind = \"quorum_satisfied\" }")
        );
        refuse_unmeetable_criteria(&valid.parse().unwrap()).unwrap();
        let body = format!(
            "{valid}{}{}",
            rule("{ kind = \"quorum_satisfied\" }, { kind = \"sep45_session_active\" }"),
            rule("{ kind = \"sep10_session_active\" }")
        );
        assert_parse_failure(
            refuse_unmeetable_criteria(&body.parse().unwrap()),
            "rule[2].criteria[1]: sep45_session_active can never be met, because this wallet keeps \
             no login session; remove the criterion",
        );
    }

    #[test]
    fn approval_above_rejects_non_allow_decisions() {
        for decision in ["deny", "require_approval"] {
            let body = body_with_criterion(
                r#"{ kind = "approval_above", asset = "native", max_stroops = 100 }"#,
            )
            .replace(
                "decision = \"allow\"",
                &format!("decision = \"{decision}\""),
            );
            assert_parse_failure(
                load_signed_body_after(&body, |signed| signed),
                "rule[0].criteria[0]: `approval_above` requires decision = \"allow\"",
            );
            assert!(matches!(
                validate_unsigned_policy(&body, "alice", TESTNET_PASSPHRASE),
                Err(PolicyError::PolicyFileParseFailed { .. })
            ));
        }
    }

    #[test]
    fn approval_above_rejects_nonpositive_thresholds() {
        for threshold in [0, -1] {
            let body = body_with_criterion(&format!(
                "{{ kind = \"approval_above\", asset = \"native\", max_stroops = {threshold} }}"
            ));
            assert_parse_failure(
                load_signed_body_after(&body, |signed| signed),
                "rule[0].criteria[0]: `approval_above` `max_stroops` must be positive",
            );
        }
    }

    #[test]
    fn approval_above_requires_threshold_below_every_same_asset_per_tx_cap() {
        for threshold in [99, 100, 101] {
            for reverse in [false, true] {
                let mut criteria = [
                    format!(
                        "{{ kind = \"approval_above\", asset = \"native\", max_stroops = {threshold} }}"
                    ),
                    r#"{ kind = "per_tx_cap", asset = "native", max_stroops = 500 }"#.into(),
                    r#"{ kind = "per_tx_cap", asset = "native", max_stroops = 100 }"#.into(),
                ];
                if reverse {
                    criteria.reverse();
                }
                let body = body_with_criterion(&criteria.join(", "));
                let result = load_signed_body_after(&body, |signed| signed);
                if threshold < 100 {
                    assert!(result.is_ok(), "{result:?}");
                } else {
                    let criterion_idx = if reverse { 2 } else { 0 };
                    assert_parse_failure(
                        result,
                        &format!(
                            "rule[0].criteria[{criterion_idx}]: `approval_above` threshold must be less than the `per_tx_cap` bound"
                        ),
                    );
                }
            }
        }

        // A classic asset and its Stellar Asset Contract address on the
        // profile's network are one asset, in either order. On another
        // network the contract address names a different asset.
        const NATIVE_SAC_TESTNET: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
        const USDC_TESTNET: &str = "USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
        const USDC_SAC_TESTNET: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        for (threshold_asset, cap_asset) in [
            ("native", NATIVE_SAC_TESTNET),
            (NATIVE_SAC_TESTNET, "native"),
            (USDC_TESTNET, USDC_SAC_TESTNET),
            (USDC_SAC_TESTNET, USDC_TESTNET),
        ] {
            let body = body_with_criterion(&format!(
                "{{ kind = \"approval_above\", asset = \"{threshold_asset}\", max_stroops = 500 }}, \
                 {{ kind = \"per_tx_cap\", asset = \"{cap_asset}\", max_stroops = 400 }}"
            ));
            let (sk, pk) = make_keypair();
            let signed = make_signed_toml(&body, &sk, "GABCDE");
            assert_parse_failure(
                load_alice_on(&signed, &pk, TESTNET_PASSPHRASE),
                "rule[0].criteria[0]: `approval_above` threshold must be less than the `per_tx_cap` bound",
            );
            let mainnet = load_alice_on(&signed, &pk, MAINNET_PASSPHRASE);
            assert!(
                mainnet.is_ok(),
                "{threshold_asset} and {cap_asset} on mainnet: {mainnet:?}"
            );
        }
    }

    #[test]
    fn approval_above_compares_only_normalized_same_asset_caps() {
        let threshold =
            r#"{ kind = "approval_above", asset = "native", max_stroops = 500_0000000 }"#;
        for asset in ["native", "XLM", "xLm", "USDC:GISSUER"] {
            let cap = format!(
                "{{ kind = \"per_tx_cap\", asset = \"{asset}\", max_stroops = 400_0000000 }}"
            );
            let body = body_with_criterion(&format!("{cap}, {threshold}"));
            let result = load_signed_body_after(&body, |signed| signed);
            if asset == "USDC:GISSUER" {
                assert!(result.is_ok(), "{result:?}");
            } else {
                assert_parse_failure(
                    result,
                    "rule[0].criteria[1]: `approval_above` threshold must be less than the `per_tx_cap` bound",
                );
            }
        }
        let body = body_with_criterion(&format!(
            r#"{threshold}, {{ kind = "per_tx_cap", asset = "USDC:GISSUER", max_stroops = 100_0000000 }}"#
        ));
        let result = load_signed_body_after(&body, |signed| signed);
        assert!(result.is_ok(), "{result:?}");
    }

    #[test]
    fn approval_above_fields_are_signed() {
        let body = body_with_criterion(
            r#"{ kind = "approval_above", asset = "native", max_stroops = 100 }"#,
        );
        for (from, to) in [
            ("max_stroops = 100", "max_stroops = 200"),
            ("native", "XLM"),
        ] {
            let result = load_signed_body_after(&body, |signed| signed.replace(from, to));
            assert!(
                matches!(result, Err(PolicyError::OwnerSignatureInvalid { .. })),
                "{result:?}"
            );
        }
        assert_parse_failure(
            load_signed_body_after(&body, |signed| {
                signed.replace("max_stroops = 100", "max_stroops = 100, extra = 1")
            }),
            "rule[0].criteria[0]: unknown key; a `approval_above` criterion accepts kind, asset, max_stroops",
        );
    }

    /// Every kind with a closed key set is parsed by the loader, and the
    /// loader refuses a kind without one, so the two lists cannot drift.
    #[test]
    fn every_kind_with_a_closed_key_set_is_parsed() {
        for (kind, _) in crate::policy::v1::schema::CRITERION_KEY_SETS {
            let doc = DocumentMut::from_str(&format!("c = {{ kind = \"{kind}\" }}")).unwrap();
            if let Err(PolicyError::PolicyFileParseFailed { detail }) =
                parse_criterion(&doc["c"], 0, 0, 2)
            {
                assert!(
                    !detail.contains("unknown criterion kind"),
                    "{kind}: the loader must parse every kind with a key set, got {detail}"
                );
            }
        }
    }

    // ── owner-signature remedy ────────────────────────────────────────────────

    /// Four rules; rules 0 and 2 carry `key`, rules 1 and 3 carry nothing.
    fn body_with_key_on_rules_0_and_2(key: &str) -> String {
        format!(
            r#"version = 1
scope = "profile:alice"

[[rules]]
match = {{ tool = "stellar_pay", chain = "*" }}
criteria = []
decision = "require_approval"
{key}

[[rules]]
match = {{ tool = "stellar_balances", chain = "*" }}
criteria = []
decision = "allow"

[[rules]]
match = {{ tool = "stellar_sep43_sign_transaction", chain = "*" }}
criteria = []
decision = "require_approval"
{key}

[[rules]]
match = {{ tool = "*", chain = "*" }}
criteria = []
decision = "deny"
"#
        )
    }

    /// A signature over the rules without the key (the canonical bytes a
    /// signer that leaves the key out produces) fails verification, and the
    /// error names the rules that carry the key. Re-signing the body loads.
    #[test]
    fn owner_signature_failure_names_the_rules_carrying_each_signed_optional_key() {
        for key in [
            "reason = \"bounded review\"",
            "ttl_secs = 600",
            "allow_opaque_signing = true",
        ] {
            let (sk, pk) = make_keypair();
            let written = body_with_key_on_rules_0_and_2(key);
            let without_key = written.replace(&format!("{key}\n"), "");
            assert_ne!(without_key, written, "{key}: the key must be on the rules");
            let stale = with_signature_over(&written, &without_key, &sk);

            let err = load_alice(&stale, &pk).expect_err(key);
            assert!(
                matches!(
                    err,
                    PolicyError::OwnerSignatureInvalid {
                        ref profile,
                        ref rules_with_signed_optional_keys,
                    }
                        if profile == "alice" && rules_with_signed_optional_keys == &[0, 2]
                ),
                "{key}: {err:?}"
            );
            assert_eq!(
                err.to_string(),
                "owner signature invalid for profile alice; rules 0 and 2 carry `reason`, \
                 `ttl_secs` or `allow_opaque_signing`, which the policy signature covers; \
                 review the policy and re-sign it with `stellar-agent profile sign-policy \
                 --profile alice --secret-env OWNER_SEED`",
                "{key}"
            );

            let resigned = make_signed_toml(&written, &sk, "GABCDE");
            let loaded = load_alice(&resigned, &pk);
            assert!(
                loaded.is_ok(),
                "{key}: the re-signed policy must load: {:?}",
                loaded.err()
            );
        }
    }

    /// A verification failure over rules without optional keys keeps the
    /// plain message.
    #[test]
    fn owner_signature_failure_without_signed_optional_keys_keeps_the_plain_message() {
        let (sk, _pk) = make_keypair();
        let (_other_sk, other_pk) = make_keypair();
        let body = body_with_key_on_rules_0_and_2("");
        let err = load_alice(&make_signed_toml(&body, &sk, "GABCDE"), &other_pk)
            .expect_err("a wrong owner key must fail verification");
        assert!(
            matches!(
                err,
                PolicyError::OwnerSignatureInvalid { ref rules_with_signed_optional_keys, .. }
                    if rules_with_signed_optional_keys.is_empty()
            ),
            "{err:?}"
        );
        assert_eq!(err.to_string(), "owner signature invalid for profile alice");
    }

    #[test]
    fn unsigned_validation_checks_approval_origin_under_protections_table() {
        let body = "version = 2\nscope = \"profile:alice\"\nsequence = 1\n\n\
                    [protections]\napproval_origin = 7\n";
        let err = validate_unsigned_policy(body, "alice", TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail == "approval_origin must be a canonical HTTPS DNS origin"
            ),
            "{err:?}"
        );
        let signed = format!("{MINIMAL_BODY}\n[signature]\nowner_id = \"GABCDE\"\nsig = \"00\"\n");
        let parsed =
            validate_unsigned_policy_document(&signed, "alice", TESTNET_PASSPHRASE).unwrap();
        assert!(parsed.get("signature").is_none());
        assert_eq!(parsed["scope"].as_str(), Some("profile:alice"));
    }

    #[test]
    fn hex_to_bytes_refuses_non_ascii_signature() {
        let (_sk, pk) = make_keypair();
        let bad_sig = format!("aé{}", "0".repeat(125));
        assert_eq!(bad_sig.len(), 128);
        let raw =
            format!("{MINIMAL_BODY}\n[signature]\nowner_id = \"GABCDE\"\nsig = \"{bad_sig}\"\n");
        let err = load_signed_policy_text(&raw, "alice", &pk, TESTNET_PASSPHRASE).unwrap_err();
        assert!(
            matches!(err, PolicyError::OwnerSignatureInvalid { .. }),
            "expected OwnerSignatureInvalid, got {err:?}"
        );
    }

    #[test]
    fn bundle_aggregate_cap_refuses_non_string_asset() {
        for (case, value) in [
            ("integer", "123"),
            ("boolean", "true"),
            ("float", "1.5"),
            ("array", r#"["native"]"#),
            ("inline_table", r#"{ code = "USDC" }"#),
            ("datetime", "2026-05-06T00:00:00Z"),
        ] {
            let criterion = format!(
                r#"{{ kind = "bundle_aggregate_cap", asset = {value}, max_amount = "100" }}"#
            );
            let body = single_rule_body(&criterion, "decision = \"allow\"");
            let err = validate_unsigned_policy(&body, "alice", TESTNET_PASSPHRASE)
                .expect_err("non-string asset in bundle_aggregate_cap must fail to parse");
            assert!(
                matches!(err, PolicyError::PolicyFileParseFailed { .. }),
                "case {case}: expected PolicyFileParseFailed, got {err:?}"
            );
            if let PolicyError::PolicyFileParseFailed { detail } = err {
                assert_eq!(
                    detail, "rule[0].criteria[0]: `asset` must be a string",
                    "case {case}: unexpected parse failure detail"
                );
            }
        }
    }
}
