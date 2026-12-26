//! Closed key sets of the V1 policy file.
//!
//! The loader accepts a key only where this module lists it. Every listed key
//! outside the `[signature]` envelope is part of the signed canonical form
//! ([`crate::policy::v1::canonical`]), so no key the loader reads can change
//! without breaking the owner signature. The canonical form copies criterion
//! tables whole, unknown members included, so it does not define the accepted
//! keys; these sets do.
//!
//! The loader runs [`validate_policy_keys`] to refuse keys outside the policy
//! schema before it decodes and verifies the signature. An unknown key is
//! reported with its location and the keys its container accepts, even when
//! the signature also fails. The rejected key itself is never part of the
//! report: a policy key is operator input and may hold a secret.

use toml_edit::{DocumentMut, Item, TableLike, Value};

use crate::policy::PolicyError;

/// Default full transaction fee bound for contract transfers, in stroops.
pub const DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS: u32 = 1_000_000;

/// Top-level keys of a policy file. `signature` is the envelope, which the
/// canonical form excludes.
const ROOT_KEYS: &[&str] = &[
    "version",
    "scope",
    "contract_transfer_max_fee_stroops",
    "rules",
    "signature",
    "owner_rotation",
];

/// Preferred table name for the signed protections table in a version 2 policy.
pub const PROTECTIONS_TABLE: &str = "protections";

/// Legacy table name for the signed protections table in a version 2 policy,
/// and the canonical output slot shared by both spellings.
pub const LEGACY_PROTECTIONS_TABLE: &str = "mainnet";

/// Detail reported when a policy document carries both `[protections]` and
/// `[mainnet]`.
pub(super) const BOTH_PROTECTIONS_TABLES_DETAIL: &str =
    "the policy file holds both [protections] and [mainnet]; keep one table";

/// Keys of the signed protections table, in canonical order.
pub(super) const PROTECTIONS_KEYS: &[&str] = &[
    "chain",
    "profile",
    "endpoint_host",
    "oracle_host",
    "installation_nonce_sha256",
    "classic_max_fee_per_op_stroops",
    "authorization_ttl_seconds",
    "cross_check_thresholds",
    "approval_credentials",
    "approval_origin",
    "approval_cert_spki_sha256",
];

/// The protections table as a refusal names it: the document may carry it
/// under either name.
pub(super) const PROTECTIONS_CONTAINER: &str = "the [protections] or [mainnet] table";

/// Returns the key name of the protections table present in `doc`, or `None`
/// when neither `[protections]` nor `[mainnet]` is present.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when `doc` holds both
/// `[protections]` and `[mainnet]`.
pub fn protections_table_key(doc: &DocumentMut) -> Result<Option<&'static str>, PolicyError> {
    match (
        doc.contains_key(PROTECTIONS_TABLE),
        doc.contains_key(LEGACY_PROTECTIONS_TABLE),
    ) {
        (true, true) => Err(PolicyError::PolicyFileParseFailed {
            detail: BOTH_PROTECTIONS_TABLES_DETAIL.to_owned(),
        }),
        (true, false) => Ok(Some(PROTECTIONS_TABLE)),
        (false, true) => Ok(Some(LEGACY_PROTECTIONS_TABLE)),
        (false, false) => Ok(None),
    }
}

/// Returns the protections table item from `doc` under `[protections]` or
/// `[mainnet]`, or `None` when neither key is present.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when `doc` holds both
/// `[protections]` and `[mainnet]`.
pub fn protections_item(doc: &DocumentMut) -> Result<Option<&Item>, PolicyError> {
    Ok(protections_table_key(doc)?.and_then(|key| doc.get(key)))
}

/// Returns `true` when `doc` carries `[protections]`, `[mainnet]`, or both.
///
/// Boolean checks that must fail closed use this accessor instead of testing
/// either table key directly.
#[must_use]
pub fn has_protections_table(doc: &DocumentMut) -> bool {
    doc.contains_key(PROTECTIONS_TABLE) || doc.contains_key(LEGACY_PROTECTIONS_TABLE)
}

/// Keys of the previous owner's rotation statement, in canonical order.
pub(super) const OWNER_ROTATION_KEYS: &[&str] = &["previous_owner", "new_owner", "sig"];

/// Keys of the `[signature]` envelope.
const SIGNATURE_KEYS: &[&str] = &["owner_id", "sig"];

/// Keys of a rule.
const RULE_KEYS: &[&str] = &[
    "match",
    "criteria",
    "decision",
    "reason",
    "ttl_secs",
    "allow_opaque_signing",
];

/// Keys of a rule's `match` table.
const MATCH_KEYS: &[&str] = &["tool", "chain"];

/// Criterion kinds the loader supports, each with its closed key set, `kind`
/// included.
///
/// Each kind has its own set; a key valid for one kind is unknown for another.
/// The loader refuses a kind absent from this table, so a kind cannot be
/// parsed without a closed key set.
pub(crate) const CRITERION_KEY_SETS: &[(&str, &[&str])] = &[
    ("asset_allowlist", &["kind", "assets"]),
    ("per_tx_cap", &["kind", "asset", "max_stroops"]),
    ("approval_above", &["kind", "asset", "max_stroops"]),
    (
        "per_period_cap",
        &["kind", "asset", "window", "max_stroops"],
    ),
    ("rate_limit", &["kind", "window", "max_calls"]),
    (
        "counterparty_allowlist",
        &["kind", "kinds", "allowlist", "gate_inflows", "unlisted"],
    ),
    ("minimum_reserve", &["kind", "margin_stroops"]),
    ("inner_invocation_count_cap", &["kind", "max_count"]),
    ("bundle_aggregate_cap", &["kind", "asset", "max_amount"]),
    ("restrict_bundle_to_recognised_kinds", &["kind", "enabled"]),
    (
        "bundle_per_period_cap",
        &["kind", "asset", "window", "max_stroops"],
    ),
    ("bundle_per_tx_cap", &["kind", "asset", "max_stroops"]),
    ("bundle_rate_limit", &["kind", "window", "max_calls"]),
    ("quorum_satisfied", &["kind"]),
    ("home_domain_resolved", &["kind"]),
    ("sep10_session_active", &["kind"]),
    ("sep45_session_active", &["kind"]),
    ("total_budget", &["kind", "asset", "max_stroops"]),
    ("balance_floor", &["kind", "min_stroops"]),
    ("memo_binding", &["kind", "bindings"]),
];

/// Criterion kinds that no call can meet: each asks for an active login
/// session, and this wallet keeps none. The loader accepts them, so a policy
/// that is already signed with one still loads and refuses the calls of its
/// rule.
const UNMEETABLE_CRITERIA: &[&str] = &["sep10_session_active", "sep45_session_active"];

/// Keys of the `unlisted` table of a `counterparty_allowlist` criterion. Modes
/// `deny` and `approval` admit `mode` alone; the loader refuses the other keys
/// with them.
const UNLISTED_KEYS: &[&str] = &[
    "mode",
    "per_tx_stroops",
    "per_period_stroops",
    "asset",
    "window",
];

/// Keys of one element of a `memo_binding` criterion's `bindings` array.
const MEMO_BINDING_KEYS: &[&str] = &["destination", "kind", "value"];

/// Returns the closed key set of the criterion kind `kind`, or `None` when the
/// loader does not support the kind.
fn criterion_keys(kind: &str) -> Option<&'static [&'static str]> {
    CRITERION_KEY_SETS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, keys)| *keys)
}

/// Refuses a policy document that holds a key outside the policy schema for
/// versions 1 and 2.
///
/// Checks these containers in order:
///
/// 1. The top level, against the key set of the document's `version`: a
///    version 2 document also accepts `sequence`, `engine`, and one of
///    `mainnet` or `protections` (both together are refused).
/// 2. The `[protections]` or `[mainnet]` table, each entry of
///    `approval_credentials` for unknown fields, and then its
///    `cross_check_thresholds` table (whose keys must be `native` or a pinned
///    asset identity).
/// 3. The `[signature]` and `[owner_rotation]` tables.
/// 4. Each rule of a `[[rules]]` array or an inline `rules = [...]` array in
///    order, with its `match` table and its criteria (whether an inline
///    `criteria = [...]` array or nested `[[rules.criteria]]` tables). Each
///    criterion is checked against the key set of its `kind`, then any
///    `unlisted` table of a `counterparty_allowlist` criterion and each element
///    of a `memo_binding` criterion's `bindings` array against their own sets.
///
/// A container of another shape, and a criterion whose `kind` is absent, not
/// a string, or not a supported kind, is left to the loader's own diagnostics.
///
/// The first container that holds an unknown key is reported with the
/// loader's location form and the keys that container accepts, for example
/// `rule[0].match: unknown key; match accepts tool, chain`. The other
/// locations are `rule[1]`, `rule[2].criteria[0]`,
/// `rule[2].criteria[0].unlisted`, `rule[2].criteria[0].bindings[1]`,
/// `cross_check_thresholds`, `signature`, `owner_rotation`, and no location
/// for a top-level key or a key of the protections table. Unknown keys in
/// `approval_credentials` entries report the fixed detail
/// `approval_credentials contains an unknown field`. The rejected key
/// is never part of the detail.
///
/// [`crate::policy::v1::loader::load_signed_policy`] runs this check before it
/// verifies the owner signature.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when both `[protections]`
/// and `[mainnet]` appear together, or naming the location of the first
/// unknown key and the keys its container accepts.
///
/// # Examples
///
/// ```
/// use std::str::FromStr as _;
///
/// use stellar_agent_core::policy::PolicyError;
/// use stellar_agent_core::policy::v1::validate_policy_keys;
/// use toml_edit::DocumentMut;
///
/// let doc = DocumentMut::from_str(
///     "version = 1\nscope = \"profile:alice\"\n\n[[rules]]\n\
///      match = { tool = \"*\", chain = \"*\" }\ncriteria = []\n\
///      decision = \"require_approval\"\nttl = 600\n",
/// )
/// .unwrap();
/// let err = validate_policy_keys(&doc).unwrap_err();
/// assert!(matches!(
///     err,
///     PolicyError::PolicyFileParseFailed { ref detail }
///         if detail.starts_with("rule[0]: unknown key; a rule accepts match, criteria")
/// ));
/// ```
pub fn validate_policy_keys(doc: &DocumentMut) -> Result<(), PolicyError> {
    let v2 = doc.get("version").and_then(Item::as_integer) == Some(2);
    let root = if v2 {
        &[
            "version",
            "scope",
            "contract_transfer_max_fee_stroops",
            "sequence",
            "engine",
            LEGACY_PROTECTIONS_TABLE,
            PROTECTIONS_TABLE,
            "rules",
            "signature",
            "owner_rotation",
        ][..]
    } else {
        ROOT_KEYS
    };
    reject_unknown_keys(doc.as_table(), root, None, "the policy file")?;
    signed_engine(doc)?;
    if let Some(mainnet) = protections_item(doc)?.and_then(Item::as_table_like) {
        reject_unknown_keys(mainnet, PROTECTIONS_KEYS, None, PROTECTIONS_CONTAINER)?;
        super::approval_credentials::reject_unknown_fields(mainnet.get("approval_credentials"))?;
        if let Some(thresholds) = mainnet
            .get("cross_check_thresholds")
            .and_then(Item::as_table_like)
        {
            for (key, _) in thresholds.iter() {
                if key != "native"
                    && crate::asset_id::CanonicalAsset::parse_threshold_key(key).is_err()
                {
                    return Err(PolicyError::PolicyFileParseFailed {
                        detail: "cross_check_thresholds: unknown key; the thresholds \
                                 table accepts native and asset identities"
                            .to_owned(),
                    });
                }
            }
        }
    }

    if let Some(Item::Table(signature)) = doc.get("signature") {
        reject_unknown_keys(
            signature,
            SIGNATURE_KEYS,
            Some("signature"),
            "the signature table",
        )?;
    }

    if let Some(rotation) = doc.get("owner_rotation").and_then(Item::as_table_like) {
        reject_unknown_keys(
            rotation,
            OWNER_ROTATION_KEYS,
            Some("owner_rotation"),
            "the owner rotation table",
        )?;
    }

    for (idx, rule) in indexed_tables(doc.get("rules")) {
        validate_rule_keys(rule, idx)?;
    }

    Ok(())
}

/// Refuses a policy document with a criterion that no call can meet, whatever
/// the decision of its rule.
///
/// The commands that sign a policy, prepare it for signing, or check a draft
/// run this check, so the owner learns of such a rule before the policy takes
/// effect. The loader does not: a signed policy with such a rule keeps its
/// other rules in force.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] naming the first such
/// criterion in document order, for example
/// `rule[2].criteria[0]: sep10_session_active can never be met, because this
/// wallet keeps no login session; remove the criterion`.
pub fn refuse_unmeetable_criteria(doc: &DocumentMut) -> Result<(), PolicyError> {
    for (rule_idx, rule) in indexed_tables(doc.get("rules")) {
        for (criterion_idx, criterion) in indexed_tables(rule.get("criteria")) {
            let kind = criterion.get("kind").and_then(Item::as_str);
            if let Some(kind) = kind.filter(|kind| UNMEETABLE_CRITERIA.contains(kind)) {
                return Err(PolicyError::PolicyFileParseFailed {
                    detail: format!(
                        "rule[{rule_idx}].criteria[{criterion_idx}]: {kind} can never be met, \
                         because this wallet keeps no login session; remove the criterion"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// Reads the optional full transaction fee bound for contract transfers.
///
/// Zero permits only a zero fee. Absence carries no signed fee consent.
///
/// # Errors
/// Returns [`PolicyError::PolicyFileParseFailed`] for a non-integer or a value
/// outside the `u32` range.
pub fn contract_transfer_max_fee_stroops(doc: &DocumentMut) -> Result<Option<u32>, PolicyError> {
    doc.get("contract_transfer_max_fee_stroops")
        .map(|item| {
            item.as_integer()
                .and_then(|value| u32::try_from(value).ok())
                .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                    detail: "contract_transfer_max_fee_stroops must be an integer in the u32 range"
                        .into(),
                })
        })
        .transpose()
}

/// Reads the optional signed engine selector without inserting a default field.
pub(super) fn signed_engine(
    doc: &DocumentMut,
) -> Result<crate::profile::schema::PolicyEngineKind, PolicyError> {
    use crate::profile::schema::PolicyEngineKind;
    match doc.get("engine") {
        None => Ok(PolicyEngineKind::V1),
        Some(item) if doc.get("version").and_then(Item::as_integer) == Some(2) => {
            match item.as_str() {
                Some("v1") => Ok(PolicyEngineKind::V1),
                Some("noop") => Ok(PolicyEngineKind::Noop),
                _ => Err(PolicyError::PolicyFileParseFailed {
                    detail: "engine selection must be the string 'v1' or 'noop'".into(),
                }),
            }
        }
        Some(_) => Err(PolicyError::PolicyFileParseFailed {
            detail: "engine selection requires policy version 2".into(),
        }),
    }
}

/// Collects table items from either an array of tables (`[[...]]`) or an
/// inline array of inline tables (`[{ ... }]`), preserving original element
/// indexes.
pub(super) fn indexed_tables(item: Option<&Item>) -> Vec<(usize, &dyn TableLike)> {
    match item {
        Some(Item::ArrayOfTables(tables)) => tables
            .iter()
            .enumerate()
            .map(|(idx, table)| (idx, table as &dyn TableLike))
            .collect(),
        Some(Item::Value(Value::Array(values))) => values
            .iter()
            .enumerate()
            .filter_map(|(idx, value)| {
                value
                    .as_inline_table()
                    .map(|table| (idx, table as &dyn TableLike))
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Checks the keys of the rule at index `idx`, its `match` table, and its
/// criteria.
fn validate_rule_keys(rule: &dyn TableLike, idx: usize) -> Result<(), PolicyError> {
    let loc = format!("rule[{idx}]");
    reject_unknown_keys(rule, RULE_KEYS, Some(&loc), "a rule")?;

    if let Some(rule_match) = rule.get("match").and_then(Item::as_table_like) {
        reject_unknown_keys(
            rule_match,
            MATCH_KEYS,
            Some(&format!("{loc}.match")),
            "match",
        )?;
    }

    for (criterion_idx, criterion) in indexed_tables(rule.get("criteria")) {
        let Some((kind, keys)) = criterion
            .get("kind")
            .and_then(Item::as_str)
            .and_then(|kind| criterion_keys(kind).map(|keys| (kind, keys)))
        else {
            continue;
        };
        let criterion_loc = format!("{loc}.criteria[{criterion_idx}]");
        reject_unknown_keys(
            criterion,
            keys,
            Some(&criterion_loc),
            &format!("a `{kind}` criterion"),
        )?;
        match kind {
            "counterparty_allowlist" => {
                if let Some(unlisted) = criterion.get("unlisted").and_then(Item::as_table_like) {
                    reject_unknown_keys(
                        unlisted,
                        UNLISTED_KEYS,
                        Some(&format!("{criterion_loc}.unlisted")),
                        "an `unlisted` table",
                    )?;
                }
            }
            "memo_binding" => {
                for (binding_idx, binding) in indexed_tables(criterion.get("bindings")) {
                    reject_unknown_keys(
                        binding,
                        MEMO_BINDING_KEYS,
                        Some(&format!("{criterion_loc}.bindings[{binding_idx}]")),
                        "a binding",
                    )?;
                }
            }
            _ => {}
        }
    }

    Ok(())
}

/// Refuses a `table` that holds a key `accepted` does not list.
///
/// `location` prefixes the detail in the loader's form; `owner` names the
/// container in the list of accepted keys. The rejected key is not part of the
/// detail: a policy key is operator input and may hold a secret.
pub(super) fn reject_unknown_keys(
    table: &dyn TableLike,
    accepted: &[&str],
    location: Option<&str>,
    owner: &str,
) -> Result<(), PolicyError> {
    if table.iter().all(|(key, _)| accepted.contains(&key)) {
        return Ok(());
    }
    let prefix = location.map(|loc| format!("{loc}: ")).unwrap_or_default();
    Err(PolicyError::PolicyFileParseFailed {
        detail: format!(
            "{prefix}unknown key; {owner} accepts {}",
            accepted.join(", ")
        ),
    })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::str::FromStr as _;

    use super::*;
    use crate::policy::v1::canonical::{OPTIONAL_RULE_KEYS, REQUIRED_RULE_KEYS};

    /// Every rule key the loader accepts is in the signed canonical form: the
    /// keys the canonical form requires, then its optional keys.
    #[test]
    fn every_accepted_rule_key_is_signed() {
        let signed: Vec<&str> = REQUIRED_RULE_KEYS
            .into_iter()
            .chain(OPTIONAL_RULE_KEYS)
            .collect();
        assert_eq!(RULE_KEYS, signed.as_slice());
    }

    /// A quoted key with a control character leaves the diagnostic to the
    /// fixed text: the key is not part of it.
    #[test]
    fn unknown_key_with_a_control_character_is_not_echoed() {
        let doc = DocumentMut::from_str("version = 1\nscope = \"profile:alice\"\n\"a\\nb\" = 1\n")
            .unwrap();
        let err = validate_policy_keys(&doc).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail }
                    if detail == "unknown key; the policy file accepts version, scope, contract_transfer_max_fee_stroops, rules, \
                                  signature, owner_rotation"
            ),
            "{err:?}"
        );
    }

    /// An unknown key inside `[owner_rotation]` is refused with its location
    /// and the accepted keys, in either version.
    #[test]
    fn unknown_owner_rotation_key_is_refused() {
        for head in [
            "version = 1\nscope = \"profile:alice\"\n",
            "version = 2\nscope = \"profile:alice\"\nsequence = 1\n",
        ] {
            let doc = DocumentMut::from_str(&format!(
                "{head}[owner_rotation]\nprevious_owner = \"G\"\nnew_owner = \"G\"\n\
                 sig = \"00\"\nextra = 1\n"
            ))
            .unwrap();
            let err = validate_policy_keys(&doc).unwrap_err();
            assert!(
                matches!(
                    err,
                    PolicyError::PolicyFileParseFailed { ref detail }
                        if detail == "owner_rotation: unknown key; the owner rotation table \
                                      accepts previous_owner, new_owner, sig"
                ),
                "{head}: {err:?}"
            );
        }
    }

    /// A container of another shape is left to the loader's diagnostics: a
    /// non-table `match`, a non-array `criteria`, a non-table criterion, and
    /// criteria whose `kind` is absent, not a string, or unsupported.
    #[test]
    fn containers_of_other_shapes_are_left_to_the_loader() {
        let doc = DocumentMut::from_str(
            r#"version = 1
scope = "profile:alice"

[[rules]]
match = "stellar_pay"
criteria = 5
decision = "allow"

[[rules]]
match = { tool = "*", chain = "*" }
criteria = ["per_tx_cap", { foo = 1 }, { kind = 7, foo = 1 }, { kind = "made_up_thing", foo = 1 }]
decision = "allow"
"#,
        )
        .unwrap();
        validate_policy_keys(&doc).unwrap();
    }

    #[test]
    fn the_table_is_accepted_under_both_names() {
        let valid = DocumentMut::from_str(
            "version = 2\nscope = \"profile:alice\"\nsequence = 1\n\n\
             [protections]\nclassic_max_fee_per_op_stroops = 500\n",
        )
        .unwrap();
        validate_policy_keys(&valid).unwrap();

        let unknown_in_table = DocumentMut::from_str(
            "version = 2\nscope = \"profile:alice\"\nsequence = 1\n\n\
             [protections]\nclassic_max_fee_per_op_stroops = 500\nunknown_field = 1\n",
        )
        .unwrap();
        let expected_table_detail = format!(
            "unknown key; the [protections] or [mainnet] table accepts {}",
            PROTECTIONS_KEYS.join(", ")
        );
        let err = validate_policy_keys(&unknown_in_table).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail } if *detail == expected_table_detail
            ),
            "{err:?}"
        );

        let v1_with_protections = DocumentMut::from_str(
            "version = 1\nscope = \"profile:alice\"\n\n\
             [protections]\nclassic_max_fee_per_op_stroops = 500\n",
        )
        .unwrap();
        let expected_root_detail = format!(
            "unknown key; the policy file accepts {}",
            ROOT_KEYS.join(", ")
        );
        let err = validate_policy_keys(&v1_with_protections).unwrap_err();
        assert!(
            matches!(
                err,
                PolicyError::PolicyFileParseFailed { ref detail } if *detail == expected_root_detail
            ),
            "{err:?}"
        );
    }

    #[test]
    fn both_table_names_together_refuse() {
        let doc = DocumentMut::from_str(
            "version = 2\nscope = \"profile:alice\"\nsequence = 1\n\n\
             [protections]\nclassic_max_fee_per_op_stroops = 500\n\n\
             [mainnet]\nclassic_max_fee_per_op_stroops = 500\n",
        )
        .unwrap();
        assert!(has_protections_table(&doc));
        for err in [
            validate_policy_keys(&doc).unwrap_err(),
            protections_table_key(&doc).unwrap_err(),
            protections_item(&doc).unwrap_err(),
        ] {
            assert!(
                matches!(
                    err,
                    PolicyError::PolicyFileParseFailed { ref detail }
                        if detail == BOTH_PROTECTIONS_TABLES_DETAIL
                ),
                "{err:?}"
            );
        }
    }

    #[test]
    fn the_table_accepts_a_chain_key() {
        let doc = DocumentMut::from_str(
            "version = 2\nscope = \"profile:alice\"\nsequence = 1\n\n\
             [mainnet]\nchain = \"stellar:mainnet\"\nclassic_max_fee_per_op_stroops = 500\n",
        )
        .unwrap();
        validate_policy_keys(&doc).unwrap();
    }
}
