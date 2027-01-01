//! Closed key sets of the V1 policy file.
//!
//! A key outside these sets is refused before the signature is verified. The
//! canonical form does not refuse an unknown key, so this check is what keeps
//! an unsigned or misspelled key from being ignored.
//!
//! An error never repeats the rejected key: a policy key is operator input and
//! may hold a secret.

use toml_edit::{DocumentMut, Item, TableLike, Value};

use crate::policy::PolicyError;

/// Default bound for the full transaction fee of a contract transfer, in
/// stroops.
///
/// It is about twice the estimated mainnet fee of the most expensive transfer,
/// one to a contract that has no balance entry yet. Most of that fee is the
/// rent for the new entry.
pub const DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS: u32 = 1_000_000;

/// Top-level keys of a version 1 policy. The canonical form excludes
/// `signature`.
const ROOT_KEYS: &[&str] = &[
    "version",
    "scope",
    "contract_transfer_max_fee_stroops",
    "rules",
    "signature",
    "owner_rotation",
];

/// Preferred name of the signed protections table in a version 2 policy.
pub const PROTECTIONS_TABLE: &str = "protections";

/// Older name of the signed protections table. The canonical form writes the
/// table under this name.
pub const LEGACY_PROTECTIONS_TABLE: &str = "mainnet";

pub(super) const BOTH_PROTECTIONS_TABLES_DETAIL: &str =
    "the policy file holds both [protections] and [mainnet]; keep one table";

/// Keys of the signed protections table, in canonical order. A change of the
/// order changes the signed bytes.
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

/// How a refusal names the protections table, which can have either name.
pub(super) const PROTECTIONS_CONTAINER: &str = "the [protections] or [mainnet] table";

/// Returns the name under which `doc` holds the protections table, or `None`
/// without one.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when `doc` holds both names.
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

/// Returns the protections table of `doc`, or `None` without one.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] when `doc` holds both names.
pub fn protections_item(doc: &DocumentMut) -> Result<Option<&Item>, PolicyError> {
    Ok(protections_table_key(doc)?.and_then(|key| doc.get(key)))
}

/// Whether `doc` has a protections table under either name or under both.
///
/// A check that must fail closed uses this instead of
/// [`protections_table_key`], which returns an error for a document with both
/// names.
#[must_use]
pub fn has_protections_table(doc: &DocumentMut) -> bool {
    doc.contains_key(PROTECTIONS_TABLE) || doc.contains_key(LEGACY_PROTECTIONS_TABLE)
}

/// Keys of the previous owner's rotation statement, in canonical order.
pub(super) const OWNER_ROTATION_KEYS: &[&str] = &["previous_owner", "new_owner", "sig"];

const SIGNATURE_KEYS: &[&str] = &["owner_id", "sig"];

const RULE_KEYS: &[&str] = &[
    "match",
    "criteria",
    "decision",
    "reason",
    "ttl_secs",
    "allow_opaque_signing",
];

const MATCH_KEYS: &[&str] = &["tool", "chain"];

/// Criterion kinds of the loader with their keys.
///
/// The loader refuses a kind that is not in this table, so no kind can be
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

/// Criterion kinds that no call of this wallet can meet, because it keeps no
/// login session.
///
/// The loader accepts them, so a policy that is already signed with one still
/// loads and refuses the calls of that rule.
const UNMEETABLE_CRITERIA: &[&str] = &["sep10_session_active", "sep45_session_active"];

/// Keys of the `unlisted` table of a `counterparty_allowlist` criterion. In the
/// modes `deny` and `approval` the loader accepts no key besides `mode`.
const UNLISTED_KEYS: &[&str] = &[
    "mode",
    "per_tx_stroops",
    "per_period_stroops",
    "asset",
    "window",
];

/// Keys of one element of a `memo_binding` criterion's `bindings` array.
const MEMO_BINDING_KEYS: &[&str] = &["destination", "kind", "value"];

fn criterion_keys(kind: &str) -> Option<&'static [&'static str]> {
    CRITERION_KEY_SETS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, keys)| *keys)
}

/// Refuses a policy document with a key outside the schema of its version.
///
/// It checks the top level, the protections table, `[signature]`,
/// `[owner_rotation]`, and then each rule with its criteria. It reports the
/// first container with an unknown key, for example `rule[0].match: unknown
/// key; match accepts tool, chain`. The detail never holds the rejected key.
///
/// A container of another shape and a criterion of an unsupported kind pass.
/// The loader refuses them with its own errors.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] for an unknown key, for both
/// names of the protections table, and for an invalid `engine`.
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
/// A command that signs a policy must run this, so the owner learns of such a
/// rule before it takes effect. `profile policy-check` runs it too, except with
/// `--origin`, which also reads installed policies. The loader does not run it,
/// so the other rules of a signed policy stay in force.
///
/// # Errors
///
/// Returns [`PolicyError::PolicyFileParseFailed`] naming the first such
/// criterion in document order.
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

/// Reads the signed bound for the full transaction fee of a contract transfer.
///
/// Zero permits only a zero fee. `None` means that the owner signed no bound,
/// and the caller must not read it as consent to any fee.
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

/// Reads the signed engine selection. An absent key means V1, so leaving it out
/// never turns the policy off.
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

/// Returns the tables of `[[...]]` or of an inline array with their positions.
/// Other elements are skipped but keep their position, so an error names the
/// right index.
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

/// Refuses a `table` that holds a key outside `accepted`.
///
/// `location` starts the error text, and `owner` names the container. The
/// rejected key stays out of the error, because it may hold a secret.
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
