//! The restrictions a version 2 policy with a protections table must meet.
//!
//! The owner's signature proves who wrote a policy, not that it restricts
//! anything. On a protected profile, signing and loading therefore refuse such
//! a body when it leaves out one of these limits. A body without the table is
//! not checked here and authorizes no protected write, because write admission
//! needs the table.

use super::asset_equivalence::{assets_equivalent, pinned_asset};
use crate::{
    asset_id::CanonicalAsset,
    policy::PolicyError,
    profile::{ProtectionRequirements, schema::Profile},
};
use toml_edit::{DocumentMut, Item, TableLike, Value};

/// Tools a protected policy may match without value limits.
///
/// Allow `stellar_balances` and `stellar_transaction_status`, so that the MCP
/// server can settle a submission that timed out. The tools that sign a message
/// are not listed, although they move no value.
pub const PROTECTED_READ_ONLY_TOOLS: &[&str] = &[
    "stellar_balances",
    "stellar_fee_stats",
    "stellar_dex_quote",
    "stellar_rules_list",
    "stellar_rules_get",
    "stellar_sep43_get_address",
    "stellar_sep43_get_network",
    "stellar_sep47_discover",
    "stellar_sep48_preview_invocation",
    "stellar_sep53_verify_message",
    "stellar_sep6_deposit_info",
    "stellar_sep7_parse_uri",
    "stellar_toolset_list",
    "stellar_mpp_authorization_status",
    "stellar_x402_parse_receipt",
    "stellar_transaction_status",
    "stellar_signed_intents_list",
    "stellar_approval_status",
    "stellar_policy_usage",
];
/// Tools that move value out of the account and need every value limit.
pub const PROTECTED_VALUE_OUT_TOOLS: &[&str] = &[
    "stellar_pay",
    "stellar_pay_commit",
    "stellar_create_account",
    "stellar_create_account_commit",
    "stellar_x402_create_payment",
    "stellar_x402_authenticated_payment",
];

/// Whether a rule for `tool` that does not deny needs every value limit.
///
/// `stellar_toolset_invoke` does, because it can route to a payment. It is not
/// in [`PROTECTED_VALUE_OUT_TOOLS`]: the presets edit recipients on the rules of
/// that list only, because an outer toolset rule also names an action.
fn requires_value_out_minimums(tool: &str) -> bool {
    tool == "stellar_toolset_invoke" || PROTECTED_VALUE_OUT_TOOLS.contains(&tool)
}
/// Tools that change a trustline. A rule for them that does not deny needs one
/// asset allowlist and a rate limit.
pub const PROTECTED_TRUSTLINE_TOOLS: &[&str] = &["stellar_trustline", "stellar_trustline_commit"];
/// Tools that claim a claimable balance. A rule for them that does not deny
/// needs a rate limit.
pub const PROTECTED_CLAIM_TOOLS: &[&str] = &["stellar_claim", "stellar_claim_commit"];

/// Longest signed authorization lifetime, in seconds.
const MAX_AUTHORIZATION_TTL_SECONDS: i64 = 120;

/// Longest lifetime of an approval rule under a protected policy, in seconds
/// (24 hours). It is shorter than the general limit of the loader.
pub const MAX_PROTECTED_RULE_TTL_SECONDS: i64 = 86_400;

/// Declares the requirement enum and the public name list from one table, so
/// a requirement's discriminant is its index in [`REQUIREMENTS`].
macro_rules! requirements {
    ($($variant:ident => $name:literal),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum Requirement {
            $($variant),*
        }

        /// The names of the requirements, in report order: the body, then each rule,
        /// then the protections table.
        pub const REQUIREMENTS: &[&str] = &[$($name),*];
    };
}

requirements! {
    BodyVersion => "body_version",
    MainnetTable => "mainnet_table",
    RulesEmpty => "rules_empty",
    Scope => "scope",
    Chain => "chain",
    Tool => "tool",
    Opaque => "opaque",
    RuleTtl => "rule_ttl",
    AssetAllowlist => "asset_allowlist",
    Destination => "destination",
    HomeDomain => "home_domain",
    PerTxCap => "per_tx_cap",
    PerPeriodCap => "per_period_cap",
    RateLimit => "rate_limit",
    FeeCap => "fee_cap",
    Thresholds => "thresholds",
    Ttl => "ttl",
    ApprovalCredentials => "approval_credentials",
    CertPinWithoutOrigin => "approval.cert_pin_without_origin",
    OriginWithoutCertPin => "approval.origin_without_cert_pin",
}

const MISSING_TABLE: &str = "the [protections] or [mainnet] table is missing";

/// How a policy body fares against one requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequirementStatus {
    /// The body meets the requirement.
    Passed,
    /// The body fails the requirement.
    Failed {
        /// Zero-based indexes of the failing rules, in order; empty for a requirement
        /// of the body or of the protections table.
        rules: Vec<usize>,
        /// What the body lacks.
        detail: String,
    },
    /// The body holds nothing the requirement applies to, such as a rule
    /// requirement in a body without rules.
    NotEvaluated {
        /// Why nothing was evaluated.
        detail: &'static str,
    },
}

/// One requirement's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequirementOutcome {
    /// The requirement name, one of [`REQUIREMENTS`].
    pub requirement: &'static str,
    /// How the body fared.
    pub status: RequirementStatus,
}

#[derive(Default)]
struct Finding {
    /// Whether the body held a subject the requirement applies to.
    examined: bool,
    rules: Vec<usize>,
    detail: Option<String>,
}

/// The findings of every requirement, indexed by [`Requirement`].
struct Findings(Vec<Finding>);

impl Findings {
    fn new() -> Self {
        Self(REQUIREMENTS.iter().map(|_| Finding::default()).collect())
    }

    fn finding(&mut self, requirement: Requirement) -> &mut Finding {
        &mut self.0[requirement as usize]
    }

    fn body(&mut self, requirement: Requirement, failure: Option<String>) {
        let finding = self.finding(requirement);
        finding.examined = true;
        finding.detail = failure;
    }

    fn rule(&mut self, requirement: Requirement, index: usize, ok: bool) {
        let finding = self.finding(requirement);
        finding.examined = true;
        if !ok {
            finding.rules.push(index);
        }
    }

    fn into_outcomes(self, has_rules: bool) -> Vec<RequirementOutcome> {
        REQUIREMENTS
            .iter()
            .zip(self.0)
            .map(|(requirement, finding)| {
                let status = if let Some(detail) = finding.detail {
                    RequirementStatus::Failed {
                        rules: finding.rules,
                        detail,
                    }
                } else if !finding.rules.is_empty() {
                    let indexes = finding
                        .rules
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let noun = if finding.rules.len() == 1 {
                        "rule"
                    } else {
                        "rules"
                    };
                    RequirementStatus::Failed {
                        rules: finding.rules,
                        detail: format!("{noun} {indexes}"),
                    }
                } else if finding.examined {
                    RequirementStatus::Passed
                } else if has_rules {
                    RequirementStatus::NotEvaluated {
                        detail: "no rule this requirement applies to",
                    }
                } else {
                    RequirementStatus::NotEvaluated {
                        detail: "the policy has no rules",
                    }
                };
                RequirementOutcome {
                    requirement,
                    status,
                }
            })
            .collect()
    }
}

/// Whether signing and loading must check these restrictions for `doc`.
///
/// This holds for a protected profile and a version 2 body with a protections
/// table, in every build. A mainnet policy without the table loads unchecked;
/// it authorizes no protected write, because write admission needs the table.
#[must_use]
pub fn required(doc: &DocumentMut, profile: &Profile) -> bool {
    profile.protection_requirements().is_protected()
        && doc.get("version").and_then(Item::as_integer) == Some(2)
        && super::schema::has_protections_table(doc)
}

/// Evaluates every requirement and returns one outcome per entry of
/// [`REQUIREMENTS`], in that order.
///
/// The evaluation does not check [`required`] first, so an inspection can
/// report on any body. When the protections table is missing or present under
/// both names, every requirement of the table fails. A body that meets every
/// requirement can still be one the loader refuses, so the caller validates the
/// schema separately.
#[must_use]
pub fn evaluate(
    doc: &DocumentMut,
    profile: &Profile,
    profile_name: &str,
) -> Vec<RequirementOutcome> {
    let mut findings = Findings::new();
    let version_ok = doc.get("version").and_then(Item::as_integer) == Some(2)
        && super::verified::sequence(doc).is_ok();
    findings.body(
        Requirement::BodyVersion,
        (!version_ok).then(|| "version must be 2 with a positive integer sequence".to_owned()),
    );
    let (mainnet, table_failure) = match super::schema::protections_item(doc) {
        Ok(Some(item)) => (
            item.as_table_like(),
            "[protections] or [mainnet] is not a table",
        ),
        Ok(None) => (None, MISSING_TABLE),
        Err(_) => (None, super::schema::BOTH_PROTECTIONS_TABLES_DETAIL),
    };
    findings.body(
        Requirement::MainnetTable,
        mainnet.is_none().then(|| table_failure.to_owned()),
    );
    let scope = doc.get("scope").and_then(Item::as_str).unwrap_or("");
    let expected = format!("profile:{profile_name}");
    let scope_ok = scope == expected
        || scope
            .strip_prefix(&format!("{expected},project:"))
            .is_some_and(|id| !id.is_empty());
    findings.body(
        Requirement::Scope,
        (!scope_ok)
            .then(|| format!("scope must be {expected}, optionally followed by ,project:<id>")),
    );
    match mainnet {
        Some(mainnet) => {
            let fee_ok = mainnet
                .get("classic_max_fee_per_op_stroops")
                .and_then(Item::as_integer)
                .is_some_and(|fee| u32::try_from(fee).is_ok());
            findings.body(
                Requirement::FeeCap,
                (!fee_ok).then(|| {
                    "classic_max_fee_per_op_stroops must be an integer in the u32 range".to_owned()
                }),
            );
            findings.body(
                Requirement::Thresholds,
                super::verified::parse_thresholds(
                    mainnet.get("cross_check_thresholds"),
                    &profile.network_passphrase,
                )
                .err()
                .map(|error| match error {
                    PolicyError::PolicyFileParseFailed { detail } => detail,
                    other => other.to_string(),
                }),
            );
            let ttl_ok = mainnet.get("authorization_ttl_seconds").is_none_or(|ttl| {
                ttl.as_integer()
                    .is_some_and(|ttl| (1..=MAX_AUTHORIZATION_TTL_SECONDS).contains(&ttl))
            });
            findings.body(
                Requirement::Ttl,
                (!ttl_ok).then(|| {
                    format!(
                        "authorization_ttl_seconds must be between 1 and {MAX_AUTHORIZATION_TTL_SECONDS}"
                    )
                }),
            );
            findings.body(
                Requirement::ApprovalCredentials,
                super::approval_credentials::parse_approval_credentials(
                    mainnet.get("approval_credentials"),
                )
                .err()
                .map(|error| match error {
                    PolicyError::PolicyFileParseFailed { detail } => detail,
                    _ => super::approval_credentials::DETAIL_MISSING.to_owned(),
                }),
            );
            let unpaired = super::approval_origin::validate_pair(
                mainnet.contains_key("approval_origin"),
                mainnet.contains_key("approval_cert_spki_sha256"),
            )
            .err();
            for (requirement, detail) in [
                (
                    Requirement::CertPinWithoutOrigin,
                    "approval_cert_spki_sha256 requires approval_origin",
                ),
                (
                    Requirement::OriginWithoutCertPin,
                    "approval_origin requires approval_cert_spki_sha256",
                ),
            ] {
                let failed = matches!(
                    &unpaired,
                    Some(PolicyError::ProtectedMinimumUnmet { requirement: name, .. })
                        if REQUIREMENTS.get(requirement as usize) == Some(name)
                );
                findings.body(requirement, failed.then(|| detail.to_owned()));
            }
        }
        None => {
            for requirement in [
                Requirement::FeeCap,
                Requirement::Thresholds,
                Requirement::Ttl,
                Requirement::ApprovalCredentials,
                Requirement::CertPinWithoutOrigin,
                Requirement::OriginWithoutCertPin,
            ] {
                findings.body(requirement, Some(table_failure.to_owned()));
            }
        }
    }
    let rules = super::schema::indexed_tables(doc.get("rules"));
    findings.body(
        Requirement::RulesEmpty,
        rules
            .is_empty()
            .then(|| "the policy has no rules".to_owned()),
    );
    for &(index, rule) in &rules {
        evaluate_rule(&mut findings, index, rule, profile);
    }
    findings.into_outcomes(!rules.is_empty())
}

/// The members of a rule that the requirements and [`assets_without_threshold`] read.
struct RuleView<'a> {
    matcher: Option<&'a dyn TableLike>,
    /// The tool the rule matches, empty when the rule names none.
    tool: &'a str,
    decision: Option<&'a str>,
    criteria: Vec<&'a dyn TableLike>,
    /// The `asset_allowlist` criteria.
    allowlists: Vec<&'a dyn TableLike>,
}

impl<'a> RuleView<'a> {
    fn new(rule: &'a dyn TableLike) -> Self {
        let matcher = rule.get("match").and_then(Item::as_table_like);
        let criteria: Vec<_> = super::schema::indexed_tables(rule.get("criteria"))
            .into_iter()
            .map(|(_, table)| table)
            .collect();
        Self {
            matcher,
            tool: matcher
                .and_then(|m| m.get("tool"))
                .and_then(Item::as_str)
                .unwrap_or(""),
            decision: rule.get("decision").and_then(Item::as_str),
            allowlists: criteria
                .iter()
                .copied()
                .filter(|c| kind(*c) == "asset_allowlist")
                .collect(),
            criteria,
        }
    }

    /// The entries of the asset allowlist as written, valid or not. A signed
    /// rule holds one allowlist, so a further one is not read.
    fn allowed_assets(&self) -> Vec<&'a str> {
        self.allowlists
            .first()
            .and_then(|c| c.get("assets"))
            .and_then(Item::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    }
}

/// The kind of a criterion, empty when it states none.
fn kind(criterion: &dyn TableLike) -> &str {
    criterion.get("kind").and_then(Item::as_str).unwrap_or("")
}

/// Returns the assets that a value-moving rule allows and no entry of
/// `cross_check_thresholds` covers, each once in the order of the file.
///
/// A protected profile refuses every payment in such an asset. The native
/// asset and its contract are left out, because the wallet holds a default
/// threshold for them. An asset and its contract count as one asset. An
/// allowlist entry that is no pinned asset is left out without a report:
/// validation refuses it, and its text can hold a secret.
///
/// # Errors
/// Returns [`PolicyError::PolicyFileParseFailed`] when the threshold table is
/// invalid, or when the document holds both `[protections]` and `[mainnet]`.
pub fn assets_without_threshold(
    doc: &DocumentMut,
    requirements: ProtectionRequirements,
) -> Result<Vec<CanonicalAsset>, PolicyError> {
    let passphrase = requirements.chain().network_passphrase();
    let thresholds = super::verified::parse_thresholds(
        super::schema::protections_item(doc)?
            .and_then(Item::as_table_like)
            .and_then(|table| table.get("cross_check_thresholds")),
        passphrase,
    )?
    .unwrap_or_default();
    let mut missing: Vec<CanonicalAsset> = Vec::new();
    for (_, rule) in super::schema::indexed_tables(doc.get("rules")) {
        let rule = RuleView::new(rule);
        if rule.decision == Some("deny") || !requires_value_out_minimums(rule.tool) {
            continue;
        }
        for text in rule.allowed_assets() {
            let Ok(asset) = pinned_asset(text) else {
                continue;
            };
            let same = |other: &str| assets_equivalent(text, other, passphrase);
            if !same("native")
                && !thresholds.keys().any(|key| same(key))
                && !missing.iter().any(|listed| same(&listed.to_string()))
            {
                missing.push(asset);
            }
        }
    }
    Ok(missing)
}

/// Records the per-rule requirements of the rule at `index`.
///
/// A `deny` rule authorizes nothing and needs no limits. It still names one
/// chain and one known tool, so a protected policy holds no wildcard rule.
fn evaluate_rule(findings: &mut Findings, index: usize, rule: &dyn TableLike, profile: &Profile) {
    let view = RuleView::new(rule);
    let RuleView {
        matcher,
        tool,
        decision,
        criteria,
        allowlists,
    } = &view;
    let (tool, decision) = (*tool, *decision);
    findings.rule(
        Requirement::Chain,
        index,
        matcher.and_then(|m| m.get("chain")).and_then(Item::as_str)
            == Some(profile.protection_requirements().chain().caip2_str()),
    );
    findings.rule(
        Requirement::Tool,
        index,
        requires_value_out_minimums(tool)
            || PROTECTED_TRUSTLINE_TOOLS.contains(&tool)
            || PROTECTED_CLAIM_TOOLS.contains(&tool)
            || PROTECTED_READ_ONLY_TOOLS.contains(&tool),
    );
    findings.rule(
        Requirement::Opaque,
        index,
        rule.get("allow_opaque_signing")
            .is_none_or(|opaque| opaque.as_bool() == Some(false)),
    );
    findings.rule(
        Requirement::RuleTtl,
        index,
        decision != Some("require_approval")
            || rule
                .get("ttl_secs")
                .and_then(Item::as_integer)
                .is_some_and(|ttl| (1..=MAX_PROTECTED_RULE_TTL_SECONDS).contains(&ttl)),
    );
    findings.rule(
        // A home domain is self-asserted, and its binding depends on a cached web
        // document. A protected policy names its recipients by address.
        Requirement::HomeDomain,
        index,
        !criteria.iter().any(|c| {
            kind(*c) == "home_domain_resolved"
                || (kind(*c) == "counterparty_allowlist"
                    && c.get("kinds")
                        .and_then(Item::as_array)
                        .is_some_and(|kinds| {
                            kinds.iter().any(|k| k.as_str() == Some("HOME_DOMAIN"))
                        }))
        }),
    );
    if PROTECTED_CLAIM_TOOLS.contains(&tool) {
        // Claim legs carry no asset, so an asset allowlist on a claim rule would
        // limit nothing while the policy seems to restrict the asset.
        findings.rule(Requirement::AssetAllowlist, index, allowlists.is_empty());
    }
    if decision == Some("deny") {
        return;
    }
    if requires_value_out_minimums(tool)
        || PROTECTED_TRUSTLINE_TOOLS.contains(&tool)
        || PROTECTED_CLAIM_TOOLS.contains(&tool)
    {
        findings.rule(
            Requirement::RateLimit,
            index,
            criteria.iter().any(|c| kind(*c) == "rate_limit"),
        );
    }
    if !(requires_value_out_minimums(tool) || PROTECTED_TRUSTLINE_TOOLS.contains(&tool)) {
        return;
    }
    let assets = view.allowed_assets();
    findings.rule(
        Requirement::AssetAllowlist,
        index,
        allowlists.len() == 1
            && !assets.is_empty()
            && assets.iter().all(|asset| pinned_asset(asset).is_ok()),
    );
    if !requires_value_out_minimums(tool) {
        return;
    }
    findings.rule(
        Requirement::Destination,
        index,
        criteria.iter().any(|c| {
            kind(*c) == "counterparty_allowlist"
                && c.get("kinds")
                    .and_then(Item::as_array)
                    .is_some_and(|kinds| {
                        kinds
                            .iter()
                            .any(|k| matches!(k.as_str(), Some("G_ACCOUNT" | "C_ACCOUNT")))
                            && kinds.iter().all(|k| {
                                matches!(
                                    k.as_str(),
                                    Some("G_ACCOUNT" | "C_ACCOUNT" | "KNOWN_ISSUER")
                                )
                            })
                    })
        }),
    );
    for (requirement, name) in [
        (Requirement::PerTxCap, "per_tx_cap"),
        (Requirement::PerPeriodCap, "per_period_cap"),
    ] {
        findings.rule(
            requirement,
            index,
            criteria.iter().any(|c| kind(*c) == name)
                && assets.iter().all(|asset| {
                    criteria.iter().any(|c| {
                        kind(*c) == name
                            && c.get("asset").and_then(Item::as_str).is_some_and(|cap| {
                                assets_equivalent(asset, cap, &profile.network_passphrase)
                            })
                    })
                }),
        );
    }
}

/// Returns every unmet requirement as [`PolicyError::ProtectedMinimumUnmet`],
/// in [`REQUIREMENTS`] order with rule indexes ascending.
///
/// Each failing rule gives its own error. A body or table requirement gives one
/// error without a rule index.
#[must_use]
pub fn failures(doc: &DocumentMut, profile: &Profile, profile_name: &str) -> Vec<PolicyError> {
    evaluate(doc, profile, profile_name)
        .into_iter()
        .flat_map(|outcome| match outcome.status {
            RequirementStatus::Failed { rules, .. } if rules.is_empty() => {
                vec![PolicyError::ProtectedMinimumUnmet {
                    requirement: outcome.requirement,
                    rule: None,
                }]
            }
            RequirementStatus::Failed { rules, .. } => rules
                .into_iter()
                .map(|rule| PolicyError::ProtectedMinimumUnmet {
                    requirement: outcome.requirement,
                    rule: Some(rule),
                })
                .collect(),
            RequirementStatus::Passed | RequirementStatus::NotEvaluated { .. } => Vec::new(),
        })
        .collect()
}

/// Refuses a body that does not meet every requirement.
///
/// Call it where [`required`] holds, before signing and before use.
///
/// # Errors
///
/// Returns the first [`PolicyError::ProtectedMinimumUnmet`] of [`failures`].
pub fn validate(
    doc: &DocumentMut,
    profile: &Profile,
    profile_name: &str,
) -> Result<(), PolicyError> {
    match failures(doc, profile, profile_name).into_iter().next() {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]

    use super::*;
    use crate::policy::v1::approval_origin::{
        REQUIREMENT_ORIGIN_WITHOUT_PIN, REQUIREMENT_PIN_WITHOUT_ORIGIN,
    };

    /// The pairing rows carry the names `validate_pair` reports, so a failed
    /// pairing marks its own row.
    #[test]
    fn pairing_rows_name_the_pairing_requirements() {
        assert_eq!(
            REQUIREMENTS.get(Requirement::CertPinWithoutOrigin as usize),
            Some(&REQUIREMENT_PIN_WITHOUT_ORIGIN)
        );
        assert_eq!(
            REQUIREMENTS.get(Requirement::OriginWithoutCertPin as usize),
            Some(&REQUIREMENT_ORIGIN_WITHOUT_PIN)
        );
    }

    /// Only an asset that a value-moving, non-denying rule allows and no
    /// threshold covers is a gap. An asset and its contract are one asset, and
    /// an allowlist entry that is no asset is not repeated.
    #[test]
    fn assets_without_threshold_follow_the_rules_and_the_table() {
        use crate::profile::caip2::Caip2;
        use stellar_agent_test_support::rejected_value::CREDENTIAL_MARKER;
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32]);
        let usd = format!("USD:{issuer}");
        let eur = format!("EUR:{issuer}");
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let sac = |asset: &str| {
                pinned_asset(asset)
                    .unwrap()
                    .sac_contract_id(chain.network_passphrase())
                    .unwrap()
            };
            let (usd_sac, native_sac) = (sac(&usd), sac("native"));
            let (usd, eur) = (usd.as_str(), eur.as_str());
            let (usd_sac, native_sac) = (usd_sac.as_str(), native_sac.as_str());
            let missing = |rules: &[(&str, &str, &[&str])], thresholds: &[&str]| {
                let rules: Vec<String> = rules
                    .iter()
                    .map(|(tool, decision, assets)| {
                        format!(
                            "{{ match = {{ tool = \"{tool}\" }}, decision = \"{decision}\", \
                             criteria = [{{ kind = \"asset_allowlist\", assets = {assets:?} }}] }}"
                        )
                    })
                    .collect();
                let thresholds: Vec<String> = thresholds
                    .iter()
                    .map(|asset| format!("\"{asset}\" = \"5\""))
                    .collect();
                let doc: DocumentMut = format!(
                    "rules = [{}]\n[protections]\ncross_check_thresholds = {{ {} }}\n",
                    rules.join(", "),
                    thresholds.join(", ")
                )
                .parse()
                .unwrap();
                assets_without_threshold(&doc, ProtectionRequirements::effective(chain, None))
                    .unwrap()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            };
            let paid = |assets: &[&str], thresholds: &[&str]| {
                missing(&[("stellar_pay", "allow", assets)], thresholds)
            };
            let none: [String; 0] = [];
            assert_eq!(paid(&[usd], &[]), [usd]);
            assert_eq!(paid(&[usd_sac], &[]), [usd_sac]);
            assert_eq!(paid(&["native"], &[]), none);
            assert_eq!(paid(&[native_sac], &[]), none);
            assert_eq!(missing(&[("stellar_pay", "deny", &[usd])], &[]), none);
            assert_eq!(
                missing(&[("stellar_trustline", "allow", &[usd])], &[]),
                none
            );
            assert_eq!(paid(&[usd], &[usd_sac]), none);
            assert_eq!(paid(&[usd_sac], &[usd]), none);
            assert_eq!(paid(&[CREDENTIAL_MARKER, "USD"], &[]), none);
            assert_eq!(
                missing(
                    &[
                        (
                            "stellar_pay",
                            "require_approval",
                            &["native", usd, CREDENTIAL_MARKER]
                        ),
                        ("stellar_toolset_invoke", "allow", &[usd_sac, eur]),
                    ],
                    &[]
                ),
                [usd, eur]
            );
        }
    }

    /// A finding names the index of its rule in the file, also after an entry
    /// of `rules` that is no table.
    #[test]
    #[serial_test::serial]
    fn findings_keep_the_index_of_the_rule_in_the_file() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let body: DocumentMut = "version = 2\nrules = [1, { match = { tool = \"stellar_pay\", \
                                 chain = \"stellar:testnet\" }, criteria = [], \
                                 decision = \"allow\" }]\n"
            .parse()
            .unwrap();
        let profile =
            Profile::builder_mainnet_named("operator", "https://rpc.example", "s", "a", "n", "a")
                .build();
        let outcomes = evaluate(&body, &profile, "operator");
        assert_eq!(
            outcomes[Requirement::Chain as usize].status,
            RequirementStatus::Failed {
                rules: vec![1],
                detail: "rule 1".to_owned(),
            }
        );
    }
}
