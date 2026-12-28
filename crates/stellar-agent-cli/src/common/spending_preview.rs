//! The spending preview that a command shows before it writes a policy.
//!
//! The operator sees the limits before they take effect: a preview that cannot
//! be written stops the command. A shown preview is kept, so a later refusal can
//! repeat it at `error.details.preview`.
//!
//! The preview goes to stderr as one JSON line, or as a summary table.
//! The table prints an asset in full when rules differ:
//!
//! ```text
//! phase: before_write
//! Spending summary
//! authority_status: draft
//! limits[USDC:G...].per_tx_cap: 0.2 USDC
//! Plan
//! Floor M: 1.7 XLM
//! ```

use std::io::Write;

use serde_json::{Map, Value};
use stellar_agent_core::asset_id::asset_code;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::policy::v1::presets::{
    Agreed, AssetLimits, PresetPlan, SpendingSummary, X402_TOOLS,
};

use super::render;

const SPENDING_PREVIEW_UNWRITABLE: &str = "profile.spending_preview_unwritable";

/// Identify the rules before showing their limits.
const RULE_KEYS: [&str; 3] = ["authority_status", "policy_version", "sequence"];

/// Show planned fees even when a draft has no effective cap.
const FEE_KEYS: [&str; 4] = [
    "classic_max_fee_per_op_stroops",
    "fee_cap_status",
    "max_fee_per_classic_operation_xlm",
    "contract_transfer_fee_cap",
];

/// Each period has its window in the path, so only its amount needs a line.
const PERIOD_CAPS: &str = "period_caps";

/// Only agreed limits can stand in for the individual payment rules.
const LIMIT_KEYS: [&str; 7] = [
    "approval_above",
    "per_tx_cap",
    PERIOD_CAPS,
    "total_budget",
    "unlisted_mode",
    "unlisted_per_tx_cap",
    "unlisted_period_cap",
];

/// Only these leaves of a limit are amounts, including in the per-tool form.
const AMOUNT_FIELDS: [&str; 7] = [
    "approval_above",
    "per_tx_cap",
    "total_budget",
    "unlisted_per_tx_cap",
    "largest_payment",
    "unlisted_largest_payment",
    "amount",
];

/// The order of the table lines for [`PresetPlan`].
const PLAN_KEYS: [&str; 17] = [
    "preset",
    "asset",
    "tolerated_loss",
    "unattended_days",
    "typical_payment",
    "even_daily_spend",
    "expected_spend_fit",
    "typical_use",
    "operating_balance",
    "protocol_minimum_xlm",
    "balance_floor_xlm",
    "recommended_balance_xlm",
    "recommended_funding_xlm",
    "fee_allowance_xlm",
    "worst_case_asset",
    "funding_condition",
    "assumptions",
];

/// The fields that can name an array element in a table path. The first one
/// that holds a string wins.
const ELEMENT_NAMES: [&str; 2] = ["tool", "recipient"];

/// Adds the preview to a refusal, once one was shown.
#[must_use]
pub(crate) fn with_shown_preview(refusal: Envelope<()>, shown: Option<&Value>) -> Envelope<()> {
    match shown {
        Some(shown) => render::with_preview_detail(refusal, shown.clone()),
        None => refusal,
    }
}

fn unwritable(error: &dyn std::fmt::Display) -> (&'static str, String) {
    (
        SPENDING_PREVIEW_UNWRITABLE,
        format!(
            "the spending preview could not be written to stderr: {error}; nothing was written"
        ),
    )
}

/// Writes text of the preview and flushes it, so that the operator sees it
/// before the next step.
///
/// # Errors
///
/// [`SPENDING_PREVIEW_UNWRITABLE`] with the I/O error.
pub(crate) fn write_preview_text(
    out: &mut dyn Write,
    text: &str,
) -> Result<(), (&'static str, String)> {
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| unwritable(&e))
}

pub(crate) struct SpendingPreview<'a> {
    pub(crate) out: &'a mut dyn Write,
    shown: Option<Value>,
}

impl<'a> SpendingPreview<'a> {
    pub(crate) fn new(out: &'a mut dyn Write) -> Self {
        Self { out, shown: None }
    }

    /// `None` until a preview was written and flushed.
    pub(crate) fn shown(&self) -> Option<&Value> {
        self.shown.as_ref()
    }

    /// Shows the preview. The caller must not write its policy on an error.
    ///
    /// # Errors
    ///
    /// [`SPENDING_PREVIEW_UNWRITABLE`] with the I/O error.
    pub(crate) fn show(
        &mut self,
        summary: Option<&SpendingSummary>,
        plan: Option<&PresetPlan>,
        format: OutputFormat,
    ) -> Result<(), (&'static str, String)> {
        self.show_with(summary, plan, &[], format).map(|_| ())
    }

    /// [`Self::show`] with extra JSON fields. The table leaves them out, so the
    /// caller must show them itself.
    ///
    /// # Errors
    ///
    /// [`SPENDING_PREVIEW_UNWRITABLE`] with the I/O error.
    pub(crate) fn show_with(
        &mut self,
        summary: Option<&SpendingSummary>,
        plan: Option<&PresetPlan>,
        extra: &[(&'static str, Value)],
        format: OutputFormat,
    ) -> Result<Value, (&'static str, String)> {
        let mut value = Map::new();
        value.insert("phase".to_owned(), Value::from("before_write"));
        value.insert(
            "spending_summary".to_owned(),
            serde_json::to_value(summary).map_err(|e| unwritable(&e))?,
        );
        if let Some(plan) = plan {
            value.insert(
                "plan".to_owned(),
                serde_json::to_value(plan).map_err(|e| unwritable(&e))?,
            );
        }
        for (key, extra) in extra {
            value.insert((*key).to_owned(), extra.clone());
        }
        let value = Value::Object(value);
        let text = match format {
            OutputFormat::Table => table(summary, &value),
            _ => {
                let json = serde_json::to_string(&value).map_err(|e| unwritable(&e))?;
                format!("{}\n", render::escape_json_format_characters(&json))
            }
        };
        write_preview_text(self.out, &text)?;
        self.shown = Some(value.clone());
        Ok(value)
    }
}

fn table(summary: Option<&SpendingSummary>, preview: &Value) -> String {
    let mut lines = vec!["phase: before_write".to_owned()];
    lines.push("Spending summary".to_owned());
    if let Some(summary) = summary {
        summary_lines(summary, &preview["spending_summary"], &mut lines);
    } else {
        lines.push(leaf(&Value::Null));
    }
    if let Some(plan) = preview.get("plan") {
        lines.push("Plan".to_owned());
        let asset = plan.get("asset").and_then(Value::as_str).unwrap_or("");
        for (key, value) in ordered(plan, &PLAN_KEYS) {
            match key {
                "operating_balance" => {
                    lines.push(format!("Operating balance: {} {asset}", leaf(value)));
                }
                "balance_floor_xlm" => lines.push(format!("Floor M: {} XLM", leaf(value))),
                "recommended_balance_xlm" => {
                    lines.push(format!("Recommended balance R: {} XLM", leaf(value)));
                }
                _ => flatten(key, value, None, &mut lines),
            }
        }
    }
    render::preview_lines(&lines, render::signing_detail_for_terminal)
}

fn needs_tool_details(asset: &AssetLimits) -> bool {
    asset.counted_under_several_identifiers
        || matches!(asset.per_tx_cap, Agreed::PerTool)
        || matches!(asset.largest_payment, Agreed::PerTool)
        || matches!(asset.unlisted_largest_payment, Agreed::PerTool)
        || matches!(asset.total_budget, Agreed::PerTool)
        || matches!(asset.approval_above, Agreed::PerTool)
        || matches!(asset.unlisted_mode, Agreed::PerTool)
        || matches!(asset.unlisted_per_tx_cap, Agreed::PerTool)
        || matches!(asset.unlisted_period_cap, Agreed::PerTool)
        || asset
            .period_caps
            .iter()
            .any(|cap| matches!(cap.amount, Agreed::PerTool))
        || asset.counters.iter().any(|counter| {
            matches!(counter.limit, Agreed::PerTool) || matches!(counter.writers, Agreed::PerTool)
        })
        || asset
            .bounds
            .iter()
            .chain(&asset.unlisted_bounds)
            .any(|bound| bound.summed_over_counters || matches!(bound.amount, Agreed::PerTool))
        || asset
            .tools
            .iter()
            .any(|tool| !tool.unmodeled_criteria.is_empty())
        || asset.tools.windows(2).any(|pair| {
            pair[0].decision != pair[1].decision
                || pair[0].denies_every_call != pair[1].denies_every_call
        })
}

fn summary_lines(summary: &SpendingSummary, value: &Value, lines: &mut Vec<String>) {
    for key in RULE_KEYS {
        flatten(key, &value[key], None, lines);
    }
    if summary.limits.is_empty() {
        flatten("limits", &value["limits"], None, lines);
    }
    for (index, asset) in summary.limits.iter().enumerate() {
        let path = format!("limits[{}]", asset.asset);
        let entry = &value["limits"][index];
        let unit = Some(asset_code(&asset.asset));
        if needs_tool_details(asset) {
            flatten(&path, entry, unit, lines);
            continue;
        }
        for key in LIMIT_KEYS {
            let field = format!("{path}.{key}");
            if key == PERIOD_CAPS && !asset.period_caps.is_empty() {
                for (i, cap) in asset.period_caps.iter().enumerate() {
                    flatten(
                        &format!("{field}[{}].amount", cap.window),
                        &entry[key][i]["amount"],
                        unit,
                        lines,
                    );
                }
            } else {
                flatten(&field, &entry[key], unit, lines);
            }
        }
        if matches!(summary.unlisted_exhaustion, Agreed::PerTool) {
            for (i, tool) in asset.tools.iter().enumerate() {
                flatten(
                    &format!("{path}.tools[{}].unlisted_exhaustion", tool.tool),
                    &entry["tools"][i]["unlisted_exhaustion"],
                    None,
                    lines,
                );
            }
        }
    }
    flatten(
        "unlisted_exhaustion",
        &value["unlisted_exhaustion"],
        None,
        lines,
    );
    flatten(
        "balance_floor_xlm",
        &value["balance_floor_xlm"],
        None,
        lines,
    );
    // The agreed floor omits tools with no floor.
    if matches!(summary.balance_floor_xlm, Agreed::PerTool)
        || summary.balance_floors.iter().any(|floor| {
            (floor.floor_xlm.is_some() || !X402_TOOLS.contains(&floor.tool.as_str()))
                && floor.floor_xlm.as_deref() != summary.balance_floor_xlm.as_deref()
        })
    {
        flatten("balance_floors", &value["balance_floors"], None, lines);
    }
    for key in FEE_KEYS {
        flatten(key, &value[key], None, lines);
    }
    flatten("notes", &value["notes"], None, lines);
}

fn ordered<'v>(value: &'v Value, order: &[&'static str]) -> Vec<(&'v str, &'v Value)> {
    let Some(map) = value.as_object() else {
        return Vec::new();
    };
    let mut entries: Vec<(&str, &Value)> = order
        .iter()
        .filter_map(|key| map.get(*key).map(|child| (*key, child)))
        .collect();
    entries.extend(
        map.iter()
            .filter(|(key, _)| !order.contains(&key.as_str()))
            .map(|(key, child)| (key.as_str(), child)),
    );
    entries
}

fn flatten(path: &str, value: &Value, unit: Option<&str>, lines: &mut Vec<String>) {
    match value {
        Value::Object(map) if map.len() == 1 && map.contains_key("uniform") => {
            flatten(path, &map["uniform"], unit, lines);
        }
        Value::Object(map) if !map.is_empty() => {
            for (key, child) in map {
                flatten(
                    &format!("{path}.{key}"),
                    child,
                    unit.filter(|_| key != "counters"),
                    lines,
                );
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                flatten(
                    &format!("{path}[{}]", element_name(item, index)),
                    item,
                    unit,
                    lines,
                );
            }
        }
        _ => {
            let mut text = leaf(value);
            if let Some(unit) = unit
                && path
                    .rsplit('.')
                    .next()
                    .is_some_and(|field| AMOUNT_FIELDS.contains(&field))
                && value.is_string()
                && value != "per_tool"
            {
                text.push(' ');
                text.push_str(unit);
            }
            lines.push(format!("{path}: {text}"));
        }
    }
}

/// Falls back to `window` for an element without an identifier, then to the
/// index.
fn element_name(item: &Value, index: usize) -> String {
    let field = |key: &str| item.get(key).and_then(Value::as_str);
    ELEMENT_NAMES
        .iter()
        .find_map(|key| field(key))
        .or_else(|| {
            item.get("identifier")
                .is_none()
                .then(|| field("window"))
                .flatten()
        })
        .map_or_else(|| index.to_string(), str::to_owned)
}

fn leaf(value: &Value) -> String {
    match value {
        Value::Null => "none".to_owned(),
        Value::Bool(true) => "yes".to_owned(),
        Value::Bool(false) => "no".to_owned(),
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) if items.is_empty() => "none".to_owned(),
        Value::Object(map) if map.is_empty() => "none".to_owned(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

#[cfg(test)]
pub(crate) fn assert_short_preview(text: &str) {
    // About 50 lines cover a preset. Leave some room while fitting on one screen.
    const MAX_PRESET_TABLE_LINES: usize = 60;
    assert!(text.lines().count() <= MAX_PRESET_TABLE_LINES, "{text}");
    assert!(
        text.contains("].per_tx_cap: ") && text.contains("\nRecommended balance R: "),
        "{text}"
    );
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::common::render::FailingWriter;
    use stellar_agent_core::policy::v1::presets::{
        Archetype, AuthorityStatus, DerivedSpending, PRESETS, PresetAsset, PresetInput, derive,
        find_preset, plan, policy_body, summarize,
    };
    use stellar_agent_core::profile::caip2::{Caip2, MAINNET_PASSPHRASE};
    use stellar_agent_stablecoin::pins::USDC_MAINNET_ISSUER;

    fn usdc() -> PresetAsset {
        PresetAsset::Usdc {
            issuer: USDC_MAINNET_ISSUER.to_owned(),
        }
    }

    fn derived(
        name: &str,
        asset: PresetAsset,
        unlisted_budget: bool,
        total_budget: bool,
    ) -> (toml_edit::DocumentMut, DerivedSpending) {
        let preset = find_preset(name).unwrap();
        let native = asset == PresetAsset::Native;
        let spending = derive(&PresetInput {
            preset,
            asset,
            tolerated_loss_stroops: native.then_some(preset.tolerated_loss_stroops),
            typical_payment_stroops: native.then_some(preset.typical_payment_stroops),
            unlisted_budget,
            total_budget,
        })
        .unwrap();
        let body = policy_body("agent", Caip2::Mainnet, &spending)
            .parse()
            .unwrap();
        (body, spending)
    }

    fn summary_and_plan(
        name: &str,
        asset: PresetAsset,
        unlisted_budget: bool,
        total_budget: bool,
    ) -> (SpendingSummary, PresetPlan) {
        let (body, spending) = derived(name, asset, unlisted_budget, total_budget);
        (
            summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft),
            plan(&spending),
        )
    }

    pub(crate) fn shown(
        format: OutputFormat,
        summary: &SpendingSummary,
        plan: Option<&PresetPlan>,
    ) -> (String, Value) {
        let mut out = Vec::new();
        let mut preview = SpendingPreview::new(&mut out);
        preview.show(Some(summary), plan, format).unwrap();
        let value = preview.shown().unwrap().clone();
        (String::from_utf8(out).unwrap(), value)
    }

    #[test]
    fn both_formats_keep_the_full_preview() {
        let (summary, plan) = summary_and_plan("api-day", usdc(), true, false);
        let expected =
            serde_json::json!({"phase":"before_write","spending_summary":summary,"plan":plan});
        for format in [OutputFormat::Table, OutputFormat::Json] {
            let (text, kept) = shown(format, &summary, Some(&plan));
            assert_eq!(kept, expected);
            if matches!(format, OutputFormat::Json) {
                assert_eq!(text.lines().count(), 1);
                assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
            }
        }
    }

    #[test]
    fn presets_fit_one_screen_with_limits_notes_and_plan() {
        for preset in PRESETS {
            for (asset, total) in [
                (usdc(), false),
                (usdc(), true),
                (PresetAsset::Native, false),
                (PresetAsset::Native, true),
            ] {
                let unlisted = preset.archetype == Archetype::Api;
                let (summary, plan) = summary_and_plan(preset.name, asset, unlisted, total);
                let (text, _) = shown(OutputFormat::Table, &summary, Some(&plan));
                assert_short_preview(&text);
                let limits = &summary.limits[0];
                let path = format!("limits[{}]", limits.asset);
                let unit = if limits.asset == "native" {
                    "XLM"
                } else {
                    "USDC"
                };
                let amount = |value: Option<&str>| {
                    value.map_or_else(|| "none".to_owned(), |v| format!("{v} {unit}"))
                };
                let mut expected = vec![
                    "phase: before_write".to_owned(),
                    "Spending summary".to_owned(),
                    "authority_status: draft".to_owned(),
                    "policy_version: 2".to_owned(),
                    "sequence: 1".to_owned(),
                    format!(
                        "{path}.approval_above: {}",
                        amount(limits.approval_above.as_deref())
                    ),
                    format!(
                        "{path}.per_tx_cap: {} {unit}",
                        limits.per_tx_cap.uniform().unwrap()
                    ),
                ];
                for cap in &limits.period_caps {
                    expected.push(format!(
                        "{path}.period_caps[{}].amount: {} {unit}",
                        cap.window,
                        cap.amount.uniform().unwrap()
                    ));
                }
                expected.extend([
                    format!(
                        "{path}.total_budget: {}",
                        amount(limits.total_budget.as_deref())
                    ),
                    format!(
                        "{path}.unlisted_mode: {}",
                        limits.unlisted_mode.uniform().unwrap()
                    ),
                    format!(
                        "{path}.unlisted_per_tx_cap: {}",
                        amount(limits.unlisted_per_tx_cap.as_deref())
                    ),
                ]);
                if unlisted {
                    let cap = limits.unlisted_period_cap.uniform().unwrap();
                    expected.push(format!(
                        "{path}.unlisted_period_cap.amount: {} {unit}",
                        cap.amount
                    ));
                    expected.push(format!("{path}.unlisted_period_cap.window: {}", cap.window));
                } else {
                    expected.push(format!("{path}.unlisted_period_cap: none"));
                }
                expected.extend([
                    format!(
                        "unlisted_exhaustion: {}",
                        summary.unlisted_exhaustion.uniform().unwrap_or(&"none")
                    ),
                    format!("balance_floor_xlm: {}", plan.balance_floor_xlm),
                    "classic_max_fee_per_op_stroops: 10000".to_owned(),
                    "fee_cap_status: planned".to_owned(),
                    "max_fee_per_classic_operation_xlm: 0.001".to_owned(),
                    "contract_transfer_fee_cap.configured_stroops: 1000000".to_owned(),
                    "contract_transfer_fee_cap.effective_stroops: none".to_owned(),
                    "contract_transfer_fee_cap.status: requires_signature".to_owned(),
                ]);
                for (i, note) in summary.notes.iter().enumerate() {
                    expected.push(format!("notes[{i}]: {note}"));
                }
                expected.extend([
                    "Plan".to_owned(),
                    format!("preset: {}", plan.preset),
                    format!("asset: {}", plan.asset),
                    format!("tolerated_loss: {}", plan.tolerated_loss),
                    format!("unattended_days: {}", plan.unattended_days),
                    format!("typical_payment: {}", plan.typical_payment),
                    format!("even_daily_spend: {}", plan.even_daily_spend),
                    format!("expected_spend_fit: {}", plan.expected_spend_fit),
                ]);
                if plan.typical_use.is_empty() {
                    expected.push("typical_use: none".to_owned());
                }
                for (i, usage) in plan.typical_use.iter().enumerate() {
                    expected.push(format!("typical_use[{i}]: {usage}"));
                }
                expected.extend([
                    format!(
                        "Operating balance: {} {}",
                        plan.operating_balance, plan.asset
                    ),
                    format!("protocol_minimum_xlm: {}", plan.protocol_minimum_xlm),
                    format!("Floor M: {} XLM", plan.balance_floor_xlm),
                    format!(
                        "Recommended balance R: {} XLM",
                        plan.recommended_balance_xlm
                    ),
                    format!(
                        "recommended_funding_xlm: {}",
                        plan.recommended_funding_xlm.as_deref().unwrap_or("none")
                    ),
                    format!("fee_allowance_xlm: {}", plan.fee_allowance_xlm),
                    format!("worst_case_asset: {}", plan.worst_case_asset),
                    format!("funding_condition: {}", plan.funding_condition),
                ]);
                for (i, assumption) in plan.assumptions.iter().enumerate() {
                    expected.push(format!("assumptions[{i}]: {assumption}"));
                }
                assert_eq!(text.lines().collect::<Vec<_>>(), expected);
            }
        }
    }

    #[test]
    fn absent_limits_are_explicit() {
        let (summary, _) = summary_and_plan("api-day", usdc(), false, false);
        let (text, _) = shown(OutputFormat::Table, &summary, None);
        for line in [
            "approval_above: none",
            "total_budget: none",
            "unlisted_mode: deny",
            "unlisted_per_tx_cap: none",
            "unlisted_period_cap: none",
        ] {
            assert!(text.contains(&format!("].{line}\n")), "{text}");
        }
        let empty = summarize(
            &toml_edit::DocumentMut::new(),
            MAINNET_PASSPHRASE,
            AuthorityStatus::Draft,
        );
        assert!(
            shown(OutputFormat::Table, &empty, None)
                .0
                .contains("\nlimits: none\n")
        );
    }

    fn assert_tool_limits(summary: &SpendingSummary, unit: &str) -> String {
        let limits = &summary.limits[0];
        let (text, _) = shown(OutputFormat::Table, summary, None);
        for tool in &limits.tools {
            let path = format!("limits[{}].tools[{}]", limits.asset, tool.tool);
            assert!(
                text.contains(&format!(
                    "{path}.per_tx_cap: {} {}\n",
                    tool.per_tx_cap.as_ref().unwrap(),
                    unit
                )),
                "{text}"
            );
            assert!(
                text.contains(&format!("{path}.decision: {}\n", tool.decision)),
                "{text}"
            );
        }
        for id in &limits.identifiers {
            assert!(text.contains(&format!(".identifier: {id}\n")));
        }
        text
    }

    #[test]
    fn different_payment_caps_show_all_tools() {
        let (mut body, _) = derived("api-day", usdc(), false, false);
        let cap = body["rules"][0]["criteria"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|c| c.as_inline_table().unwrap()["kind"].as_str() == Some("per_tx_cap"))
            .unwrap();
        cap.as_inline_table_mut().unwrap()["max_stroops"] = "1000000".into();
        let summary = summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        assert_eq!(summary.limits[0].per_tx_cap, Agreed::PerTool);
        let text = assert_tool_limits(&summary, "USDC");
        assert!(text.contains(".per_tx_cap: per_tool\n"));
        for field in [".calls:", ".counters["] {
            let mut lines = text.lines().filter(|line| line.contains(field)).peekable();
            assert!(lines.peek().is_some(), "{text}");
            assert!(lines.all(|line| !line.ends_with(" USDC")));
        }
    }

    #[test]
    fn multiple_identifiers_show_all_tools() {
        use stellar_agent_core::asset_id::CanonicalAsset;

        let (mut body, _) = derived("api-day", usdc(), false, false);
        let classic = format!("USDC:{USDC_MAINNET_ISSUER}");
        let contract = CanonicalAsset::parse_threshold_key(&classic)
            .unwrap()
            .sac_contract_id(MAINNET_PASSPHRASE)
            .unwrap();
        // Shared rate counters would couple the two groups of period caps.
        for rule in body["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
            rule["criteria"].as_array_mut().unwrap().retain(|c| {
                matches!(
                    c.as_inline_table().unwrap()["kind"].as_str(),
                    Some("per_tx_cap" | "per_period_cap")
                )
            });
        }
        let first = body["rules"][0]["criteria"].as_array_mut().unwrap();
        for cap in first.iter_mut() {
            cap.as_inline_table_mut().unwrap()["asset"] = contract.clone().into();
        }
        let summary = summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        let limits = &summary.limits[0];
        assert!(limits.counted_under_several_identifiers);
        assert!(limits.bounds.iter().any(|b| b.summed_over_counters));
        let text = assert_tool_limits(&summary, &contract);
        assert!(text.contains(".bounds[1d].summed_over_counters: yes"));
    }

    #[test]
    fn denied_calls_show_all_tools() {
        let (mut summary, _) = summary_and_plan("api-day", usdc(), true, false);
        // Isolate this flag from differences in the computed bounds.
        summary.limits[0].tools[0].denies_every_call = true;
        let text = assert_tool_limits(&summary, "USDC");
        assert!(text.contains(".tools[stellar_pay].denies_every_call: yes"));
        for field in [
            "largest_payment",
            "unlisted_largest_payment",
            "bounds[1d].amount",
            "unlisted_bounds[1d].amount",
        ] {
            let prefix = format!(".tools[stellar_pay].{field}: ");
            assert!(
                text.lines()
                    .any(|line| line.contains(&prefix) && line.ends_with(" USDC")),
                "{field}: {text}"
            );
        }
    }

    #[test]
    fn unmodeled_criteria_show_all_tools() {
        let (body, _) = derived("api-day", usdc(), true, false);
        let edited = body.to_string().replace("C_ACCOUNT", "KNOWN_ISSUER");
        let summary = summarize(
            &edited.parse().unwrap(),
            MAINNET_PASSPHRASE,
            AuthorityStatus::Draft,
        );
        let text = assert_tool_limits(&summary, "USDC");
        assert!(text.contains(".unmodeled_criteria[0]: counterparty_allowlist.kinds"));
    }

    #[test]
    fn different_decisions_show_all_tools() {
        let (mut body, _) = derived("api-day", usdc(), false, false);
        body["rules"][0]["decision"] = toml_edit::value("require_approval");
        let summary = summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        assert_tool_limits(&summary, "USDC");
    }

    #[test]
    fn missing_floor_is_visible_beside_the_agreed_floor() {
        let (mut body, _) = derived("api-day", usdc(), false, false);
        body["rules"][0]["criteria"]
            .as_array_mut()
            .unwrap()
            .retain(|c| c.as_inline_table().unwrap()["kind"].as_str() != Some("balance_floor"));
        let summary = summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        let (text, _) = shown(OutputFormat::Table, &summary, None);
        assert!(
            text.contains("balance_floors[stellar_pay].floor_xlm: none\n"),
            "{text}"
        );
        assert!(text.contains("balance_floors[stellar_pay_commit].floor_xlm: 1.7\n"));
    }

    #[test]
    fn lower_payment_and_x402_floors_are_visible() {
        for tool in ["stellar_pay", X402_TOOLS[0]] {
            let (mut body, _) = derived("api-day", usdc(), false, false);
            let rules = body["rules"].as_array_of_tables_mut().unwrap();
            let rule = rules
                .iter_mut()
                .find(|r| r["match"]["tool"].as_str() == Some(tool))
                .unwrap();
            let criteria = rule["criteria"].as_array_mut().unwrap();
            criteria
                .retain(|c| c.as_inline_table().unwrap()["kind"].as_str() != Some("balance_floor"));
            criteria.push(
                r#"{ kind = "balance_floor", min_stroops = "10000000" }"#
                    .parse::<toml_edit::Value>()
                    .unwrap(),
            );
            let summary = summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
            let (text, _) = shown(OutputFormat::Table, &summary, None);
            assert!(
                text.contains(&format!("balance_floors[{tool}].floor_xlm: 1\n")),
                "{text}"
            );
            assert!(text.contains("balance_floors[stellar_pay_commit].floor_xlm: 1.7\n"));
        }
    }

    #[test]
    fn exhaustion_can_differ_across_uniform_assets() {
        let (mut body, _) = derived("api-day", usdc(), true, false);
        let (native, _) = derived("api-day", PresetAsset::Native, false, false);
        body["rules"][0] = native["rules"][0].clone();
        body["rules"][0]["criteria"]
            .as_array_mut()
            .unwrap()
            .retain(|c| {
                c.as_inline_table().unwrap()["kind"].as_str() != Some("counterparty_allowlist")
            });
        let summary = summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        assert_eq!(summary.unlisted_exhaustion, Agreed::PerTool);
        let (text, _) = shown(OutputFormat::Table, &summary, None);
        for asset in &summary.limits {
            for tool in &asset.tools {
                assert!(
                    text.contains(&format!(
                        "limits[{}].tools[{}].unlisted_exhaustion: {}\n",
                        asset.asset, tool.tool, tool.unlisted_exhaustion
                    )),
                    "{text}"
                );
            }
        }
    }

    /// Without a plan, neither form carries one, and a summary of `None`
    /// reads as `null` and `none`.
    #[test]
    fn preview_without_plan_or_summary() {
        let (summary, _) = summary_and_plan("api-day", usdc(), true, false);
        let (json, value) = shown(OutputFormat::Json, &summary, None);
        assert!(value.get("plan").is_none());
        assert!(!json.contains("\"plan\""));
        let mut out = Vec::new();
        let mut preview = SpendingPreview::new(&mut out);
        preview.show(None, None, OutputFormat::Table).unwrap();
        assert_eq!(
            preview.shown(),
            Some(&serde_json::json!({"phase": "before_write", "spending_summary": null}))
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "phase: before_write\nSpending summary\nnone\n"
        );
    }

    /// A failed write or flush refuses with the preview code and records
    /// nothing.
    #[test]
    fn preview_write_failure_is_reported() {
        let (summary, plan) = summary_and_plan("api-day", usdc(), false, true);
        for format in [OutputFormat::Json, OutputFormat::Table] {
            for writer in [FailingWriter::Write, FailingWriter::Flush] {
                let mut out = writer;
                let mut preview = SpendingPreview::new(&mut out);
                let (code, message) = preview
                    .show(Some(&summary), Some(&plan), format)
                    .unwrap_err();
                assert_eq!(code, SPENDING_PREVIEW_UNWRITABLE);
                assert_eq!(code, "profile.spending_preview_unwritable");
                assert!(
                    message.starts_with("the spending preview could not be written to stderr: ")
                        && message.ends_with("; nothing was written"),
                    "{message}"
                );
                assert!(preview.shown().is_none(), "{writer:?}");
            }
        }
    }

    /// `show` writes the line of `show_with` without extra pairs, and an
    /// extra pair joins the JSON line only.
    #[test]
    fn show_keeps_its_output() {
        let (summary, plan) = summary_and_plan("api-day", usdc(), false, true);
        let expected = format!(
            "{}\n",
            render::escape_json_format_characters(
                &serde_json::to_string(&serde_json::json!({
                    "phase": "before_write",
                    "spending_summary": summary,
                    "plan": plan,
                }))
                .unwrap()
            )
        );
        let mut out = Vec::new();
        SpendingPreview::new(&mut out)
            .show(Some(&summary), Some(&plan), OutputFormat::Json)
            .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), expected);

        let extra = [("edit_scope", serde_json::json!([{"rule": 0}]))];
        let mut out = Vec::new();
        let mut preview = SpendingPreview::new(&mut out);
        let shown = preview
            .show_with(Some(&summary), None, &extra, OutputFormat::Json)
            .unwrap();
        assert_eq!(shown["edit_scope"], extra[0].1);
        assert_eq!(preview.shown(), Some(&shown));
        let mut table = Vec::new();
        SpendingPreview::new(&mut table)
            .show_with(Some(&summary), None, &extra, OutputFormat::Table)
            .unwrap();
        let mut plain = Vec::new();
        SpendingPreview::new(&mut plain)
            .show(Some(&summary), None, OutputFormat::Table)
            .unwrap();
        assert_eq!(table, plain);
    }

    /// Every table line is printable ASCII, whatever the values hold.
    #[test]
    fn table_lines_are_sanitized() {
        let (mut summary, _) = summary_and_plan("api-day", usdc(), true, false);
        summary.limits[0].asset = "XLM\u{43e}:issuer".into();
        summary.notes = vec!["a\u{1b}[2Jb\u{202e}c".to_owned()];
        let (text, _) = shown(OutputFormat::Table, &summary, None);
        assert!(
            text.contains("limits[XLM\\u{43e}:issuer].per_tx_cap: 0.2 XLM\\u{43e}\n"),
            "{text}"
        );
        assert!(
            text.ends_with("notes[0]: a\\u{1b}[2Jb\\u{202e}c\n"),
            "{text}"
        );
    }
}
