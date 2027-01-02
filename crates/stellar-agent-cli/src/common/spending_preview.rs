//! The spending preview that a command shows before it writes a policy.
//!
//! The operator sees the limits before they take effect: a preview that cannot
//! be written stops the command. A later refusal repeats a shown preview at
//! `error.details.preview` only when stderr is not a terminal.
//!
//! The preview goes to stderr as one JSON line, or as a summary table.
//! The table groups tools with the same rules and shows their differences.
//! It prints the full asset for multiple identifiers, summed bounds, differing
//! counter writers, or criteria the summary cannot model.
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

/// Rate windows count calls, independent of the payment amount.
const RATE_CAPS: &str = "rate_caps";

/// Each listed address has its own treatment, even within a single tool.
const RECIPIENTS: &str = "recipients";

/// Exhaustion can differ between assets even when each asset's tools agree.
const EXHAUSTION: &str = "unlisted_exhaustion";

/// The limits shown even when all tools agree.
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

/// Repeats a shown preview for readers without a terminal on stderr.
#[must_use]
pub(crate) fn with_shown_preview(refusal: Envelope<()>, shown: Option<&Value>) -> Envelope<()> {
    match shown {
        Some(shown) if !super::tty::stderr_is_terminal() => {
            render::with_preview_detail(refusal, shown.clone())
        }
        _ => refusal,
    }
}

/// Keep the summary after a preview if either output stream is redirected.
pub(crate) fn summary_after_preview(summary: SpendingSummary) -> Option<SpendingSummary> {
    (!super::tty::stdout_and_stderr_are_terminals()).then_some(summary)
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
        || asset
            .counters
            .iter()
            .any(|counter| matches!(counter.writers, Agreed::PerTool))
        || asset
            .bounds
            .iter()
            .chain(&asset.unlisted_bounds)
            .any(|bound| bound.summed_over_counters)
        || asset
            .tools
            .iter()
            .any(|tool| !tool.unmodeled_criteria.is_empty())
}

/// Keep the serialized values in tool order. The agreed values can exclude
/// tools that admit no unlisted payments.
struct RuleRow<'a> {
    key: &'static str,
    label: String,
    values: Vec<&'a Value>,
}

impl RuleRow<'_> {
    fn append(&self, prefix: &str, value: &Value, unit: &str, lines: &mut Vec<String>) {
        if self.key == RECIPIENTS {
            lines.push(format!("{prefix}recipient {}: {}", self.label, leaf(value)));
        } else {
            flatten(&format!("{prefix}{}", self.label), value, Some(unit), lines);
        }
    }
}

fn rule_rows<'a>(tools: &[&'a Value]) -> Vec<RuleRow<'a>> {
    // Only a table with differences needs the remaining rule fields.
    const EXTRA_KEYS: [&str; 5] = [
        "decision",
        "denies_every_call",
        RATE_CAPS,
        EXHAUSTION,
        RECIPIENTS,
    ];
    let mut rows = Vec::new();
    for key in LIMIT_KEYS.into_iter().chain(EXTRA_KEYS) {
        let field = match key {
            PERIOD_CAPS => Some("amount"),
            RATE_CAPS => Some("calls"),
            RECIPIENTS => Some("treatment"),
            _ => None,
        };
        if let Some(field) = field {
            // Align by address or window. A missing window leaves a null in its column.
            let mut positions = std::collections::HashMap::new();
            for (index, tool) in tools.iter().enumerate() {
                for (i, item) in tool[key].as_array().into_iter().flatten().enumerate() {
                    let name = element_name(item, i);
                    let position = *positions.entry(name).or_insert_with_key(|name| {
                        let label = if key == RECIPIENTS {
                            name.clone()
                        } else {
                            format!("{key}[{name}].{field}")
                        };
                        rows.push(RuleRow {
                            key,
                            label,
                            values: vec![&Value::Null; tools.len()],
                        });
                        rows.len() - 1
                    });
                    rows[position].values[index] = &item[field];
                }
            }
            if !positions.is_empty() || key == RECIPIENTS {
                continue;
            }
        }
        rows.push(RuleRow {
            key,
            label: key.to_owned(),
            values: tools.iter().map(|t| &t[key]).collect(),
        });
    }
    rows
}

fn limit_lines(
    asset: &AssetLimits,
    entry: &Value,
    per_tool_exhaustion: bool,
    lines: &mut Vec<String>,
) {
    let path = format!("limits[{}]", asset.asset);
    let unit = asset_code(&asset.asset);
    if needs_tool_details(asset) {
        flatten(&path, entry, Some(unit), lines);
        return;
    }
    let tools: Vec<_> = (0..asset.tools.len()).map(|i| &entry["tools"][i]).collect();
    let (common, differences): (Vec<_>, Vec<_>) = rule_rows(&tools)
        .into_iter()
        .partition(|row| row.values.windows(2).all(|pair| pair[0] == pair[1]));
    let prefix = format!("{path}.");
    for row in common {
        if row.key == EXHAUSTION {
            if per_tool_exhaustion {
                for (tool, value) in asset.tools.iter().zip(row.values) {
                    flatten(
                        &format!("{prefix}tools[{}].{EXHAUSTION}", tool.tool),
                        value,
                        None,
                        lines,
                    );
                }
            }
        } else if !differences.is_empty() || LIMIT_KEYS.contains(&row.key) {
            // A recipient on one list can use another list's budget even
            // when every tool denies payments to addresses on neither list.
            let value = row.values.first().copied().unwrap_or(&Value::Null);
            row.append(&prefix, value, unit, lines);
        }
    }
    if differences.is_empty() {
        return;
    }
    let mut groups: Vec<(usize, Vec<&str>)> = Vec::new();
    for (i, tool) in asset.tools.iter().enumerate() {
        if let Some((_, names)) = groups.iter_mut().find(|(first, _)| {
            differences
                .iter()
                .all(|row| row.values[*first] == row.values[i])
        }) {
            names.push(&tool.tool);
        } else {
            groups.push((i, vec![&tool.tool]));
        }
    }
    for (i, names) in groups {
        lines.push(format!("{path} for {}:", names.join(", ")));
        let start = lines.len();
        for row in &differences {
            row.append("", row.values[i], unit, lines);
        }
        for line in &mut lines[start..] {
            line.insert_str(0, "  ");
        }
    }
}

fn summary_lines(summary: &SpendingSummary, value: &Value, lines: &mut Vec<String>) {
    for key in RULE_KEYS {
        flatten(key, &value[key], None, lines);
    }
    if summary.limits.is_empty() {
        flatten("limits", &value["limits"], None, lines);
    }
    for (index, asset) in summary.limits.iter().enumerate() {
        limit_lines(
            asset,
            &value["limits"][index],
            matches!(summary.unlisted_exhaustion, Agreed::PerTool),
            lines,
        );
    }
    flatten(EXHAUSTION, &value[EXHAUSTION], None, lines);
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
    use stellar_agent_core::audit_log::test_helpers::COLLIDING_ACCOUNTS;
    use stellar_agent_core::policy::v1::presets::{
        Archetype, AuthorityStatus, DerivedSpending, PRESETS, PresetAsset, PresetInput, Treatment,
        derive, find_preset, plan, policy_body, summarize,
    };
    use stellar_agent_core::profile::caip2::{Caip2, MAINNET_PASSPHRASE};
    use stellar_agent_stablecoin::pins::USDC_MAINNET_ISSUER;

    fn usdc() -> PresetAsset {
        PresetAsset::Usdc {
            issuer: USDC_MAINNET_ISSUER.to_owned(),
        }
    }

    pub(crate) fn derived(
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
    fn different_payment_caps_keep_the_unit_in_each_block() {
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
        let (text, _) = shown(OutputFormat::Table, &summary, None);
        let path = format!("limits[{}]", summary.limits[0].asset);
        assert!(text.contains(&format!(
            "{path} for stellar_pay:\n  per_tx_cap: 0.1 USDC\n\
             {path} for stellar_pay_commit, stellar_x402_create_payment, stellar_x402_authenticated_payment:\n  per_tx_cap: 0.2 USDC\n"
        )), "{text}");
        for hidden in [
            "largest_payment",
            "bounds[",
            ".counters[",
            ".per_tx_cap: per_tool",
        ] {
            assert!(!text.contains(hidden), "{text}");
        }
    }

    fn add_criterion_copy(
        body: &mut toml_edit::DocumentMut,
        kind: &str,
        edit: impl Fn(&mut toml_edit::InlineTable),
    ) {
        for rule in body["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
            let criteria = rule["criteria"].as_array_mut().unwrap();
            let Some(mut copy) = criteria
                .iter()
                .filter_map(toml_edit::Value::as_inline_table)
                .find(|c| c["kind"].as_str() == Some(kind))
                .cloned()
            else {
                continue;
            };
            edit(&mut copy);
            criteria.push(copy);
        }
    }

    #[test]
    fn uniform_tools_show_the_budget_with_a_second_allowlist() {
        // Only payment rules get the extra list.
        const LIST_KIND: &str = "counterparty_allowlist";
        let (mut body, _) = derived("api-day", PresetAsset::Native, true, false);
        let address = COLLIDING_ACCOUNTS[0];
        add_criterion_copy(&mut body, LIST_KIND, |list| {
            list["allowlist"].as_array_mut().unwrap().push(address);
            list.remove("unlisted");
        });
        let check = |body: &toml_edit::DocumentMut| {
            let summary = summarize(body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
            let recipient = &summary.recipients.listed[0];
            assert_eq!(recipient.recipient, address);
            assert_eq!(
                recipient.treatment,
                Agreed::Uniform(Some(Treatment::Budgeted))
            );
            let limits = &summary.limits[0];
            assert_eq!(limits.unlisted_per_tx_cap, Agreed::Uniform(None));
            assert_eq!(limits.unlisted_period_cap, Agreed::Uniform(None));
            let (text, _) = shown(OutputFormat::Table, &summary, None);
            assert_eq!(
                text.lines()
                    .filter(|line| line.starts_with("limits[native].unlisted_"))
                    .collect::<Vec<_>>(),
                [
                    "limits[native].unlisted_mode: deny",
                    "limits[native].unlisted_per_tx_cap: 0.1 XLM",
                    "limits[native].unlisted_period_cap.amount: 0.5 XLM",
                    "limits[native].unlisted_period_cap.window: 1d",
                ]
            );
        };
        check(&body);
        for rule in body["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
            let criteria = rule["criteria"].as_array_mut().unwrap();
            if criteria
                .iter()
                .last()
                .and_then(toml_edit::Value::as_inline_table)
                .is_some_and(|c| c["kind"].as_str() == Some(LIST_KIND))
            {
                let copy = criteria.remove(criteria.len() - 1);
                criteria.insert(0, copy);
            }
        }
        check(&body);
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
        add_criterion_copy(&mut body, "per_period_cap", |cap| {
            cap["asset"] = contract.clone().into();
        });
        let summary = summarize(&body, MAINNET_PASSPHRASE, AuthorityStatus::Draft);
        let limits = &summary.limits[0];
        assert!(limits.counted_under_several_identifiers);
        assert!(
            limits
                .bounds
                .iter()
                .chain(&limits.unlisted_bounds)
                .all(|bound| !bound.summed_over_counters)
        );
        assert_tool_limits(&summary, "USDC");
    }

    #[test]
    fn summed_bounds_and_different_counter_writers_each_show_all_tools() {
        let (summary, _) = summary_and_plan("api-day", usdc(), true, false);
        let mut summed = summary.clone();
        summed.limits[0].unlisted_bounds[0].summed_over_counters = true;
        let text = assert_tool_limits(&summed, "USDC");
        assert!(text.contains(".summed_over_counters: yes"));
        let mut writers = summary;
        writers.limits[0].counters[0].writers = Agreed::PerTool;
        let text = assert_tool_limits(&writers, "USDC");
        assert!(text.contains(".writers: per_tool"));
        for field in [".calls:", ".counters["] {
            let mut lines = text.lines().filter(|line| line.contains(field)).peekable();
            assert!(lines.peek().is_some(), "{text}");
            assert!(lines.all(|line| !line.ends_with(" USDC")));
        }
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
    fn each_rule_difference_gets_its_own_line() {
        use stellar_agent_core::policy::v1::presets::{RecipientTreatment, ToolLimits};

        let (mut summary, _) = summary_and_plan("api-day", usdc(), true, false);
        let [common, changed] = COLLIDING_ACCOUNTS;
        for tool in &mut summary.limits[0].tools {
            tool.recipients = COLLIDING_ACCOUNTS
                .map(|address| RecipientTreatment {
                    recipient: address.into(),
                    treatment: Treatment::Allowed,
                })
                .into();
        }
        // Keep the agreed fields fixed. They need not cover every tool.
        let check = |expected: &str, change: fn(&mut ToolLimits)| {
            let mut case = summary.clone();
            change(&mut case.limits[0].tools[0]);
            let (text, _) = shown(OutputFormat::Table, &case, None);
            let path = format!("limits[{}]", case.limits[0].asset);
            assert!(text.contains(&format!(
                "{path} for stellar_pay:\n  {expected}\n{path} for stellar_pay_commit, stellar_x402_create_payment, stellar_x402_authenticated_payment:\n"
            )), "{expected}: {text}");
        };
        check("decision: require_approval", |t| {
            t.decision = "require_approval"
        });
        check("denies_every_call: yes", |t| t.denies_every_call = true);
        check("approval_above: 0.1 USDC", |t| {
            t.approval_above = Some("0.1".into())
        });
        check("period_caps[1d].amount: none", |t| {
            t.period_caps.remove(0);
        });
        check("period_caps[1d].amount: 3 USDC", |t| {
            t.period_caps[0].amount = "3".into()
        });
        check("rate_caps[1m].calls: none", |t| {
            t.rate_caps.remove(0);
        });
        check("rate_caps[1m].calls: 99", |t| t.rate_caps[0].calls = 99);
        check("total_budget: 4 USDC", |t| {
            t.total_budget = Some("4".into())
        });
        check("unlisted_mode: deny", |t| t.unlisted_mode = "deny");
        check("unlisted_per_tx_cap: none", |t| {
            t.unlisted_per_tx_cap = None
        });
        check(
            "unlisted_period_cap.amount: 1 USDC\n  unlisted_period_cap.window: 1d",
            |t| {
                t.unlisted_period_cap.as_mut().unwrap().amount = "1".into();
            },
        );
        check("unlisted_exhaustion: deny", |t| {
            t.unlisted_exhaustion = "deny"
        });
        check(
            &format!("recipient {changed}: approval_within_budget"),
            |t| {
                t.recipients[1].treatment = Treatment::ApprovalWithinBudget;
            },
        );

        summary.unlisted_exhaustion = Agreed::PerTool;
        let tools = &mut summary.limits[0].tools;
        tools[0].unlisted_exhaustion = "deny";
        tools[0].recipients[1].treatment = Treatment::Denied;
        tools[2].recipients[1].treatment = Treatment::Denied;
        let (text, _) = shown(OutputFormat::Table, &summary, None);
        let path = format!("limits[{}]", summary.limits[0].asset);
        assert!(text.contains(&format!(
            "{path}.recipient {common}: allowed\n\
             {path} for stellar_pay:\n  unlisted_exhaustion: deny\n  recipient {changed}: denied\n\
             {path} for stellar_pay_commit, stellar_x402_authenticated_payment:\n  unlisted_exhaustion: approval\n  recipient {changed}: allowed\n\
             {path} for stellar_x402_create_payment:\n  unlisted_exhaustion: approval\n  recipient {changed}: denied\n"
        )), "{text}");
        assert!(!text.contains(".tools["), "{text}");
        for shared in [
            "decision: allow",
            "denies_every_call: no",
            "rate_caps[1m].calls:",
            common,
        ] {
            assert_eq!(text.matches(shared).count(), 1, "{shared}: {text}");
        }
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
        summary.limits[0].tools[0].decision = "allow\nforged";
        summary.notes = vec!["a\u{1b}[2Jb\u{202e}c".to_owned()];
        let (text, _) = shown(OutputFormat::Table, &summary, None);
        assert!(
            text.contains("limits[XLM\\u{43e}:issuer].per_tx_cap: 0.2 XLM\\u{43e}\n"),
            "{text}"
        );
        assert!(text.contains("  decision: allow\\nforged\n"), "{text}");
        assert!(
            text.ends_with("notes[0]: a\\u{1b}[2Jb\\u{202e}c\n"),
            "{text}"
        );
    }
}
