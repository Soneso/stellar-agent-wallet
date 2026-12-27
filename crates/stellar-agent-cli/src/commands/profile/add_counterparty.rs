//! `stellar-agent profile policy add-counterparty` adds one payment recipient
//! to the policy of a profile.

use super::policy_authoring::{Edit, EditCommand, Failure, Start};
use crate::common::help;
use clap::Args;
use serde_json::Value;
use stellar_agent_core::policy::v1::presets::{
    RecipientAddition, RecipientEdit, RecipientForm, RecipientRefusal, RuleScope,
    add_payment_recipient, classify_recipient,
};
use stellar_agent_core::policy::v1::protected_minimum::PROTECTED_VALUE_OUT_TOOLS;

/// The note for a W recipient. The output adds the `Note: ` prefix.
const W_NOTE: &str =
    "the wallet does not pay W destinations yet; this entry takes effect when it does.";
pub(super) const HINT_WITH_TOOLS: &str = "Add the other payment tools the rule governs with --tool, or run \
                               without --tool to edit with the scope the preview states.";
pub(super) const HINT_WITHOUT_TOOLS: &str =
    "Select one payment tool with --tool to edit only the lists of its rule.";

#[derive(Debug, Args)]
pub(super) struct AddCounterpartyArgs {
    #[arg(long, value_name = "NAME", help = help::PROFILE_REQUIRED)]
    pub(super) profile: String,

    /// Address to allow: G, M, C or W.
    #[arg(long, value_name = "ADDRESS")]
    pub(super) recipient: String,

    /// Payment tool that may pay the address. Repeat the option for more. Default: all of them.
    #[arg(
        long = "tool",
        value_name = "TOOL",
        value_parser = clap::builder::PossibleValuesParser::new(PROTECTED_VALUE_OUT_TOOLS.iter().copied())
    )]
    pub(super) tools: Vec<String>,
}

#[derive(serde::Serialize)]
pub(super) struct RecipientFields {
    recipient: String,
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    covered_by: Option<String>,
    kinds_added: Vec<usize>,
    split_rules: Vec<usize>,
    edit_scope: Value,
    ungated_tools: Vec<String>,
    denied_tools: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_sequence: Option<i64>,
}

impl EditCommand for AddCounterpartyArgs {
    type Input = RecipientForm;
    type Fields = RecipientFields;
    const LABEL: &'static str = "profile-policy-add-counterparty";
    const LOG: &'static str = "add-counterparty adds a payment recipient to";

    fn profile(&self) -> &str {
        &self.profile
    }

    fn validate(&self) -> Result<Self::Input, Failure> {
        classify_recipient(&self.recipient)
            .map_err(|e| recipient_failure(&e, !self.tools.is_empty()))
    }

    fn edit(&self, form: RecipientForm, start: &Start) -> Result<Edit<Self::Fields>, Failure> {
        let tools: Vec<&str> = self.tools.iter().map(String::as_str).collect();
        let change = add_payment_recipient(
            &start.raw,
            &start.profile.network_passphrase,
            &self.recipient,
            &tools,
        )
        .map_err(|e| recipient_failure(&e, !tools.is_empty()))?;
        let mut fields = RecipientFields {
            recipient: self.recipient.clone(),
            kind: form.kind,
            covered_by: None,
            kinds_added: Vec::new(),
            split_rules: Vec::new(),
            edit_scope: Value::Null,
            ungated_tools: Vec::new(),
            denied_tools: Vec::new(),
            owner_address: None,
            previous_sequence: None,
        };
        let (body, confirmation, updated_rules) = match change {
            RecipientEdit::Listed(listed) => {
                fields.covered_by = Some(listed.covered_by);
                fields.edit_scope = edit_scope(&listed.scope);
                fields.ungated_tools = listed.ungated_tools;
                fields.denied_tools = listed.denied_tools;
                (None, String::new(), Vec::new())
            }
            RecipientEdit::Added(edited) => {
                let text = addition_text(&self.recipient, &start.profile_name, &edited);
                fields.kinds_added = edited.kinds_added;
                fields.split_rules = edited.split_rules;
                fields.edit_scope = edit_scope(&edited.scope);
                fields.ungated_tools = edited.ungated_tools;
                fields.denied_tools = edited.denied_tools;
                (Some(edited.body), text, edited.updated_rules)
            }
        };
        Ok(Edit {
            body,
            confirmation,
            updated_rules,
            preview: ("edit_scope", fields.edit_scope.clone()),
            fields,
            destination_note: form.muxed_contract.then_some(W_NOTE),
            warnings: Vec::new(),
        })
    }

    fn signed(
        fields: &mut RecipientFields,
        owner: String,
        previous_sequence: Option<i64>,
    ) -> Option<Vec<String>> {
        fields.owner_address = Some(owner);
        fields.previous_sequence = previous_sequence;
        None
    }
}

/// The code and text of a refused edit. An ambiguous one also names the option
/// that resolves it.
fn recipient_failure(refusal: &RecipientRefusal, tools_given: bool) -> Failure {
    let mut text = refusal.to_string();
    if refusal.code() == "profile.policy_counterparty_ambiguous" {
        text.push(' ');
        text.push_str(if tools_given {
            HINT_WITH_TOOLS
        } else {
            HINT_WITHOUT_TOOLS
        });
    }
    (refusal.code(), text)
}

/// The edited rules, as shown in the preview and in the result.
fn edit_scope(scope: &[RuleScope]) -> Value {
    Value::Array(
        scope
            .iter()
            .map(|rule| {
                serde_json::json!({
                    "rule": rule.rule,
                    "tools": rule.tools,
                    "wildcard": rule.wildcard,
                })
            })
            .collect(),
    )
}

/// What the owner is about to sign, in plain lines for the terminal.
///
/// The rules and tools come from `edited`, like the body that is signed. The
/// rule numbers are those of the JSON preview.
fn addition_text(recipient: &str, profile_name: &str, edited: &RecipientAddition) -> String {
    let mut lines = vec![format!(
        "You add {recipient} as a recipient to the rules of profile {profile_name}:"
    )];
    // The scope also holds target rules without an address allowlist, which do
    // not change.
    let changed = edited
        .scope
        .iter()
        .filter(|scope| edited.updated_rules.contains(&scope.rule));
    lines.extend(changed.map(|scope| {
        let tools = if scope.wildcard {
            "every tool that reaches this rule".to_owned()
        } else {
            scope.tools.join(", ")
        };
        format!("  rule {}: {tools}", scope.rule)
    }));
    lines.extend(
        edited
            .ungated_tools
            .iter()
            .map(|tool| format!("  {tool}: its first matching rule has no address allowlist")),
    );
    lines.extend(
        edited
            .denied_tools
            .iter()
            .map(|tool| format!("  {tool}: the rules deny this tool")),
    );
    lines.push(String::new());
    lines.join("\n")
}
