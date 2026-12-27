//! Change one payment limit across the profile's payment tools.

use clap::Args;
use serde::Serialize;
use stellar_agent_core::policy::v1::presets::{
    PaymentLimit, format_amount, parse_amount, set_payment_limit,
};

use super::policy_authoring::{Edit, EditCommand, Failure, Start, is_v2};
use crate::common::{help, render::escape_for_terminal};

#[derive(Args)]
pub(super) struct SetLimitArgs {
    /// One of per-payment, per-day, per-week, total, or approval-above.
    limit: PaymentLimit,

    /// Positive amount in the payment asset, with at most seven decimal places.
    #[arg(allow_negative_numbers = true)]
    amount: String,

    #[arg(long, value_name = "NAME", help = help::PROFILE_REQUIRED)]
    pub(super) profile: String,
}

// A pasted seed in the amount position must stay out of debug output too.
impl std::fmt::Debug for SetLimitArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetLimitArgs")
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
pub(super) struct LimitFields {
    asset: String,
    limit: &'static str,
    previous: Option<String>,
    amount: String,
}

impl EditCommand for SetLimitArgs {
    type Input = i64;
    type Fields = LimitFields;
    const LABEL: &'static str = "profile-policy-set-limit";
    const LOG: &'static str = "set-limit changes a payment limit in";

    fn advice(&self, document: &toml_edit::DocumentMut) -> Option<&'static str> {
        if self.limit == PaymentLimit::Total && !is_v2(document) {
            return None;
        }
        Some(
            "choose another amount, or first change approval-above or the limits for unlisted recipients by hand",
        )
    }

    fn profile(&self) -> &str {
        &self.profile
    }

    fn validate(&self) -> Result<i64, Failure> {
        // Classic payments use signed 64-bit stroops. The parser's error quotes
        // the input, which could be a key pasted in the wrong place.
        parse_amount(&self.amount)
            .ok()
            .and_then(|n| i64::try_from(n).ok())
            .ok_or_else(|| {
                (
                    "profile.policy_invalid_amount",
                    format!(
                        "enter a positive amount up to {} with at most seven decimal places",
                        format_amount(i128::from(i64::MAX))
                    ),
                )
            })
    }

    fn edit(&self, amount: i64, start: &Start) -> Result<Edit<LimitFields>, Failure> {
        let ambiguous = |reason: String| {
            (
                "profile.policy_limit_ambiguous",
                format!("{reason}. Review the payment rules and edit them by hand."),
            )
        };
        let change = set_payment_limit(&start.document, start.profile.chain_id, self.limit, amount)
            .map_err(ambiguous)?;
        // TOML rendering can normalize unrelated lines, for example in a file
        // with both LF and CRLF. A no-op never renders the file for writing.
        if change.body.is_some()
            && Self::file_text(&start.raw, start.document.to_string()) != start.raw
        {
            return Err(ambiguous(format!(
                "editing payment rules {:?} would also change the file's formatting",
                change.updated_rules
            )));
        }
        let fields = LimitFields {
            asset: change.asset,
            limit: self.limit.name(),
            previous: change.previous.map(format_amount),
            amount: format_amount(i128::from(amount)),
        };
        let count = change.updated_rules.len();
        let confirmation = format!(
            "You change {} from {} to {} {} in {count} payment {}.\n",
            fields.limit,
            fields.previous.as_deref().unwrap_or("no limit"),
            fields.amount,
            escape_for_terminal(&fields.asset),
            if count == 1 { "rule" } else { "rules" }
        );
        Ok(Edit {
            body: change.body,
            confirmation,
            preview: ("updated_rules", serde_json::json!(change.updated_rules)),
            fields,
            updated_rules: change.updated_rules,
            destination_note: None,
            warnings: change.warnings,
        })
    }

    fn file_text(raw: &str, mut rendered: String) -> String {
        if !raw.ends_with('\n') && rendered.ends_with('\n') {
            rendered.pop();
        }
        stellar_agent_core::profile::loader::restore_line_endings(raw, rendered)
    }

    fn signed(_: &mut LimitFields, _: String, _: Option<i64>) -> Option<Vec<String>> {
        Some(vec![
            "Restart the agent program and, if used, the approval page.".into(),
        ])
    }
}
