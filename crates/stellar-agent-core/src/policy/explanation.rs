//! The words of a denial, and the unit an amount of a rule is shown in.
//!
//! A denial can carry text that the wallet did not write, such as a domain from
//! the ledger. That text is escaped, and a value that is an address is
//! shortened. Two texts hold an address in full: a limit names the whole issuer
//! or contract of its asset, because anyone can issue an asset with a known
//! code, and a diagnosis of a refused issuer or domain is shown whole.

use stellar_strkey::Strkey;

use super::v1::asset_equivalence::pinned_asset;
use super::v1::criteria::counterparty_allowlist::CounterpartyKind;
use super::v1::value::asset_normalise;
use super::{DenyReason, UnlistedBound};
use crate::amount::{amount_with_code, format_amount};
use crate::asset_id::{CanonicalAsset, asset_code};
use crate::observability::redact::{escape_untrusted_text, redact_strkey_first5_last5};

const NO_BALANCE_READING: &str = "the wallet has no usable reading of the account balance";

const TOO_LARGE_TO_ADD: &str = "the total is too large to add up";

impl DenyReason {
    /// Explains the denial to the person or agent that made the call: one
    /// sentence part without a full stop, for the end of a message.
    ///
    /// Text from outside the wallet is escaped, but it can still hold readable
    /// words. Treat the result as text to show and never as an instruction.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::DenyReason;
    ///
    /// let reason = DenyReason::PerTxCapExceeded {
    ///     asset: "native".into(),
    ///     max_stroops: 1_000_000_000,
    ///     attempted_stroops: 1_500_000_000,
    /// };
    /// assert_eq!(
    ///     reason.explanation(),
    ///     "150 XLM is above the limit of 100 XLM per transaction"
    /// );
    /// ```
    #[must_use]
    pub fn explanation(&self) -> String {
        match self {
            Self::AssetNotAllowlisted => "the rules do not allow this asset".to_owned(),
            Self::PerTxCapExceeded {
                asset,
                max_stroops,
                attempted_stroops,
            } => format!(
                "{} is above the limit of {} per transaction",
                amount(asset, *attempted_stroops),
                limit(asset, *max_stroops)
            ),
            Self::PerTxCapOverflow { asset, max_stroops } => format!(
                "{TOO_LARGE_TO_ADD}; the limit is {} per transaction",
                limit(asset, *max_stroops)
            ),
            Self::ApprovalAboveExceeded {
                asset,
                max_stroops,
                attempted_stroops,
            } => format!(
                "{} is above the approval limit of {}",
                amount(asset, *attempted_stroops),
                limit(asset, *max_stroops)
            ),
            Self::ApprovalAboveOverflow { asset, max_stroops } => format!(
                "{TOO_LARGE_TO_ADD}; the approval limit is {}",
                limit(asset, *max_stroops)
            ),
            // Without the sum, because the two amounts together can overflow.
            Self::PerPeriodCapExceeded {
                asset,
                window,
                max_stroops,
                attempted_stroops,
                period_used_stroops,
            } => format!(
                "{} is used and {} more would pass the limit of {} per {}",
                amount(asset, *period_used_stroops),
                amount(asset, *attempted_stroops),
                limit(asset, *max_stroops),
                escape_untrusted_text(window)
            ),
            Self::PerPeriodCapOverflow {
                asset,
                window,
                max_stroops,
            } => format!(
                "{TOO_LARGE_TO_ADD}; the limit is {} per {}",
                limit(asset, *max_stroops),
                escape_untrusted_text(window)
            ),
            Self::UnlistedBudgetExceeded {
                asset,
                bound,
                max_stroops,
                attempted_stroops,
            } => {
                let attempted = amount(asset, *attempted_stroops);
                let max = limit(asset, *max_stroops);
                match bound {
                    UnlistedBound::PerTx => format!(
                        "{attempted} is above the limit of {max} per transaction for recipients \
                         that are not listed"
                    ),
                    // The amount of this operation alone can be below the limit.
                    UnlistedBound::PerPeriod => format!(
                        "another {attempted} would pass the limit of {max} per period for \
                         recipients that are not listed"
                    ),
                }
            }
            Self::UnlistedBudgetOverflow {
                asset,
                bound,
                max_stroops,
            } => format!(
                "{TOO_LARGE_TO_ADD}; the limit for recipients that are not listed is {} per {}",
                limit(asset, *max_stroops),
                match bound {
                    UnlistedBound::PerTx => "transaction",
                    UnlistedBound::PerPeriod => "period",
                }
            ),
            Self::TotalBudgetExhausted {
                asset,
                max_stroops,
                remaining_stroops,
            } => format!(
                "{} is left of the total budget of {}, less than this operation needs; this budget \
                 does not refill with time",
                amount(asset, *remaining_stroops),
                limit(asset, *max_stroops)
            ),
            Self::RateLimitExceeded {
                window,
                max_calls,
                calls_in_window,
            } => format!(
                "the limit of calls is reached: {calls_in_window} counted in the last {}, \
                 {max_calls} allowed",
                escape_untrusted_text(window)
            ),
            Self::CounterpartyDenied { kind, value } => counterparty_denied(kind, value),
            Self::CounterpartyKindUnsupported { kind } => format!(
                "the rules name a kind of recipient that the wallet cannot check: {}",
                escape_untrusted_text(kind)
            ),
            Self::MemoBindingMismatch { kind } if kind == "any" => {
                "this recipient needs a memo".to_owned()
            }
            // A memo of the right kind with another value is refused too.
            Self::MemoBindingMismatch { kind } => format!(
                "this recipient needs the {} memo that the rules name",
                escape_untrusted_text(kind)
            ),
            Self::MinimumReserveBreached {
                reserve_required_stroops,
                balance_stroops,
            } => format!(
                "the account holds {} and must keep {}, so this operation would take too much",
                native(*balance_stroops),
                native(*reserve_required_stroops)
            ),
            Self::AccountFloorRefused {
                min_stroops,
                balance_after_stroops,
            } => format!(
                "after reservations, this operation, and the fee, {} would be available, below \
                 the floor of {}",
                native(*balance_after_stroops),
                native(*min_stroops)
            ),
            Self::AccountUnread => NO_BALANCE_READING.to_owned(),
            Self::AccountCoveragePending { .. } => {
                format!("{NO_BALANCE_READING}{}", self.retry_hint())
            }
            Self::AccountStale { age_ms } => format!(
                "the reading of the account balance is {} seconds old, which is too old",
                age_ms.div_ceil(1_000)
            ),
            Self::OwnerSignatureStale { rotated_at } => format!(
                "the owner key changed at {}, after the rules were signed",
                escape_untrusted_text(rotated_at)
            ),
            Self::NoMatchingRule => "no rule allows this operation".to_owned(),
            Self::ExplicitRuleDeny => "a rule forbids this operation".to_owned(),
            Self::EvaluationError { detail } | Self::UnsizableValueEffect { detail } => {
                escape_untrusted_text(detail)
            }
            Self::HomeDomainNotResolved { home_domain } => format!(
                "the domain {} of the recipient has no current entry in the counterparty cache",
                escape_untrusted_text(home_domain)
            ),
            Self::Sep10SessionMissing { account_id } => format!(
                "the account {} has no active SEP-10 session",
                shown_value(account_id)
            ),
            Self::Sep45SessionMissing { contract_id } => format!(
                "the contract {} has no active SEP-45 session",
                shown_value(contract_id)
            ),
            Self::InnerInvocationCountCapExceeded { max, attempted } => {
                format!("the bundle has {attempted} inner calls; the limit is {max}")
            }
            Self::BundleAggregateCapExceeded {
                asset: Some(asset),
                max,
                sum,
            } => format!(
                "the bundle moves {}; the limit is {}",
                amount(asset, *sum),
                limit(asset, *max)
            ),
            Self::BundleAggregateCapExceeded {
                asset: None,
                max,
                sum,
            } => format!(
                "the bundle moves {sum} base units of all assets together; the limit is {max}"
            ),
            Self::BundleContainsGenericKind { inner_index } => {
                format!("the inner call with index {inner_index} has an unknown form")
            }
            Self::BundleDenied {
                inner_index,
                deny_reason,
            } => format!(
                "the inner call with index {inner_index} is refused: {}",
                deny_reason.explanation()
            ),
            Self::QuorumNotSatisfied {
                groups_short_by, ..
            } => format!(
                "these signer groups are below their threshold: {}",
                escape_untrusted_text(&groups_short_by.join(", "))
            ),
        }
    }
}

/// An empty value means that there was nothing to check. An issuer or a domain
/// with a value can be unlisted or only unverified, so its words name no cause.
fn counterparty_denied(kind: &str, value: &str) -> String {
    let (refused, nothing_to_check) = if kind == CounterpartyKind::KnownIssuer.tag() {
        (
            "the issuer of an asset in this operation did not pass the rules",
            "the wallet found no issuer to check against the rules",
        )
    } else if kind == CounterpartyKind::HomeDomain.tag() {
        (
            "the domain of this recipient did not pass the rules",
            "the wallet found no domain of the recipient to check against the rules",
        )
    } else {
        (
            "the rules do not allow this recipient",
            "the wallet found no recipient to check against the rules",
        )
    };
    if value.is_empty() {
        nothing_to_check.to_owned()
    } else {
        format!("{refused}: {}", shown_value(value))
    }
}

/// Shortens a value that is an address. Any other value, such as the diagnosis
/// of a domain check, is shown whole, because its ends alone say nothing.
fn shown_value(value: &str) -> String {
    if Strkey::from_string(value).is_ok() {
        redact_strkey_first5_last5(value)
    } else {
        escape_untrusted_text(value)
    }
}

fn amount(asset: &str, stroops: i128) -> String {
    AssetUnit::of(asset).amount(stroops)
}

/// Escaped, because a limit repeats an asset name that does not parse.
fn limit(asset: &str, stroops: i128) -> String {
    escape_untrusted_text(&AssetUnit::of(asset).limit(stroops))
}

fn native(stroops: i128) -> String {
    amount_with_code(stroops, "native")
}

/// The unit of the amounts of one asset that a rule names.
///
/// The text is not escaped: an asset that does not parse stays as the rule
/// spells it.
pub(in crate::policy) enum AssetUnit {
    /// The native asset, as a decimal.
    Native,
    /// A classic asset, as a decimal. An issuer can use any code, so a limit
    /// also names the issuer.
    Classic { code: String, issuer: String },
    /// Base units of a contract token, whose decimals are not known here, or of
    /// an asset that does not parse.
    Base { asset: String },
}

impl AssetUnit {
    /// Chooses the unit for the asset of a rule, in any spelling.
    pub(in crate::policy) fn of(asset: &str) -> Self {
        let asset = asset_normalise(asset);
        match pinned_asset(&asset) {
            Ok(CanonicalAsset::Native) => Self::Native,
            Ok(CanonicalAsset::Classic { code, issuer }) => Self::Classic { code, issuer },
            Ok(CanonicalAsset::Contract(_)) | Err(_) => Self::Base { asset },
        }
    }

    /// The name of the unit: `XLM`, the code of an issued asset, or
    /// `base units of` the asset.
    pub(in crate::policy) fn name(&self) -> String {
        match self {
            Self::Native => asset_code("native").to_owned(),
            Self::Classic { code, .. } => code.clone(),
            Self::Base { asset } => format!("base units of {asset}"),
        }
    }

    /// An amount to show beside a [`Self::limit`], which names the unit in full.
    pub(in crate::policy) fn amount(&self, stroops: i128) -> String {
        match self {
            Self::Native => native(stroops),
            // The code stands as it is: `amount_with_code` reads `native` as XLM.
            Self::Classic { code, .. } => format!("{} {code}", format_amount(stroops)),
            Self::Base { .. } => stroops.to_string(),
        }
    }

    /// The limit of a rule, with the issuer or the base units in parentheses.
    pub(in crate::policy) fn limit(&self, stroops: i128) -> String {
        let amount = self.amount(stroops);
        match self {
            Self::Native => amount,
            Self::Classic { issuer, .. } => format!("{amount} (issuer {issuer})"),
            Self::Base { .. } => format!("{amount} ({})", self.name()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::tests::{ACCOUNT, CONTRACT, every_deny_reason};
    use crate::policy::v1::criteria::counterparty_allowlist::tests::{key_m, key_w};

    /// The exact words of each variant, in the order of the inventory.
    #[test]
    fn every_variant_has_its_words() {
        let words = [
            "the rules do not allow this asset",
            "150 XLM is above the limit of 100 XLM per transaction",
            "the total is too large to add up; the limit is 100 XLM per transaction",
            "20 XLM is above the approval limit of 10 XLM",
            "the total is too large to add up; the approval limit is 10 XLM",
            "130 XLM is used and 71 XLM more would pass the limit of 200 XLM per 1d",
            "the total is too large to add up; the limit is 200 XLM per 1d",
            "71 XLM is above the limit of 50 XLM per transaction for recipients that are not listed",
            "the total is too large to add up; the limit for recipients that are not listed is 50 XLM per transaction",
            "20 XLM is left of the total budget of 500 XLM, less than this operation needs; this budget does not refill with time",
            "the limit of calls is reached: 5 counted in the last 1h, 5 allowed",
            "the rules do not allow this recipient: GA5ZS...4KZVN",
            "the rules name a kind of recipient that the wallet cannot check: SEP10_IDENTITY",
            "this recipient needs the text memo that the rules name",
            "the account holds 10 XLM and must keep 3.5 XLM, so this operation would take too much",
            "after reservations, this operation, and the fee, 99.5 XLM would be available, below the floor of 100 XLM",
            "the wallet has no usable reading of the account balance",
            "the wallet has no usable reading of the account balance; repeat the operation after about 310 seconds",
            "the reading of the account balance is 121 seconds old, which is too old",
            "the owner key changed at 2026-04-29T00:00:00Z, after the rules were signed",
            "no rule allows this operation",
            "a rule forbids this operation",
            "the state is unreadable",
            "the call has no amount",
            "the domain example.com of the recipient has no current entry in the counterparty cache",
            "the account GA5ZS...4KZVN has no active SEP-10 session",
            "the contract CAAAA...AD2KM has no active SEP-45 session",
            "the bundle has 5 inner calls; the limit is 3",
            "the bundle moves 150 XLM; the limit is 100 XLM",
            "the inner call with index 2 has an unknown form",
            "the inner call with index 2 is refused: no rule allows this operation",
            "these signer groups are below their threshold: a, b",
        ];
        let reasons = every_deny_reason();
        assert_eq!(reasons.len(), words.len());
        for (reason, words) in reasons.iter().zip(words) {
            assert_eq!(reason.explanation(), words, "{reason:?}");
        }
    }

    fn denied(kind: &str, value: &str) -> DenyReason {
        DenyReason::CounterpartyDenied {
            kind: kind.into(),
            value: value.into(),
        }
    }

    /// Each form of the value that the criterion builds, for each kind: an
    /// address is short, a diagnosis stays whole, and an empty value says that
    /// there was nothing to check. A bundle shows the same words.
    #[test]
    fn a_denied_counterparty_shows_a_short_address_or_a_whole_diagnosis() {
        const RECIPIENT: &str = "the rules do not allow this recipient";
        const ISSUER: &str = "the issuer of an asset in this operation did not pass the rules";
        const DOMAIN: &str = "the domain of this recipient did not pass the rules";
        let inflow = format!("inflow leg issuer {ACCOUNT} not allowlisted");
        for (kind, value, words) in [
            ("G_ACCOUNT", ACCOUNT, format!("{RECIPIENT}: GA5ZS...4KZVN")),
            (
                "G_ACCOUNT",
                &key_m(0xa6, 0),
                format!("{RECIPIENT}: MCTKN...ABA5O"),
            ),
            ("C_ACCOUNT", CONTRACT, format!("{RECIPIENT}: CAAAA...AD2KM")),
            (
                "C_ACCOUNT",
                &key_w(0, 0),
                format!("{RECIPIENT}: WAAAA...ADCKU"),
            ),
            (
                "G_ACCOUNT",
                "",
                "the wallet found no recipient to check against the rules".to_owned(),
            ),
            ("KNOWN_ISSUER", ACCOUNT, format!("{ISSUER}: GA5ZS...4KZVN")),
            ("KNOWN_ISSUER", &inflow, format!("{ISSUER}: {inflow}")),
            (
                "KNOWN_ISSUER",
                "inflow leg carries no resolvable asset",
                format!("{ISSUER}: inflow leg carries no resolvable asset"),
            ),
            (
                "KNOWN_ISSUER",
                "",
                "the wallet found no issuer to check against the rules".to_owned(),
            ),
            (
                "HOME_DOMAIN",
                "example.com",
                format!("{DOMAIN}: example.com"),
            ),
            (
                "HOME_DOMAIN",
                "<non-ascii-redacted>",
                format!("{DOMAIN}: <non-ascii-redacted>"),
            ),
            (
                "HOME_DOMAIN",
                "example.com: not verified (counterparty cache not populated)",
                format!("{DOMAIN}: example.com: not verified (counterparty cache not populated)"),
            ),
            (
                "HOME_DOMAIN",
                "example.com: not verified (no live entry in the counterparty cache; run \
                 `stellar-agent counterparty refresh example.com --profile alice`)",
                format!(
                    "{DOMAIN}: example.com: not verified (no live entry in the counterparty \
                     cache; run `stellar-agent counterparty refresh example.com --profile alice`)"
                ),
            ),
            (
                "HOME_DOMAIN",
                "example.com: not verified (account not listed by domain's stellar.toml)",
                format!(
                    "{DOMAIN}: example.com: not verified (account not listed by domain's \
                     stellar.toml)"
                ),
            ),
            (
                "HOME_DOMAIN",
                "",
                "the wallet found no domain of the recipient to check against the rules".to_owned(),
            ),
        ] {
            let reason = denied(kind, value);
            assert_eq!(reason.explanation(), words, "{reason:?}");
            let nested = DenyReason::BundleDenied {
                inner_index: 0,
                deny_reason: Box::new(reason),
            };
            assert_eq!(
                nested.explanation(),
                format!("the inner call with index 0 is refused: {words}")
            );
        }
    }

    /// A limit names the issuer of a classic asset, and the base units of a
    /// contract token or of an asset that does not parse.
    #[test]
    fn a_limit_names_its_unit_in_full() {
        for (asset, attempted, max) in [
            ("XLM", "0.00002 XLM", "0.00001 XLM".to_owned()),
            (
                &format!("USDC:{ACCOUNT}"),
                "0.00002 USDC",
                format!("0.00001 USDC (issuer {ACCOUNT})"),
            ),
            (
                &format!("native:{ACCOUNT}"),
                "0.00002 native",
                format!("0.00001 native (issuer {ACCOUNT})"),
            ),
            (
                &format!("XLM:{ACCOUNT}"),
                "0.00002 XLM",
                format!("0.00001 XLM (issuer {ACCOUNT})"),
            ),
            (CONTRACT, "200", format!("100 (base units of {CONTRACT})")),
            ("USDC", "200", "100 (base units of USDC)".to_owned()),
            (
                "A\u{1b}B",
                "200",
                "100 (base units of A\\u{1b}B)".to_owned(),
            ),
        ] {
            let reason = DenyReason::PerTxCapExceeded {
                asset: asset.into(),
                max_stroops: 100,
                attempted_stroops: 200,
            };
            assert_eq!(
                reason.explanation(),
                format!("{attempted} is above the limit of {max} per transaction")
            );
        }
        let all_assets = DenyReason::BundleAggregateCapExceeded {
            asset: None,
            max: 300,
            sum: 500,
        };
        assert_eq!(
            all_assets.explanation(),
            "the bundle moves 500 base units of all assets together; the limit is 300"
        );
    }

    #[test]
    fn a_period_bound_and_an_overflowing_period_sum_have_words() {
        for (reason, words) in [
            (
                DenyReason::UnlistedBudgetExceeded {
                    asset: "native".into(),
                    bound: UnlistedBound::PerPeriod,
                    max_stroops: 500_000_000,
                    attempted_stroops: 200_000_000,
                },
                "another 20 XLM would pass the limit of 50 XLM per period for recipients that are not listed",
            ),
            (
                DenyReason::UnlistedBudgetOverflow {
                    asset: "native".into(),
                    bound: UnlistedBound::PerPeriod,
                    max_stroops: 500_000_000,
                },
                "the total is too large to add up; the limit for recipients that are not listed is 50 XLM per period",
            ),
            (
                DenyReason::PerPeriodCapExceeded {
                    asset: "USDC".into(),
                    window: "1d".into(),
                    max_stroops: 1,
                    attempted_stroops: 1,
                    period_used_stroops: i128::MAX,
                },
                "170141183460469231731687303715884105727 is used and 1 more would pass the limit of 1 (base units of USDC) per 1d",
            ),
        ] {
            assert_eq!(reason.explanation(), words);
        }
    }

    #[test]
    fn a_missing_memo_names_its_kind() {
        for (kind, words) in [
            ("id", "this recipient needs the id memo that the rules name"),
            (
                "hash",
                "this recipient needs the hash memo that the rules name",
            ),
            (
                "return",
                "this recipient needs the return memo that the rules name",
            ),
            ("any", "this recipient needs a memo"),
        ] {
            let reason = DenyReason::MemoBindingMismatch { kind: kind.into() };
            assert_eq!(reason.explanation(), words);
        }
    }

    /// Each field that can hold foreign text is escaped.
    #[test]
    fn foreign_text_is_escaped() {
        let foreign = || "a\u{1b}b".to_owned();
        for reason in [
            denied("G_ACCOUNT", &foreign()),
            denied("KNOWN_ISSUER", &foreign()),
            denied("HOME_DOMAIN", &foreign()),
            DenyReason::CounterpartyKindUnsupported { kind: foreign() },
            DenyReason::MemoBindingMismatch { kind: foreign() },
            DenyReason::EvaluationError { detail: foreign() },
            DenyReason::UnsizableValueEffect { detail: foreign() },
            DenyReason::OwnerSignatureStale {
                rotated_at: foreign(),
            },
            DenyReason::HomeDomainNotResolved {
                home_domain: foreign(),
            },
            DenyReason::Sep10SessionMissing {
                account_id: foreign(),
            },
            DenyReason::Sep45SessionMissing {
                contract_id: foreign(),
            },
            DenyReason::QuorumNotSatisfied {
                groups_short_by: vec![foreign()],
                combinator: "Or".into(),
            },
            DenyReason::RateLimitExceeded {
                window: foreign(),
                max_calls: 1,
                calls_in_window: 1,
            },
            DenyReason::PerPeriodCapExceeded {
                asset: "native".into(),
                window: foreign(),
                max_stroops: 1,
                attempted_stroops: 1,
                period_used_stroops: 1,
            },
            DenyReason::PerPeriodCapOverflow {
                asset: "native".into(),
                window: foreign(),
                max_stroops: 1,
            },
            DenyReason::PerTxCapOverflow {
                asset: foreign(),
                max_stroops: 1,
            },
            DenyReason::ApprovalAboveExceeded {
                asset: foreign(),
                max_stroops: 1,
                attempted_stroops: 2,
            },
            DenyReason::ApprovalAboveOverflow {
                asset: foreign(),
                max_stroops: 1,
            },
            DenyReason::UnlistedBudgetExceeded {
                asset: foreign(),
                bound: UnlistedBound::PerTx,
                max_stroops: 1,
                attempted_stroops: 2,
            },
            DenyReason::UnlistedBudgetOverflow {
                asset: foreign(),
                bound: UnlistedBound::PerTx,
                max_stroops: 1,
            },
            DenyReason::TotalBudgetExhausted {
                asset: foreign(),
                max_stroops: 1,
                remaining_stroops: 0,
            },
            DenyReason::BundleAggregateCapExceeded {
                asset: Some(foreign()),
                max: 1,
                sum: 2,
            },
        ] {
            let words = reason.explanation();
            assert!(
                words.contains("a\\u{1b}b") && !words.contains('\u{1b}'),
                "{reason:?}: {words:?}"
            );
        }
    }
}
