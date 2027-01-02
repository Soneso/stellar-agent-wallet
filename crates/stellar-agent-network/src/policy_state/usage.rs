//! Read-only accounting for the owner, the agent, and the protections check.

use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};
use stellar_agent_core::{
    amount::format_amount,
    error::{WalletError, WalletStateError},
    policy::{
        Decision, PolicyError,
        pin::PinState,
        state_lock::WindowStoreReadLock,
        v1::{
            criteria::{descriptor::BucketKind, state_store::StateKey},
            loader::PolicyRule,
            verified::{acquire_inspection_lock, check_unpinned_profile, inspection_pin},
        },
    },
    profile::schema::Profile,
    protected::verified_policy::VerifiedPolicy,
    timefmt::format_rfc3339_utc,
};

use super::{
    PersistedWindowStore, TotalUsageError, WindowStoreError, accounting,
    approvals::status::ApprovalStatusSnapshot,
    ledger,
    store::{self, WireFile},
};

// Both surfaces must explain how a reading differs from permission to pay.
const NOTE: &str = "Payments with an open result count as used. Windows roll and do not follow calendar days. Signing the rules again restarts the total budget. A remaining balance grants no permission. The cap per payment, the amount from which the owner must approve, and the allowed recipients are not part of this answer.";

// Only the protections check requires a pin even before the first payment.
#[derive(Clone, Copy)]
pub(super) enum PinRequirement {
    Legacy,
    WithHistory,
    Always,
}

/// The policy the reader verified, including a signed no-op selection.
#[derive(Clone, Copy)]
pub enum UsagePolicy<'a> {
    /// The engine enforces the verified rules.
    Signed(&'a VerifiedPolicy),
    /// Only version 2 can sign a no-op selection. An unenrolled profile has no digest.
    Noop(Option<[u8; 32]>),
}

/// A verified image held under the shared lock until the gate and the sums finish.
pub struct UsageSnapshot<'a> {
    /// The gate evaluates this very image at the reading's instant.
    pub image: ApprovalStatusSnapshot<'a>,
    lock: Option<WindowStoreReadLock>,
    pin: Option<PinState>,
}

impl<'a> UsageSnapshot<'a> {
    /// Reads at the wallet clock's current instant.
    ///
    /// # Errors
    /// Returns clock errors and the refusals of [`Self::read`].
    pub fn read_now(
        store: &'a PersistedWindowStore,
        profile: &'a Profile,
        name: &'a str,
    ) -> Result<Self, TotalUsageError> {
        Self::read(
            store,
            profile,
            name,
            crate::clock::now_ms().map_err(TotalUsageError::Clock)?,
        )
    }

    /// Reads the committed image without creating a lock or retiring any history.
    ///
    /// # Errors
    /// Refuses a busy lock or unverifiable state.
    pub fn read(
        store: &'a PersistedWindowStore,
        profile: &'a Profile,
        name: &'a str,
        now_ms: u64,
    ) -> Result<Self, TotalUsageError> {
        let lock =
            acquire_inspection_lock(store.path(), profile).map_err(TotalUsageError::Policy)?;
        let image = ApprovalStatusSnapshot::read(store, profile, name, now_ms)
            .map_err(TotalUsageError::State)?;
        Ok(Self {
            image,
            lock,
            pin: None,
        })
    }

    /// Reads the pin once, after the tool gate or for the command's verified load.
    ///
    /// # Errors
    /// Refuses an unreadable pin or a pin without its lock file.
    pub fn pin(&mut self) -> Result<&PinState, PolicyError> {
        match &mut self.pin {
            Some(pin) => Ok(pin),
            slot @ None => Ok(slot.insert(inspection_pin(
                self.lock.as_ref(),
                self.image.store.path(),
                self.image.profile,
            )?)),
        }
    }

    fn checked_pin(
        &mut self,
        expected: Option<[u8; 32]>,
        requirement: PinRequirement,
    ) -> Result<Option<[u8; 32]>, TotalUsageError> {
        let profile = self.image.profile;
        let required = match requirement {
            PinRequirement::Legacy => false,
            PinRequirement::WithHistory => self.image.wire.is_some(),
            PinRequirement::Always => true,
        };
        match self.pin().map_err(TotalUsageError::Policy)? {
            PinState::Present(pin) if Some(pin.digest()) == expected => Ok(expected),
            PinState::Present(_) => Err(TotalUsageError::Unavailable(
                WindowStoreError::TotalEpochStale,
            )),
            PinState::Absent if required => Err(TotalUsageError::Policy(PolicyError::PinAbsent)),
            PinState::Absent => {
                check_unpinned_profile(profile).map_err(TotalUsageError::Policy)?;
                Ok(None)
            }
        }
    }

    pub(super) fn accounting(
        &mut self,
        epoch: [u8; 32],
        requirement: PinRequirement,
    ) -> Result<WireFile, TotalUsageError> {
        let pinned = self.checked_pin(Some(epoch), requirement)?;
        let profile = self.image.profile;
        let mut wire = self
            .image
            .wire
            .take()
            .unwrap_or_else(|| WireFile::empty(profile));
        store::retire_earlier_build(&mut wire, pinned).map_err(TotalUsageError::Unavailable)?;
        ledger::sweep_expired(&mut wire, self.image.now_ms);
        Ok(wire)
    }

    /// Reports every signed total, even outside the current project.
    ///
    /// # Errors
    /// Refuses a missing, stale, or retired epoch and any uncertain sum.
    pub fn signed_totals(
        mut self,
        policy: &VerifiedPolicy,
    ) -> Result<Vec<UsageRow>, TotalUsageError> {
        let now = self.image.now_ms;
        let wire = self.accounting(policy.digest(), PinRequirement::Always)?;
        wire.require_total_epoch(policy.digest())?;
        join(
            &wire,
            policy.engine().signed_rules().iter(),
            policy.digest(),
            now,
            true,
        )
    }

    /// Reports the counters of the policy in force, in rule order.
    ///
    /// # Errors
    /// Refuses an uncovered scope, an untrustworthy epoch, or an uncertain sum.
    pub fn report(mut self, policy: UsagePolicy<'_>) -> Result<Value, TotalUsageError> {
        let name = self.image.name;
        let now = self.image.now_ms;
        let time = UNIX_EPOCH
            .checked_add(Duration::from_millis(now))
            .ok_or_else(|| {
                TotalUsageError::Clock(WalletError::WalletState(WalletStateError::ClockError {
                    detail: "the reading is outside the system time range".into(),
                }))
            })?;
        let (selection, limits) = match policy {
            UsagePolicy::Signed(policy) => {
                let engine = policy.engine();
                if !engine.in_scope() {
                    return Err(TotalUsageError::OutsideScope);
                }
                let requirement = if policy.sequence() == 0 {
                    PinRequirement::Legacy
                } else {
                    PinRequirement::WithHistory
                };
                let wire = self.accounting(policy.digest(), requirement)?;
                (
                    "signed",
                    join(
                        &wire,
                        engine.effective_rules().into_iter(),
                        policy.digest(),
                        now,
                        false,
                    )?,
                )
            }
            UsagePolicy::Noop(digest) => {
                let requirement = if digest.is_some() {
                    PinRequirement::WithHistory
                } else {
                    PinRequirement::Legacy
                };
                self.checked_pin(digest, requirement)?;
                ("none", Vec::new())
            }
        };
        Ok(json!({
            "profile": name,
            "as_of": format_rfc3339_utc(time),
            "policy": selection,
            "limits": limits.iter().map(UsageRow::view).collect::<Vec<_>>(),
            "note": NOTE,
        }))
    }
}

impl WireFile {
    pub(super) fn require_total_epoch(&self, epoch: [u8; 32]) -> Result<(), TotalUsageError> {
        if self.retired_total_epoch == Some(epoch) {
            return Err(TotalUsageError::Unavailable(
                WindowStoreError::TotalEpochRetired,
            ));
        }
        Ok(())
    }
}

/// A distinct signed limit and the full charge to its counter.
#[derive(Debug)]
pub struct UsageRow {
    /// The criterion that charges this counter.
    pub kind: BucketKind,
    /// The canonical accounting key.
    pub key: StateKey,
    /// The rolling window label, absent for totals.
    pub window: Option<&'static str>,
    /// Asset spellings in order of appearance, empty for counts.
    pub signed_assets: Vec<String>,
    /// Signed rule positions, in document order.
    pub rules: Vec<usize>,
    /// Maximum in stroops or whole calls.
    pub limit: i128,
    /// Counted stroops or calls, including any excess.
    pub used: i128,
    /// Remaining stroops or calls.
    pub left: i128,
}

impl UsageRow {
    fn view(&self) -> Value {
        let quantity = |value| {
            if self.signed_assets.is_empty() {
                json!(value)
            } else {
                json!(format_amount(value))
            }
        };
        let mut row = json!({
            "kind": self.kind, "asset": self.signed_assets.first(), "window": self.window,
            "limit": quantity(self.limit), "used": quantity(self.used), "left": quantity(self.left),
            "rules": self.rules,
        });
        if self.signed_assets.len() > 1 {
            row["also_written"] = json!(&self.signed_assets[1..]);
        }
        row
    }
}

fn join<'a>(
    wire: &WireFile,
    rules: impl Iterator<Item = &'a PolicyRule>,
    epoch: [u8; 32],
    now: u64,
    totals_only: bool,
) -> Result<Vec<UsageRow>, TotalUsageError> {
    let scope = wire
        .chain_scope
        .ok_or(TotalUsageError::State(WindowStoreError::ChainUnverifiable))?;
    let mut rows: Vec<UsageRow> = Vec::new();
    for (index, rule) in rules.enumerate() {
        if !totals_only
            && (matches!(rule.decision, Decision::Deny(_))
                || !rule.r#match.matches_chain(scope.chain().caip2_str()))
        {
            continue;
        }
        for descriptor in rule.descriptors() {
            let total = descriptor.kind == BucketKind::Total;
            if totals_only && !total {
                continue;
            }
            let Some(key) = descriptor.state_key("") else {
                continue;
            };
            let bucket = if total {
                store::canonical_total_bucket(key.bucket(), wire)
            } else {
                accounting::counted_bucket(key.bucket(), Some(scope)).into_owned()
            };
            let key = StateKey::new("", key.scope_specificity(), &bucket, key.window_secs());
            let limit = descriptor
                .max_calls
                .map_or(descriptor.cap_stroops, i128::from);
            let row = if let Some(row) = rows
                .iter_mut()
                .find(|r| r.kind == descriptor.kind && r.key == key && r.limit == limit)
            {
                row
            } else {
                let (amount, calls) = if total {
                    wire.require_total_epoch(epoch)?;
                    store::total_in_file(wire, &key, epoch)
                } else {
                    store::window_in_file_with(wire, &key, now, std::convert::identity)
                }
                .map_err(TotalUsageError::Unavailable)?;
                let used = if descriptor.max_calls.is_some() {
                    i128::from(calls)
                } else {
                    amount
                };
                rows.push_mut(UsageRow {
                    kind: descriptor.kind,
                    key,
                    window: descriptor.window,
                    signed_assets: Vec::new(),
                    rules: Vec::new(),
                    limit,
                    used,
                    left: limit.saturating_sub(used).max(0),
                })
            };
            if row.rules.last() != Some(&index) {
                row.rules.push(index);
            }
            if descriptor.max_calls.is_none() && !row.signed_assets.contains(&descriptor.asset) {
                row.signed_assets.push(descriptor.asset);
            }
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test fixtures")]
    use super::*;
    use stellar_agent_core::{
        approval::protected_fixtures::TRUSTLINE_ISSUER,
        asset_id::CanonicalAsset,
        policy::v1::criteria::{
            CounterpartyAllowlistCriterion, PerPeriodCapCriterion, TotalBudgetCriterion,
            counterparty_allowlist::{CounterpartyKind, UnlistedBudget, UnlistedMode},
            per_period_cap::Window,
        },
        policy::v1::loader::{RuleMatch, validate_unsigned_policy_document},
        profile::caip2::Caip2,
    };

    #[test]
    fn total_bounds_keep_exact_separate_maxima() {
        let wire = WireFile {
            chain_scope: Some(super::super::ChainScope::for_chain(Caip2::Mainnet)),
            ..WireFile::default()
        };
        let passphrase = Caip2::Mainnet.network_passphrase();
        let contract = CanonicalAsset::Native.sac_contract_id(passphrase).unwrap();
        let classic = format!("USDC:{TRUSTLINE_ISSUER}");
        let issued = CanonicalAsset::Classic {
            code: "USDC".into(),
            issuer: TRUSTLINE_ISSUER.into(),
        }
        .sac_contract_id(passphrase)
        .unwrap();
        let day = Window::parse("1d").unwrap();
        let rule =
            |asset: &str, max| PolicyRule {
                r#match: RuleMatch {
                    tool: "*".into(),
                    chain: "*".into(),
                },
                criteria: vec![
                    Box::new(TotalBudgetCriterion::new(asset.into(), max)),
                    Box::new(TotalBudgetCriterion::new(asset.into(), max)),
                    Box::new(PerPeriodCapCriterion::new(asset.into(), day, 10)),
                    Box::new(
                        CounterpartyAllowlistCriterion::new(
                            vec![CounterpartyKind::GAccount],
                            Vec::new(),
                        )
                        .with_unlisted(UnlistedMode::Budget(
                            UnlistedBudget::new(asset.into(), 5, 10, day),
                        )),
                    ),
                ],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            };
        let mut denied = rule("native", 40);
        denied.decision = Decision::Deny(stellar_agent_core::policy::DenyReason::NoMatchingRule);
        let mut other = rule("native", 50);
        other.r#match.chain = Caip2::Testnet.caip2_str().into();
        let rules = [
            rule("native", 10),
            rule(&contract, 20),
            rule("XLM", 10),
            rule(&classic, 10),
            rule(&issued, 10),
            rule("native", 123_456_789_012_345_678_901),
            denied,
            other,
        ];
        let totals = join(&wire, rules.iter(), [1; 32], 0, true).unwrap();
        assert_eq!(
            totals
                .iter()
                .map(|r| (r.limit, r.rules.clone()))
                .collect::<Vec<_>>(),
            [
                (10, vec![0, 2]),
                (20, vec![1]),
                (10, vec![3, 4]),
                (123_456_789_012_345_678_901, vec![5]),
                (40, vec![6]),
                (50, vec![7]),
            ]
        );
        assert_eq!(totals[0].signed_assets, ["native", "XLM"]);
        assert_eq!(totals[2].key.bucket(), format!("total:{issued}"));
        let views: Vec<_> = join(&wire, rules.iter(), [1; 32], 0, false)
            .unwrap()
            .iter()
            .map(UsageRow::view)
            .collect();
        assert_eq!(views.len(), 10, "{views:?}");
        assert_eq!(views[1]["also_written"], json!(["XLM"]));
        assert_eq!(views[1]["rules"], json!([0, 2, 5]));
        assert_eq!(views[5]["also_written"], json!([issued]));
        assert_eq!(views[6]["asset"], classic);
        assert!(views[6].get("also_written").is_none());
        assert_eq!(views[7]["also_written"], json!([issued]));
        assert_eq!(views[8]["asset"], issued);
        assert_eq!(
            views[9]["limit"],
            format_amount(123_456_789_012_345_678_901)
        );
        let bad = "version = 2\nscope = \"profile:agent\"\nsequence = 1\n[[rules]]\nmatch = {tool = \"stellar_pay\", chain = \"stellar:mainnet\"}\ncriteria = [{kind = \"total_budget\", asset = \"native\", max_stroops = \"ten\"}]\ndecision = \"allow\"";
        assert!(validate_unsigned_policy_document(bad, "agent", passphrase).is_err());
    }
}
