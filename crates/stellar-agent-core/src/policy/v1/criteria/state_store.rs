//! In-memory sliding-window state store for per-period cap and rate-limit
//! criteria.
//!
//! [`PolicyStateStore`] is the runtime state holder injected into
//! [`crate::policy::v1::EvalContext`].  It maintains per-key `VecDeque` records
//! carrying a timestamp, amount, and pending status. Confirmed entries age out
//! of their window; unresolved entries hold headroom until settlement.
//!
//! The store is in-process only; persistence across restarts is not provided,
//! so every entry is populated fresh at process start.
//!
//! # Accumulator width
//!
//! The recorded amount is `i128`, exact across the full range a token
//! quantity or an aggregated per-period stroop total can take (a Soroban SAC
//! transfer, or a rolling-window sum across many legs, can exceed
//! `i64::MAX`). `query_window` sums the amounts of every bucket, including the
//! retained fallback totals, with checked addition and refuses an overflow
//! with `StateStoreError::SumOverflow`. An `unlisted:` bucket also refuses a
//! negative contributor with `StateStoreError::NegativeAmount`. The call-count
//! field stays `u32`, accumulates with checked addition, and refuses an
//! overflow with `StateStoreError::CountOverflow`.
//!
//! # Sliding-window API pattern
//!
//! Records accumulate and are evicted lazily on each call (no background
//! sweeper).  The criterion evaluator reads the accumulated total; the dispatch
//! site is responsible for appending new entries at commit time.
//!
//! # Carrying the limit with the entry
//!
//! [`WindowEntry`] is what a stateful criterion hands back from
//! [`crate::policy::v1::criteria::Criterion::record_confirmed`]: the key, the
//! timestamp, the amount, and the [`WindowLimit`] that governs the bucket.
//! The durable store behind this one holds its own lock at the moment a
//! submission's spend is reserved, and re-applies the criterion's comparison
//! there via [`WindowEntry::refusal`]. The limit is policy rather than
//! history, so it travels with the entry and is never written to the file.
//!
//! # Thread safety
//!
//! `PolicyStateStore` wraps all mutable state in `std::sync::Mutex` so it is
//! `Send + Sync` and can live behind `Arc<PolicyEngineV1>`.
//!

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use crate::policy::{DenyReason, PolicyError, UnlistedBound};
use crate::wallet::WalletLifecycleError;

/// Maximum tolerated future clock skew for host-dated pending entries, in milliseconds.
pub const CLOCK_SKEW_TOLERANCE_MS: u64 = 30_000;

// ─────────────────────────────────────────────────────────────────────────────
// StateKey
// ─────────────────────────────────────────────────────────────────────────────

/// Composite key for the state store.
///
/// Groups sliding-window entries by (profile_name, scope_specificity, bucket,
/// window_secs) where `bucket` is typically an asset identifier for per-period
/// caps or the literal string `"rate_limit"` for rate-limit criteria.
///
/// `scope_specificity` is a caller-supplied key component distinguishing
/// buckets by [`crate::policy::v1::loader::ScopeId`] specificity. Current
/// built-in criteria pass specificity `1` (`ScopeId::AllProfiles.specificity()`)
/// so scopes share one per-profile window bucket.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::state_store::StateKey;
///
/// let key = StateKey::new("alice", 2, "native", 86_400);
/// assert_eq!(key.profile_name(), "alice");
/// assert_eq!(key.window_secs(), 86_400);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StateKey {
    profile_name: String,
    scope_specificity: u8,
    bucket: String,
    window_secs: u64,
}

impl StateKey {
    /// Constructs a new [`StateKey`].
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::StateKey;
    ///
    /// let key = StateKey::new("default", 1, "native", 3_600);
    /// assert_eq!(key.profile_name(), "default");
    /// assert_eq!(key.bucket(), "native");
    /// assert_eq!(key.scope_specificity(), 1);
    /// assert_eq!(key.window_secs(), 3_600);
    /// ```
    #[must_use]
    pub fn new(profile_name: &str, scope_specificity: u8, bucket: &str, window_secs: u64) -> Self {
        Self {
            profile_name: profile_name.to_owned(),
            scope_specificity,
            bucket: bucket.to_owned(),
            window_secs,
        }
    }

    /// Returns the profile name component of the key.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Returns the scope specificity component of the key.
    #[must_use]
    pub fn scope_specificity(&self) -> u8 {
        self.scope_specificity
    }

    /// Returns the bucket component (asset identifier or `"rate_limit"`).
    #[must_use]
    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    /// Returns the window length in seconds.
    #[must_use]
    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// WindowLimit / WindowEntry
// ─────────────────────────────────────────────────────────────────────────────

/// The operator limit governing one window bucket.
///
/// A stateful criterion compares a call against this limit when it evaluates,
/// and carries the same limit on every entry it records. The reservation write
/// re-applies the comparison under the store's lock against the state the file
/// holds at that moment, so two calls that were each admissible against the
/// state they read cannot both reserve past the bucket. The limit is policy,
/// not history: it travels with the entry and is never persisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowLimit {
    /// An aggregate-amount bucket, as `per_period_cap` and
    /// `bundle_per_period_cap` configure it.
    Amount {
        /// The asset identifier the cap is configured for, as its denial names it.
        asset: String,
        /// The window label its denial names (e.g. `"1d"`).
        window: String,
        /// The aggregate stroops the window admits.
        max_stroops: i128,
    },
    /// A call-count bucket, as `rate_limit` and `bundle_rate_limit` configure it.
    Count {
        /// The window label its denial names (e.g. `"1m"`).
        window: String,
        /// The calls the window admits.
        max_calls: u32,
    },
    /// The rolling-window bound of an unlisted-recipient budget, as the
    /// `unlisted` table of a `counterparty_allowlist` configures it.
    Unlisted {
        /// The budget asset identifier, as its denial names it.
        asset: String,
        /// The window label (e.g. `"1d"`).
        window: String,
        /// The aggregate stroops the window admits for unlisted recipients.
        max_stroops: i128,
    },
    /// A non-renewing total allocation, as `total_budget` configures it.
    ///
    /// Its entries carry the policy digest as their epoch, and time never
    /// releases them.
    Total {
        /// The asset identifier, as its denial names it.
        asset: String,
        /// The total allocation of the signed policy.
        max_stroops: i128,
    },
}

/// One window record a call contributes, with the limit that governs it.
///
/// Produced by the stateful criteria from the same fields their `evaluate`
/// compares against, so the key, the amount and the limit on the entry are the
/// ones the gate decided with.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::state_store::{
///     StateKey, WindowEntry, WindowLimit,
/// };
///
/// let entry = WindowEntry::new(
///     StateKey::new("alice", 1, "native", 86_400),
///     1_000_000,
///     400,
///     WindowLimit::Amount {
///         asset: "native".to_owned(),
///         window: "1d".to_owned(),
///         max_stroops: 1_000,
///     },
/// );
/// assert_eq!(entry.amount(), 400);
/// assert!(entry.refusal(500, 1).is_none());
/// assert!(entry.refusal(700, 1).is_some());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowEntry {
    key: StateKey,
    timestamp_ms: u64,
    amount: i128,
    limit: WindowLimit,
    epoch: Option<[u8; 32]>,
}

impl WindowEntry {
    /// Constructs a window entry for `key` at `timestamp_ms`.
    ///
    /// `amount` is the stroop total for an amount bucket and `1` for a
    /// call-count bucket, matching what the criterion appends to the
    /// in-memory store.
    ///
    /// The entry carries no epoch; [`Self::with_epoch`] sets one.
    #[must_use]
    pub fn new(key: StateKey, timestamp_ms: u64, amount: i128, limit: WindowLimit) -> Self {
        Self {
            key,
            timestamp_ms,
            amount,
            limit,
            epoch: None,
        }
    }

    /// Returns the entry with `epoch` set.
    ///
    /// A total-budget entry carries the digest of the signed policy that sized
    /// it. Accounting counts it against that policy's allocation only, and
    /// regardless of its age.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::{
    ///     StateKey, WindowEntry, WindowLimit,
    /// };
    ///
    /// let entry = WindowEntry::new(
    ///     StateKey::new("operator", 1, "total:native", 0),
    ///     1_000,
    ///     5,
    ///     WindowLimit::Total {
    ///         asset: "native".to_owned(),
    ///         max_stroops: 10,
    ///     },
    /// )
    /// .with_epoch(Some([7; 32]));
    /// assert_eq!(entry.epoch(), Some([7; 32]));
    /// ```
    #[must_use]
    pub fn with_epoch(mut self, epoch: Option<[u8; 32]>) -> Self {
        self.epoch = epoch;
        self
    }

    /// Returns the policy digest a total-budget entry counts against, or
    /// `None` for a windowed entry.
    #[must_use]
    pub fn epoch(&self) -> Option<[u8; 32]> {
        self.epoch
    }

    /// Returns the bucket this entry accumulates into.
    #[must_use]
    pub fn key(&self) -> &StateKey {
        &self.key
    }

    /// Returns the entry's timestamp in unix milliseconds.
    #[must_use]
    pub fn timestamp_ms(&self) -> u64 {
        self.timestamp_ms
    }

    /// Returns the stroop total, or `1` for a call-count bucket.
    #[must_use]
    pub fn amount(&self) -> i128 {
        self.amount
    }

    /// Returns the limit governing this entry's bucket.
    #[must_use]
    pub fn limit(&self) -> &WindowLimit {
        &self.limit
    }

    /// Returns the denial this entry's limit produces against a window that
    /// already holds `used_stroops` across `calls` entries, or `None` when the
    /// window admits it.
    ///
    /// The comparison is the gate's own: an amount, unlisted, or total entry
    /// is refused when `used_stroops + amount > max_stroops`, a count entry
    /// when `calls + 1 > max_calls`. For a total entry `used_stroops` is the
    /// use within the entry's epoch.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::{
    ///     StateKey, WindowEntry, WindowLimit,
    /// };
    ///
    /// let entry = WindowEntry::new(
    ///     StateKey::new("alice", 1, "rate_limit", 60),
    ///     1_000_000,
    ///     1,
    ///     WindowLimit::Count {
    ///         window: "1m".to_owned(),
    ///         max_calls: 2,
    ///     },
    /// );
    /// assert!(entry.refusal(0, 1).is_none());
    /// assert!(entry.refusal(0, 2).is_some());
    /// ```
    #[must_use]
    pub fn refusal(&self, used_stroops: i128, calls: u32) -> Option<DenyReason> {
        match &self.limit {
            WindowLimit::Amount {
                asset,
                window,
                max_stroops,
            } => {
                let exceeds = used_stroops
                    .checked_add(self.amount)
                    .is_none_or(|would_use| would_use > *max_stroops);
                exceeds.then(|| DenyReason::PerPeriodCapExceeded {
                    asset: asset.clone(),
                    window: window.clone(),
                    max_stroops: *max_stroops,
                    attempted_stroops: self.amount,
                    period_used_stroops: used_stroops,
                })
            }
            // `calls >= max_calls` is `calls + 1 > max_calls` over the whole
            // `u32` range, and is the comparison the rate-limit criteria make.
            WindowLimit::Count { window, max_calls } => {
                (calls >= *max_calls).then(|| DenyReason::RateLimitExceeded {
                    window: window.clone(),
                    max_calls: *max_calls,
                    calls_in_window: calls,
                })
            }
            WindowLimit::Unlisted {
                asset, max_stroops, ..
            } => used_stroops
                .checked_add(self.amount)
                .is_none_or(|sum| sum > *max_stroops)
                .then(|| DenyReason::UnlistedBudgetExceeded {
                    asset: asset.clone(),
                    bound: UnlistedBound::PerPeriod,
                    max_stroops: *max_stroops,
                    attempted_stroops: self.amount,
                }),
            // An overflowing sum exceeds every allocation, so it refuses.
            WindowLimit::Total { asset, max_stroops } => used_stroops
                .checked_add(self.amount)
                .is_none_or(|would_use| would_use > *max_stroops)
                .then(|| DenyReason::TotalBudgetExhausted {
                    asset: asset.clone(),
                    max_stroops: *max_stroops,
                    remaining_stroops: max_stroops.saturating_sub(used_stroops).max(0),
                }),
        }
    }

    /// Refuses an unrepresentable amount sum under this entry's governing limit.
    /// No usage total is invented for the diagnostic. Count-only buckets have
    /// no amount limit and retain a typed evaluation failure.
    #[must_use]
    pub fn overflow_refusal(&self) -> DenyReason {
        match &self.limit {
            WindowLimit::Amount {
                asset,
                window,
                max_stroops,
            } => DenyReason::PerPeriodCapOverflow {
                asset: asset.clone(),
                window: window.clone(),
                max_stroops: *max_stroops,
            },
            WindowLimit::Unlisted {
                asset, max_stroops, ..
            } => DenyReason::UnlistedBudgetOverflow {
                asset: asset.clone(),
                bound: UnlistedBound::PerPeriod,
                max_stroops: *max_stroops,
            },
            WindowLimit::Total { asset, max_stroops } => DenyReason::TotalBudgetExhausted {
                asset: asset.clone(),
                max_stroops: *max_stroops,
                remaining_stroops: 0,
            },
            WindowLimit::Count { .. } => DenyReason::EvaluationError {
                detail: StateStoreError::SumOverflow.to_string(),
            },
        }
    }
}

/// Composes the holds of two evaluations of the same payment.
///
/// `None` preserves the routed entries exactly, including repeated criteria.
/// `Some` matches occurrences across the two vectors only: each outer entry
/// pairs with the first unpaired routed entry of the same complete key and
/// epoch, which keeps one debit and the tighter compatible limit. Each vector
/// keeps its own multiplicity, so a key repeated in either input keeps the
/// larger count, and the composed admission is never looser than either
/// input's own. Routed entries keep their order; unpaired outer entries
/// follow in outer order. Equal caps retain the routed entry's labels. Each
/// descriptor must be sized with its own evaluated recipient class.
///
/// # Errors
/// Returns [`PolicyError::Internal`] for inconsistent amounts, timestamps,
/// limit variants, or count entries that do not represent one call.
pub fn compose_window_entries(
    routed: &[WindowEntry],
    outer: Option<&[WindowEntry]>,
) -> Result<Vec<WindowEntry>, PolicyError> {
    let Some(outer) = outer else {
        return Ok(routed.to_vec());
    };
    let inconsistent = || PolicyError::Internal {
        detail: "inconsistent holds for one payment".to_owned(),
    };
    if routed
        .iter()
        .chain(outer)
        .any(|entry| matches!(entry.limit, WindowLimit::Count { .. }) && entry.amount != 1)
    {
        return Err(inconsistent());
    }
    let mut composed = routed.to_vec();
    let mut paired = vec![false; routed.len()];
    for entry in outer {
        let shared = (0..routed.len()).find(|&index| {
            !paired[index]
                && composed[index].key == entry.key
                && composed[index].epoch == entry.epoch
        });
        let Some(index) = shared else {
            composed.push(entry.clone());
            continue;
        };
        paired[index] = true;
        let current = &mut composed[index];
        if current.amount != entry.amount || current.timestamp_ms != entry.timestamp_ms {
            return Err(inconsistent());
        }
        let tighter = match (&current.limit, &entry.limit) {
            (
                WindowLimit::Amount { max_stroops: a, .. },
                WindowLimit::Amount { max_stroops: b, .. },
            ) => b < a,
            (WindowLimit::Count { max_calls: a, .. }, WindowLimit::Count { max_calls: b, .. }) => {
                b < a
            }
            (
                WindowLimit::Unlisted { max_stroops: a, .. },
                WindowLimit::Unlisted { max_stroops: b, .. },
            ) => b < a,
            (
                WindowLimit::Total { max_stroops: a, .. },
                WindowLimit::Total { max_stroops: b, .. },
            ) => b < a,
            _ => return Err(inconsistent()),
        };
        if tighter {
            current.limit = entry.limit.clone();
        }
    }
    Ok(composed)
}

// ─────────────────────────────────────────────────────────────────────────────
// PolicyStateStore
// ─────────────────────────────────────────────────────────────────────────────

/// In-memory sliding-window state store for per-period cap and rate-limit
/// criteria.
///
/// Entries are stored in a `VecDeque` keyed by [`StateKey`]. Timestamp
/// eviction removes ordinary confirmed entries with `timestamp_ms` older than
/// `now_ms - window_ms` (`window_ms = window_secs * 1_000`). Pending,
/// exposure, and epoch entries are retained: exposure accounting follows
/// [`exposure_is_live`], and total-budget epoch entries never expire.
///
/// Pending entries are dated by the host. A pending timestamp more than
/// 30 seconds ahead of the host clock causes [`StateStoreError::ClockSkewExceeded`].
/// Confirmed entries are exempt from that check and count while they are
/// inside the window. A confirmed timestamp ahead of the host clock is either
/// a ledger close time from a chain clock ahead of the host, or a host-dated
/// authorization recorded before the host clock stepped back; both hold the cap
/// until the host clock passes the timestamp plus the window.
///
/// The store is read-only from the criterion evaluator's perspective.
/// Recording new entries after a successful commit is the dispatch site's
/// responsibility.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
///
/// let store = PolicyStateStore::new();
/// let key = StateKey::new("alice", 2, "native", 3_600);
///
/// // No entries yet; query returns 0 / empty counts.
/// let now_ms = 1_000_000;
/// let (sum, count) =
///     store.query_window(&key, now_ms).expect("query should succeed");
/// assert_eq!(sum, 0);
/// assert_eq!(count, 0);
/// ```
///
#[derive(Debug)]
pub struct PolicyStateStore {
    /// Map from state key to entries in insertion order. Ledger close times
    /// need not follow that order. The amount is `i128`
    /// (see the module-level "Accumulator width" section): exact across the
    /// full range a per-period stroop total can take.
    ///
    /// `Mutex<HashMap<...>>` provides `Send + Sync`; the lock is never held
    /// across an await point.
    inner: Mutex<HashMap<StateKey, VecDeque<StateEntry>>>,
}

#[derive(Debug)]
struct StateEntry {
    timestamp_ms: u64,
    amount: i128,
    pending: bool,
    exposure: Option<Exposure>,
    /// The policy digest a total-budget entry counts against. Retention keeps
    /// every entry that carries one.
    epoch: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct Exposure {
    reservation_id: String,
    accounting_at_ms: Option<u64>,
    accounting_until_ms: Option<u64>,
}

/// Error variants for [`PolicyStateStore`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StateStoreError {
    /// An accounting duration or horizon exceeds its representation.
    #[error("signed intent horizon overflows")]
    HorizonOverflow,

    /// The state store lock is poisoned (internal invariant violation).
    #[error("state store lock poisoned: {detail}")]
    LockPoisoned {
        /// Non-secret diagnostic detail.
        detail: String,
    },

    /// A host-dated pending timestamp is more than 30 seconds ahead of the host clock.
    ///
    /// Indicates excessive clock skew; the caller should surface a
    /// `PolicyError::CriterionEvaluationFailed` to the engine.
    #[error(
        "host clock is {offset_ms} ms behind a pending reservation timestamp; maximum tolerated offset is {max_ms} ms (host={now_ms} ms, reservation={entry_ts_ms} ms)",
        offset_ms = entry_ts_ms.saturating_sub(*now_ms),
        max_ms = CLOCK_SKEW_TOLERANCE_MS
    )]
    ClockSkewExceeded {
        /// The offending entry timestamp in unix-milliseconds.
        entry_ts_ms: u64,
        /// The wall-clock time at the moment of detection in unix-milliseconds.
        now_ms: u64,
    },

    /// The checked sum of amounts in a window bucket (including retained
    /// fallback totals) or a total-budget epoch overflows `i128`.
    #[error("the spending sum overflows")]
    SumOverflow,

    /// An unlisted-recipient window holds a negative amount.
    #[error("the unlisted-recipient window holds a negative amount")]
    NegativeAmount,

    /// The call count of one window or total-budget epoch overflows `u32`.
    #[error("the call count overflows")]
    CountOverflow,
}

fn checked_add_count(total: u32, delta: u32) -> Result<u32, StateStoreError> {
    total
        .checked_add(delta)
        .ok_or(StateStoreError::CountOverflow)
}

fn accumulate_retained_fallback<'a>(
    mut sum: i128,
    mut count: u32,
    fallback: HashMap<(&'a str, u64), (i128, u32)>,
    add: impl Fn(i128, i128) -> Result<i128, StateStoreError>,
) -> Result<(i128, u32), StateStoreError> {
    let mut retained: HashMap<&'a str, (i128, u32)> = HashMap::new();
    for ((id, _), total) in fallback {
        let maximum = retained.entry(id).or_default();
        maximum.0 = maximum.0.max(total.0);
        maximum.1 = maximum.1.max(total.1);
    }
    for total in retained.values() {
        sum = add(sum, total.0)?;
        count = checked_add_count(count, total.1)?;
    }
    Ok((sum, count))
}

/// Checks inclusive exposure accounting for the queried window.
///
/// # Errors
/// Refuses a duration or horizon that overflows milliseconds.
pub fn exposure_is_live(
    accounting_at_ms: Option<u64>,
    accounting_until_ms: Option<u64>,
    window_secs: u64,
    now_ms: u64,
) -> Result<bool, StateStoreError> {
    let duration = window_secs
        .checked_mul(1000)
        .ok_or(StateStoreError::HorizonOverflow)?;
    let Some(at) = accounting_at_ms else {
        return Ok(true);
    };
    let until = at
        .checked_add(duration)
        .ok_or(StateStoreError::HorizonOverflow)?
        .max(accounting_until_ms.unwrap_or(0));
    Ok(now_ms <= until)
}

impl PolicyStateStore {
    /// Creates a new, empty [`PolicyStateStore`].
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore;
    ///
    /// let store = PolicyStateStore::new();
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Queries the current window for a given key, evicting stale entries and
    /// returning `(sum_of_amounts, count_of_entries)` for the surviving window.
    ///
    /// Eviction removes ordinary confirmed entries with `timestamp_ms < now_ms -
    /// (window_secs * 1_000)`. Plain pending entries count regardless of age,
    /// while exposure entries count only while [`exposure_is_live`] holds.
    ///
    /// Clock-skew check: a host-dated pending entry with
    /// `timestamp_ms > now_ms + 30_000` (30-second tolerance) causes
    /// [`StateStoreError::ClockSkewExceeded`].
    ///
    /// # Errors
    ///
    /// - [`StateStoreError::LockPoisoned`]: the mutex was poisoned by a
    ///   previous panic.
    /// - [`StateStoreError::ClockSkewExceeded`]: a pending entry is more than 30
    ///   seconds in the future relative to `now_ms`.
    /// - [`StateStoreError::SumOverflow`]: the checked sum of a bucket's
    ///   amounts, including the retained fallback totals, overflows.
    /// - [`StateStoreError::NegativeAmount`]: an `unlisted:` bucket holds a
    ///   negative contributor.
    /// - [`StateStoreError::CountOverflow`]: the checked call count overflows `u32`.
    /// - [`StateStoreError::HorizonOverflow`]: converting the window duration or
    ///   computing an exposure horizon overflows `u64` milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    ///
    /// let store = PolicyStateStore::new();
    /// let key = StateKey::new("alice", 2, "native", 3_600);
    ///
    /// // Seed one entry inside the window.
    /// store.append(&key, 500_000, 100).unwrap();
    ///
    /// // Query one second later; the entry is within the 1-hour window.
    /// let (sum, count) = store.query_window(&key, 501_000).unwrap();
    /// assert_eq!(sum, 100);
    /// assert_eq!(count, 1);
    /// ```
    pub fn query_window(
        &self,
        key: &StateKey,
        now_ms: u64,
    ) -> Result<(i128, u32), StateStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|e| StateStoreError::LockPoisoned {
                detail: e.to_string(),
            })?;

        let future_limit = now_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS);
        let matching = |stored: &StateKey| {
            stored.profile_name == key.profile_name
                && stored.scope_specificity == key.scope_specificity
                && stored.bucket == key.bucket
        };
        let exact_ids: std::collections::HashSet<String> = guard
            .get(key)
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                entry
                    .exposure
                    .as_ref()
                    .map(|exposure| exposure.reservation_id.clone())
            })
            .collect();
        // Every bucket checks its sum; unlisted buckets also reject negative amounts.
        let reject_negative = key.bucket.starts_with("unlisted:");
        let add = |total: i128, amount: i128| {
            if reject_negative && amount < 0 {
                return Err(StateStoreError::NegativeAmount);
            }
            total
                .checked_add(amount)
                .ok_or(StateStoreError::SumOverflow)
        };
        let mut fallback: HashMap<(&str, u64), (i128, u32)> = HashMap::new();
        let mut sum: i128 = 0;
        let mut count: u32 = 0;
        for (stored_key, deque) in guard.iter() {
            if !matching(stored_key) {
                continue;
            }
            for entry in deque {
                if entry.pending && entry.timestamp_ms > future_limit {
                    return Err(StateStoreError::ClockSkewExceeded {
                        entry_ts_ms: entry.timestamp_ms,
                        now_ms,
                    });
                }
                let live = if let Some(exposure) = &entry.exposure {
                    exposure_is_live(
                        exposure.accounting_at_ms,
                        exposure.accounting_until_ms,
                        key.window_secs,
                        now_ms,
                    )?
                } else {
                    stored_key == key
                        && (entry.pending
                            || entry.timestamp_ms
                                >= now_ms.saturating_sub(key.window_secs.saturating_mul(1000)))
                };
                if !live {
                    continue;
                }
                if stored_key != key {
                    if let Some(exposure) = &entry.exposure
                        && !exact_ids.contains(&exposure.reservation_id)
                    {
                        let total = fallback
                            .entry((&exposure.reservation_id, stored_key.window_secs))
                            .or_default();
                        total.0 = add(total.0, entry.amount)?;
                        total.1 = checked_add_count(total.1, 1)?;
                    }
                } else {
                    sum = add(sum, entry.amount)?;
                    count = checked_add_count(count, 1)?;
                }
            }
        }
        let (sum, count) = accumulate_retained_fallback(sum, count, fallback, add)?;
        for (stored_key, deque) in guard.iter_mut() {
            deque.retain(|entry| {
                entry.epoch.is_some()
                    || entry.exposure.is_some()
                    || entry.pending
                    || entry.timestamp_ms
                        >= now_ms.saturating_sub(stored_key.window_secs.saturating_mul(1000))
            });
        }

        Ok((sum, count))
    }

    /// Appends an entry to the store for the given key.
    ///
    /// This method is called by the dispatch site after a successful commit to
    /// record the transaction amount or a single call-count token (pass `1`
    /// for rate-limit accounting).
    ///
    /// # Errors
    ///
    /// Returns [`StateStoreError::LockPoisoned`] if the mutex is poisoned.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    ///
    /// let store = PolicyStateStore::new();
    /// let key = StateKey::new("alice", 2, "native", 3_600);
    /// store.append(&key, 1_000_000, 500_000_000).unwrap();
    /// let (sum, count) = store.query_window(&key, 1_001_000).unwrap();
    /// assert_eq!(sum, 500_000_000);
    /// assert_eq!(count, 1);
    /// ```
    pub fn append(
        &self,
        key: &StateKey,
        timestamp_ms: u64,
        amount_or_count: i128,
    ) -> Result<(), StateStoreError> {
        self.append_entry(key, timestamp_ms, amount_or_count, false)
    }

    /// Appends an unresolved debit that counts regardless of its age.
    ///
    /// # Errors
    /// Returns [`StateStoreError::LockPoisoned`] if the mutex is poisoned.
    pub fn append_pending(
        &self,
        key: &StateKey,
        timestamp_ms: u64,
        amount_or_count: i128,
    ) -> Result<(), StateStoreError> {
        self.append_entry(key, timestamp_ms, amount_or_count, true)
    }

    /// Appends conservative exposure with a separate accounting horizon.
    ///
    /// Missing accounting time means indefinite exposure. A changed window cannot
    /// shorten the admitted horizon; future execution bounds are not clock skew.
    ///
    /// # Errors
    /// Returns [`StateStoreError::LockPoisoned`] if the mutex is poisoned.
    pub fn append_exposure(
        &self,
        key: &StateKey,
        timestamp_ms: u64,
        amount: i128,
        reservation_id: &str,
        accounting_at_ms: Option<u64>,
        accounting_until_ms: Option<u64>,
    ) -> Result<(), StateStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|error| StateStoreError::LockPoisoned {
                detail: error.to_string(),
            })?;
        guard.entry(key.clone()).or_default().push_back(StateEntry {
            timestamp_ms,
            amount,
            pending: true,
            exposure: Some(Exposure {
                reservation_id: reservation_id.to_owned(),
                accounting_at_ms,
                accounting_until_ms,
            }),
            epoch: None,
        });
        Ok(())
    }

    /// Appends a confirmed total-budget entry that counts against `epoch`.
    ///
    /// The entry never ages out: [`Self::query_epoch`] counts it regardless of
    /// time, and retention keeps it.
    ///
    /// # Errors
    /// Returns [`StateStoreError::LockPoisoned`] if the mutex is poisoned.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    ///
    /// let store = PolicyStateStore::new();
    /// let key = StateKey::new("operator", 1, "total:native", 0);
    /// store.append_epoch(&key, 1_000, 40, [1; 32]).unwrap();
    /// assert_eq!(store.query_epoch(&key, [1; 32]).unwrap(), (40, 1));
    /// assert_eq!(store.query_epoch(&key, [2; 32]).unwrap(), (0, 0));
    /// ```
    pub fn append_epoch(
        &self,
        key: &StateKey,
        timestamp_ms: u64,
        amount: i128,
        epoch: [u8; 32],
    ) -> Result<(), StateStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|error| StateStoreError::LockPoisoned {
                detail: error.to_string(),
            })?;
        guard.entry(key.clone()).or_default().push_back(StateEntry {
            timestamp_ms,
            amount,
            pending: false,
            exposure: None,
            epoch: Some(epoch),
        });
        Ok(())
    }

    /// Returns `(sum_of_amounts, count_of_entries)` of the entries under
    /// exactly `key` that carry `epoch`, pending or confirmed, regardless of
    /// their age.
    ///
    /// Entries of another epoch, entries without an epoch, and entries under
    /// any other key never count. The allocation follows the signed body
    /// digest: another digest starts at zero, and the same digest keeps its
    /// charge. Assigning a new sequence changes the body digest.
    ///
    /// # Errors
    /// Returns [`StateStoreError::LockPoisoned`] if the mutex is poisoned,
    /// [`StateStoreError::SumOverflow`] when the epoch's amounts overflow, and
    /// [`StateStoreError::CountOverflow`] when the call count overflows `u32`.
    pub fn query_epoch(
        &self,
        key: &StateKey,
        epoch: [u8; 32],
    ) -> Result<(i128, u32), StateStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|error| StateStoreError::LockPoisoned {
                detail: error.to_string(),
            })?;
        let mut sum: i128 = 0;
        let mut count: u32 = 0;
        for entry in guard.get(key).into_iter().flatten() {
            if entry.epoch == Some(epoch) {
                sum = sum
                    .checked_add(entry.amount)
                    .ok_or(StateStoreError::SumOverflow)?;
                count = checked_add_count(count, 1)?;
            }
        }
        Ok((sum, count))
    }

    fn append_entry(
        &self,
        key: &StateKey,
        timestamp_ms: u64,
        amount_or_count: i128,
        pending: bool,
    ) -> Result<(), StateStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|e| StateStoreError::LockPoisoned {
                detail: e.to_string(),
            })?;

        guard.entry(key.clone()).or_default().push_back(StateEntry {
            timestamp_ms,
            amount: amount_or_count,
            pending,
            exposure: None,
            epoch: None,
        });

        Ok(())
    }

    /// Removes every entry for every key, resetting the store to empty.
    ///
    /// Used by a long-lived engine (the MCP server) to REPLACE its in-memory
    /// view with a freshly re-hydrated one from the persisted window-state
    /// store before each dispatch, rather than merging on top of
    /// potentially-stale entries: `clear()` then re-append is the "replace,
    /// not merge" discipline that keeps a long-running process from
    /// accumulating entries a concurrent process (e.g. the CLI) has already
    /// superseded on disk.
    ///
    /// # Errors
    ///
    /// Returns [`StateStoreError::LockPoisoned`] if the mutex was poisoned by
    /// a previous panic.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
    ///
    /// let store = PolicyStateStore::new();
    /// let key = StateKey::new("alice", 1, "native", 3_600);
    /// store.append(&key, 1_000, 500).unwrap();
    /// store.clear().unwrap();
    /// let (sum, count) = store.query_window(&key, 2_000).unwrap();
    /// assert_eq!((sum, count), (0, 0));
    /// ```
    pub fn clear(&self) -> Result<(), StateStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|e| StateStoreError::LockPoisoned {
                detail: e.to_string(),
            })?;
        guard.clear();
        Ok(())
    }
}

impl Default for PolicyStateStore {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "state_store_composition_tests.rs"]
mod composition_tests;

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn intent_horizons_survive_window_lengthening() {
        use super::super::per_period_cap::MAX_SUPPORTED_WINDOW_SECS;
        let store = PolicyStateStore::new();
        let short = StateKey::new("intent", 1, "native", 60);
        let long = StateKey::new("intent", 1, "native", MAX_SUPPORTED_WINDOW_SECS);
        let t = 1_000_000;
        store
            .append_exposure(&short, t, 9, "intent-one", Some(t), Some(t + 60_000))
            .unwrap();
        assert_eq!(store.query_window(&short, t + 60_000).unwrap(), (9, 1));
        assert_eq!(store.query_window(&short, t + 60_001).unwrap(), (0, 0));
        let retained = t + MAX_SUPPORTED_WINDOW_SECS * 1000;
        assert_eq!(store.query_window(&long, retained).unwrap(), (9, 1));
        assert_eq!(store.query_window(&long, retained + 1).unwrap(), (0, 0));
        assert_eq!(
            exposure_is_live(Some(u64::MAX), None, 60, 0),
            Err(StateStoreError::HorizonOverflow)
        );
        assert_eq!(
            exposure_is_live(None, None, u64::MAX, 0),
            Err(StateStoreError::HorizonOverflow)
        );
    }

    fn key() -> StateKey {
        StateKey::new("alice", 2, "native", 3_600)
    }

    // ── WindowEntry admission boundaries ────────────────────────────────────

    fn amount_entry(amount: i128, max_stroops: i128) -> WindowEntry {
        WindowEntry::new(
            key(),
            1_000_000,
            amount,
            WindowLimit::Amount {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops,
            },
        )
    }

    fn count_entry(max_calls: u32) -> WindowEntry {
        WindowEntry::new(
            StateKey::new("alice", 1, "rate_limit", 60),
            1_000_000,
            1,
            WindowLimit::Count {
                window: "1m".to_owned(),
                max_calls,
            },
        )
    }

    /// A spend that lands exactly on the cap is admitted; one stroop past it
    /// is refused. `per_period_cap` denies on `used + attempted > max`, so the
    /// cap is a ceiling the window may reach.
    #[test]
    fn an_amount_entry_is_admitted_at_the_cap_and_refused_one_past_it() {
        let entry = amount_entry(400, 1_000);
        assert!(entry.refusal(600, 0).is_none(), "600 + 400 reaches the cap");
        assert!(
            entry.refusal(601, 0).is_some(),
            "601 + 400 is one stroop past it"
        );
    }

    /// The refusal reports the numbers the criterion's own denial reports.
    #[test]
    fn an_amount_refusal_carries_the_cap_the_attempt_and_the_window_total() {
        match amount_entry(600, 1_000).refusal(600, 1) {
            Some(DenyReason::PerPeriodCapExceeded {
                asset,
                window,
                max_stroops,
                attempted_stroops,
                period_used_stroops,
            }) => {
                assert_eq!(asset, "native");
                assert_eq!(window, "1d");
                assert_eq!(max_stroops, 1_000);
                assert_eq!(attempted_stroops, 600);
                assert_eq!(period_used_stroops, 600);
            }
            other => panic!("expected PerPeriodCapExceeded, got {other:?}"),
        }
    }

    /// A call is admitted while the window holds fewer than `max_calls`, and
    /// refused once it holds that many. `rate_limit` denies on
    /// `calls_in_window >= max_calls`.
    #[test]
    fn a_count_entry_is_admitted_below_the_limit_and_refused_at_it() {
        let entry = count_entry(2);
        assert!(entry.refusal(0, 1).is_none(), "one call so far, limit two");
        assert!(entry.refusal(0, 2).is_some(), "the window is already full");
    }

    /// The comparison holds at the top of the `u32` range: a window already at
    /// `u32::MAX` calls under a `u32::MAX` limit admits nothing further, which
    /// an `n + 1` form would get wrong by saturating.
    #[test]
    fn a_count_entry_is_refused_at_the_top_of_the_u32_range() {
        assert!(count_entry(u32::MAX).refusal(0, u32::MAX).is_some());
        assert!(count_entry(u32::MAX).refusal(0, u32::MAX - 1).is_none());
    }

    /// The refusal reports the numbers the criterion's own denial reports.
    #[test]
    fn a_count_refusal_carries_the_limit_and_the_window_total() {
        match count_entry(1).refusal(0, 1) {
            Some(DenyReason::RateLimitExceeded {
                window,
                max_calls,
                calls_in_window,
            }) => {
                assert_eq!(window, "1m");
                assert_eq!(max_calls, 1);
                assert_eq!(calls_in_window, 1);
            }
            other => panic!("expected RateLimitExceeded, got {other:?}"),
        }
    }

    #[test]
    fn empty_store_returns_zero_sum_and_count() {
        let store = PolicyStateStore::new();
        let (sum, count) = store.query_window(&key(), 1_000_000).unwrap();
        assert_eq!(sum, 0);
        assert_eq!(count, 0);
    }

    #[test]
    fn entries_inside_window_are_summed() {
        let store = PolicyStateStore::new();
        let k = key();
        // window = 3600s = 3_600_000ms
        // now = 5_000_000ms; cutoff = 1_400_000ms
        store.append(&k, 2_000_000, 100).unwrap(); // inside window
        store.append(&k, 3_000_000, 200).unwrap(); // inside window
        let (sum, count) = store.query_window(&k, 5_000_000).unwrap();
        assert_eq!(sum, 300);
        assert_eq!(count, 2);
    }

    #[test]
    fn entries_before_cutoff_are_evicted() {
        let store = PolicyStateStore::new();
        let k = key();
        // now = 10_000_000ms; window = 3_600_000ms; cutoff = 6_400_000ms
        store.append(&k, 1_000_000, 999).unwrap(); // outside window → evicted
        store.append(&k, 7_000_000, 50).unwrap(); // inside window
        let (sum, count) = store.query_window(&k, 10_000_000).unwrap();
        assert_eq!(sum, 50);
        assert_eq!(count, 1);
    }

    #[test]
    fn state_key_scope_specificity_reflects_key_scope() {
        let global_key = StateKey::new("alice", 0, "native", 3_600);
        let profile_key = StateKey::new("alice", 1, "native", 3_600);
        let tool_key = StateKey::new("alice", 2, "native", 3_600);

        assert_eq!(global_key.scope_specificity(), 0);
        assert_eq!(profile_key.scope_specificity(), 1);
        assert_eq!(tool_key.scope_specificity(), 2);
        assert_ne!(
            global_key.scope_specificity(),
            tool_key.scope_specificity(),
            "different state scopes must not collapse to one specificity"
        );
    }

    #[test]
    fn entry_at_cutoff_boundary_remains_in_window() {
        // query_window evicts via strict `ts < cutoff`, so an entry at exactly
        // cutoff_ms must remain in the window; the mutant `<=` would evict it.
        // Decoy entry at cutoff_ms - 1 confirms eviction is wired.
        let store = PolicyStateStore::new();
        let k = StateKey::new("alice", 2, "native", 5);
        let cutoff_ms = 5_000;
        let now_ms = cutoff_ms + 5_000;

        store.append(&k, cutoff_ms - 1, 999).unwrap();
        store.append(&k, cutoff_ms, 7).unwrap();

        let (sum, count) = store.query_window(&k, now_ms).unwrap();
        assert_eq!(sum, 7);
        assert_eq!(count, 1);
    }

    #[test]
    fn confirmed_ledger_time_ahead_of_host_counts_in_window() {
        let store = PolicyStateStore::new();
        let k = key();
        let now = 1_000_000;
        store.append(&k, now + 3_600_000, 600).unwrap();
        assert_eq!(store.query_window(&k, now).unwrap(), (600, 1));
    }

    #[test]
    fn clock_skew_over_30s_future_is_rejected() {
        let store = PolicyStateStore::new();
        let k = key();
        let now_ms = 1_000_000u64;
        // Entry is 31 seconds in the future — exceeds tolerance.
        store.append_pending(&k, now_ms + 31_000, 1).unwrap();
        let err = store.query_window(&k, now_ms).unwrap_err();
        assert!(
            matches!(err, StateStoreError::ClockSkewExceeded { .. }),
            "expected ClockSkewExceeded, got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "host clock is 31000 ms behind a pending reservation timestamp; maximum tolerated offset is 30000 ms (host=1000000 ms, reservation=1031000 ms)"
        );
    }

    #[test]
    fn clock_skew_within_30s_future_is_accepted() {
        let store = PolicyStateStore::new();
        let k = key();
        let now_ms = 1_000_000u64;
        // Entry is exactly 30 seconds in the future — within tolerance.
        store.append_pending(&k, now_ms + 30_000, 1).unwrap();
        let result = store.query_window(&k, now_ms);
        assert!(result.is_ok(), "30s future should be within tolerance");
    }

    #[test]
    fn separate_keys_do_not_share_state() {
        let store = PolicyStateStore::new();
        let k1 = StateKey::new("alice", 2, "native", 3_600);
        let k2 = StateKey::new("bob", 2, "native", 3_600);
        store.append(&k1, 1_000_000, 500).unwrap();
        let (sum_k2, _) = store.query_window(&k2, 2_000_000).unwrap();
        assert_eq!(sum_k2, 0);
    }

    #[test]
    fn default_constructs_empty_store() {
        let store = PolicyStateStore::default();
        let (sum, count) = store.query_window(&key(), 0).unwrap();
        assert_eq!(sum, 0);
        assert_eq!(count, 0);
    }

    // ── i128 accumulator round-trip matrix ──────────────────────────────────
    //
    // Every shape a window record can hold, written via the real `append` /
    // `query_window` API pair and read back exactly. This store has no
    // on-disk form (see the module-level doc), so "round-trip" here means:
    // write via one store handle, read via `query_window` — the only
    // persistence boundary this store has.

    /// Fresh: an empty store's query returns `(0, 0)` exactly.
    #[test]
    fn round_trip_fresh_store_reads_zero() {
        let store = PolicyStateStore::new();
        let k = key();
        let (sum, count) = store.query_window(&k, 1_000_000).unwrap();
        assert_eq!(sum, 0_i128);
        assert_eq!(count, 0);
    }

    /// Accumulated, small (well within the old `i64` width): several entries
    /// summing to a value any `i64`-backed store could also have held — pins
    /// that ordinary sub-`i64::MAX` accounting is unaffected by the widening.
    #[test]
    fn round_trip_accumulated_small_total_reads_exact() {
        let store = PolicyStateStore::new();
        let k = key();
        store.append(&k, 1_000_000, 500_000_000).unwrap();
        store.append(&k, 1_100_000, 250_000_000).unwrap();
        store.append(&k, 1_200_000, 250_000_000).unwrap();
        let (sum, count) = store.query_window(&k, 1_300_000).unwrap();
        assert_eq!(sum, 1_000_000_000_i128);
        assert_eq!(count, 3);
    }

    /// A single entry at exactly `i64::MAX` — the old accumulator's ceiling —
    /// round-trips exactly under the widened `i128` type.
    #[test]
    fn round_trip_single_entry_at_i64_max_reads_exact() {
        let store = PolicyStateStore::new();
        let k = key();
        let at_i64_max = i128::from(i64::MAX);
        store.append(&k, 1_000_000, at_i64_max).unwrap();
        let (sum, count) = store.query_window(&k, 1_100_000).unwrap();
        assert_eq!(sum, at_i64_max);
        assert_eq!(count, 1);
    }

    /// A single entry strictly above `i64::MAX` round-trips exactly — the
    /// core new capability: no truncation, wraparound, or saturation to
    /// `i64::MAX`.
    #[test]
    fn round_trip_single_entry_above_i64_max_reads_exact() {
        let store = PolicyStateStore::new();
        let k = key();
        let beyond_i64_max = i128::from(i64::MAX) + 1_000;
        store.append(&k, 1_000_000, beyond_i64_max).unwrap();
        let (sum, count) = store.query_window(&k, 1_100_000).unwrap();
        assert_eq!(
            sum, beyond_i64_max,
            "a single above-i64::MAX entry must read back exactly, not clamped to i64::MAX"
        );
        assert_eq!(count, 1);
    }

    /// Several entries whose SUM exceeds `i64::MAX`, though no single entry
    /// does — proves the accumulation itself (not just a single stored value)
    /// is exact across the boundary.
    #[test]
    fn round_trip_accumulated_sum_above_i64_max_reads_exact() {
        let store = PolicyStateStore::new();
        let k = key();
        let half = i128::from(i64::MAX) / 2 + 1_000_000_000;
        store.append(&k, 1_000_000, half).unwrap();
        store.append(&k, 1_100_000, half).unwrap();
        store.append(&k, 1_200_000, half).unwrap();
        let expected = half.saturating_mul(3);
        assert!(
            expected > i128::from(i64::MAX),
            "test fixture must actually cross the i64::MAX boundary"
        );
        let (sum, count) = store.query_window(&k, 1_300_000).unwrap();
        assert_eq!(sum, expected);
        assert_eq!(count, 3);
    }

    /// Amount and unlisted entries refuse overflow while preserving equality.
    #[test]
    fn a_window_entry_refuses_an_overflowing_sum() {
        for (limit, code) in [
            (
                WindowLimit::Amount {
                    asset: "native".into(),
                    window: "1h".into(),
                    max_stroops: i128::MAX,
                },
                "policy.deny.per_period_cap_exceeded",
            ),
            (
                WindowLimit::Unlisted {
                    asset: "native".into(),
                    window: "1h".into(),
                    max_stroops: i128::MAX,
                },
                "policy.deny.unlisted_budget_exceeded",
            ),
        ] {
            let entry = WindowEntry::new(
                StateKey::new("operator", 1, "native", 3600),
                1000,
                1,
                limit.clone(),
            );
            assert_eq!(
                entry.refusal(i128::MAX, 0).map(|reason| reason.wire_code()),
                Some(code)
            );
            assert!(entry.refusal(i128::MAX - 1, 0).is_none());
            let maximum = WindowEntry::new(entry.key().clone(), 1000, i128::MAX, limit.clone());
            assert!(maximum.refusal(0, 0).is_none());
            let zero = WindowEntry::new(entry.key().clone(), 1000, 0, limit);
            assert!(zero.refusal(i128::MAX, 0).is_none());
        }
    }

    /// A total entry whose addition to the used amount overflows refuses.
    #[test]
    fn a_total_entry_refuses_overflow() {
        let entry = WindowEntry::new(
            StateKey::new("alice", 1, "total:native", 0),
            1_000,
            1,
            WindowLimit::Total {
                asset: "native".to_owned(),
                max_stroops: i128::MAX,
            },
        )
        .with_epoch(Some([1; 32]));
        assert!(
            matches!(
                entry.refusal(i128::MAX, 0),
                Some(DenyReason::TotalBudgetExhausted { .. })
            ),
            "an overflowing total admits"
        );
        assert!(entry.refusal(i128::MAX - 1, 0).is_none());
    }

    #[test]
    fn checked_count_addition_accepts_max_and_refuses_overflow() {
        assert_eq!(checked_add_count(u32::MAX - 1, 1), Ok(u32::MAX));
        assert_eq!(
            checked_add_count(u32::MAX, 1),
            Err(StateStoreError::CountOverflow)
        );
        assert_eq!(
            checked_add_count(u32::MAX - 2, 3),
            Err(StateStoreError::CountOverflow)
        );

        let add = |total: i128, amount: i128| {
            total
                .checked_add(amount)
                .ok_or(StateStoreError::SumOverflow)
        };
        let mut at_max = HashMap::new();
        at_max.insert(("res-a", 60), (10, u32::MAX - 1));
        at_max.insert(("res-a", 300), (10, 5));
        at_max.insert(("res-b", 60), (20, 1));
        assert_eq!(
            accumulate_retained_fallback(0, 0, at_max, add),
            Ok((30, u32::MAX))
        );

        let mut over_max = HashMap::new();
        over_max.insert(("res-a", 60), (10, u32::MAX));
        over_max.insert(("res-b", 60), (20, 1));
        assert_eq!(
            accumulate_retained_fallback(0, 0, over_max, add),
            Err(StateStoreError::CountOverflow)
        );

        let mut base_overflow = HashMap::new();
        base_overflow.insert(("res-a", 60), (10, 1));
        assert_eq!(
            accumulate_retained_fallback(0, u32::MAX, base_overflow, add),
            Err(StateStoreError::CountOverflow)
        );
    }
}

#[cfg(any(test, feature = "test-helpers"))]
thread_local! {
    static QUERY_TIME: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Restores the current thread's policy clock when the fixture ends.
#[cfg(any(test, feature = "test-helpers"))]
pub struct QueryTimeGuard {
    previous: Option<u64>,
    thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(any(test, feature = "test-helpers"))]
impl QueryTimeGuard {
    /// Advances the current thread's controlled policy time.
    pub fn set(&self, milliseconds: u64) {
        QUERY_TIME.set(Some(milliseconds));
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl Drop for QueryTimeGuard {
    fn drop(&mut self) {
        QUERY_TIME.set(self.previous);
    }
}

/// Controls policy evaluation time on the calling test thread.
#[cfg(any(test, feature = "test-helpers"))]
#[must_use]
pub fn set_query_time_for_test(milliseconds: u64) -> QueryTimeGuard {
    QueryTimeGuard {
        previous: QUERY_TIME.replace(Some(milliseconds)),
        thread: std::marker::PhantomData,
    }
}

#[cfg(any(test, feature = "test-helpers"))]
thread_local! {
    static POLICY_CLOCK_ERROR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Restores the current thread's policy clock to working order when the
/// fixture ends.
#[cfg(any(test, feature = "test-helpers"))]
pub struct PolicyClockErrorGuard {
    previous: bool,
    thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(any(test, feature = "test-helpers"))]
impl Drop for PolicyClockErrorGuard {
    fn drop(&mut self) {
        POLICY_CLOCK_ERROR.set(self.previous);
    }
}

/// Makes [`policy_now_ms`] fail on the calling test thread while the guard
/// lives. The failure takes precedence over [`set_query_time_for_test`].
#[cfg(any(test, feature = "test-helpers"))]
#[must_use]
pub fn set_policy_clock_error_for_test() -> PolicyClockErrorGuard {
    PolicyClockErrorGuard {
        previous: POLICY_CLOCK_ERROR.replace(true),
        thread: std::marker::PhantomData,
    }
}

/// Samples the policy evaluation instant in Unix milliseconds.
///
/// Every policy evaluation reads time exactly once, through this function or
/// through an instant its caller supplies, and hands that one sample to every
/// criterion. A criterion never reads the clock itself, so one evaluation
/// cannot observe two instants.
///
/// Under `cfg(any(test, feature = "test-helpers"))`, checks
/// `set_policy_clock_error_for_test` first, then `set_query_time_for_test`
/// on the calling thread, and then the `STELLAR_AGENT_TEST_POLICY_NOW_MS`
/// environment variable (parsed as `u64`).
///
/// # Errors
///
/// Returns [`WalletLifecycleError::ClockError`] when the system clock is
/// before the Unix epoch or its millisecond count overflows `u64`.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::policy_now_ms;
///
/// let now = policy_now_ms().expect("system clock should be valid");
/// assert!(now > 0);
/// ```
pub fn policy_now_ms() -> Result<u64, WalletLifecycleError> {
    #[cfg(any(test, feature = "test-helpers"))]
    {
        if POLICY_CLOCK_ERROR.get() {
            return Err(WalletLifecycleError::ClockError {
                detail: "policy clock unavailable (test injection)".to_owned(),
                source: None,
            });
        }
        if let Some(now) = QUERY_TIME.get() {
            return Ok(now);
        }
        if let Ok(raw) = std::env::var("STELLAR_AGENT_TEST_POLICY_NOW_MS")
            && let Ok(now) = raw.parse::<u64>()
        {
            return Ok(now);
        }
    }
    crate::timefmt::now_unix_ms()
}
