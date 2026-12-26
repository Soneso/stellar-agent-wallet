//! On-chain account view and the `fetch_account` RPC query.
//!
//! [`fetch_account`] reads Stellar account state through `getLedgerEntries`
//! and projects the returned XDR into a serializable [`AccountView`].
//!
//! # Trustline enumeration
//!
//! The wallet requests each ledger key it needs. Callers pass the credit
//! assets to read in the `trustline_assets` slice.
//! One `getLedgerEntries` request contains the account key and a trustline
//! key for each credit asset. Native assets add no trustline key.
//! [`AccountView::balances`] defines the order and omission of projected entries.
//!
//! # home_domain surface
//!
//! [`AccountView::home_domain`] defines validation of the on-chain domain
//! during RPC projection.
//!
//! # Account lookup
//!
//! All account lookups route through `getLedgerEntries`, not the Horizon REST API.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
pub use stellar_agent_core::BASE_RESERVE_STROOPS;
use stellar_agent_core::amount::{StellarAmount, format_amount};
use stellar_agent_core::error::{
    LedgerError, NetworkError, ProtocolError, ValidationError, WalletError,
};
pub(crate) use stellar_agent_core::observability::redact_strkey_first5_last5 as redact_account_id;
use stellar_agent_core::policy::v1::ObservedAccount;
use stellar_agent_core::protocol_consts::ACCOUNT_BASE_RESERVE_ENTRIES;
use stellar_rpc_client::Error as RpcError;
use stellar_xdr::{
    AccountEntry, AccountId, LedgerEntryData, LedgerKey, LedgerKeyAccount, LedgerKeyData,
    LedgerKeyTrustLine, PublicKey, ReadXdr, Signer as XdrSigner, Uint256,
};

use crate::builder::Asset;
use crate::client::{GET_LEDGER_ENTRIES_FAILED, RpcEndpoint, StellarRpcClient, rpc_unreachable};
use crate::counterparty::validation::is_valid_ldh_home_domain;
use crate::rpc_endpoint::{ReadClientError, ReadEndpoint, build_read_client};

/// Maximum raw asset entries in a public balance read, including repeats and native aliases.
pub const MAX_TRUSTLINE_ASSETS_PER_CALL: usize = 100;

/// A balance utility's account or raw asset-count refusal, without rejected input text.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BalanceReadError {
    /// The account is not a canonical, checksum-valid G or M address.
    #[error("invalid balance account")]
    InvalidAccount,
    /// The raw supplied list exceeds the utility limit.
    #[error(
        "too many trustline assets requested: {count}; maximum is {}",
        MAX_TRUSTLINE_ASSETS_PER_CALL
    )]
    AssetLimit {
        /// Number of supplied entries before conversion or native filtering.
        count: usize,
    },
}

/// Validates a balance utility account before bounding its raw asset list.
///
/// The returned account supplies the G base for fetching and the canonical G/M
/// address for the utility response. Generic account reads retain their G-only contract.
///
/// # Errors
/// Returns [`BalanceReadError::InvalidAccount`] before any asset-count refusal.
/// Returns [`BalanceReadError::AssetLimit`] above 100 entries, including duplicates.
fn validate_balance_read(
    account: &str,
    asset_count: usize,
) -> Result<stellar_agent_core::payment_accounts::PaymentAccount, BalanceReadError> {
    let account = stellar_agent_core::payment_accounts::PaymentAccount::parse(account)
        .map_err(|_| BalanceReadError::InvalidAccount)?;
    if asset_count > MAX_TRUSTLINE_ASSETS_PER_CALL {
        return Err(BalanceReadError::AssetLimit { count: asset_count });
    }
    Ok(account)
}

/// Prepares validated utility assets for a read, preserving credit order and duplicates.
/// Native aliases request the balance already supplied by the account entry.
/// Call [`validate_balance_read`] with the raw count before converting this list.
#[must_use]
fn prepare_balance_assets(mut assets: Vec<Asset>) -> Vec<Asset> {
    assets.retain(|asset| !matches!(asset, Asset::Native));
    assets
}

/// Phase-distinguishing failures returned by [`read_balances`].
///
/// Each variant preserves the stage that failed so CLI and MCP adapters retain
/// their existing wire error codes, protocol versus tool-envelope channels,
/// and exit codes.
#[derive(Debug, thiserror::Error)]
pub enum BalanceReadCompositionError {
    /// The account address or raw asset count failed validation.
    #[error("{0}")]
    Validation(BalanceReadError),
    /// A raw asset entry failed the surface-supplied conversion grammar.
    #[error("{0}")]
    Asset(WalletError),
    /// Client construction failed in `build_read_client`.
    #[error("{0}")]
    Client(ReadClientError),
    /// The batched ledger-entry fetch failed in [`fetch_account`].
    #[error("{0}")]
    Fetch(WalletError),
}

/// Validates, prepares, constructs a client for, and fetches a balance utility read.
///
/// The caller supplies endpoint provenance explicitly via [`ReadEndpoint`] and
/// supplies a borrowed raw asset slice together with a side-effect-free item
/// conversion function (such as [`Asset::parse`] or [`Asset::from_code_and_issuer`]).
///
/// # Order and side effects
///
/// 1. Validates `account` (canonical G or M strkey) and `raw_assets.len()` against
///    [`MAX_TRUSTLINE_ASSETS_PER_CALL`] before allocating or invoking `convert_asset`.
/// 2. Allocates the converted list and converts each raw entry in order, stopping
///    at the first conversion failure before client construction.
/// 3. Removes native aliases while preserving credit order and duplicates.
/// 4. Constructs one RPC client through `build_read_client`; no profile
///    resolution, policy evaluation, signing-key access, or network request runs
///    before this step.
/// 5. Fetches the parsed G base account and prepared credit trustlines in one
///    batched call through [`fetch_account`], then echoes the canonical G or M
///    address in [`AccountView::account_id`].
///
/// # Errors
///
/// - [`BalanceReadCompositionError::Validation`] when `account` is invalid or
///   `raw_assets.len()` exceeds [`MAX_TRUSTLINE_ASSETS_PER_CALL`].
/// - [`BalanceReadCompositionError::Asset`] on the first entry rejected by
///   `convert_asset`, before client construction or any RPC call.
/// - [`BalanceReadCompositionError::Client`] when `build_read_client` rejects
///   the endpoint input, credential, or transport.
/// - [`BalanceReadCompositionError::Fetch`] when [`fetch_account`] fails,
///   including transport errors, HTTP 401/403 credential rejections, missing
///   accounts, and malformed responses.
pub async fn read_balances<T, F>(
    endpoint: ReadEndpoint<'_>,
    account: &str,
    raw_assets: &[T],
    mut convert_asset: F,
) -> Result<AccountView, BalanceReadCompositionError>
where
    F: FnMut(&T) -> Result<Asset, WalletError>,
{
    let account = validate_balance_read(account, raw_assets.len())
        .map_err(BalanceReadCompositionError::Validation)?;
    let mut assets = Vec::with_capacity(raw_assets.len());
    for raw in raw_assets {
        assets.push(convert_asset(raw).map_err(BalanceReadCompositionError::Asset)?);
    }
    let trustline_assets = prepare_balance_assets(assets);
    let client = build_read_client(endpoint).map_err(BalanceReadCompositionError::Client)?;
    let mut view = fetch_account(&client, account.base_account(), &trustline_assets)
        .await
        .map_err(BalanceReadCompositionError::Fetch)?;
    account.canonical().clone_into(&mut view.account_id);
    Ok(view)
}

// ─────────────────────────────────────────────────────────────────────────────
// AccountView and sub-types
// ─────────────────────────────────────────────────────────────────────────────

/// A serialisable, `#[non_exhaustive]` view of a Stellar account's on-chain
/// state.
///
/// Produced generically for G-strkeys by [`fetch_account`] and composed with
/// canonical G/M address echoing by [`read_balances`] for the `balances` CLI
/// command and MCP tool. All balance strings use the 7-decimal Stellar
/// representation (e.g. `"1234.5678900"`) matching [`stellar_agent_core::StellarAmount`]
/// formatting.
///
/// # Non-exhaustive note
///
/// New fields may be added in future versions without a breaking API change.
/// Match arms over this struct must include a `..` wildcard.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::{StellarRpcClient, fetch_account};
///
/// # async fn run() -> Result<(), stellar_agent_core::WalletError> {
/// let client = StellarRpcClient::new("https://soroban-testnet.stellar.org")?;
/// let view = fetch_account(&client, "GABC...XYZ", &[]).await?;
/// println!("native balance: {}", view.balances[0].balance);
/// # Ok(()) }
/// ```
#[non_exhaustive]
#[allow(clippy::struct_field_names)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountView {
    /// The queried G-strkey, or the canonical G/M input echoed by a balance utility.
    ///
    /// Full account ID shown to the operator; redaction applies at log
    /// boundaries only, not in user-facing output.
    pub account_id: String,

    /// The current sequence number of the account.
    pub sequence_number: i64,

    /// The number of subentries owned by this account (signers, trustlines,
    /// offers, data entries).
    ///
    /// Each subentry adds one [`BASE_RESERVE_STROOPS`] to the reserve before
    /// sponsorship. Sponsored reserves count against the sponsor.
    ///
    /// XDR source: `AccountEntry.num_sub_entries` (`Uint32` / `u32`).
    pub subentry_count: u32,

    /// Balances included in this view.
    ///
    /// RPC projection puts native XLM first, followed by requested credit
    /// trustlines in the order supplied to [`fetch_account`].
    /// Requested trustlines absent from the response are omitted.
    pub balances: Vec<BalanceView>,

    /// The low, medium, high, and master-weight thresholds.
    thresholds: ThresholdsView,

    /// Additional signers from the XDR `AccountEntry.signers` list in RPC-derived views.
    /// The projected master weight is stored separately in `thresholds.master`;
    /// see [`ThresholdsView`].
    pub signers: Vec<SignerView>,

    /// The account's self-asserted operator domain.
    ///
    /// RPC projection decodes `AccountEntry.home_domain` (XDR `String32`, at
    /// most 32 bytes) as UTF-8 and applies the shared
    /// [`is_valid_ldh_home_domain`] validator.
    /// Empty values or values rejected by decoding or validation produce `None`.
    /// [`AccountView::new`], deserialization, and public-field assignment preserve supplied values without validation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_domain: Option<String>,

    /// Typed projection of the account's `flags` bitfield.
    ///
    /// Successful RPC projection supplies `Some` using [`AccountFlagsView::from_raw`].
    /// Constructed or deserialized views can supply `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_flags: Option<AccountFlagsView>,

    /// The credit assets whose trustlines the read requested, listed or not.
    /// An asset here without an entry in `balances` has no trustline.
    #[serde(skip)]
    pub(crate) requested_trustlines: Vec<AssetView>,

    /// Entries the account sponsors minus its own entries another account
    /// sponsors, from `AccountEntryExtensionV2`. Each counts one base reserve.
    #[serde(skip)]
    pub(crate) net_sponsoring: i64,
}

/// A typed projection of `AccountEntry.flags` into named boolean fields.
///
/// Each field corresponds to one bit in the `AccountFlags` XDR enum.
/// Boolean flags are third-party public facts and may be logged freely.
///
/// Bit values from the `AccountFlags` XDR enum:
/// - `RequiredFlag = 1`
/// - `RevocableFlag = 2`
/// - `ImmutableFlag = 4`
/// - `ClawbackEnabledFlag = 8`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountFlagsView {
    /// `AUTH_REQUIRED_FLAG = 0x1`: trustlines require explicit issuer authorisation.
    pub auth_required: bool,
    /// `AUTH_REVOCABLE_FLAG = 0x2`: issuer can revoke (freeze) trustlines.
    pub auth_revocable: bool,
    /// `AUTH_IMMUTABLE_FLAG = 0x4`: all `AUTH_*` flags are now read-only.
    pub auth_immutable: bool,
    /// `AUTH_CLAWBACK_ENABLED_FLAG = 0x8`: trustlines are created with clawback enabled.
    pub auth_clawback_enabled: bool,
}

impl AccountFlagsView {
    /// Projects a raw `u32` flags value into an `AccountFlagsView`.
    ///
    /// Bit constants from the `AccountFlags` XDR enum:
    /// `RequiredFlag = 1`, `RevocableFlag = 2`,
    /// `ImmutableFlag = 4`, `ClawbackEnabledFlag = 8`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::account::AccountFlagsView;
    ///
    /// let v = AccountFlagsView::from_raw(0x0A); // RevocableFlag(0x2) | ClawbackEnabledFlag(0x8)
    /// assert!(!v.auth_required);
    /// assert!(v.auth_revocable);
    /// assert!(!v.auth_immutable);
    /// assert!(v.auth_clawback_enabled);
    /// ```
    #[must_use]
    pub fn from_raw(flags: u32) -> Self {
        Self {
            auth_required: (flags & 0x1) != 0,
            auth_revocable: (flags & 0x2) != 0,
            auth_immutable: (flags & 0x4) != 0,
            auth_clawback_enabled: (flags & 0x8) != 0,
        }
    }
}

impl AccountView {
    /// Constructs an `AccountView`.
    ///
    /// Intended for test fixtures and mock-RPC integration tests that need to
    /// construct a view without going through the network.
    ///
    /// Pre-1.0: positional parameters may be extended without a semver break.
    /// At 1.0 freeze, this will be replaced with a builder.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::{AccountView, AssetView, BalanceView, ThresholdsView};
    ///
    /// let view = AccountView::new(
    ///     "GABC".to_owned(),
    ///     42,
    ///     0,
    ///     vec![BalanceView::new(
    ///         AssetView::native(),
    ///         "100.0000000".to_owned(),
    ///         None,
    ///         "0.0000000".to_owned(),
    ///         "0.0000000".to_owned(),
    ///     )],
    ///     ThresholdsView::new(1, 0, 0, 0),
    ///     vec![],
    ///     None,
    ///     None,
    /// );
    /// assert_eq!(view.account_id, "GABC");
    /// assert_eq!(view.subentry_count, 0);
    /// assert_eq!(view.home_domain, None);
    /// assert_eq!(view.account_flags, None);
    /// ```
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        account_id: String,
        sequence_number: i64,
        subentry_count: u32,
        balances: Vec<BalanceView>,
        thresholds: ThresholdsView,
        signers: Vec<SignerView>,
        home_domain: Option<String>,
        account_flags: Option<AccountFlagsView>,
    ) -> Self {
        Self {
            account_id,
            sequence_number,
            subentry_count,
            balances,
            thresholds,
            signers,
            home_domain,
            account_flags,
            requested_trustlines: Vec::new(),
            net_sponsoring: 0,
        }
    }

    /// The account's reserve in stroops, sponsorship included:
    /// `(ACCOUNT_BASE_RESERVE_ENTRIES + subentry_count + net_sponsoring) * base_reserve_stroops`.
    ///
    /// Refuses a negative number of entries, which an answer gives that reports
    /// more sponsored entries than the account has, and a negative base
    /// reserve. Their product could hide either sign.
    fn native_reserve_stroops(&self, base_reserve_stroops: i64) -> Result<i64, WalletError> {
        i64::from(self.subentry_count)
            .checked_add(ACCOUNT_BASE_RESERVE_ENTRIES)
            .and_then(|entries| entries.checked_add(self.net_sponsoring))
            .filter(|entries| *entries >= 0 && base_reserve_stroops >= 0)
            .and_then(|entries| entries.checked_mul(base_reserve_stroops))
            .ok_or_else(|| {
                account_malformed(
                    "the account's entries and the base reserve give no valid reserve",
                )
            })
    }

    /// The native entry, which an account answer lists first.
    pub(crate) fn native_balance(&self) -> Result<&BalanceView, WalletError> {
        self.balances
            .first()
            .filter(|b| b.asset.asset_type == AssetType::Native)
            .ok_or_else(|| account_malformed("no native balance entry"))
    }

    /// The part of the native balance the network does not let the account
    /// spend, in stroops: its reserve, sponsorship included, plus its selling
    /// liabilities. Pass [`BASE_RESERVE_STROOPS`] for the protocol's base
    /// reserve.
    ///
    /// # Errors
    ///
    /// `network.rpc_response_malformed` for an account answer without a
    /// native balance or whose entries give no valid reserve with
    /// `base_reserve_stroops`, and the refusals of
    /// [`BalanceView::unspendable_stroops`].
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::{
    ///     AccountView, AssetView, BASE_RESERVE_STROOPS, BalanceView, ThresholdsView,
    /// };
    ///
    /// let view = AccountView::new(
    ///     "GABC".to_owned(),
    ///     1,
    ///     3,
    ///     vec![BalanceView::new(
    ///         AssetView::native(),
    ///         "100.0000000".to_owned(),
    ///         None,
    ///         "0.0000000".to_owned(),
    ///         "1.0000000".to_owned(),
    ///     )],
    ///     ThresholdsView::new(1, 0, 0, 0),
    ///     vec![],
    ///     None,
    ///     None,
    /// );
    /// // (2 + 3) * 5_000_000 + 10_000_000 of selling liabilities
    /// assert_eq!(
    ///     view.unspendable_native_stroops(BASE_RESERVE_STROOPS).unwrap(),
    ///     35_000_000
    /// );
    /// ```
    pub fn unspendable_native_stroops(
        &self,
        base_reserve_stroops: i64,
    ) -> Result<i128, WalletError> {
        let reserves = self.native_reserve_stroops(base_reserve_stroops)?;
        self.native_balance()?.unspendable_stroops(reserves)
    }

    /// Refuses unless the native balance minus its selling liabilities and
    /// the account's reserve, sponsorship included, covers `need_stroops`.
    ///
    /// # Errors
    ///
    /// `ledger.insufficient_balance` below `need_stroops`, and
    /// `network.rpc_response_malformed` for an account answer without a
    /// native balance or whose amounts give no valid reserve or balance.
    pub fn check_native_spendable(&self, need_stroops: i64) -> Result<(), WalletError> {
        let reserves = self.native_reserve_stroops(BASE_RESERVE_STROOPS)?;
        self.native_balance()?
            .check_spendable(reserves, need_stroops)
    }
}

/// A balance entry for native XLM or a credit trustline, identified by `asset`.
/// See [`BalanceView::limit`] for RPC limit projection.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalanceView {
    /// The asset this balance represents.
    pub asset: AssetView,

    /// The balance amount as a 7-decimal decimal string (e.g. `"1234.5678900"`).
    ///
    /// Formatted via the same logic as `stellar_agent_core::StellarAmount::Display`.
    pub balance: String,

    /// The trustline limit in decimal asset units for RPC-derived entries;
    /// native entries have `None`.
    ///
    /// RPC projection renders seven decimal places: `i64::MAX` stroops becomes
    /// `Some("922337203685.4775807")`.
    /// [`BalanceView::new`], deserialization, and public-field assignment preserve supplied strings.
    pub limit: Option<String>,

    /// Liabilities from open buy offers, as a 7-decimal decimal string.
    pub buying_liabilities: String,

    /// Liabilities from open sell offers, as a 7-decimal decimal string.
    pub selling_liabilities: String,
}

impl BalanceView {
    /// Constructs a `BalanceView`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::{AssetView, BalanceView};
    ///
    /// let b = BalanceView::new(
    ///     AssetView::native(),
    ///     "100.0000000".to_owned(),
    ///     None,
    ///     "0.0000000".to_owned(),
    ///     "0.0000000".to_owned(),
    /// );
    /// assert_eq!(b.balance, "100.0000000");
    /// ```
    #[must_use]
    pub fn new(
        asset: AssetView,
        balance: String,
        limit: Option<String>,
        buying_liabilities: String,
        selling_liabilities: String,
    ) -> Self {
        Self {
            asset,
            balance,
            limit,
            buying_liabilities,
            selling_liabilities,
        }
    }

    /// Parses `balance` to stroops with [`StellarAmount::parse_with_unit`],
    /// using integer arithmetic to preserve precision.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping a [`ValidationError`] variant if
    ///   `balance` cannot be parsed as a decimal XLM amount.
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AmountOutOfRange`]
    ///   if the parsed stroop value is negative.
    ///   This defense also covers caller-supplied balance strings.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::{AssetView, BalanceView};
    ///
    /// let b = BalanceView::new(
    ///     AssetView::native(),
    ///     "9999999999.9999999".to_owned(),
    ///     None,
    ///     "0.0000000".to_owned(),
    ///     "0.0000000".to_owned(),
    /// );
    /// // 9_999_999_999.9999999 XLM = 99_999_999_999_999_999 stroops
    /// assert_eq!(b.balance_stroops().unwrap(), 99_999_999_999_999_999i64);
    /// ```
    pub fn balance_stroops(&self) -> Result<i64, WalletError> {
        reported_stroops(&self.balance)
    }

    /// The selling liabilities in stroops, under the refusals of
    /// [`Self::balance_stroops`].
    pub(crate) fn selling_liabilities_stroops(&self) -> Result<i64, WalletError> {
        reported_stroops(&self.selling_liabilities)
    }

    /// The part of the balance the network does not let the account spend, in
    /// stroops: `reserves_stroops` plus the selling liabilities. Pass zero
    /// for credit since reserves are in XLM.
    ///
    /// # Errors
    ///
    /// `network.rpc_response_malformed` for a negative reserve, checked before
    /// liabilities could hide it, and the refusals of
    /// [`Self::balance_stroops`] for the liabilities.
    pub fn unspendable_stroops(&self, reserves_stroops: i64) -> Result<i128, WalletError> {
        if reserves_stroops < 0 {
            return Err(account_malformed("negative reserve"));
        }
        Ok(i128::from(reserves_stroops) + i128::from(self.selling_liabilities_stroops()?))
    }

    /// Refuses unless the balance minus selling liabilities and reserves
    /// covers `need_stroops`. Pass zero for credit since reserves are in XLM.
    ///
    /// # Errors
    ///
    /// `ledger.insufficient_balance` below `need_stroops`, with both amounts
    /// in the unit of the asset, `network.rpc_response_malformed` for a
    /// negative reserve, and the refusals of [`Self::balance_stroops`] for
    /// either amount.
    pub fn check_spendable(
        &self,
        reserves_stroops: i64,
        need_stroops: i64,
    ) -> Result<(), WalletError> {
        let unspendable = self.unspendable_stroops(reserves_stroops)?;
        let spendable = i128::from(self.balance_stroops()?) - unspendable;
        if spendable < i128::from(need_stroops) {
            return Err(WalletError::Ledger(LedgerError::InsufficientBalance {
                asset: self.asset.code.clone().unwrap_or_else(|| "XLM".to_owned()),
                // A negative amount means that the balance is below the reserve
                // plus the selling liabilities, so nothing can be spent.
                have: format_amount(spendable.max(0)),
                need: format_amount(i128::from(need_stroops)),
            }));
        }
        Ok(())
    }
}

/// Parses a 7-decimal amount an account answer reported to stroops.
fn reported_stroops(amount: &str) -> Result<i64, WalletError> {
    // The amount lacks the unit suffix `parse_with_unit` requires.
    let stroops = StellarAmount::parse_with_unit(&format!("{amount} XLM"))?.as_stroops();
    // Defense against negative amounts also covers caller-supplied strings.
    if stroops < 0 {
        return Err(WalletError::Validation(ValidationError::AmountOutOfRange {
            field: "the negative amount the RPC reported".into(),
        }));
    }
    Ok(stroops)
}

/// Stellar asset kind for a balance entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    /// Native XLM.
    Native,
    /// Credit asset whose code has 1 to 4 characters.
    CreditAlphanum4,
    /// Credit asset whose code has 5 to 12 characters.
    CreditAlphanum12,
}

/// Asset identifier for a balance entry.
///
/// Native XLM uses [`AssetType::Native`] and omits `code` and `issuer`.
/// Credit assets set `asset_type` by code length and carry `code` and `issuer`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetView {
    /// Asset kind: `native`, `credit_alphanum4`, or `credit_alphanum12`.
    pub asset_type: AssetType,

    /// `None` for native XLM; the alphanumeric asset code otherwise (e.g. `"USDC"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,

    /// `None` for native XLM; the issuer G-strkey otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

impl AssetView {
    /// Constructs the native XLM asset view.
    #[must_use]
    pub fn native() -> Self {
        Self {
            asset_type: AssetType::Native,
            code: None,
            issuer: None,
        }
    }

    /// Constructs a non-native asset view.
    ///
    /// Selects [`AssetType::CreditAlphanum4`] for codes up to 4 bytes and
    /// [`AssetType::CreditAlphanum12`] for longer codes.
    ///
    /// # Panics
    ///
    /// Never panics.
    #[must_use]
    pub fn credit(code: impl Into<String>, issuer: impl Into<String>) -> Self {
        let code = code.into();
        let asset_type = if code.len() <= 4 {
            AssetType::CreditAlphanum4
        } else {
            AssetType::CreditAlphanum12
        };
        Self {
            asset_type,
            code: Some(code),
            issuer: Some(issuer.into()),
        }
    }
}

/// The three operation thresholds and the master-key weight for an account.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdsView {
    /// Weight required for low-threshold operations.
    pub low: u8,
    /// Weight required for medium-threshold operations.
    pub med: u8,
    /// Weight required for high-threshold operations.
    pub high: u8,
    /// The master key weight.
    pub master: u8,
}

impl ThresholdsView {
    /// Constructs a `ThresholdsView` with all four threshold values.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::ThresholdsView;
    ///
    /// let t = ThresholdsView::new(1, 2, 3, 4);
    /// assert_eq!(t.master, 1);
    /// assert_eq!(t.low, 2);
    /// ```
    #[must_use]
    pub fn new(master: u8, low: u8, med: u8, high: u8) -> Self {
        Self {
            master,
            low,
            med,
            high,
        }
    }
}

/// A single signer on an account.
#[non_exhaustive]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignerView {
    /// The RPC-projected signer display: a G-strkey for Ed25519, or the
    /// corresponding strkey variant for pre-auth-tx and hash-x.
    /// Signed payloads display only their embedded Ed25519 public key as a G-strkey.
    pub key: String,
    /// The weight assigned to this signer.
    pub weight: u32,
    /// RPC projection emits `"ed25519"`, `"hash_x"`, `"pre_auth_tx"`, or `"ed25519_signed_payload"`.
    /// [`SignerView::new`], deserialization, and public-field assignment preserve supplied strings.
    pub signer_type: String,
}

impl SignerView {
    /// Constructs a `SignerView`.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::SignerView;
    ///
    /// let s = SignerView::new("GABC".to_owned(), 1, "ed25519".to_owned());
    /// assert_eq!(s.weight, 1);
    /// ```
    #[must_use]
    pub fn new(key: String, weight: u32, signer_type: String) -> Self {
        Self {
            key,
            weight,
            signer_type,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// fetch_account
// ─────────────────────────────────────────────────────────────────────────────

/// Fetches the current on-chain state of a G-strkey account via Stellar RPC.
///
/// When `trustline_assets` is empty, issues a single `getLedgerEntries` call
/// for the `LedgerKey::Account` entry and returns an [`AccountView`] with the
/// native XLM balance only.
///
/// When `trustline_assets` is non-empty, issues a **single** batched
/// `getLedgerEntries` call for one account key and each requested credit trustline.
/// Native assets add no key; their balance comes from the account entry.
/// The account entry is projected to the `AccountView` base; each
/// requested credit asset whose trustline is present is appended to `balances`
/// in request order, filling repeated slots from the one entry.  Trustline keys
/// that return no entry (account does not trust that asset) are silently
/// omitted.
///
/// Account IDs appearing in `tracing::debug!` calls are redacted to the
/// first-5-last-5 form.  The returned `AccountView` carries the full account
/// ID for user-facing output.
///
/// # Errors
///
/// - [`WalletError::Network`] wrapping [`NetworkError::AccountNotFound`] if the
///   account does not exist on the network.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcTimeout`] if the RPC
///   request times out.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcCredentialRejected`]
///   if the endpoint answers HTTP 401 or 403.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcUnreachable`] if the
///   endpoint is unreachable.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcResponseMalformed`]
///   if the response holds the same ledger key twice, carries a native
///   trustline entry, a substituted account or asset, any unrequested ledger
///   entry, or entry data conflicting with its key.
/// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
///   if the returned XDR cannot be decoded or a trustline asset cannot be
///   converted to XDR (should not occur for validated [`Asset`] values).
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::{AssetType, StellarRpcClient, fetch_account};
///
/// # async fn run() -> Result<(), stellar_agent_core::WalletError> {
/// let client = StellarRpcClient::new("https://soroban-testnet.stellar.org")?;
/// // Native-only (no trustline assets requested):
/// let account = fetch_account(&client, "GABC...XYZ", &[]).await?;
/// assert_eq!(account.balances[0].asset.asset_type, AssetType::Native);
/// # Ok(()) }
/// ```
pub async fn fetch_account(
    client: &StellarRpcClient,
    account_id: &str,
    trustline_assets: &[Asset],
) -> Result<AccountView, WalletError> {
    fetch_account_at(client, account_id, trustline_assets)
        .await
        .map(|(view, _latest_ledger)| view)
}

/// Reads `account_id` and the trustlines of `trustline_assets` with one
/// `getLedgerEntries` request (as [`fetch_account`] reads them) and keeps the
/// answer's coverage beside the view.
///
/// The observation carries the answer's latest ledger and the host time read
/// after the answer returns. Its close-time floor is that of `report`, the
/// same endpoint's readiness report before the read.
///
/// # Errors
///
/// - [`NetworkError::AccountLedgerRegressed`] when the answer's latest
///   ledger is below `report.latest_ledger`.
/// - [`NetworkError::RpcResponseMalformed`] when the answer's latest ledger
///   is not a positive 32-bit ledger number.
/// - `wallet.clock_error` when the host clock cannot time the answer.
/// - Every error of [`fetch_account`].
pub(crate) async fn fetch_account_observed_requesting(
    client: &StellarRpcClient,
    account_id: &str,
    trustline_assets: &[Asset],
    report: &crate::operational::OperationalReport,
) -> Result<ObservedAccount<AccountView>, WalletError> {
    let (view, latest_ledger) = fetch_account_at(client, account_id, trustline_assets).await?;
    let observed_at_ms = crate::clock::now_ms()?;
    let latest_ledger = account_coverage(latest_ledger, report.latest_ledger)?;
    Ok(ObservedAccount::new(
        view,
        latest_ledger,
        observed_at_ms,
        report.close_time_unix.saturating_mul(1_000),
    ))
}

fn account_malformed(detail: &str) -> WalletError {
    WalletError::Network(NetworkError::RpcResponseMalformed {
        method: "getLedgerEntries".to_owned(),
        detail: detail.to_owned(),
    })
}

/// Checks an account answer's latest ledger against the readiness ledger of
/// the same endpoint: it is a positive `u32` at or above `readiness_ledger`.
fn account_coverage(latest_ledger: i64, readiness_ledger: u32) -> Result<u32, WalletError> {
    let latest = u32::try_from(latest_ledger)
        .ok()
        .filter(|ledger| *ledger > 0)
        .ok_or_else(|| account_malformed("latestLedger is not a positive ledger number"))?;
    if latest < readiness_ledger {
        return Err(WalletError::Network(NetworkError::AccountLedgerRegressed {
            latest_ledger: latest,
            readiness_ledger,
        }));
    }
    Ok(latest)
}

/// The body of [`fetch_account`], returning the answer's latest ledger too.
async fn fetch_account_at(
    client: &StellarRpcClient,
    account_id: &str,
    trustline_assets: &[Asset],
) -> Result<(AccountView, i64), WalletError> {
    // Parse the account_id into the XDR AccountId for key construction. The
    // event below names only an account that passed this parse.
    let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(account_id).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("invalid account_id for fetch_account: {e}"),
        })
    })?;
    // Redact account ID at the log boundary.
    let redacted = redact_account_id(account_id);
    tracing::debug!(
        account_id = %redacted,
        trustline_count = trustline_assets.len(),
        "fetch_account: querying RPC"
    );
    let xdr_account_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes.0)));

    // Build the ledger keys: 1 account key + N trustline keys.
    let account_key = LedgerKey::Account(LedgerKeyAccount {
        account_id: xdr_account_id.clone(),
    });

    let mut keys: Vec<LedgerKey> = Vec::with_capacity(1 + trustline_assets.len());
    keys.push(account_key);

    for asset in trustline_assets {
        // Native balances come from the account entry, never a trustline key.
        if matches!(asset, Asset::Native) {
            continue;
        }
        let tl_asset = asset.to_xdr_trust_line_asset()?;
        keys.push(LedgerKey::Trustline(LedgerKeyTrustLine {
            account_id: xdr_account_id.clone(),
            asset: tl_asset,
        }));
    }

    // Single batched RPC call for all keys.
    let response = client
        .inner
        .get_ledger_entries(&keys)
        .await
        .map_err(|e| map_rpc_error_generic(&e, &client.url))?;

    project_account_response(account_id, trustline_assets, &xdr_account_id, response)
}

fn project_account_response(
    account_id: &str,
    trustline_assets: &[Asset],
    xdr_account_id: &AccountId,
    response: stellar_rpc_client::GetLedgerEntriesResponse,
) -> Result<(AccountView, i64), WalletError> {
    use std::collections::hash_map::Entry;
    use std::collections::{HashMap, HashSet};
    use stellar_xdr::{TrustLineAsset, TrustLineEntry};

    let latest_ledger = response.latest_ledger;
    let entries = response.entries.unwrap_or_default();

    // Native balances come only from the account entry, never a trustline key.
    // Record requested credit assets in caller order and the distinct requested
    // set so the response validator accepts each requested ledger key at most
    // once while preserving requested order and duplicate credit slots on
    // projection.
    let mut requested_credit_assets: Vec<TrustLineAsset> =
        Vec::with_capacity(trustline_assets.len());
    let mut requested_assets: HashSet<TrustLineAsset> =
        HashSet::with_capacity(trustline_assets.len());
    for asset in trustline_assets {
        if matches!(asset, Asset::Native) {
            continue;
        }
        let tl_asset = asset.to_xdr_trust_line_asset()?;
        requested_assets.insert(tl_asset.clone());
        requested_credit_assets.push(tl_asset);
    }

    // Validate every returned ledger entry against the requested account key
    // and requested credit trustline keys.
    //
    // The RPC returns `LedgerEntryResult { key: LedgerKey XDR, xdr: LedgerEntryData XDR }`.
    // `entry.xdr` is `LedgerEntryData`, NOT a full `LedgerEntry`.  This matches the
    // `get_account` helper in rs-stellar-rpc-client which decodes via
    // `LedgerEntryData::read_xdr_base64`.
    let mut account_entry_opt: Option<AccountEntry> = None;
    let mut trustlines: HashMap<TrustLineAsset, TrustLineEntry> =
        HashMap::with_capacity(requested_assets.len());

    for e in &entries {
        // Keys and entry data come from an untrusted RPC response; bounded limits
        // prevent a malformed nested structure from exhausting the stack.
        let lk = LedgerKey::from_xdr_base64(
            &e.key,
            stellar_agent_xdr_limits::untrusted_decode_limits(e.key.len()),
        )
        .map_err(|err| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: format!("failed to decode ledger key XDR: {err}"),
            })
        })?;

        match lk {
            LedgerKey::Account(key_account) => {
                if key_account.account_id != *xdr_account_id {
                    return Err(account_malformed(
                        "response contains an account key for a different account",
                    ));
                }
                if account_entry_opt.is_some() {
                    return Err(account_malformed(
                        "response contains duplicate account entries",
                    ));
                }
                // Decode the entry data as LedgerEntryData (what the RPC returns).
                let led = LedgerEntryData::from_xdr_base64(
                    &e.xdr,
                    stellar_agent_xdr_limits::untrusted_decode_limits(e.xdr.len()),
                )
                .map_err(|err| {
                    WalletError::Protocol(ProtocolError::XdrCodecFailed {
                        detail: format!("failed to decode account entry data XDR: {err}"),
                    })
                })?;
                let LedgerEntryData::Account(ae) = led else {
                    return Err(account_malformed(
                        "response account key does not match an account entry",
                    ));
                };
                if ae.account_id != *xdr_account_id {
                    return Err(account_malformed(
                        "response account entry belongs to a different account",
                    ));
                }
                account_entry_opt = Some(ae);
            }
            LedgerKey::Trustline(key_tl) => {
                if key_tl.account_id != *xdr_account_id {
                    return Err(account_malformed(
                        "response contains a trustline key for a different account",
                    ));
                }
                if !requested_assets.contains(&key_tl.asset) {
                    return Err(account_malformed(
                        "response contains an unrequested trustline entry",
                    ));
                }
                let Entry::Vacant(slot) = trustlines.entry(key_tl.asset) else {
                    return Err(account_malformed(
                        "response contains duplicate trustline entries",
                    ));
                };
                // Trustline entry data comes from an untrusted RPC response; bounded
                // limits prevent a malformed nested structure from exhausting the stack.
                let led = LedgerEntryData::from_xdr_base64(
                    &e.xdr,
                    stellar_agent_xdr_limits::untrusted_decode_limits(e.xdr.len()),
                )
                .map_err(|err| {
                    WalletError::Protocol(ProtocolError::XdrCodecFailed {
                        detail: format!("failed to decode trustline entry data XDR: {err}"),
                    })
                })?;
                let LedgerEntryData::Trustline(tl_entry) = led else {
                    return Err(account_malformed(
                        "response trustline key does not match a trustline entry",
                    ));
                };
                if tl_entry.account_id != *xdr_account_id {
                    return Err(account_malformed(
                        "response trustline entry belongs to a different account",
                    ));
                }
                if tl_entry.asset != *slot.key() {
                    return Err(account_malformed(
                        "response trustline entry asset does not match requested key",
                    ));
                }
                slot.insert(tl_entry);
            }
            _ => {
                return Err(account_malformed(
                    "response contains an unrequested ledger entry",
                ));
            }
        }
    }

    let account_entry_data = account_entry_opt.ok_or_else(|| {
        WalletError::Network(NetworkError::AccountNotFound {
            account_id: account_id.to_owned(),
        })
    })?;

    tracing::debug!(account_id = %redact_account_id(account_id), "fetch_account: account entry received");

    let mut view = project_account_entry(account_id, &account_entry_data)?;
    view.requested_trustlines = trustline_assets
        .iter()
        .filter_map(|asset| match asset {
            Asset::Credit { code, issuer } => Some(AssetView::credit(code, issuer)),
            Asset::Native => None,
        })
        .collect();

    // Request order determines balance order; missing trustlines contribute no entry.
    for tl_asset in &requested_credit_assets {
        let Some(tl_entry) = trustlines.get(tl_asset) else {
            continue;
        };
        let balance_view = project_trustline_entry(tl_entry)?;
        view.balances.push(balance_view);
    }

    Ok((view, latest_ledger))
}

pub(crate) async fn fetch_account_recovery(
    client: &StellarRpcClient,
    account_id: &str,
    report: &crate::operational::OperationalReport,
) -> Result<ObservedAccount<AccountView>, crate::client::RecoveryReadError> {
    let key = stellar_strkey::ed25519::PublicKey::from_string(account_id)
        .map_err(|_| crate::client::RecoveryReadError::Shape)?;
    let account = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key.0)));
    let response = client
        .inner
        .get_ledger_entries(&[LedgerKey::Account(LedgerKeyAccount {
            account_id: account.clone(),
        })])
        .await?;
    let (view, latest) = project_account_response(account_id, &[], &account, response)?;
    let latest = account_coverage(latest, report.latest_ledger)?;
    Ok(ObservedAccount::new(
        view,
        latest,
        crate::clock::now_ms()?,
        report.close_time_unix.saturating_mul(1_000),
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Signer-set query
// ─────────────────────────────────────────────────────────────────────────────

/// Fetches Ed25519 signer sets with one `getLedgerEntries` request, retried
/// within `deadline` for retryable failures.
///
/// Each set contains the master key plus additional `SignerKey::Ed25519`
/// keys from XDR, regardless of weight.
/// Signed-payload, hash-x, and pre-auth-tx keys are excluded.
/// Keys are returned as raw 32-byte Ed25519 public keys.
///
/// Duplicate entries in `account_ids` are requested once.
///
/// Returns the signer sets and the endpoint's `latestLedger` from the same response.
/// Signature network binding and SEP-43 source membership use these sets;
/// membership does not establish that signatures meet account thresholds.
///
/// # Errors
///
/// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`] if an
///   account ID is not a valid G-strkey or the returned account XDR cannot be decoded.
/// - [`WalletError::Network`] wrapping [`NetworkError::AccountNotFound`]
///   if any requested account has no Account entry in the
///   response.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcCredentialRejected`]
///   if the endpoint answers HTTP 401 or 403 (not retried).
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcUnreachable`] if the
///   query fails for another transport or RPC reason, or exhausts `deadline`.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcResponseMalformed`]
///   if the response's `latestLedger` is 0 or does not fit a ledger sequence.
pub async fn fetch_account_signers(
    client: &StellarRpcClient,
    account_ids: &[String],
    deadline: tokio::time::Instant,
) -> Result<(BTreeMap<String, Vec<[u8; 32]>>, u32), WalletError> {
    use std::collections::BTreeSet;

    use stellar_xdr::SignerKey;

    use crate::retry::{RetryPolicy, is_retryable_identity_error, retry_with_backoff};

    // Request each distinct account once; the caller may name the same account
    // as both the transaction source and an operation source.
    let distinct: BTreeSet<&str> = account_ids.iter().map(String::as_str).collect();

    let mut keys: Vec<LedgerKey> = Vec::with_capacity(distinct.len());
    for account_id in &distinct {
        let pk_bytes =
            stellar_strkey::ed25519::PublicKey::from_string(account_id).map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("invalid account_id for fetch_account_signers: {e}"),
                })
            })?;
        keys.push(LedgerKey::Account(LedgerKeyAccount {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes.0))),
        }));
    }

    let policy = RetryPolicy::default();
    let response = retry_with_backoff(&policy, deadline, is_retryable_identity_error, || async {
        client.inner.get_ledger_entries(&keys).await
    })
    .await
    .map_err(|e| map_signer_fetch_error(&e, &client.url))?;

    let entries = response.entries.unwrap_or_default();
    let mut signers_by_account: BTreeMap<String, Vec<[u8; 32]>> = BTreeMap::new();

    for entry in &entries {
        // Entry data comes from an untrusted RPC response; bounded limits
        // prevent a malformed nested structure from exhausting the stack.
        let data = LedgerEntryData::from_xdr_base64(
            &entry.xdr,
            stellar_agent_xdr_limits::untrusted_decode_limits(entry.xdr.len()),
        )
        .map_err(|e| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: format!("failed to decode account entry data XDR: {e}"),
            })
        })?;

        let LedgerEntryData::Account(account_entry) = data else {
            continue;
        };

        let PublicKey::PublicKeyTypeEd25519(master) = &account_entry.account_id.0;
        let mut keys_for_account: Vec<[u8; 32]> = vec![master.0];
        for signer in account_entry.signers.iter() {
            if let SignerKey::Ed25519(bytes) = &signer.key {
                keys_for_account.push(bytes.0);
            }
        }

        let strkey = format!("{}", stellar_strkey::ed25519::PublicKey(master.0));
        signers_by_account.insert(strkey, keys_for_account);
    }

    for account_id in &distinct {
        if !signers_by_account.contains_key(*account_id) {
            return Err(WalletError::Network(NetworkError::AccountNotFound {
                account_id: (*account_id).to_owned(),
            }));
        }
    }

    // The endpoint's view of the chain at the moment the signer sets were
    // read. The submission that follows is recorded against this ledger, so a
    // later reconciliation can tell "the endpoint never saw the transaction"
    // apart from "the endpoint no longer remembers that far back". A value
    // that is 0 or not a ledger sequence gives reconciliation no retention
    // boundary to compare, so the answer is refused before anything is
    // recorded or sent.
    let latest_ledger = u32::try_from(response.latest_ledger)
        .ok()
        .filter(|ledger| *ledger > 0)
        .ok_or_else(|| {
            WalletError::Network(NetworkError::RpcResponseMalformed {
                method: "getLedgerEntries".to_owned(),
                detail: format!(
                    "latestLedger {} is not a ledger sequence",
                    response.latest_ledger
                ),
            })
        })?;

    Ok((signers_by_account, latest_ledger))
}

// ─────────────────────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Projects an XDR `TrustLineEntry` into a [`BalanceView`].
///
/// The `balance` and `limit` fields are formatted using the same 7-decimal
/// logic as the native XLM entry.  Liabilities live in
/// `TrustLineEntryExt::V1(v1).liabilities`; V0 (no extension) is treated as
/// zero liabilities.
///
/// Asset reconstruction:
/// - `TrustLineAsset::Native` returns `WalletError::Network(RpcResponseMalformed)`;
///   native XLM balances come only from the account entry, never a trustline.
/// - `TrustLineAsset::CreditAlphanum4` / `CreditAlphanum12` → `AssetView::credit`
///   with the null-padded code bytes trimmed and the issuer G-strkey encoded.
/// - `TrustLineAsset::PoolShare` → returns `WalletError::Protocol`; liquidity-pool
///   share trustlines are not supported.  Callers should never pass a `PoolShare`
///   asset to `fetch_account`.
pub(crate) fn project_trustline_entry(
    tl: &stellar_xdr::TrustLineEntry,
) -> Result<BalanceView, WalletError> {
    use stellar_xdr::TrustLineAsset;

    let asset_view = match &tl.asset {
        TrustLineAsset::Native => {
            return Err(account_malformed(
                "native XLM balance cannot be projected from a trustline entry",
            ));
        }
        TrustLineAsset::CreditAlphanum4(a) => {
            // Strip trailing null bytes from the 4-byte code array and validate ASCII.
            let code = trim_asset_code(&a.asset_code.0)?;
            let issuer = account_id_to_strkey(&a.issuer);
            AssetView::credit(code, issuer)
        }
        TrustLineAsset::CreditAlphanum12(a) => {
            let code = trim_asset_code(&a.asset_code.0)?;
            let issuer = account_id_to_strkey(&a.issuer);
            AssetView::credit(code, issuer)
        }
        TrustLineAsset::PoolShare(_) => {
            return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "liquidity-pool share trustlines are not supported in fetch_account"
                    .to_owned(),
            }));
        }
    };

    let (buying_liabilities, selling_liabilities) = extract_trustline_liabilities(tl);

    Ok(BalanceView {
        asset: asset_view,
        balance: StellarAmount::from_stroops(tl.balance).as_xlm_decimal_string(),
        limit: Some(StellarAmount::from_stroops(tl.limit).as_xlm_decimal_string()),
        buying_liabilities: StellarAmount::from_stroops(buying_liabilities).as_xlm_decimal_string(),
        selling_liabilities: StellarAmount::from_stroops(selling_liabilities)
            .as_xlm_decimal_string(),
    })
}

/// Extracts buying and selling liabilities from a `TrustLineEntry`, if present.
///
/// `TrustLineEntryExt::V1` carries liabilities; `V0` (no extension) returns
/// zero liabilities.
pub fn extract_trustline_liabilities(tl: &stellar_xdr::TrustLineEntry) -> (i64, i64) {
    use stellar_xdr::TrustLineEntryExt;
    match &tl.ext {
        TrustLineEntryExt::V0 => (0, 0),
        TrustLineEntryExt::V1(v1) => (v1.liabilities.buying, v1.liabilities.selling),
    }
}

/// Trims trailing null bytes from a fixed-length XDR asset code byte array,
/// validates strict ASCII-alphanumeric invariant, and returns the code string.
///
/// XDR `AssetCode4` and `AssetCode12` are null-padded on the right; e.g. `"USD\0"`
/// for a 3-character code in a 4-byte array.
///
/// # Strict ASCII invariant
///
/// All non-null bytes MUST be ASCII alphanumeric (`[A-Za-z0-9]`).  This matches
/// the `Asset::parse` validation enforced at the T3 boundary; XDR that violates
/// this invariant would never be produced by a correctly-functioning Stellar node
/// but is validated here defensively against malformed RPC responses.
///
/// # Errors
///
/// Returns [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
/// if the byte slice contains non-null bytes after the first null (mid-string null),
/// if any non-null byte is non-ASCII or non-alphanumeric, or if the trimmed bytes
/// cannot be encoded as UTF-8 (unreachable after the ASCII check, but included
/// for exhaustiveness).
fn trim_asset_code(bytes: &[u8]) -> Result<String, WalletError> {
    let trimmed: Vec<u8> = bytes.iter().take_while(|&&b| b != 0).copied().collect();

    // Reject codes with mid-string nulls: `take_while(b != 0)` stops at the
    // FIRST null; a malformed XDR blob such as `[b'U', b'S', 0, b'X']` must
    // not silently produce "US".  Require that all bytes after the first null
    // are also null.
    let trimmed_len = trimmed.len();
    if bytes[trimmed_len..].iter().any(|&b| b != 0) {
        return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!(
                "asset code has non-null bytes after trailing nulls; hex prefix: {}",
                bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ),
        }));
    }

    if !trimmed.iter().all(|b| b.is_ascii_alphanumeric()) {
        // Hex-only output avoids control-character injection at downstream
        // rendering paths.
        return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!(
                "asset code contains non-ASCII or non-alphanumeric byte(s); hex prefix: {}",
                trimmed
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
        }));
    }

    // Safe: all bytes are ASCII (subset of UTF-8) per the check above.
    String::from_utf8(trimmed).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("asset code is not valid UTF-8 despite ASCII check: {e}"),
        })
    })
}

/// Encodes an XDR `AccountId` as a G-strkey string.
///
/// This function is infallible: the XDR `AccountId` union has only one variant
/// (`PublicKeyTypeEd25519`), so the `match` is exhaustive at the protocol level.
fn account_id_to_strkey(account_id: &AccountId) -> String {
    use stellar_xdr::PublicKey;
    // NOTE: `stellar_strkey::ed25519::PublicKey::to_string()` returns a typed
    // fixed-length string (`String<56>`), not `std::string::String`.  The
    // second `.to_string()` converts to the owned heap `String` the caller
    // expects.  This double-call is a load-bearing coercion; removing either
    // `.to_string()` is a compile error.  See also `project_signer` below.
    match &account_id.0 {
        PublicKey::PublicKeyTypeEd25519(bytes) => stellar_strkey::ed25519::PublicKey(bytes.0)
            .to_string()
            .to_string(),
    }
}

/// Projects an XDR `AccountEntry` into an [`AccountView`].
pub(crate) fn project_account_entry(
    account_id: &str,
    entry: &AccountEntry,
) -> Result<AccountView, WalletError> {
    use stellar_xdr::{AccountEntryExt, AccountEntryExtensionV1Ext};

    let native_balance = StellarAmount::from_stroops(entry.balance).as_xlm_decimal_string();
    let (buying_liabilities, selling_liabilities, net_sponsoring) = match &entry.ext {
        AccountEntryExt::V0 => (0, 0, 0),
        AccountEntryExt::V1(v1) => {
            let net = match &v1.ext {
                AccountEntryExtensionV1Ext::V0 => 0,
                AccountEntryExtensionV1Ext::V2(v2) => {
                    i64::from(v2.num_sponsoring) - i64::from(v2.num_sponsored)
                }
            };
            (v1.liabilities.buying, v1.liabilities.selling, net)
        }
    };

    let balances = vec![BalanceView {
        asset: AssetView::native(),
        balance: native_balance,
        limit: None,
        buying_liabilities: StellarAmount::from_stroops(buying_liabilities).as_xlm_decimal_string(),
        selling_liabilities: StellarAmount::from_stroops(selling_liabilities)
            .as_xlm_decimal_string(),
    }];

    // Thresholds: bytes [0]=master, [1]=low, [2]=med, [3]=high.
    // `Thresholds` in XDR is a 4-byte opaque. The byte layout is defined in
    // the Stellar XDR schema as `[master_weight, low, medium, high]`.
    let th = &entry.thresholds.0;
    let thresholds = ThresholdsView {
        master: th[0],
        low: th[1],
        med: th[2],
        high: th[3],
    };

    let signers = entry.signers.iter().map(project_signer).collect();

    // XDR field: AccountEntry.num_sub_entries is Uint32 (a newtype over u32).
    // `entry.num_sub_entries` is a plain `u32` in the stellar-xdr Rust binding
    // (the Uint32 newtype is transparent; .0 is not needed for u32).
    // Verified against stellar-xdr AccountEntry schema: `numSubEntries: Uint32`.
    let subentry_count = entry.num_sub_entries;

    // `entry.home_domain` is a `String32` (newtype over `StringM<32>`).
    // Via Deref, `as_vec()` yields `&Vec<u8>`.  The same lowercase LDH
    // validation used by SEP-1 fetch and policy loading is applied so malformed
    // RPC responses cannot produce a string the cache/fetch path would reject.
    let home_domain = project_home_domain(entry.home_domain.as_vec());

    // Project AccountEntry.flags to AccountFlagsView.
    // `AccountEntry.flags` is a `u32`; bit constants from the AccountFlags XDR enum.
    let account_flags = Some(AccountFlagsView::from_raw(entry.flags));

    Ok(AccountView {
        account_id: account_id.to_owned(),
        sequence_number: entry.seq_num.0,
        subentry_count,
        balances,
        thresholds,
        signers,
        home_domain,
        account_flags,
        requested_trustlines: Vec::new(),
        net_sponsoring,
    })
}

/// Projects an XDR `Signer` into a [`SignerView`].
fn project_signer(signer: &XdrSigner) -> SignerView {
    use stellar_xdr::SignerKey;

    // NOTE: `stellar_strkey::<variant>::to_string()` returns a typed
    // fixed-length string (`String<56>`), not `std::string::String`.
    // The second `.to_string()` converts to the owned heap `String` the
    // `SignerView.key` field expects.  This double-call is a load-bearing
    // coercion; removing either `.to_string()` is a compile error.
    let (key, signer_type) = match &signer.key {
        SignerKey::Ed25519(bytes) => {
            let strkey = stellar_strkey::ed25519::PublicKey(bytes.0)
                .to_string()
                .to_string();
            (strkey, "ed25519".to_owned())
        }
        SignerKey::PreAuthTx(bytes) => {
            let strkey = stellar_strkey::PreAuthTx(bytes.0).to_string().to_string();
            (strkey, "pre_auth_tx".to_owned())
        }
        SignerKey::HashX(bytes) => {
            let strkey = stellar_strkey::HashX(bytes.0).to_string().to_string();
            (strkey, "hash_x".to_owned())
        }
        // Ed25519SignedPayload is used for multi-op signed payloads (Protocol 19+).
        // Encode the public key portion as the signer key display.
        SignerKey::Ed25519SignedPayload(payload) => {
            let strkey = stellar_strkey::ed25519::PublicKey(payload.ed25519.0)
                .to_string()
                .to_string();
            (strkey, "ed25519_signed_payload".to_owned())
        }
    };

    SignerView {
        key,
        weight: signer.weight,
        signer_type,
    }
}

/// Applies the RPC projection contract documented on [`AccountView::home_domain`].
fn project_home_domain(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let domain = std::str::from_utf8(bytes).ok()?;
    is_valid_ldh_home_domain(domain).then(|| domain.to_owned())
}

/// Fetches the value of an account data entry (account `manageData`) by key.
///
/// Constructs a `LedgerKey::Data { account_id, data_name }` key and calls
/// `getLedgerEntries`. If the entry is present, returns its value bytes.
/// If absent, returns `None`. The returned bytes are the raw `DataValue`
/// payload (UTF-8 or binary, up to 64 bytes per the Stellar protocol).
///
/// # Errors
///
/// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`] if
///   the key or returned XDR cannot be encoded / decoded.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcCredentialRejected`]
///   if the endpoint answers HTTP 401 or 403.
/// - [`WalletError::Network`] wrapping [`NetworkError::RpcUnreachable`] or
///   [`NetworkError::RpcTimeout`] on other transport errors.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::{StellarRpcClient, account::fetch_data_entry};
///
/// # async fn run() -> Result<(), stellar_agent_core::WalletError> {
/// let client = StellarRpcClient::new("https://soroban-testnet.stellar.org")?;
/// let val = fetch_data_entry(&client, "GABC...XYZ", "config.memo_required").await?;
/// println!("{:?}", val); // Some(b"1") or None
/// # Ok(()) }
/// ```
pub async fn fetch_data_entry(
    client: &StellarRpcClient,
    account_id: &str,
    data_key: &str,
) -> Result<Option<Vec<u8>>, WalletError> {
    use stellar_xdr::{AccountId, PublicKey, Uint256};

    // Parse the account_id into the XDR AccountId. The event below names only
    // an account and a key that passed their checks.
    let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(account_id).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("invalid account_id for data-entry lookup: {e}"),
        })
    })?;
    let xdr_account_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes.0)));

    // Encode the data key as String64 (StringM<64> newtype).
    // String64 = StringM<64>; construct via StringM<64>::try_from(Vec<u8>).
    let key_bytes = data_key.as_bytes().to_vec();
    let string_m: stellar_xdr::StringM<64> = key_bytes.try_into().map_err(|_| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: "data_key must contain at most 64 bytes".to_owned(),
        })
    })?;
    let data_name = stellar_xdr::String64::from(string_m);
    let redacted = redact_account_id(account_id);
    tracing::debug!(
        account_id = %redacted,
        data_key = %data_key,
        "fetch_data_entry: querying RPC"
    );

    let ledger_key = LedgerKey::Data(LedgerKeyData {
        account_id: xdr_account_id,
        data_name,
    });

    let response = client
        .inner
        .get_ledger_entries(&[ledger_key])
        .await
        .map_err(|e| map_rpc_error_generic(&e, &client.url))?;

    let entries = response.entries.unwrap_or_default();
    if entries.is_empty() {
        return Ok(None);
    }

    // Decode the first (and only) entry's XDR.
    // The RPC returns `LedgerEntryResult.xdr` as `LedgerEntryData` XDR
    // (not a full `LedgerEntry`), matching the `get_ledger_entries` wire
    // format verified against rs-stellar-rpc-client line ~1140.
    // Data entry XDR comes from an untrusted RPC response; bounded limits
    // prevent a malformed nested structure from exhausting the stack.
    let xdr_str = &entries[0].xdr;
    let entry_data = LedgerEntryData::from_xdr_base64(
        xdr_str,
        stellar_agent_xdr_limits::untrusted_decode_limits(xdr_str.len()),
    )
    .map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("failed to decode DataEntry XDR: {e}"),
        })
    })?;

    match entry_data {
        LedgerEntryData::Data(data_entry) => Ok(Some(data_entry.data_value.0.to_vec())),
        other => Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("expected DataEntry, got {:?}", other.discriminant()),
        })),
    }
}

/// Fetches the raw trustline entry of `account_id` for `asset` via
/// `getLedgerEntries`.
///
/// The cross-check witness compares the trustline's balance, limit, and raw
/// authorization flags, so the caller needs the entry itself rather than the
/// balance projection of [`fetch_account`].
///
/// The answer is matched by the requested key: every returned entry must
/// carry that key and decode to a trustline of the requested account and
/// asset. No entry means the account holds no trustline for the asset.
///
/// # Errors
///
/// - [`ValidationError::AddressInvalid`] when `account_id` is not a G-strkey.
/// - [`ProtocolError::XdrCodecFailed`] when the answer carries another key,
///   the same key twice, entry data that does not decode, or a trustline
///   whose account or asset differs from the request.
/// - [`NetworkError::RpcUnreachable`] when the read fails; the reason carries
///   the server text scrubbed of the endpoint's credential forms and of every
///   URL part but host and port.
pub async fn fetch_trustline_entry(
    client: &StellarRpcClient,
    account_id: &str,
    asset: &stellar_xdr::TrustLineAsset,
) -> Result<Option<stellar_xdr::TrustLineEntry>, WalletError> {
    let pk = stellar_strkey::ed25519::PublicKey::from_string(account_id)
        .map_err(|_| WalletError::Validation(ValidationError::address_argument("account_id")))?;
    let xdr_account_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk.0)));
    let key = LedgerKey::Trustline(LedgerKeyTrustLine {
        account_id: xdr_account_id.clone(),
        asset: asset.clone(),
    });
    tracing::debug!(
        account_id = %redact_account_id(account_id),
        "fetch_trustline_entry: querying RPC"
    );
    let unusable = |detail: &str| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("trustline answer {detail}"),
        })
    };
    let Some(data) = fetch_single_ledger_entry(client, &key, "trustline").await? else {
        return Ok(None);
    };
    let LedgerEntryData::Trustline(trustline) = data else {
        return Err(unusable("carries an entry that is not a trustline"));
    };
    if trustline.account_id != xdr_account_id || trustline.asset != *asset {
        return Err(unusable(
            "carries a trustline of another account or asset than the requested one",
        ));
    }
    Ok(Some(trustline))
}

/// A ledger read failure, separating endpoint failures from invalid returned records.
#[derive(Debug, thiserror::Error)]
pub enum LedgerReadError {
    /// The endpoint could not supply a response.
    #[error(transparent)]
    Endpoint(NetworkError),
    /// The response fails the requested key, identity, kind or encoding contract.
    #[error(transparent)]
    Record(WalletError),
}

impl From<LedgerReadError> for WalletError {
    fn from(error: LedgerReadError) -> Self {
        match error {
            LedgerReadError::Endpoint(error) => Self::Network(error),
            LedgerReadError::Record(error) => error,
        }
    }
}

fn invalid_ledger_record(detail: impl Into<String>) -> LedgerReadError {
    LedgerReadError::Record(WalletError::Protocol(ProtocolError::XdrCodecFailed {
        detail: detail.into(),
    }))
}

async fn fetch_single_ledger_entry(
    client: &StellarRpcClient,
    key: &LedgerKey,
    kind: &str,
) -> Result<Option<LedgerEntryData>, LedgerReadError> {
    let response = client
        .get_ledger_entries(std::slice::from_ref(key))
        .await
        .map_err(LedgerReadError::Endpoint)?;
    single_ledger_entry(response, key, kind)
}

fn single_ledger_entry(
    response: stellar_rpc_client::GetLedgerEntriesResponse,
    key: &LedgerKey,
    kind: &str,
) -> Result<Option<LedgerEntryData>, LedgerReadError> {
    let unusable = |detail: &str| invalid_ledger_record(format!("{kind} answer {detail}"));
    let mut found = None;
    for entry in response.entries.unwrap_or_default() {
        let answered = LedgerKey::from_xdr_base64(
            &entry.key,
            stellar_agent_xdr_limits::untrusted_decode_limits(entry.key.len()),
        )
        .map_err(|_| unusable("carries a ledger key that does not decode"))?;
        if &answered != key {
            return Err(unusable(
                "carries a ledger key other than the requested one",
            ));
        }
        if found.is_some() {
            return Err(unusable("carries the requested ledger key twice"));
        }
        let data = LedgerEntryData::from_xdr_base64(
            &entry.xdr,
            stellar_agent_xdr_limits::untrusted_decode_limits(entry.xdr.len()),
        )
        .map_err(|_| unusable("carries entry data that does not decode"))?;
        found = Some(data);
    }
    Ok(found)
}

/// Reads exactly the requested claimable balance, preserving absence separately.
///
/// # Errors
/// Returns [`LedgerReadError::Endpoint`] for transport or endpoint failures.
/// Returns [`LedgerReadError::Record`] for malformed, extra, wrong-key,
/// wrong-kind or wrong-ID entries, with `protocol.xdr_codec_failed`.
pub async fn fetch_claimable_balance_entry(
    client: &StellarRpcClient,
    id: &stellar_xdr::ClaimableBalanceId,
) -> Result<Option<stellar_xdr::ClaimableBalanceEntry>, LedgerReadError> {
    let key = LedgerKey::ClaimableBalance(stellar_xdr::LedgerKeyClaimableBalance {
        balance_id: id.clone(),
    });
    let Some(data) = fetch_single_ledger_entry(client, &key, "claimable balance").await? else {
        return Ok(None);
    };
    match data {
        LedgerEntryData::ClaimableBalance(entry) if entry.balance_id == *id => Ok(Some(entry)),
        _ => Err(invalid_ledger_record(
            "claimable balance answer carries another kind or balance ID",
        )),
    }
}

/// Maps a generic `stellar_rpc_client::Error` to a [`WalletError`] without
/// an account-ID context. Used by operations that are not account-specific
/// (e.g. data-entry lookups that already validated the account separately).
///
/// Every text field takes the error display scrubbed with
/// [`RpcEndpoint::scrub`], because that display can carry server text. An
/// HTTP 401 or 403 answer is the endpoint refusing the credential, so it maps
/// to [`NetworkError::RpcCredentialRejected`], as the identity request does.
fn map_rpc_error_generic(e: &RpcError, endpoint: &RpcEndpoint) -> WalletError {
    match e {
        RpcError::TransactionSubmissionTimeout => WalletError::Network(NetworkError::RpcTimeout {
            url: endpoint.authority(),
            timeout_secs: 30,
        }),
        RpcError::Xdr(_) => WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: endpoint.scrub_display(e),
        }),
        _ => match crate::retry::rejected_status(e) {
            Some(status @ (401 | 403)) => {
                WalletError::Network(NetworkError::RpcCredentialRejected {
                    url: endpoint.authority(),
                    status,
                })
            }
            _ => WalletError::Network(rpc_unreachable(endpoint, "", e)),
        },
    }
}

/// Maps a failed signer-set `getLedgerEntries` read against `endpoint` to
/// [`NetworkError::RpcUnreachable`], with the server text scrubbed. An HTTP
/// 401 or 403 answer maps to [`NetworkError::RpcCredentialRejected`], as the
/// other account reads do.
fn map_signer_fetch_error(e: &RpcError, endpoint: &RpcEndpoint) -> WalletError {
    match crate::retry::rejected_status(e) {
        Some(status @ (401 | 403)) => WalletError::Network(NetworkError::RpcCredentialRejected {
            url: endpoint.authority(),
            status,
        }),
        _ => WalletError::Network(rpc_unreachable(endpoint, GET_LEDGER_ENTRIES_FAILED, e)),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; assertions via unwrap/expect/panic are idiomatic in unit tests"
)]
mod tests {
    use super::*;
    use stellar_xdr::WriteXdr;
    #[test]
    fn balance_read_asset_cap_counts_raw_entries() {
        let base = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .as_str()
            .to_owned();
        for count in [0, 99, 100] {
            assert_eq!(
                validate_balance_read(&base, count).unwrap().canonical(),
                base
            );
        }
        for count in [101, usize::MAX] {
            assert_eq!(
                validate_balance_read(&base, count).unwrap_err(),
                BalanceReadError::AssetLimit { count }
            );
            let message = validate_balance_read(&base, count).unwrap_err().to_string();
            assert!(message.contains(&count.to_string()));
            assert!(message.contains("maximum is 100"));
        }
        for id in [0, 17, u64::MAX] {
            let address = stellar_strkey::ed25519::MuxedAccount {
                ed25519: [2; 32],
                id,
            }
            .to_string()
            .as_str()
            .to_owned();
            let account = validate_balance_read(&address, 100).unwrap();
            assert_eq!(account.base_account(), base);
            assert_eq!(account.canonical(), address);
            assert_eq!(account.muxed_id(), Some(id));
        }
        for bad in [
            "rejected-account".to_owned(),
            format!(" {base}"),
            format!("{base} "),
        ] {
            assert_eq!(
                validate_balance_read(&bad, 101).unwrap_err(),
                BalanceReadError::InvalidAccount
            );
            assert!(
                !validate_balance_read(&bad, 0)
                    .unwrap_err()
                    .to_string()
                    .contains(&bad)
            );
        }
    }

    #[test]
    fn balance_read_preparation_excludes_native_assets() {
        let a =
            Asset::parse("USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN").unwrap();
        let b =
            Asset::parse("EURC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN").unwrap();
        assert!(prepare_balance_assets(vec![]).is_empty());
        assert!(prepare_balance_assets(vec![Asset::Native, Asset::Native]).is_empty());
        assert_eq!(
            prepare_balance_assets(vec![
                Asset::Native,
                a.clone(),
                b.clone(),
                Asset::Native,
                a.clone()
            ]),
            vec![a.clone(), b, a]
        );
    }

    #[tokio::test]
    async fn balance_read_composition_preserves_sequence() {
        use stellar_agent_test_support::xdr_fixtures::{
            EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
            trustline_entry_xdr, trustline_ledger_key_xdr,
        };
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const OWNER: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let usdc = format!("USDC:{ISSUER}");
        let eurc = format!("EURC:{ISSUER}");
        let absent = format!("ABST:{ISSUER}");

        // 1. Invalid account wins over excess raw count, malformed assets, and bad endpoint;
        //    conversion never runs and no client is constructed.
        let mut conversions = 0usize;
        #[cfg(feature = "test-hooks")]
        let before = crate::client::constructions_on_this_thread();
        let excess_bad = vec!["malformed-asset".to_owned(); 101];
        let err = read_balances(
            ReadEndpoint::Standalone("ftp://example.invalid".into()),
            "rejected-account",
            &excess_bad,
            |raw| {
                conversions += 1;
                Asset::parse(raw)
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            BalanceReadCompositionError::Validation(BalanceReadError::InvalidAccount)
        ));
        assert_eq!(conversions, 0);
        #[cfg(feature = "test-hooks")]
        assert_eq!(crate::client::constructions_on_this_thread(), before);

        // 2. Excess raw count wins over malformed assets and bad endpoint;
        //    conversion never runs and no client is constructed.
        #[cfg(feature = "test-hooks")]
        let before = crate::client::constructions_on_this_thread();
        let err = read_balances(
            ReadEndpoint::Standalone("ftp://example.invalid".into()),
            OWNER,
            &excess_bad,
            |raw| {
                conversions += 1;
                Asset::parse(raw)
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            BalanceReadCompositionError::Validation(BalanceReadError::AssetLimit { count: 101 })
        ));
        assert_eq!(conversions, 0);
        #[cfg(feature = "test-hooks")]
        assert_eq!(crate::client::constructions_on_this_thread(), before);

        // 3. Asset conversion stops at the first failure before client construction.
        #[cfg(feature = "test-hooks")]
        let before = crate::client::constructions_on_this_thread();
        let partial = vec!["native".to_owned(), "bad-asset".to_owned(), usdc.clone()];
        let err = read_balances(
            ReadEndpoint::Standalone("ftp://example.invalid".into()),
            OWNER,
            &partial,
            |raw| {
                conversions += 1;
                Asset::parse(raw)
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            BalanceReadCompositionError::Asset(ref e) if e.code() == "validation.asset_invalid"
        ));
        assert_eq!(conversions, 2);
        #[cfg(feature = "test-hooks")]
        assert_eq!(crate::client::constructions_on_this_thread(), before);

        // 4. Client construction failure happens after all assets convert and stays Client phase.
        conversions = 0;
        let valid_assets = vec!["XLM".to_owned(), usdc.clone()];
        let err = read_balances(
            ReadEndpoint::Standalone("ftp://example.invalid".into()),
            OWNER,
            &valid_assets,
            |raw| {
                conversions += 1;
                Asset::parse(raw)
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            BalanceReadCompositionError::Client(ReadClientError::Construction(ref e))
                if e.code() == "network.rpc_unreachable"
        ));
        assert_eq!(conversions, 2);

        // 5. Complete success path for G and M(0)/M(17)/M(max): native filtered from request keys,
        //    duplicate credits preserved in order, absent credit omitted, canonical address echoed.
        let owner_pk = stellar_strkey::ed25519::PublicKey::from_string(OWNER)
            .unwrap()
            .0;
        let accounts = [
            OWNER.to_owned(),
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: owner_pk,
                id: 0,
            }
            .to_string()
            .as_str()
            .to_owned(),
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: owner_pk,
                id: 17,
            }
            .to_string()
            .as_str()
            .to_owned(),
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: owner_pk,
                id: u64::MAX,
            }
            .to_string()
            .as_str()
            .to_owned(),
        ];
        let mixed = vec![
            "native".to_owned(),
            usdc.clone(),
            eurc.clone(),
            "XLM".to_owned(),
            usdc.clone(),
            absent.clone(),
        ];
        for account in accounts {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(EchoIdResponder::new(serde_json::json!({
                    "entries": [
                        {
                            "key": account_ledger_key_xdr(OWNER),
                            "xdr": account_entry_xdr_with_balance(OWNER, 25_000_000),
                            "lastModifiedLedgerSeq": 1000
                        },
                        {
                            "key": trustline_ledger_key_xdr(OWNER, "EURC", ISSUER),
                            "xdr": trustline_entry_xdr(OWNER, "EURC", ISSUER, 40_000_000),
                            "lastModifiedLedgerSeq": 1000
                        },
                        {
                            "key": trustline_ledger_key_xdr(OWNER, "USDC", ISSUER),
                            "xdr": trustline_entry_xdr(OWNER, "USDC", ISSUER, 30_000_000),
                            "lastModifiedLedgerSeq": 1000
                        }
                    ],
                    "latestLedger": 1001
                })))
                .mount(&server)
                .await;

            let mut converted = 0usize;
            let view = read_balances(
                ReadEndpoint::Standalone(server.uri()),
                &account,
                &mixed,
                |raw| {
                    converted += 1;
                    Asset::parse(raw)
                },
            )
            .await
            .unwrap();
            assert_eq!(converted, mixed.len());
            assert_eq!(view.account_id, account);
            assert_eq!(view.balances.len(), 4);
            assert_eq!(view.balances[0].asset.asset_type, AssetType::Native);
            assert_eq!(view.balances[0].balance, "2.5000000");
            assert_eq!(view.balances[1].asset.code.as_deref(), Some("USDC"));
            assert_eq!(view.balances[1].balance, "3.0000000");
            assert_eq!(view.balances[2].asset.code.as_deref(), Some("EURC"));
            assert_eq!(view.balances[2].balance, "4.0000000");
            assert_eq!(view.balances[3].asset.code.as_deref(), Some("USDC"));
            assert_eq!(view.balances[3].balance, "3.0000000");

            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
            assert_eq!(body["method"], "getLedgerEntries");
            let expected_keys = vec![
                account_ledger_key_xdr(OWNER),
                trustline_ledger_key_xdr(OWNER, "USDC", ISSUER),
                trustline_ledger_key_xdr(OWNER, "EURC", ISSUER),
                trustline_ledger_key_xdr(OWNER, "USDC", ISSUER),
                trustline_ledger_key_xdr(OWNER, "ABST", ISSUER),
            ];
            assert_eq!(body["params"]["keys"], serde_json::json!(expected_keys));
        }

        // 6. Fetch-phase errors stay in BalanceReadCompositionError::Fetch.
        let empty_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(serde_json::json!({
                "entries": [],
                "latestLedger": 1001
            })))
            .mount(&empty_server)
            .await;
        let err = read_balances(
            ReadEndpoint::Standalone(empty_server.uri()),
            OWNER,
            &[] as &[String],
            |raw| Asset::parse(raw),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            BalanceReadCompositionError::Fetch(WalletError::Network(
                NetworkError::AccountNotFound { .. }
            ))
        ));

        let unauth_server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401))
            .mount(&unauth_server)
            .await;
        let err = read_balances(
            ReadEndpoint::Standalone(unauth_server.uri()),
            OWNER,
            &[] as &[String],
            |raw| Asset::parse(raw),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            BalanceReadCompositionError::Fetch(WalletError::Network(
                NetworkError::RpcCredentialRejected { status: 401, .. }
            ))
        ));
    }
    #[tokio::test]
    async fn fetch_account_skips_native_trustline_keys() {
        use stellar_agent_test_support::xdr_fixtures::{
            EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
        };
        use wiremock::{Mock, MockServer, matchers::method};
        const OWNER: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        let credit =
            Asset::parse("USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN").unwrap();
        for assets in [
            vec![Asset::Native],
            vec![credit.clone(), Asset::Native, credit.clone()],
            vec![credit],
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(EchoIdResponder::new(serde_json::json!({
                    "entries": [{"key": account_ledger_key_xdr(OWNER),
                        "xdr": account_entry_xdr_with_balance(OWNER, 25_000_000),
                        "lastModifiedLedgerSeq": 1000}], "latestLedger": 1001
                })))
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let view = fetch_account(&client, OWNER, &assets).await.unwrap();
            let requests = server.received_requests().await.unwrap();
            assert_eq!(requests.len(), 1);
            let body: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
            let actual: Vec<LedgerKey> = body["params"]["keys"]
                .as_array()
                .unwrap()
                .iter()
                .map(|key| {
                    LedgerKey::from_xdr_base64(key.as_str().unwrap(), stellar_xdr::Limits::none())
                        .unwrap()
                })
                .collect();
            let mut expected = vec![
                LedgerKey::from_xdr_base64(
                    account_ledger_key_xdr(OWNER),
                    stellar_xdr::Limits::none(),
                )
                .unwrap(),
            ];
            for asset in assets
                .iter()
                .filter(|asset| !matches!(asset, Asset::Native))
            {
                expected.push(LedgerKey::Trustline(LedgerKeyTrustLine {
                    account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                        stellar_strkey::ed25519::PublicKey::from_string(OWNER)
                            .unwrap()
                            .0,
                    ))),
                    asset: asset.to_xdr_trust_line_asset().unwrap(),
                }));
            }
            assert_eq!(actual, expected, "only credit trustline keys are sent");
            assert_eq!(view.balances.len(), 1);
            assert_eq!(view.balances[0].balance.to_string(), "2.5000000");
            assert_eq!(view.requested_trustlines.len(), expected.len() - 1);
        }
    }
    #[test]
    fn claim_single_key_read_rejects_wrong_key_and_extra_entries() {
        use stellar_xdr::{
            ClaimableBalanceEntry, ClaimableBalanceEntryExt, ClaimableBalanceId, Hash,
            LedgerKeyClaimableBalance, Limits, WriteXdr as _,
        };
        let id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([7; 32]));
        let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
            balance_id: id.clone(),
        });
        let data = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
            balance_id: id,
            claimants: Vec::new().try_into().unwrap(),
            asset: stellar_xdr::Asset::Native,
            amount: 42,
            ext: ClaimableBalanceEntryExt::V0,
        });
        let record = serde_json::json!({"key": key.to_xdr_base64(Limits::none()).unwrap(), "xdr": data.to_xdr_base64(Limits::none()).unwrap(), "lastModifiedLedgerSeq": 1});
        let decode = |entries: serde_json::Value| {
            single_ledger_entry(
                serde_json::from_value(serde_json::json!({"entries": entries, "latestLedger": 1}))
                    .unwrap(),
                &key,
                "claimable balance",
            )
        };
        assert_eq!(decode(serde_json::json!([])).unwrap(), None);
        assert_eq!(decode(serde_json::Value::Null).unwrap(), None);
        assert_eq!(decode(serde_json::json!([record])).unwrap(), Some(data));
        let mut wrong_key = record.clone();
        wrong_key["key"] = serde_json::json!(
            LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([8; 32]))
            })
            .to_xdr_base64(Limits::none())
            .unwrap()
        );
        let mut malformed_key = record.clone();
        malformed_key["key"] = serde_json::json!("bad");
        let mut malformed_data = record.clone();
        malformed_data["xdr"] = serde_json::json!("bad");
        for (entries, detail) in [
            (serde_json::json!([wrong_key]), "ledger key other"),
            (serde_json::json!([record, record]), "ledger key twice"),
            (
                serde_json::json!([malformed_key]),
                "ledger key that does not decode",
            ),
            (
                serde_json::json!([malformed_data]),
                "entry data that does not decode",
            ),
        ] {
            let error = decode(entries).unwrap_err();
            assert!(
                matches!(&error, LedgerReadError::Record(WalletError::Protocol(ProtocolError::XdrCodecFailed { detail: actual })) if actual.contains(detail)),
                "{error}"
            );
            assert_eq!(WalletError::from(error).code(), "protocol.xdr_codec_failed");
        }
        let endpoint = LedgerReadError::Endpoint(NetworkError::RpcUnreachable {
            url: "example.invalid".into(),
            reason: "offline".into(),
        });
        assert_eq!(
            WalletError::from(endpoint).code(),
            "network.rpc_unreachable"
        );
    }

    use crate::redact::rpc_error_fixtures::{
        ENDPOINT, ENDPOINT_AUTHORITY, ERROR_OBJECTS, assert_scrubbed, call_error, xdr_error,
    };

    /// An account answer keeps an equal or later latest ledger, refuses a
    /// regressed one with its own code, and refuses a missing or invalid
    /// one as malformed. Each read sends exactly one request.
    #[tokio::test]
    #[serial_test::serial]
    async fn account_coverage_missing_invalid_equal_and_regressed() {
        use stellar_agent_core::policy::v1::AccountReservesView;
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr_with_seq, account_ledger_key_xdr,
        };
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};
        const OWNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let report = crate::operational::OperationalReport {
            latest_ledger: 100,
            close_time_unix: 1_700_000_000,
            close_lag_seconds: 0,
        };
        let cases = [
            (serde_json::json!(100), Ok(100)),
            (serde_json::json!(101), Ok(101)),
            (serde_json::json!(99), Err("account.ledger_regressed")),
            (serde_json::json!(0), Err("network.rpc_response_malformed")),
            (serde_json::json!(-1), Err("network.rpc_response_malformed")),
            (
                serde_json::json!(u64::from(u32::MAX) + 1),
                Err("network.rpc_response_malformed"),
            ),
            (serde_json::Value::Null, Err("network.rpc_unreachable")),
        ];
        for (latest, expected) in cases {
            let server = MockServer::start().await;
            let mut body = serde_json::json!({
                "entries": [{
                    "key": account_ledger_key_xdr(OWNER),
                    "xdr": account_entry_xdr_with_seq(OWNER, 50_000_000, 0, 41),
                    "lastModifiedLedgerSeq": 6,
                }],
            });
            if !latest.is_null() {
                body["latestLedger"] = latest.clone();
            }
            Mock::given(method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(body))
                .expect(1)
                .mount(&server)
                .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let before = crate::clock::now_ms().unwrap();
            let read = fetch_account_observed_requesting(&client, OWNER, &[], &report).await;
            match (read, expected) {
                (Ok(observed), Ok(ledger)) => {
                    let observation = observed.observation().unwrap();
                    assert_eq!(observation.ledger_sequence, ledger, "{latest}");
                    assert_eq!(observation.close_time_floor_ms, 1_700_000_000_000);
                    assert!(observation.observed_at_ms >= before);
                    assert_eq!(observed.view().sequence_number, 41);
                }
                (Err(error), Err(code)) => assert_eq!(error.code(), code, "{latest}"),
                (read, expected) => panic!("{latest}: {read:?} against {expected:?}"),
            }
            server.verify().await;
        }
    }

    /// A signer-set read answered with HTTP 401 refuses on the first request
    /// with the credential code. A transient HTTP 500 followed by success
    /// recovers on exactly the second request.
    #[tokio::test]
    async fn signer_set_read_refuses_a_rejected_credential() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        const OWNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let rejected = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&rejected)
            .await;
        let client = StellarRpcClient::new(&rejected.uri()).unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let error = fetch_account_signers(&client, &[OWNER.to_owned()], deadline)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.rpc_credential_refused");
        rejected.verify().await;

        let recovering = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .expect(1)
            .mount(&recovering)
            .await;
        let owner = stellar_strkey::ed25519::PublicKey::from_string(OWNER)
            .unwrap()
            .0;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "entries": [entry_json(owner, &signed_account_entry(owner, vec![]))],
                    "latestLedger": 100,
                }),
            ))
            .expect(1)
            .mount(&recovering)
            .await;
        let client = StellarRpcClient::new(&recovering.uri()).unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let recovered = fetch_account_signers(&client, &[OWNER.to_owned()], deadline)
            .await
            .expect("a transient HTTP 500 followed by HTTP 200 must recover");
        assert_eq!(
            recovered,
            (BTreeMap::from([(OWNER.to_owned(), vec![owner])]), 100)
        );
        assert_eq!(recovering.received_requests().await.unwrap().len(), 2);
        recovering.verify().await;
    }

    /// An account entry of `owner` that lists `signers` with their weights.
    fn signed_account_entry(
        owner: [u8; 32],
        signers: Vec<(stellar_xdr::SignerKey, u32)>,
    ) -> String {
        use stellar_xdr::{AccountEntry, AccountEntryExt, SequenceNumber, Signer, Thresholds};
        LedgerEntryData::Account(AccountEntry {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(owner))),
            balance: 100,
            seq_num: SequenceNumber(1),
            num_sub_entries: 0,
            inflation_dest: None,
            flags: 0,
            home_domain: Default::default(),
            thresholds: Thresholds([1, 5, 5, 5]),
            signers: signers
                .into_iter()
                .map(|(key, weight)| Signer { key, weight })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
            ext: AccountEntryExt::V0,
        })
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap()
    }

    /// A signer-set server answering one `getLedgerEntries` call with `entries`.
    async fn signer_server(
        entries: Vec<serde_json::Value>,
        latest: serde_json::Value,
    ) -> wiremock::MockServer {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({"entries": entries, "latestLedger": latest}),
            ))
            .mount(&server)
            .await;
        server
    }

    fn entry_json(owner: [u8; 32], xdr: &str) -> serde_json::Value {
        let id = stellar_strkey::ed25519::PublicKey(owner).to_string();
        serde_json::json!({
            "key": stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(id.as_str()),
            "xdr": xdr,
            "lastModifiedLedgerSeq": 6,
        })
    }

    /// A foreign source's payment counts when the read signer set lists the
    /// wallet key, at weight 1 or 0 and below every threshold; it is
    /// excluded when the key is absent or listed only as a hash-x,
    /// pre-auth-tx or signed-payload signer.
    #[tokio::test]
    async fn foreign_source_membership_controls_attribution() {
        use stellar_agent_core::policy::transaction_effects::{
            transaction_effects_for_sources, transaction_source_candidates,
        };
        use stellar_xdr::{
            Asset, MuxedAccount, MuxedAccountMed25519, Operation, OperationBody, PaymentOp,
            SignerKey, SignerKeyEd25519SignedPayload, Transaction, TransactionEnvelope,
            TransactionV1Envelope,
        };
        const WALLET: [u8; 32] = [1; 32];
        const SOURCE: [u8; 32] = [2; 32];
        const PEER: [u8; 32] = [3; 32];
        let pay = |source| Operation {
            source_account: Some(source),
            body: OperationBody::Payment(PaymentOp {
                destination: MuxedAccount::Ed25519(Uint256([4; 32])),
                asset: Asset::Native,
                amount: 5,
            }),
        };
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256(WALLET)),
                operations: vec![
                    pay(MuxedAccount::Ed25519(Uint256(SOURCE))),
                    pay(MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                        id: 9,
                        ed25519: Uint256(SOURCE),
                    })),
                ]
                .try_into()
                .unwrap(),
                ..Default::default()
            },
            signatures: Default::default(),
        })
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap();
        let candidates = transaction_source_candidates(&envelope, Some(&WALLET)).unwrap();
        let ids = candidates.account_ids();
        assert_eq!(ids.len(), 1, "G and M spellings share one request");
        let ed = |key| SignerKey::Ed25519(Uint256(key));
        let cases = [
            ("weight 1", vec![(ed(WALLET), 1)], 2),
            ("weight 0", vec![(ed(WALLET), 0)], 2),
            (
                "two subthreshold keys",
                vec![(ed(PEER), 1), (ed(WALLET), 1)],
                2,
            ),
            ("absent", vec![(ed(PEER), 5)], 0),
            (
                "other signer types",
                vec![
                    (SignerKey::HashX(Uint256(WALLET)), 5),
                    (SignerKey::PreAuthTx(Uint256(WALLET)), 5),
                    (
                        SignerKey::Ed25519SignedPayload(SignerKeyEd25519SignedPayload {
                            ed25519: Uint256(WALLET),
                            payload: vec![1].try_into().unwrap(),
                        }),
                        5,
                    ),
                ],
                0,
            ),
        ];
        for (case, signers, legs) in cases {
            let server = signer_server(
                vec![entry_json(SOURCE, &signed_account_entry(SOURCE, signers))],
                serde_json::json!(100),
            )
            .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let (sets, ledger) = fetch_account_signers(&client, &ids, deadline)
                .await
                .unwrap();
            assert_eq!(ledger, 100);
            let membership = candidates
                .observe(|key| {
                    sets.get(
                        stellar_strkey::ed25519::PublicKey(*key)
                            .to_string()
                            .as_str(),
                    )
                    .map(Vec::as_slice)
                })
                .unwrap();
            let effects = transaction_effects_for_sources(&envelope, &membership, "").unwrap();
            assert_eq!(effects.valued.len(), legs, "{case}");
            assert_eq!(server.received_requests().await.unwrap().len(), 1, "{case}");
        }
    }

    /// Every requested account needs an entry, and every read failure keeps
    /// its own code: none of them is an empty signer set.
    #[tokio::test]
    async fn source_reader_requires_all_requested_accounts() {
        const SOURCE: [u8; 32] = [2; 32];
        const ABSENT: [u8; 32] = [5; 32];
        let id = |key| {
            stellar_strkey::ed25519::PublicKey(key)
                .to_string()
                .as_str()
                .to_owned()
        };
        let valid = entry_json(SOURCE, &signed_account_entry(SOURCE, Vec::new()));
        let mut bad_xdr = valid.clone();
        bad_xdr["xdr"] = "AAAA".into();
        let cases = [
            (
                vec![valid.clone()],
                serde_json::json!(100),
                vec![id(SOURCE), id(ABSENT)],
                "network.account_not_found",
            ),
            (
                vec![bad_xdr],
                serde_json::json!(100),
                vec![id(SOURCE)],
                "protocol.xdr_codec_failed",
            ),
            (
                vec![valid.clone()],
                serde_json::json!(0),
                vec![id(SOURCE)],
                "network.rpc_response_malformed",
            ),
        ];
        for (entries, latest, requested, code) in cases {
            let server = signer_server(entries, latest).await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
            let error = fetch_account_signers(&client, &requested, deadline)
                .await
                .unwrap_err();
            assert_eq!(error.code(), code);
        }
        let server = signer_server(vec![valid], serde_json::json!(100)).await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let (sets, _) = fetch_account_signers(&client, &[id(SOURCE), id(SOURCE)], deadline)
            .await
            .unwrap();
        assert_eq!(sets[&id(SOURCE)], vec![SOURCE]);
    }

    /// A refused account or data key reaches no query event and no request;
    /// a pair that passed its checks still gets the event.
    #[test]
    fn refused_accounts_stay_out_of_the_query_events() {
        use stellar_agent_test_support::log_capture::with_captured_trace_logs;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        for account in ["credmarker7", "credmarker7\u{e9}\u{e9}\u{e9}"] {
            let logs = with_captured_trace_logs(|| {
                runtime.block_on(async {
                    for error in [
                        fetch_account(&client, account, &[]).await.unwrap_err(),
                        fetch_data_entry(&client, account, "key").await.unwrap_err(),
                    ] {
                        assert_eq!(error.code(), "protocol.xdr_codec_failed");
                    }
                });
            });
            assert!(!logs.contains("credmarker7"), "{logs}");
            assert!(!logs.contains("querying RPC"), "{logs}");
        }
        let valid = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let long_key = format!("credmarker7{}", "k".repeat(65));
        let logs = with_captured_trace_logs(|| {
            let error = runtime
                .block_on(fetch_data_entry(&client, valid, &long_key))
                .unwrap_err();
            assert_eq!(error.code(), "protocol.xdr_codec_failed");
            assert!(
                error
                    .message()
                    .ends_with("data_key must contain at most 64 bytes"),
                "{error}"
            );
            stellar_agent_test_support::rejected_value::assert_no_marker(&error, "credmarker7");
        });
        assert!(!logs.contains("credmarker7"), "{logs}");
        assert!(!logs.contains("querying RPC"), "{logs}");
        let logs = with_captured_trace_logs(|| {
            runtime
                .block_on(fetch_data_entry(&client, valid, "key"))
                .unwrap_err();
        });
        assert!(logs.contains("fetch_data_entry: querying RPC"), "{logs}");
    }

    /// A JSON-RPC error object whose text holds a credential-bearing URL maps
    /// to a reason that keeps only that URL's host and port.
    #[test]
    fn map_rpc_error_generic_scrubs_a_json_rpc_error_object() {
        for (case, raw) in ERROR_OBJECTS {
            match map_rpc_error_generic(&call_error(raw), &RpcEndpoint::plain(ENDPOINT)) {
                WalletError::Network(NetworkError::RpcUnreachable { url, reason }) => {
                    assert_eq!(url, ENDPOINT_AUTHORITY, "{case}");
                    assert_scrubbed(case, &reason);
                }
                other => panic!("{case}: expected RpcUnreachable, got {other:?}"),
            }
        }
    }

    /// An XDR error whose text holds a credential-bearing URL maps to a
    /// detail that keeps only that URL's host and port.
    #[test]
    fn map_rpc_error_generic_scrubs_an_xdr_error() {
        match map_rpc_error_generic(&xdr_error(), &RpcEndpoint::plain(ENDPOINT)) {
            WalletError::Protocol(ProtocolError::XdrCodecFailed { detail }) => {
                assert_scrubbed("xdr", &detail);
            }
            other => panic!("expected XdrCodecFailed, got {other:?}"),
        }
    }

    /// A failed signer-set read keeps its prefix and only the echoed host and
    /// port of the server text.
    #[test]
    fn map_signer_fetch_error_scrubs_the_server_text() {
        for (case, raw) in ERROR_OBJECTS {
            match map_signer_fetch_error(&call_error(raw), &RpcEndpoint::plain(ENDPOINT)) {
                WalletError::Network(NetworkError::RpcUnreachable { url, reason }) => {
                    assert_eq!(url, ENDPOINT_AUTHORITY, "{case}");
                    assert!(
                        reason.starts_with("getLedgerEntries failed: "),
                        "{case}: the prefix stays: {reason}"
                    );
                    assert_scrubbed(case, &reason);
                }
                other => panic!("{case}: expected RpcUnreachable, got {other:?}"),
            }
        }
    }

    fn test_account_id(g: &str) -> AccountId {
        let pk = stellar_strkey::ed25519::PublicKey::from_string(g).unwrap();
        AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk.0)))
    }

    fn trustline_ledger_key_b64(owner: &str, asset: stellar_xdr::TrustLineAsset) -> String {
        LedgerKey::Trustline(LedgerKeyTrustLine {
            account_id: test_account_id(owner),
            asset,
        })
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap()
    }

    // ─── fetch_trustline_entry ────────────────────────────────────────────────

    mod trustline_entry {
        use super::*;
        use stellar_xdr::{
            AlphaNum4, AssetCode4, TrustLineAsset, TrustLineEntry, TrustLineEntryExt,
        };
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const OWNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const OTHER: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

        fn usd(issuer: &str) -> TrustLineAsset {
            TrustLineAsset::CreditAlphanum4(AlphaNum4 {
                asset_code: AssetCode4(*b"USD\0"),
                issuer: test_account_id(issuer),
            })
        }

        fn entry(owner: &str, asset: TrustLineAsset) -> TrustLineEntry {
            TrustLineEntry {
                account_id: test_account_id(owner),
                asset,
                balance: 25,
                limit: 1_000,
                flags: 1,
                ext: TrustLineEntryExt::V0,
            }
        }

        fn data(entry: TrustLineEntry) -> String {
            LedgerEntryData::Trustline(entry)
                .to_xdr_base64(stellar_xdr::Limits::none())
                .unwrap()
        }

        async fn answer(entries: serde_json::Value) -> MockServer {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({ "entries": entries, "latestLedger": 7 }),
                ))
                .mount(&server)
                .await;
            server
        }

        async fn read(server: &MockServer) -> Result<Option<TrustLineEntry>, WalletError> {
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            fetch_trustline_entry(&client, OWNER, &usd(ISSUER)).await
        }

        fn codec_detail(result: Result<Option<TrustLineEntry>, WalletError>) -> String {
            match result {
                Err(WalletError::Protocol(ProtocolError::XdrCodecFailed { detail })) => detail,
                other => panic!("expected protocol.xdr_codec_failed, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn present_entry_is_returned() {
            let server = answer(serde_json::json!([{
                "key": trustline_ledger_key_b64(OWNER, usd(ISSUER)),
                "xdr": data(entry(OWNER, usd(ISSUER))),
                "lastModifiedLedgerSeq": 6,
            }]))
            .await;
            assert_eq!(
                read(&server).await.unwrap(),
                Some(entry(OWNER, usd(ISSUER)))
            );
        }

        #[tokio::test]
        async fn absent_entry_is_none() {
            let server = answer(serde_json::json!([])).await;
            assert_eq!(read(&server).await.unwrap(), None);
        }

        #[tokio::test]
        async fn another_key_refuses() {
            let server = answer(serde_json::json!([{
                "key": trustline_ledger_key_b64(OTHER, usd(ISSUER)),
                "xdr": data(entry(OTHER, usd(ISSUER))),
                "lastModifiedLedgerSeq": 6,
            }]))
            .await;
            assert!(codec_detail(read(&server).await).contains("other than the requested"));
        }

        #[tokio::test]
        async fn an_entry_of_another_account_or_asset_refuses() {
            for wrong in [entry(OTHER, usd(ISSUER)), entry(OWNER, usd(OTHER))] {
                let server = answer(serde_json::json!([{
                    "key": trustline_ledger_key_b64(OWNER, usd(ISSUER)),
                    "xdr": data(wrong),
                    "lastModifiedLedgerSeq": 6,
                }]))
                .await;
                assert!(codec_detail(read(&server).await).contains("another account or asset"));
            }
        }

        #[tokio::test]
        async fn malformed_entry_data_refuses() {
            let server = answer(serde_json::json!([{
                "key": trustline_ledger_key_b64(OWNER, usd(ISSUER)),
                "xdr": "AAAA////",
                "lastModifiedLedgerSeq": 6,
            }]))
            .await;
            assert!(codec_detail(read(&server).await).contains("does not decode"));
        }

        #[tokio::test]
        async fn a_duplicated_key_refuses() {
            let one = serde_json::json!({
                "key": trustline_ledger_key_b64(OWNER, usd(ISSUER)),
                "xdr": data(entry(OWNER, usd(ISSUER))),
                "lastModifiedLedgerSeq": 6,
            });
            let server = answer(serde_json::json!([one.clone(), one])).await;
            assert!(codec_detail(read(&server).await).contains("twice"));
        }

        /// A server error that echoes the credential and a credential-bearing
        /// URL reaches the caller scrubbed: no credential form, and only the
        /// echoed URL's host and port.
        #[tokio::test]
        async fn read_error_text_is_scrubbed() {
            const CREDENTIAL: &str = "trustline-read-credential-value";
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 0,
                    "error": {
                        "code": -32000,
                        "message": format!(
                            "upstream {} failed for {CREDENTIAL}",
                            crate::redact::rpc_error_fixtures::ECHOED_URL
                        ),
                    },
                })))
                .mount(&server)
                .await;
            let client = StellarRpcClient::with_credential(
                &server.uri(),
                &stellar_agent_core::profile::schema::RpcCredentialPlacement::Query {
                    name: "key".to_owned(),
                },
                zeroize::Zeroizing::new(CREDENTIAL.to_owned()),
            )
            .unwrap();
            let error = fetch_trustline_entry(&client, OWNER, &usd(ISSUER))
                .await
                .unwrap_err();
            let text = error.to_string();
            assert!(!text.contains(CREDENTIAL), "{text}");
            match error {
                WalletError::Network(NetworkError::RpcUnreachable { reason, .. }) => {
                    assert_scrubbed("trustline read", &reason);
                }
                other => panic!("expected RpcUnreachable, got {other:?}"),
            }
        }
    }

    // ─── balance_stroops unit tests ───────────────────────────────────────────

    #[test]
    fn balance_stroops_one_xlm() {
        let b = BalanceView::new(
            AssetView::native(),
            "1.0000000".to_owned(),
            None,
            "0.0000000".to_owned(),
            "0.0000000".to_owned(),
        );
        assert_eq!(b.balance_stroops().unwrap(), 10_000_000);
    }

    /// Large balance near i64::MAX must round-trip without f64 precision loss.
    ///
    /// 9_999_999_999.9999999 XLM = 99_999_999_999_999_999 stroops.  An f64
    /// parse would silently lose sub-stroop precision; `balance_stroops` uses
    /// the integer-only parser so the value is exact.
    #[test]
    fn balance_stroops_large_no_precision_loss() {
        let b = BalanceView::new(
            AssetView::native(),
            "9999999999.9999999".to_owned(),
            None,
            "0.0000000".to_owned(),
            "0.0000000".to_owned(),
        );
        // 9_999_999_999 * 10_000_000 + 9_999_999 = 99_999_999_999_999_999
        assert_eq!(b.balance_stroops().unwrap(), 99_999_999_999_999_999_i64);
    }

    #[test]
    fn balance_stroops_zero() {
        let b = BalanceView::new(
            AssetView::native(),
            "0.0000000".to_owned(),
            None,
            "0.0000000".to_owned(),
            "0.0000000".to_owned(),
        );
        assert_eq!(b.balance_stroops().unwrap(), 0);
    }

    #[test]
    fn balance_stroops_err_on_invalid() {
        let b = BalanceView::new(
            AssetView::native(),
            "not_a_number".to_owned(),
            None,
            "0.0000000".to_owned(),
            "0.0000000".to_owned(),
        );
        assert!(
            b.balance_stroops().is_err(),
            "invalid balance string must return Err"
        );
    }

    #[test]
    fn redacts_long_account_id() {
        let id = "GABC1234567890XYZ";
        // first 5 chars: "GABC1"; last 5 chars: "0XYZ" is only 4; last 5 is "90XYZ"
        let r = redact_account_id(id);
        assert!(r.starts_with("GABC1"), "must start with first-5: got {r}");
        assert!(r.ends_with("90XYZ"), "must end with last-5: got {r}");
        assert!(r.contains("..."), "must contain ellipsis: got {r}");
    }

    #[test]
    fn redacts_short_account_id() {
        assert_eq!(redact_account_id("GABC"), "G...?");
    }

    // ─── AccountView reserve unit tests ─────────────────────────────────────

    fn make_view_with_subentries(subentry_count: u32) -> AccountView {
        AccountView::new(
            "GABC".to_owned(),
            1,
            subentry_count,
            vec![BalanceView::new(
                AssetView::native(),
                "100.0000000".to_owned(),
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        )
    }

    /// The reserve counts the account itself twice and each subentry once, up
    /// to more subentries than the protocol's 1000. A base reserve whose
    /// product does not fit is refused, and so is a negative number of entries
    /// or a negative base reserve whose product is zero.
    #[test]
    fn unspendable_native_counts_subentries() {
        for (subentries, expected) in [
            (0, 10_000_000),
            (1, 15_000_000),
            (1000, 5_010_000_000),
            (u32::MAX, 21_474_836_485_000_000),
        ] {
            let view = make_view_with_subentries(subentries);
            assert_eq!(
                view.unspendable_native_stroops(BASE_RESERVE_STROOPS)
                    .unwrap(),
                expected
            );
        }
        for (net_sponsoring, base_reserve) in [(0, i64::MAX), (-3, 0), (-2, -1)] {
            let mut view = make_view_with_subentries(0);
            view.net_sponsoring = net_sponsoring;
            let error = view.unspendable_native_stroops(base_reserve).unwrap_err();
            assert_eq!(error.code(), "network.rpc_response_malformed");
            assert!(
                error
                    .to_string()
                    .contains("the account's entries and the base reserve give no valid reserve"),
                "{net_sponsoring} at {base_reserve}: {error}"
            );
        }
    }

    /// `subentry_count` field returns the value set at construction.
    #[test]
    fn subentry_count_field() {
        let view = make_view_with_subentries(7);
        assert_eq!(view.subentry_count, 7);
    }

    #[test]
    fn asset_view_native() {
        let a = AssetView::native();
        assert_eq!(a.asset_type, AssetType::Native);
        assert!(a.code.is_none());
        assert!(a.issuer.is_none());
        assert_eq!(
            serde_json::to_value(&a).unwrap(),
            serde_json::json!({ "asset_type": "native" })
        );
    }

    #[test]
    fn asset_view_credit_alphanum4() {
        for code in ["A", "EU", "USD", "USDC"] {
            let a = AssetView::credit(code, "GA5Z...");
            assert_eq!(a.asset_type, AssetType::CreditAlphanum4);
            assert_eq!(a.code.as_deref(), Some(code));
            assert_eq!(a.issuer.as_deref(), Some("GA5Z..."));
            assert_eq!(
                serde_json::to_value(&a).unwrap(),
                serde_json::json!({
                    "asset_type": "credit_alphanum4",
                    "code": code,
                    "issuer": "GA5Z...",
                })
            );
        }
    }

    #[test]
    fn asset_view_credit_alphanum12() {
        for code in ["ABCDE", "EURMTL", "ABCDEFGHIJKL"] {
            let a = AssetView::credit(code, "GACK...");
            assert_eq!(a.asset_type, AssetType::CreditAlphanum12);
            assert_eq!(a.code.as_deref(), Some(code));
            assert_eq!(a.issuer.as_deref(), Some("GACK..."));
            assert_eq!(
                serde_json::to_value(&a).unwrap(),
                serde_json::json!({
                    "asset_type": "credit_alphanum12",
                    "code": code,
                    "issuer": "GACK...",
                })
            );
        }
    }

    // ─── trim_asset_code unit tests ───────────────────────────────────────────

    #[test]
    fn trim_asset_code_valid_alphanum4() {
        assert_eq!(trim_asset_code(b"USDC").unwrap(), "USDC");
    }

    #[test]
    fn trim_asset_code_null_padded() {
        let mut bytes = [0u8; 4];
        bytes[..2].copy_from_slice(b"XL");
        assert_eq!(trim_asset_code(&bytes).unwrap(), "XL");
    }

    #[test]
    fn trim_asset_code_rejects_non_alphanumeric() {
        // Hyphen is not alphanumeric.
        let result = trim_asset_code(b"US-D");
        assert!(result.is_err(), "non-alphanumeric must be rejected");
        // Error message must use hex, not Debug-print of Vec<u8>.
        let msg = result.unwrap_err().to_string();
        assert!(
            !msg.contains('['),
            "error must not contain debug-format brackets, got: {msg}"
        );
    }

    /// Reject codes with non-null bytes after the first null (mid-string null).
    ///
    /// A malformed XDR blob `[b'U', b'S', 0, b'X']` must produce an error;
    /// `take_while` alone would silently produce `"US"`.
    #[test]
    fn trim_asset_code_rejects_middle_null() {
        // The non-null 'X' after the first NUL makes this code malformed.
        let bytes = [b'U', b'S', 0, b'X', 0];
        let result = trim_asset_code(&bytes);
        assert!(
            result.is_err(),
            "mid-string null must be rejected; got: {result:?}"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("5553005800"),
            "mid-string null error must include full hex bytes: {msg}"
        );
    }

    #[test]
    fn trim_asset_code_error_uses_hex_not_debug() {
        // Non-ASCII byte (0x80) should produce hex output, not Debug-format.
        let bytes = [0x80u8, b'S', b'D', b'C'];
        let result = trim_asset_code(&bytes);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        // Must contain hex-format prefix (e.g. "80"), not Debug-format like "[128, ...]".
        assert!(
            msg.contains("80"),
            "error must contain hex byte '80': {msg}"
        );
        assert!(
            !msg.contains('['),
            "error must not use Debug-format brackets: {msg}"
        );
    }

    // ─── home_domain projection tests ────────────────────────────────────────

    /// `project_home_domain` returns `Some("circle.com")` for the byte sequence
    /// `b"circle.com"`, a valid lowercase LDH home domain.
    #[test]
    fn home_domain_field_strict_ascii_lowercase_match() {
        let result = project_home_domain(b"circle.com");
        assert_eq!(result.as_deref(), Some("circle.com"));
    }

    /// An empty byte slice projects to `None`, representing an unset home domain.
    #[test]
    fn home_domain_field_none_when_xdr_entry_empty() {
        let result = project_home_domain(b"");
        assert!(result.is_none(), "empty slice must project to None");
    }

    /// The bytes 0x80 and 0x81 cannot start a UTF-8 sequence, so projection returns `None`.
    #[test]
    fn home_domain_field_none_when_xdr_entry_non_ascii() {
        // 0x80..0x81 are continuation bytes / high-byte Latin supplement.
        let non_ascii = &[0x80u8, 0x81, b'c', b'o', b'm'];
        let result = project_home_domain(non_ascii);
        assert!(result.is_none(), "non-ASCII bytes must project to None");
    }

    /// Uppercase on-chain values are not surfaced to policy evaluation.
    #[test]
    fn home_domain_field_none_when_xdr_entry_uppercase() {
        let result = project_home_domain(b"Circle.com");
        assert!(
            result.is_none(),
            "uppercase bytes must project to None under shared LDH validation"
        );
    }

    /// Projection rejects printable ASCII that is not LDH, matching the
    /// SEP-1 fetch/cache path.
    #[test]
    fn home_domain_field_none_when_xdr_entry_underscore() {
        let result = project_home_domain(b"circle_pay.com");
        assert!(
            result.is_none(),
            "underscore must project to None under shared LDH validation"
        );
    }

    /// `project_account_entry` projects a populated XDR `AccountEntry.home_domain`
    /// onto `AccountView.home_domain`.
    #[test]
    fn home_domain_field_populated_from_xdr_entry_when_set() {
        use stellar_xdr::{AccountEntry, AccountEntryExt, SequenceNumber, String32, Thresholds};

        const OWNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let entry = AccountEntry {
            account_id: test_account_id(OWNER),
            balance: 100,
            seq_num: SequenceNumber(1),
            num_sub_entries: 0,
            inflation_dest: None,
            flags: 0,
            home_domain: String32(b"example.com".to_vec().try_into().unwrap()),
            thresholds: Thresholds([1, 0, 0, 0]),
            signers: vec![].try_into().unwrap(),
            ext: AccountEntryExt::V0,
        };
        let view = project_account_entry(OWNER, &entry).unwrap();
        assert_eq!(
            view.home_domain.as_deref(),
            Some("example.com"),
            "valid ASCII home_domain must be projected onto AccountView"
        );
    }

    /// The spendable balance subtracts selling liabilities and a reserve that
    /// counts sponsorship; equality passes and one stroop more refuses. The
    /// refusal names both amounts in the unit of the asset, and zero for a
    /// balance below the reserve.
    #[test]
    fn native_spendable_subtracts_liabilities_and_sponsored_reserves() {
        use stellar_xdr::{
            AccountEntry, AccountEntryExt, AccountEntryExtensionV1, AccountEntryExtensionV1Ext,
            AccountEntryExtensionV2, AccountEntryExtensionV2Ext, Liabilities, SequenceNumber,
            Thresholds,
        };

        const OWNER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let view = |balance, selling, num_sponsored, num_sponsoring| {
            let entry = AccountEntry {
                account_id: test_account_id(OWNER),
                balance,
                seq_num: SequenceNumber(1),
                num_sub_entries: 1,
                inflation_dest: None,
                flags: 0,
                home_domain: Default::default(),
                thresholds: Thresholds([1, 0, 0, 0]),
                signers: Default::default(),
                ext: AccountEntryExt::V1(AccountEntryExtensionV1 {
                    liabilities: Liabilities { buying: 9, selling },
                    ext: AccountEntryExtensionV1Ext::V2(AccountEntryExtensionV2 {
                        num_sponsored,
                        num_sponsoring,
                        signer_sponsoring_i_ds: Default::default(),
                        ext: AccountEntryExtensionV2Ext::V0,
                    }),
                }),
            };
            project_account_entry(OWNER, &entry).unwrap()
        };
        // One subentry: a reserve of 15_000_000 without sponsorship.
        for (selling, sponsored, sponsoring, spendable, have, need) in [
            (0, 0, 0, 85_000_000, "8.5", "8.5000001"),
            (7, 0, 0, 84_999_993, "8.4999993", "8.4999994"),
            (0, 0, 2, 75_000_000, "7.5", "7.5000001"),
            (0, 1, 0, 90_000_000, "9", "9.0000001"),
            (7, 3, 0, 99_999_993, "9.9999993", "9.9999994"),
        ] {
            let view = view(100_000_000, selling, sponsored, sponsoring);
            view.check_native_spendable(spendable).unwrap();
            assert_eq!(
                view.check_native_spendable(spendable + 1)
                    .unwrap_err()
                    .to_string(),
                format!("insufficient balance: have {have} XLM, need {need} XLM")
            );
        }
        for (balance, need, message) in [
            (
                35_000_000,
                25_000_000,
                "insufficient balance: have 2 XLM, need 2.5 XLM",
            ),
            (
                14_999_999,
                5_000_000,
                "insufficient balance: have 0 XLM, need 0.5 XLM",
            ),
        ] {
            assert_eq!(
                view(balance, 0, 0, 0)
                    .check_native_spendable(need)
                    .unwrap_err()
                    .to_string(),
                message
            );
        }
        assert_eq!(
            view(i64::MAX, 0, 0, 0)
                .check_native_spendable(i64::MAX)
                .unwrap_err()
                .code(),
            "ledger.insufficient_balance"
        );
        for (view, code) in [
            (view(14_999_999, 0, 0, 0), "ledger.insufficient_balance"),
            (view(0, i64::MAX, 0, 0), "ledger.insufficient_balance"),
            (view(100, 0, 4, 0), "network.rpc_response_malformed"),
            (view(100, -1, 0, 0), "validation.amount_out_of_range"),
        ] {
            assert_eq!(view.check_native_spendable(0).unwrap_err().code(), code);
        }
        let trustline = BalanceView::new(
            AssetView::credit("USDC", OWNER),
            "5.0000000".to_owned(),
            None,
            "0.0000000".to_owned(),
            "1.0000000".to_owned(),
        );
        let mut missing = view(100, 0, 0, 0);
        missing.balances.clear();
        assert_eq!(
            missing.check_native_spendable(0).unwrap_err().code(),
            "network.rpc_response_malformed"
        );
        assert_eq!(
            trustline.check_spendable(-1, 0).unwrap_err().code(),
            "network.rpc_response_malformed"
        );
        trustline.check_spendable(0, 40_000_000).unwrap();
        assert_eq!(
            trustline
                .check_spendable(0, 40_000_001)
                .unwrap_err()
                .to_string(),
            "insufficient balance: have 4 USDC, need 4.0000001 USDC"
        );
    }

    /// Pins `AccountView::new` positional API shape: `home_domain` is the 7th
    /// argument and `account_flags` is the 8th.
    ///
    /// A constructor signature change will cause this test to fail to compile,
    /// surfacing the breaking change immediately.
    #[test]
    fn account_view_new_positional_signature_includes_home_domain_and_flags() {
        let flags = AccountFlagsView::from_raw(0x2); // AUTH_REVOCABLE_FLAG
        let view = AccountView::new(
            "GABC".to_owned(),
            1,
            0,
            vec![BalanceView::new(
                AssetView::native(),
                "10.0000000".to_owned(),
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            Some("stellar.org".to_owned()),
            Some(flags),
        );
        assert_eq!(
            view.home_domain.as_deref(),
            Some("stellar.org"),
            "home_domain must be the 7th positional arg"
        );
        assert!(
            view.account_flags
                .as_ref()
                .is_some_and(|f| f.auth_revocable),
            "account_flags must be the 8th positional arg"
        );
        // Confirm None round-trips as well.
        let view_no_domain = AccountView::new(
            "GDEF".to_owned(),
            2,
            0,
            vec![],
            ThresholdsView::new(1, 0, 0, 0),
            vec![],
            None,
            None,
        );
        assert!(
            view_no_domain.home_domain.is_none(),
            "None must round-trip through the constructor"
        );
        assert!(
            view_no_domain.account_flags.is_none(),
            "None account_flags must round-trip through the constructor"
        );
    }

    mod account_response_validation {
        use super::*;
        use stellar_agent_test_support::xdr_fixtures::{
            EchoIdResponder, account_entry_xdr_with_balance, account_ledger_key_xdr,
        };
        use stellar_xdr::{
            DataEntry, DataEntryExt, DataValue, LedgerKeyData, Limits, String64, TrustLineAsset,
            TrustLineEntry, TrustLineEntryExt,
        };
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer};

        const OWNER: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
        const OTHER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

        fn usdc() -> Asset {
            Asset::from_code_and_issuer("USDC", ISSUER).unwrap()
        }

        fn eurc() -> Asset {
            Asset::from_code_and_issuer("EURC", ISSUER).unwrap()
        }

        fn tl_entry(owner: &str, asset: TrustLineAsset, balance: i64) -> TrustLineEntry {
            TrustLineEntry {
                account_id: test_account_id(owner),
                asset,
                balance,
                limit: 1_000_000_000,
                flags: 1,
                ext: TrustLineEntryExt::V0,
            }
        }

        fn tl_data_b64(owner: &str, asset: TrustLineAsset, balance: i64) -> String {
            LedgerEntryData::Trustline(tl_entry(owner, asset, balance))
                .to_xdr_base64(Limits::none())
                .unwrap()
        }

        fn entry_obj(key: &str, xdr: &str) -> serde_json::Value {
            serde_json::json!({
                "key": key,
                "xdr": xdr,
                "lastModifiedLedgerSeq": 1000,
            })
        }

        fn owner_account_obj() -> serde_json::Value {
            entry_obj(
                &account_ledger_key_xdr(OWNER),
                &account_entry_xdr_with_balance(OWNER, 25_000_000),
            )
        }

        async fn mock_entries(entries: Vec<serde_json::Value>) -> MockServer {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(EchoIdResponder::new(serde_json::json!({
                    "entries": entries,
                    "latestLedger": 1001,
                })))
                .mount(&server)
                .await;
            server
        }

        fn assert_malformed(err: &WalletError) {
            assert_eq!(err.code(), "network.rpc_response_malformed", "{err:?}");
            assert!(
                matches!(
                    err,
                    WalletError::Network(NetworkError::RpcResponseMalformed { method, .. })
                        if method == "getLedgerEntries"
                ),
                "expected getLedgerEntries RpcResponseMalformed, got {err:?}"
            );
        }

        async fn assert_malformed_on_both_paths(assets: &[Asset], entries: Vec<serde_json::Value>) {
            let server = mock_entries(entries).await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let direct_err = fetch_account(&client, OWNER, assets).await.unwrap_err();
            assert_malformed(&direct_err);
            let at_err = fetch_account_at(&client, OWNER, assets).await.unwrap_err();
            assert_malformed(&at_err);
        }

        #[tokio::test]
        async fn native_trustline_refused_on_both_paths() {
            let native_tl = entry_obj(
                &trustline_ledger_key_b64(OWNER, TrustLineAsset::Native),
                &tl_data_b64(OWNER, TrustLineAsset::Native, 10_000_000),
            );
            for assets in [vec![Asset::Native], vec![], vec![usdc()]] {
                assert_malformed_on_both_paths(
                    &assets,
                    vec![owner_account_obj(), native_tl.clone()],
                )
                .await;
            }
            // Even without an account entry, a native trustline must be refused
            // as malformed rather than accepted into the trustline map.
            assert_malformed_on_both_paths(&[Asset::Native], vec![native_tl]).await;

            // Positive control: native balance comes only from the account entry.
            let server = mock_entries(vec![owner_account_obj()]).await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let direct = fetch_account(&client, OWNER, &[Asset::Native])
                .await
                .unwrap();
            let (at_view, latest) = fetch_account_at(&client, OWNER, &[Asset::Native])
                .await
                .unwrap();
            assert_eq!(latest, 1001);
            for view in [direct, at_view] {
                assert_eq!(view.balances.len(), 1);
                assert_eq!(view.balances[0].asset.asset_type, AssetType::Native);
                assert_eq!(view.balances[0].balance, "2.5000000");
                assert!(view.requested_trustlines.is_empty());
            }
        }

        #[test]
        fn project_trustline_entry_refuses_native_asset() {
            let err = project_trustline_entry(&tl_entry(OWNER, TrustLineAsset::Native, 10_000_000))
                .unwrap_err();
            assert_malformed(&err);
        }

        #[tokio::test]
        async fn foreign_account_key_refused_on_both_paths() {
            let foreign_key = entry_obj(
                &account_ledger_key_xdr(OTHER),
                &account_entry_xdr_with_balance(OWNER, 25_000_000),
            );
            assert_malformed_on_both_paths(&[], vec![foreign_key]).await;
        }

        #[tokio::test]
        async fn foreign_account_entry_refused_on_both_paths() {
            let foreign_data = entry_obj(
                &account_ledger_key_xdr(OWNER),
                &account_entry_xdr_with_balance(OTHER, 25_000_000),
            );
            assert_malformed_on_both_paths(&[], vec![foreign_data]).await;
        }

        #[tokio::test]
        async fn duplicate_account_entry_refused_on_both_paths() {
            assert_malformed_on_both_paths(&[], vec![owner_account_obj(), owner_account_obj()])
                .await;
        }

        #[tokio::test]
        async fn non_account_data_for_account_key_refused_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let bad = entry_obj(
                &account_ledger_key_xdr(OWNER),
                &tl_data_b64(OWNER, usdc_tl, 5_000_000),
            );
            assert_malformed_on_both_paths(&[], vec![bad]).await;
        }

        #[tokio::test]
        async fn foreign_trustline_key_refused_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let bad = entry_obj(
                &trustline_ledger_key_b64(OTHER, usdc_tl.clone()),
                &tl_data_b64(OWNER, usdc_tl, 5_000_000),
            );
            assert_malformed_on_both_paths(&[usdc()], vec![owner_account_obj(), bad]).await;
        }

        #[tokio::test]
        async fn unrequested_trustline_asset_refused_on_both_paths() {
            let eurc_tl = eurc().to_xdr_trust_line_asset().unwrap();
            let extra = entry_obj(
                &trustline_ledger_key_b64(OWNER, eurc_tl.clone()),
                &tl_data_b64(OWNER, eurc_tl, 5_000_000),
            );
            for assets in [vec![], vec![usdc()]] {
                assert_malformed_on_both_paths(&assets, vec![owner_account_obj(), extra.clone()])
                    .await;
            }
        }

        #[tokio::test]
        async fn non_trustline_data_for_trustline_key_refused_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let bad = entry_obj(
                &trustline_ledger_key_b64(OWNER, usdc_tl),
                &account_entry_xdr_with_balance(OWNER, 25_000_000),
            );
            assert_malformed_on_both_paths(&[usdc()], vec![owner_account_obj(), bad]).await;
        }

        #[tokio::test]
        async fn foreign_trustline_entry_refused_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let bad = entry_obj(
                &trustline_ledger_key_b64(OWNER, usdc_tl.clone()),
                &tl_data_b64(OTHER, usdc_tl, 5_000_000),
            );
            assert_malformed_on_both_paths(&[usdc()], vec![owner_account_obj(), bad]).await;
        }

        #[tokio::test]
        async fn substituted_trustline_asset_refused_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let eurc_tl = eurc().to_xdr_trust_line_asset().unwrap();
            for wrong_asset in [eurc_tl, TrustLineAsset::Native] {
                let bad = entry_obj(
                    &trustline_ledger_key_b64(OWNER, usdc_tl.clone()),
                    &tl_data_b64(OWNER, wrong_asset, 5_000_000),
                );
                assert_malformed_on_both_paths(&[usdc()], vec![owner_account_obj(), bad]).await;
            }
        }

        #[tokio::test]
        async fn conflicting_duplicate_trustline_refused_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let first = entry_obj(
                &trustline_ledger_key_b64(OWNER, usdc_tl.clone()),
                &tl_data_b64(OWNER, usdc_tl.clone(), 10_000_000),
            );
            let second = entry_obj(
                &trustline_ledger_key_b64(OWNER, usdc_tl.clone()),
                &tl_data_b64(OWNER, usdc_tl, 20_000_000),
            );
            assert_malformed_on_both_paths(
                &[usdc(), usdc()],
                vec![owner_account_obj(), first, second],
            )
            .await;
        }

        #[tokio::test]
        async fn excess_duplicate_trustline_refused_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let one = entry_obj(
                &trustline_ledger_key_b64(OWNER, usdc_tl.clone()),
                &tl_data_b64(OWNER, usdc_tl, 10_000_000),
            );
            assert_malformed_on_both_paths(
                &[usdc()],
                vec![owner_account_obj(), one.clone(), one.clone()],
            )
            .await;
            assert_malformed_on_both_paths(
                &[usdc(), usdc()],
                vec![owner_account_obj(), one.clone(), one.clone(), one],
            )
            .await;
        }

        #[tokio::test]
        async fn unrequested_data_key_refused_on_both_paths() {
            let name =
                String64::from(stellar_xdr::StringM::<64>::try_from(b"extra".to_vec()).unwrap());
            let data_key = LedgerKey::Data(LedgerKeyData {
                account_id: test_account_id(OWNER),
                data_name: name.clone(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            let data_xdr = LedgerEntryData::Data(DataEntry {
                account_id: test_account_id(OWNER),
                data_name: name,
                data_value: DataValue(vec![1u8].try_into().unwrap()),
                ext: DataEntryExt::V0,
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            assert_malformed_on_both_paths(
                &[],
                vec![owner_account_obj(), entry_obj(&data_key, &data_xdr)],
            )
            .await;
        }

        #[tokio::test]
        async fn requested_duplicate_credit_trustlines_preserve_order_on_both_paths() {
            let usdc_tl = usdc().to_xdr_trust_line_asset().unwrap();
            let eurc_tl = eurc().to_xdr_trust_line_asset().unwrap();
            let usdc_obj = entry_obj(
                &trustline_ledger_key_b64(OWNER, usdc_tl.clone()),
                &tl_data_b64(OWNER, usdc_tl, 10_000_000),
            );
            let eurc_obj = entry_obj(
                &trustline_ledger_key_b64(OWNER, eurc_tl.clone()),
                &tl_data_b64(OWNER, eurc_tl, 20_000_000),
            );
            let assets = [usdc(), eurc(), usdc()];
            let server = mock_entries(vec![
                owner_account_obj(),
                eurc_obj.clone(),
                usdc_obj.clone(),
            ])
            .await;
            let client = StellarRpcClient::new(&server.uri()).unwrap();
            let direct = fetch_account(&client, OWNER, &assets).await.unwrap();
            let (at_view, latest) = fetch_account_at(&client, OWNER, &assets).await.unwrap();
            assert_eq!(latest, 1001);
            for view in [direct, at_view] {
                let codes: Vec<Option<&str>> = view
                    .balances
                    .iter()
                    .map(|b| b.asset.code.as_deref())
                    .collect();
                assert_eq!(codes, vec![None, Some("USDC"), Some("EURC"), Some("USDC")]);
                assert_eq!(view.balances[0].balance, "2.5000000");
                assert_eq!(view.balances[1].balance, "1.0000000");
                assert_eq!(view.balances[2].balance, "2.0000000");
                assert_eq!(view.balances[3].balance, "1.0000000");
            }

            // Two identical trust-line entries for the same ledger key are refused
            // even when the request named the asset twice.
            assert_malformed_on_both_paths(
                &assets,
                vec![owner_account_obj(), usdc_obj.clone(), eurc_obj, usdc_obj],
            )
            .await;
        }
    }
}
