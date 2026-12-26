//! The observations each classic transaction path hands to the witness.
//!
//! The caller copies them from the primary answers its decision used. Only what
//! the inputs hold is compared: an optional observation left out is not checked
//! with the oracle.

use crate::account::{AccountFlagsView, AccountView, project_trustline_entry};
use crate::sac_payment::PreparedSacPayment;
use stellar_agent_core::{
    asset_id::CanonicalAsset,
    error::{ProtocolError, WalletError},
};
use stellar_xdr::ClaimableBalanceEntry;

/// Source or funder account fields used by the action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountObservation {
    /// Canonical account address.
    pub account_id: String,
    /// Current account sequence.
    pub sequence: i64,
    /// Native balance in stroops.
    pub native_balance: i64,
    /// Number of subentries used in reserve calculations.
    pub subentry_count: u32,
    /// Entries the account sponsors for others minus its own entries that
    /// others sponsor, the count its reserve adds to the subentries.
    pub net_sponsoring: i64,
    /// Selling liabilities of the native balance in stroops.
    pub selling_liabilities: i64,
    /// Projected authorization flags.
    pub flags: Option<AccountFlagsView>,
}

impl AccountObservation {
    /// Copies the account view used by the primary decision.
    ///
    /// # Errors
    /// Refuses a view that does not list the native balance first, and an
    /// unparseable or negative native balance or selling liability.
    pub fn from_view(view: &AccountView) -> Result<Self, WalletError> {
        let native = view.native_balance()?;
        Ok(Self {
            account_id: view.account_id.clone(),
            sequence: view.sequence_number,
            native_balance: native.balance_stroops()?,
            subentry_count: view.subentry_count,
            net_sponsoring: view.net_sponsoring,
            selling_liabilities: native.selling_liabilities_stroops()?,
            flags: view.account_flags.clone(),
        })
    }
}

pub(super) fn invalid_observation() -> WalletError {
    ProtocolError::XdrCodecFailed {
        detail: "invalid cross-check observation".to_owned(),
    }
    .into()
}

/// Destination presence and policy identity fields.
#[derive(Debug, Clone)]
pub struct DestinationObservation {
    /// Canonical destination address.
    pub(super) account_id: String,
    /// Present account's projected home domain and authorization flags.
    pub(super) present: Option<(Option<String>, Option<AccountFlagsView>)>,
}

impl DestinationObservation {
    /// Copies destination presence and identity from the primary read.
    #[must_use]
    pub fn from_view(account_id: &str, view: Option<&AccountView>) -> Self {
        Self {
            account_id: account_id.to_owned(),
            present: view.map(|v| (v.home_domain.clone(), v.account_flags.clone())),
        }
    }
}

/// Issuer presence and authorization flags.
#[derive(Debug, Clone)]
pub struct IssuerObservation {
    /// Issuer account address.
    pub(super) account_id: String,
    /// Outer `None` means the account is absent.
    pub(super) flags: Option<Option<AccountFlagsView>>,
}

impl IssuerObservation {
    /// Copies issuer presence and flags from the primary read.
    #[must_use]
    pub fn from_view(account_id: &str, view: Option<&AccountView>) -> Self {
        Self {
            account_id: account_id.to_owned(),
            flags: view.map(|v| v.account_flags.clone()),
        }
    }
}

/// Trustline presence, balance, limit, and authorization flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustlineObservation {
    /// Trustline owner.
    pub(super) account_id: String,
    /// Classic asset identity.
    pub(super) asset: CanonicalAsset,
    /// Present trustline's balance, limit, and raw authorization flags.
    pub(super) state: Option<(i64, i64, u32)>,
}

impl TrustlineObservation {
    /// Projects the balance with the projection the primary read uses, and
    /// takes the limit and the raw authorization flags from the entry.
    ///
    /// # Errors
    /// Refuses an unsupported asset or a balance the projection rejects.
    pub(crate) fn from_entry(
        account_id: &str,
        asset: CanonicalAsset,
        entry: Option<&stellar_xdr::TrustLineEntry>,
    ) -> Result<Self, WalletError> {
        let state = entry
            .map(|entry| {
                let view = project_trustline_entry(entry)?;
                Ok::<_, WalletError>((view.balance_stroops()?, entry.limit, entry.flags))
            })
            .transpose()?;
        Ok(Self {
            account_id: account_id.to_owned(),
            asset,
            state,
        })
    }
}

impl TrustlineObservation {
    /// Reads the trustline of `account_id` for a send asset on the primary.
    ///
    /// A native send asset has no trustline and yields `None`.
    ///
    /// # Errors
    /// Refuses an asset outside the canonical classic alphabet with
    /// `validation.asset_invalid`, and passes through the refusals of
    /// [`crate::account::fetch_trustline_entry`] and trustline entry
    /// projection.
    pub async fn read_send_asset(
        client: &crate::client::StellarRpcClient,
        account_id: &str,
        asset: &crate::builder::Asset,
    ) -> Result<Option<Self>, WalletError> {
        if matches!(asset, crate::builder::Asset::Native) {
            return Ok(None);
        }
        Self::read(client, account_id, asset).await.map(Some)
    }

    /// Reads the raw trustline of `account_id` for the issued `asset` on the
    /// primary. The state is `None` when the account holds no such trustline.
    ///
    /// # Errors
    /// The refusals of [`Self::read_send_asset`].
    pub(crate) async fn read(
        client: &crate::client::StellarRpcClient,
        account_id: &str,
        asset: &crate::builder::Asset,
    ) -> Result<Self, WalletError> {
        let canonical = asset.to_canonical()?;
        let entry = crate::account::fetch_trustline_entry(
            client,
            account_id,
            &asset.to_xdr_trust_line_asset()?,
        )
        .await?;
        Self::from_entry(account_id, canonical, entry.as_ref())
    }
}

/// Claimable-balance identity and the complete record used by the claim guard.
#[derive(Debug, Clone)]
pub struct ClaimableBalanceObservation {
    /// V0 balance identifier.
    pub balance_id: [u8; 32],
    /// Present record, or absence observed on the primary.
    pub entry: Option<ClaimableBalanceEntry>,
}

/// Whether the primary read the SEP-29 flag for a memo-less envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoObservation {
    /// The flag was not read, so it is not compared: the envelope carries a memo,
    /// or pays a muxed destination whose id carries it.
    NotRead,
    /// Normalized primary flag.
    Read(bool),
}

/// Payment observations used before signing.
#[derive(Debug, Clone)]
pub struct PayWitnessInputs {
    /// Source account used to build and evaluate the payment.
    pub source: AccountObservation,
    /// Destination identity used by policy.
    pub destination: DestinationObservation,
    /// Primary SEP-29 observation.
    pub memo: MemoObservation,
    /// The source's trustline for an issued send asset; `None` for a native
    /// send asset.
    pub trustline: Option<TrustlineObservation>,
}

/// Contract payment observations used before signing.
#[derive(Debug, Clone)]
pub struct SacPayWitnessInputs {
    /// The payer, which is the transaction source.
    pub source: AccountObservation,
    /// The payer's trustline; `None` for XLM and for the asset's issuer.
    pub trustline: Option<TrustlineObservation>,
    /// The payment to sign, with its bid and its total fee cap.
    pub payment: PreparedSacPayment,
    /// The ledger of the primary's readiness report.
    pub primary_ledger: u32,
}

/// Account creation observations used before signing.
#[derive(Debug, Clone)]
pub struct CreateAccountWitnessInputs {
    /// Funding source.
    pub source: AccountObservation,
}

/// Trustline observations used before signing.
#[derive(Debug, Clone)]
pub struct TrustlineWitnessInputs {
    /// Transaction source.
    pub source: AccountObservation,
    /// Issuer flags behind the clawback disclosure gate.
    pub issuer: IssuerObservation,
    /// The source's trustline for the asset the operation names, present or
    /// not. The reserve of a new trustline depends on it.
    pub trustline: TrustlineObservation,
}

/// Claim observations used before signing.
#[derive(Debug, Clone)]
pub struct ClaimWitnessInputs {
    /// Transaction source.
    pub source: AccountObservation,
    /// The source's trustline for an issued claim asset, built with
    /// [`super::claim_trustline_observation`]. `None` is not compared.
    pub trustline: Option<TrustlineObservation>,
    /// The claim record the stage read. `None` is not compared.
    pub balance: Option<ClaimableBalanceObservation>,
}

/// Pool initialization observations used before signing.
#[derive(Debug, Clone)]
pub struct PoolInitWitnessInputs {
    /// Account funding the channels.
    pub funder: AccountObservation,
    /// Channels the primary reports absent, in their configured order.
    pub absent_channels: Vec<String>,
}

/// Observations for one supported classic path.
#[derive(Debug, Clone)]
pub enum ClassicInputs {
    /// Payment.
    Pay(PayWitnessInputs),
    /// Payment to a contract address.
    ContractPay(Box<SacPayWitnessInputs>),
    /// Account creation.
    CreateAccount(CreateAccountWitnessInputs),
    /// Trustline change.
    Trustline(TrustlineWitnessInputs),
    /// Claim.
    Claim(ClaimWitnessInputs),
    /// Pool initialization.
    PoolInit(PoolInitWitnessInputs),
}

macro_rules! from_inputs {
    ($($ty:ident => $variant:ident),* $(,)?) => {$(
        impl From<$ty> for ClassicInputs {
            fn from(value: $ty) -> Self { Self::$variant(value) }
        }
    )*};
}
from_inputs! {
    PayWitnessInputs => Pay, CreateAccountWitnessInputs => CreateAccount,
    TrustlineWitnessInputs => Trustline, ClaimWitnessInputs => Claim,
    PoolInitWitnessInputs => PoolInit,
}

impl From<SacPayWitnessInputs> for ClassicInputs {
    fn from(value: SacPayWitnessInputs) -> Self {
        Self::ContractPay(Box::new(value))
    }
}

impl ClassicInputs {
    pub(super) fn source(&self) -> &AccountObservation {
        match self {
            Self::Pay(v) => &v.source,
            Self::ContractPay(v) => &v.source,
            Self::CreateAccount(v) => &v.source,
            Self::Trustline(v) => &v.source,
            Self::Claim(v) => &v.source,
            Self::PoolInit(v) => &v.funder,
        }
    }

    pub(super) fn trustline(&self) -> Option<&TrustlineObservation> {
        match self {
            Self::Pay(v) => v.trustline.as_ref(),
            Self::ContractPay(v) => v.trustline.as_ref(),
            Self::Trustline(v) => Some(&v.trustline),
            Self::Claim(v) => v.trustline.as_ref(),
            Self::CreateAccount(_) | Self::PoolInit(_) => None,
        }
    }

    pub(super) fn memo_check(&self) -> bool {
        matches!(
            self,
            Self::Pay(PayWitnessInputs {
                memo: MemoObservation::Read(_),
                ..
            })
        )
    }
}
