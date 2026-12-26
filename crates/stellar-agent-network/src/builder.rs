//! Classic-operation transaction assembly.
//!
//! `stellar-baselib` builds the transaction and every operation except the
//! payment and the trustline change. Those two are built in `stellar_xdr`,
//! because `stellar-baselib` turns the code `xlm` of an issuer into `XLM`.
//!
//! [`ClassicOpBuilder`] assembles operations, memo, fee, source account and
//! time bounds into unsigned base64 XDR through [`ClassicOpBuilder::build`].
//!
//! [`ClassicOpBuilder::build_and_sign`] and
//! [`ClassicOpBuilder::build_and_sign_multi`] delegate signing to
//! [`crate::signing::envelope_signing::attach_signature`].

use stellar_agent_core::StellarAmount;
use stellar_agent_core::asset_id::{
    ClassicAssetPayload, MAX_CLASSIC_ASSET_CODE_LEN, pack_classic_asset, validate_classic_code,
};
use stellar_agent_core::classic_address::{MUXED_ISSUER_REASON, require_account_id};
use stellar_agent_core::error::{InternalError, ProtocolError, ValidationError, WalletError};
use stellar_agent_core::payment_accounts::PaymentAccount;
use stellar_agent_core::protocol_consts::MAX_TRANSACTION_OPERATIONS;
use stellar_baselib::account::{Account, AccountBehavior};
use stellar_baselib::operation::Operation as BaselibOperation;
use stellar_baselib::transaction::{Transaction, TransactionBehavior};
use stellar_baselib::transaction_builder::{TransactionBuilder, TransactionBuilderBehavior};
use stellar_xdr::{
    AccountId, ChangeTrustAsset, ChangeTrustOp, Limits, Memo, Operation, OperationBody, PaymentOp,
    TrustLineAsset, WriteXdr,
};

use crate::operation_entry::require_sequence_successor;
use crate::signing::Signer;

pub(crate) use crate::signing::envelope_signing::attach_signature;

// ─────────────────────────────────────────────────────────────────────────────
// Asset
// ─────────────────────────────────────────────────────────────────────────────

/// A parsed Stellar asset descriptor.
///
/// The grammar is:
/// - `"native"` or `"XLM"` → [`Asset::Native`]
/// - `"<CODE>:<G-strkey>"` → [`Asset::Credit`] (Alphanum4 if `CODE.len() ≤ 4`,
///   Alphanum12 if `5 ≤ CODE.len() ≤ 12`)
///
/// Other shapes produce [`WalletError::Validation`] wrapping
/// [`ValidationError::AssetInvalid`].
///
/// # Stability
///
/// This enum is `#[non_exhaustive]`. External match arms must include a
/// wildcard fallback.
///
/// # Examples
///
/// ```
/// use stellar_agent_network::builder::Asset;
///
/// let native = Asset::parse("native").unwrap();
/// assert!(matches!(native, Asset::Native));
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asset {
    /// The native XLM asset.
    Native,
    /// A non-native asset with a code and issuer G-strkey.
    Credit {
        /// The asset code (1-12 alphanumeric characters).
        code: String,
        /// The issuer's G-strkey.
        issuer: String,
    },
}

/// Returns the account of a plain issuer G-strkey, naming `field` in the refusal.
///
/// An `M...` issuer refuses with the `AccountId` reason. Every refusal keeps
/// the asset error code and never echoes the input.
fn plain_issuer(issuer: &str, field: &'static str) -> Result<AccountId, WalletError> {
    if let Ok(account) = require_account_id(issuer, "issuer") {
        return Ok(account);
    }
    // A valid M issuer gets the base-account reason; other input gets the field.
    let text = if PaymentAccount::parse(issuer).is_ok() {
        format!("{field} ({MUXED_ISSUER_REASON})").into()
    } else {
        field.into()
    };
    Err(WalletError::Validation(ValidationError::AssetInvalid {
        field: text,
    }))
}

/// Validates a credit asset's code, naming `field` in the refusal.
fn validate_asset_code(code: &str, field: &'static str) -> Result<(), WalletError> {
    validate_classic_code(code).map_err(|_| {
        WalletError::Validation(ValidationError::AssetInvalid {
            field: field.into(),
        })
    })
}

/// Validates a credit asset's code and issuer; each caller passes the field
/// names (`code_field`, `issuer_field`) its refusals carry.
fn validate_credit_asset(
    code: &str,
    issuer: &str,
    code_field: &'static str,
    issuer_field: &'static str,
) -> Result<Asset, WalletError> {
    validate_asset_code(code, code_field)?;
    // The issuer is an AccountId, so it must be a plain G-strkey.
    plain_issuer(issuer, issuer_field)?;

    Ok(Asset::Credit {
        code: code.to_owned(),
        issuer: issuer.to_owned(),
    })
}

/// The XDR payload of a credit asset that an operation carries, checked as
/// [`Asset::from_code_and_issuer`] checks it. A caller can build
/// [`Asset::Credit`] by hand, without that check.
fn checked_credit_payload(code: &str, issuer: &str) -> Result<ClassicAssetPayload, WalletError> {
    validate_asset_code(code, "code")?;
    Ok(pack_classic_asset(code, plain_issuer(issuer, "issuer")?))
}

impl Asset {
    /// Parses a human amount using the canonical asset's unit rules.
    ///
    /// Native `XLM` labels are case-insensitive; issued asset codes match exactly.
    ///
    /// # Errors
    /// Returns [`WalletError::Validation`] for an invalid asset or amount.
    pub fn parse_amount(&self, input: &str) -> Result<StellarAmount, WalletError> {
        self.to_canonical()?.parse_amount(input).map_err(Into::into)
    }

    /// Converts this asset to the canonical identity used by cross-checks.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::AssetInvalid`] when the code is not 1 to 12
    /// ASCII alphanumerics or the issuer is not a canonical G-strkey.
    pub fn to_canonical(
        &self,
    ) -> Result<stellar_agent_core::asset_id::CanonicalAsset, WalletError> {
        use stellar_agent_core::asset_id::CanonicalAsset;
        match self {
            Self::Native => Ok(CanonicalAsset::Native),
            Self::Credit { code, issuer } => CanonicalAsset::classic(code, issuer).map_err(|_| {
                WalletError::Validation(ValidationError::AssetInvalid {
                    field: "asset".into(),
                })
            }),
        }
    }

    /// Parses an asset descriptor string.
    ///
    /// Accepts:
    /// - `"native"` or `"XLM"` (case-insensitive) → [`Asset::Native`]
    /// - `"<CODE>:<G-strkey>"` → [`Asset::Credit`]
    ///
    /// # Errors
    ///
    /// Returns [`WalletError::Validation`] wrapping [`ValidationError::AssetInvalid`]
    /// for any other shape.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::builder::Asset;
    ///
    /// assert!(matches!(Asset::parse("native"), Ok(Asset::Native)));
    /// assert!(matches!(Asset::parse("XLM"), Ok(Asset::Native)));
    /// assert!(Asset::parse("BADASSET").is_err());
    /// ```
    pub fn parse(input: &str) -> Result<Self, WalletError> {
        let lower = input.to_lowercase();
        if lower == "native" || lower == "xlm" {
            return Ok(Self::Native);
        }

        let Some((code, issuer)) = input.split_once(':') else {
            return Err(WalletError::Validation(ValidationError::AssetInvalid {
                field: "asset".into(),
            }));
        };

        validate_credit_asset(code, issuer, "asset", "asset")
    }

    /// Constructs an [`Asset::Credit`] from a code and issuer string without a
    /// `CODE:ISSUER` round-trip.
    ///
    /// Validates credit-asset code and issuer arguments, reporting failures
    /// against `code` or `issuer`, with a reason appended for muxed issuers.
    ///
    /// # Errors
    ///
    /// Returns [`WalletError::Validation`] wrapping [`ValidationError::AssetInvalid`]
    /// if the code is empty, exceeds 12 characters, is not all ASCII alphanumeric,
    /// or if the issuer is not a valid G-strkey.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_network::builder::Asset;
    ///
    /// const ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    /// let asset = Asset::from_code_and_issuer("USDC", ISSUER).unwrap();
    /// assert!(matches!(asset, Asset::Credit { .. }));
    /// assert!(Asset::from_code_and_issuer("US-DC", ISSUER).is_err());
    /// ```
    pub fn from_code_and_issuer(code: &str, issuer: &str) -> Result<Self, WalletError> {
        validate_credit_asset(code, issuer, "code", "issuer")
    }

    /// The trustlines an account read requests so its view tells whether the
    /// account holds `code:issuer`: that asset, or none when it is not a
    /// valid credit asset.
    #[must_use]
    pub fn trustline_request(code: &str, issuer: &str) -> Vec<Self> {
        Self::from_code_and_issuer(code, issuer)
            .into_iter()
            .collect()
    }

    /// Converts to a `stellar_xdr::TrustLineAsset` for `LedgerKey::Trustline`
    /// construction.
    ///
    /// Used by account reads, cross-checks, and `stellar-agent-claimable`
    /// trustline reads to convert credit assets for trustline ledger keys and
    /// response projection; account reads skip native assets.
    ///
    /// # Rationale for code-length-based discrimination
    ///
    /// The Stellar XDR schema encodes asset codes up to 4 bytes as `AssetCode4`
    /// (`[u8; 4]` zero-padded) and 5-12 bytes as `AssetCode12` (`[u8; 12]` zero-padded).
    ///
    /// # Errors
    ///
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`] if the
    ///   issuer G-strkey cannot be decoded.
    /// - [`WalletError::Protocol`] if the asset code exceeds 12 bytes.
    pub fn to_xdr_trust_line_asset(&self) -> Result<stellar_xdr::TrustLineAsset, WalletError> {
        use stellar_xdr::{PublicKey, Uint256};

        match self {
            Self::Native => Ok(TrustLineAsset::Native),
            Self::Credit { code, issuer } => {
                let pk_bytes =
                    stellar_strkey::ed25519::PublicKey::from_string(issuer).map_err(|e| {
                        WalletError::Protocol(ProtocolError::XdrCodecFailed {
                            detail: format!(
                                "invalid issuer G-strkey for TrustLineAsset conversion: {e}"
                            ),
                        })
                    })?;
                let xdr_issuer = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes.0)));

                if code.len() > MAX_CLASSIC_ASSET_CODE_LEN {
                    return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                        detail: format!(
                            "asset code '{code}' length {} exceeds \
                             {MAX_CLASSIC_ASSET_CODE_LEN}-byte maximum",
                            code.len()
                        ),
                    }));
                }
                Ok(match pack_classic_asset(code, xdr_issuer) {
                    ClassicAssetPayload::AlphaNum4(a) => TrustLineAsset::CreditAlphanum4(a),
                    ClassicAssetPayload::AlphaNum12(a) => TrustLineAsset::CreditAlphanum12(a),
                })
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// ClassicOpBuilder
// ─────────────────────────────────────────────────────────────────────────────

/// The fee of a classic transaction: `fee_per_op` times its operation count.
///
/// # Errors
///
/// - [`ValidationError::OperationCountExceeded`] for more than
///   [`MAX_TRANSACTION_OPERATIONS`] operations.
/// - [`ValidationError::FeeTotalOverflow`] when the product does not fit the `u32`
///   fee field of a transaction.
pub fn total_classic_fee(fee_per_op: u32, op_count: usize) -> Result<u32, ValidationError> {
    let count = u32::try_from(op_count)
        .ok()
        .filter(|count| *count <= MAX_TRANSACTION_OPERATIONS)
        .ok_or(ValidationError::OperationCountExceeded {
            op_count,
            max_ops: MAX_TRANSACTION_OPERATIONS,
        })?;
    fee_per_op
        .checked_mul(count)
        .ok_or(ValidationError::FeeTotalOverflow { op_count: count })
}

/// Window in seconds used by [`ClassicOpBuilder::with_short_timebounds`].
pub const SHORT_TIMEBOUNDS_DELTA_SECS: u64 = 30;

/// A builder for the envelopes of classic operations.
///
/// Operation methods such as [`ClassicOpBuilder::payment`] add operations;
/// [`ClassicOpBuilder::memo`] sets the memo; time-bound setters include
/// [`ClassicOpBuilder::with_presented_deadline`], [`ClassicOpBuilder::with_time_bounds`]
/// and [`ClassicOpBuilder::with_short_timebounds`]; fee is set at construction time.
/// Call [`ClassicOpBuilder::build`] to obtain the base64-encoded unsigned
/// `TransactionEnvelope`, or [`ClassicOpBuilder::build_and_sign`] to sign it
/// immediately.
///
/// # Time bounds
///
/// By default the built transaction carries no time bounds
/// (`Preconditions::None`). Callers that want mempool-replay protection should
/// call [`ClassicOpBuilder::with_short_timebounds`] with the current ledger
/// close time. Profile-aware callers use
/// [`ClassicOpBuilder::with_protection_deadline`];
/// [`ClassicOpBuilder::with_mainnet_deadline`] selects bounds by passphrase.
///
/// # Signing
///
/// See [`ClassicOpBuilder::build_and_sign`] for single signing and
/// [`ClassicOpBuilder::build_and_sign_multi`] for caller-ordered multi-signing.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
/// use stellar_agent_core::StellarAmount;
///
/// let mut builder = ClassicOpBuilder::new(
///     "GABC...SRC",
///     100,
///     "Test SDF Network ; September 2015",
///     100,
/// );
/// let _builder = builder.payment(
///     "GDEF...DST",
///     StellarAmount::from_stroops(10_000_000),
///     &Asset::Native,
/// ).unwrap();
/// ```
#[non_exhaustive]
pub struct ClassicOpBuilder {
    source_account: String,
    sequence_number: i64,
    network_passphrase: String,
    fee: u32,
    /// Operations stored as XDR operations (workspace stellar_xdr types, re-exported by baselib).
    operations: Vec<stellar_baselib::xdr::Operation>,
    memo: Option<Memo>,
    /// Optional time bounds set by `with_time_bounds` / `with_short_timebounds`.
    ///
    /// `None` → `Preconditions::None` in the built envelope.
    time_bounds: Option<stellar_baselib::xdr::TimeBounds>,
}

impl ClassicOpBuilder {
    /// Constructs a new `ClassicOpBuilder`.
    ///
    /// `fee_stroops` is the base fee in stroops per operation.  The XDR
    /// `Transaction.fee` field is the total fee, computed as per-operation fee
    /// multiplied by the transaction operation count.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    ///
    /// let builder = ClassicOpBuilder::new(
    ///     "GABC...XYZ",
    ///     100,
    ///     "Test SDF Network ; September 2015",
    ///     100,
    /// );
    /// ```
    #[must_use]
    pub fn new(
        source_account: impl Into<String>,
        sequence_number: i64,
        network_passphrase: impl Into<String>,
        fee_stroops: u32,
    ) -> Self {
        Self {
            source_account: source_account.into(),
            sequence_number,
            network_passphrase: network_passphrase.into(),
            fee: fee_stroops,
            operations: Vec::new(),
            memo: None,
            time_bounds: None,
        }
    }

    /// Adds a `CreateAccount` operation.
    ///
    /// Creates a new Stellar account funded by the source (sponsor) with
    /// `starting_balance`. The source account must be able to cover the
    /// starting balance plus the base reserve for the new account.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
    ///   if the destination is not a valid G-strkey or is a muxed `M...` address.
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if XDR construction fails.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    /// use stellar_agent_core::StellarAmount;
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...SRC",
    ///     100,
    ///     "Test SDF Network ; September 2015",
    ///     100,
    /// );
    /// builder.create_account(
    ///     "GDEF...NEW",
    ///     StellarAmount::from_stroops(50_000_000),
    /// ).unwrap();
    /// ```
    pub fn create_account(
        &mut self,
        destination: &str,
        starting_balance: StellarAmount,
    ) -> Result<&mut Self, WalletError> {
        // CreateAccountOp.destination is an AccountId, so an M input refuses.
        require_account_id(destination, "destination")?;

        let stroops = starting_balance.as_stroops();

        let xdr_op = BaselibOperation::new()
            .create_account(destination, stroops)
            .map_err(|_| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: "create_account op construction failed: starting_balance must be \
                             nonnegative"
                        .to_owned(),
                })
            })?;

        self.operations.push(xdr_op);
        Ok(self)
    }

    /// Adds a payment operation.
    ///
    /// The destination is a `G...` or `M...` strkey. An `M...` destination is
    /// emitted unchanged in the `MuxedEd25519` arm with its key and ID.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
    ///   if the destination is not a valid G or M strkey.
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AssetInvalid`]
    ///   if the asset's code or issuer is not valid.
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if the amount is negative.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
    /// use stellar_agent_core::StellarAmount;
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...SRC",
    ///     100,
    ///     "Test SDF Network ; September 2015",
    ///     100,
    /// );
    /// builder.payment(
    ///     "GDEF...DST",
    ///     StellarAmount::from_stroops(10_000_000),
    ///     &Asset::Native,
    /// ).unwrap();
    /// ```
    pub fn payment(
        &mut self,
        destination: &str,
        amount: StellarAmount,
        asset: &Asset,
    ) -> Result<&mut Self, WalletError> {
        // PaymentOp.destination is a MuxedAccount: G or M, with the ID kept.
        let destination = PaymentAccount::parse(destination).map_err(|_| {
            WalletError::Validation(ValidationError::address_argument("destination"))
        })?;

        let asset = match asset {
            Asset::Native => stellar_xdr::Asset::Native,
            Asset::Credit { code, issuer } => match checked_credit_payload(code, issuer)? {
                ClassicAssetPayload::AlphaNum4(a) => stellar_xdr::Asset::CreditAlphanum4(a),
                ClassicAssetPayload::AlphaNum12(a) => stellar_xdr::Asset::CreditAlphanum12(a),
            },
        };
        let amount = amount.as_stroops();
        if amount < 0 {
            return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "payment op construction failed: amount must be nonnegative".to_owned(),
            }));
        }

        self.operations.push(Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination: destination.to_muxed_account(),
                asset,
                amount,
            }),
        });
        Ok(self)
    }

    /// Adds a `BeginSponsoringFutureReserves` operation with an explicit
    /// per-operation source account.
    ///
    /// This is the first operation of the CAP-33 sponsored-account-creation
    /// sandwich.  For each channel `i`, the triple is:
    ///
    /// ```text
    /// op0: BeginSponsoringFutureReserves { source=funder, sponsoredID=channel_i }
    /// op1: CreateAccount { source=funder, dest=channel_i, starting_balance=0 }
    /// op2: EndSponsoringFutureReserves { source=channel_i }
    /// ```
    ///
    /// See CAP-33 §"Example: Sponsoring Account Creation".
    ///
    /// # Op-level source account
    ///
    /// The `op_source` parameter sets the XDR `Operation.source_account` field
    /// (per-op source override), distinct from the transaction-level
    /// `source_account`. In the sponsored-creation recipe, `op_source` is the
    /// funder and may also be the transaction source.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
    ///   if either `op_source` or `sponsored_id` is not a valid G-strkey or is a
    ///   muxed `M...` address.
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if baselib op construction fails.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...FUNDER",
    ///     100,
    ///     "Test SDF Network ; September 2015",
    ///     100,
    /// );
    /// builder.begin_sponsoring_future_reserves(
    ///     "GABC...FUNDER",   // op_source = funder
    ///     "GDEF...CHANNEL",  // sponsored_id = new channel account
    /// ).unwrap();
    /// ```
    pub fn begin_sponsoring_future_reserves(
        &mut self,
        op_source: &str,
        sponsored_id: &str,
    ) -> Result<&mut Self, WalletError> {
        require_account_id(op_source, "op_source")?;
        require_account_id(sponsored_id, "sponsored_id")?;

        let xdr_op = BaselibOperation::with_source(op_source)
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("begin_sponsoring: with_source failed: {e:?}"),
                })
            })?
            .begin_sponsoring_future_reserves(sponsored_id)
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!(
                        "begin_sponsoring_future_reserves op construction failed: {e:?}"
                    ),
                })
            })?;

        self.operations.push(xdr_op);
        Ok(self)
    }

    /// Adds a `CreateAccount` operation with an explicit per-operation source
    /// account and a zero starting balance.
    ///
    /// This is the second operation of the CAP-33 sponsored-account-creation
    /// sandwich.  The starting balance is `0` because the base reserve is
    /// covered by the sponsoring account (the sponsor pays the reserve via
    /// `BeginSponsoringFutureReserves`).
    ///
    /// CAP-33: `startingBalance >= 0` is permitted.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
    ///   if either address is not a valid G-strkey or is a muxed `M...` address.
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if baselib op construction fails.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn create_account_sponsored(
        &mut self,
        op_source: &str,
        destination: &str,
    ) -> Result<&mut Self, WalletError> {
        require_account_id(op_source, "op_source")?;
        require_account_id(destination, "destination")?;

        let xdr_op = BaselibOperation::with_source(op_source)
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("create_account_sponsored: with_source failed: {e:?}"),
                })
            })?
            .create_account(destination, 0i64)
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("create_account_sponsored op construction failed: {e:?}"),
                })
            })?;

        self.operations.push(xdr_op);
        Ok(self)
    }

    /// Adds a `ChangeTrust` operation.
    ///
    /// Creates or updates a trustline on the wallet's classic G-account for
    /// `asset`. The `limit` parameter uses units of 0.0000001 of the asset;
    /// `None` defaults to `i64::MAX` per Stellar
    /// convention (unlimited trustline).
    ///
    /// A `limit` of `0` requests trustline removal.
    ///
    /// # Byte-layout
    ///
    /// `ChangeTrustOp` XDR schema (stellar-xdr):
    /// ```text
    /// pub struct ChangeTrustOp { pub line: ChangeTrustAsset, pub limit: i64 }
    /// ```
    /// `limit = i64::MAX` is the conventional "maximum / unlimited" trustline
    /// value per the Stellar protocol.
    ///
    /// Threshold: Medium.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AssetInvalid`]
    ///   if `asset` is [`Asset::Native`] (trustlines cannot be created for XLM),
    ///   or if its code or issuer is not valid.
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if `limit` is negative.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
    ///
    /// const USDC_TESTNET: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...WALLET",
    ///     100,
    ///     "Test SDF Network ; September 2015",
    ///     100,
    /// );
    /// let asset = Asset::from_code_and_issuer("USDC", USDC_TESTNET).unwrap();
    /// builder.change_trust(&asset, None).unwrap();
    /// ```
    pub fn change_trust(
        &mut self,
        asset: &Asset,
        limit: Option<i64>,
    ) -> Result<&mut Self, WalletError> {
        let Asset::Credit { code, issuer } = asset else {
            return Err(WalletError::Validation(ValidationError::AssetInvalid {
                field: "native (XLM): trustlines can only be created for non-native assets".into(),
            }));
        };
        let line = match checked_credit_payload(code, issuer)? {
            ClassicAssetPayload::AlphaNum4(a) => ChangeTrustAsset::CreditAlphanum4(a),
            ClassicAssetPayload::AlphaNum12(a) => ChangeTrustAsset::CreditAlphanum12(a),
        };
        let limit = limit.unwrap_or(i64::MAX);
        if limit < 0 {
            return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: "change_trust op construction failed: limit must be nonnegative".to_owned(),
            }));
        }

        self.operations.push(Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp { line, limit }),
        });
        Ok(self)
    }

    /// Adds a `ClaimClaimableBalance` operation.
    ///
    /// `balance_id_hash_hex` accepts the bare 64-character hex-encoded
    /// 32-byte claimable-balance hash. Canonical IDs with the `00000000`
    /// prefix and `B...` strkeys must first be converted to this form.
    /// `stellar_agent_claimable::id::BalanceId::to_hex64` produces this input.
    ///
    /// # Byte-layout
    ///
    /// `ClaimClaimableBalanceOp` XDR schema (stellar-xdr):
    /// ```text
    /// pub struct ClaimClaimableBalanceOp { pub balance_id: ClaimableBalanceId }
    /// pub enum ClaimableBalanceId { ClaimableBalanceIdTypeV0(Hash) }
    /// ```
    /// `stellar-baselib`'s `Operation::claim_claimable_balance` hex-decodes
    /// `balance_id_hash_hex` into the 32-byte `Hash` and wraps it in
    /// `ClaimableBalanceIdTypeV0`.
    ///
    /// Threshold: Medium (stellar-baselib `op_list/claim_claimable_balance.rs`).
    ///
    /// # Errors
    ///
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if `balance_id_hash_hex` is not exactly 64 hex characters or
    ///   baselib op construction otherwise fails.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...WALLET",
    ///     100,
    ///     "Test SDF Network ; September 2015",
    ///     100,
    /// );
    /// builder.claim_claimable_balance(&"ab".repeat(32)).unwrap();
    /// ```
    pub fn claim_claimable_balance(
        &mut self,
        balance_id_hash_hex: &str,
    ) -> Result<&mut Self, WalletError> {
        let xdr_op = BaselibOperation::new()
            .claim_claimable_balance(balance_id_hash_hex)
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("claim_claimable_balance op construction failed: {e:?}"),
                })
            })?;

        self.operations.push(xdr_op);
        Ok(self)
    }

    /// Adds a `SetOptions` operation that sets (and optionally clears) account
    /// flag bits.
    ///
    /// This is a minimal `SetOptions` operation: it only touches the `set_flags`
    /// and `clear_flags` fields.  All other `SetOptionsOp` fields
    /// (`inflation_dest`, thresholds, `home_domain`, `signer`) are `None` and
    /// encode as absent optional values in the XDR.
    ///
    /// Test fixtures use this method to set `AUTH_CLAWBACK_ENABLED_FLAG (0x8)`
    /// and `AUTH_REVOCABLE_FLAG (0x2)` on an issuer account.
    ///
    /// # Byte-layout
    ///
    /// `SetOptionsOp` XDR schema (stellar-xdr):
    /// ```text
    /// pub struct SetOptionsOp {
    ///     pub inflation_dest: Option<AccountId>,
    ///     pub clear_flags: Option<u32>,
    ///     pub set_flags: Option<u32>,
    ///     ...
    /// }
    /// ```
    /// `AccountFlags` enum bit values: `RequiredFlag = 1`, `RevocableFlag = 2`,
    /// `ImmutableFlag = 4`, `ClawbackEnabledFlag = 8`.
    ///
    /// Threshold: Low for `AUTH_*` flags (set/clear flags only); Medium for
    /// other field combinations (stellar-baselib `op_list/set_options.rs`).
    ///
    /// # Parameters
    ///
    /// - `set_flags`: bitmask of account flags to set, such as `0x2 | 0x8`
    ///   for revocable authorization and clawback.
    /// - `clear_flags`: optional bitmask of flags to clear simultaneously.
    ///   `None` means no flags are cleared.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if baselib op construction fails.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    ///
    /// // Set AUTH_REVOCABLE (0x2) | AUTH_CLAWBACK_ENABLED (0x8) on an account.
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...ISSUER",
    ///     100,
    ///     "Test SDF Network ; September 2015",
    ///     100,
    /// );
    /// builder.set_options_flags(0x2 | 0x8, None).unwrap();
    /// ```
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn set_options_flags(
        &mut self,
        set_flags: u32,
        clear_flags: Option<u32>,
    ) -> Result<&mut Self, WalletError> {
        let xdr_op = BaselibOperation::new()
            .set_options(
                None,
                clear_flags,
                set_flags,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("set_options_flags op construction failed: {e:?}"),
                })
            })?;

        self.operations.push(xdr_op);
        Ok(self)
    }

    /// Adds an `EndSponsoringFutureReserves` operation with an explicit
    /// per-operation source account.
    ///
    /// This is the third operation of the CAP-33 sponsored-account-creation
    /// sandwich.  The `op_source` is the NEWLY CREATED channel account.  The
    /// channel must sign the transaction to authorize this operation.
    ///
    /// CAP-33: `EndSponsoringFutureReserves` has `sourceAccount: A` (the new
    /// account), which terminates the is-sponsoring-future-reserves relationship.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping [`ValidationError::AddressInvalid`]
    ///   if `op_source` is not a valid G-strkey or is a muxed `M...` address.
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`]
    ///   if baselib op construction fails.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn end_sponsoring_future_reserves(
        &mut self,
        op_source: &str,
    ) -> Result<&mut Self, WalletError> {
        require_account_id(op_source, "op_source")?;

        let xdr_op = BaselibOperation::with_source(op_source)
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("end_sponsoring: with_source failed: {e:?}"),
                })
            })?
            .end_sponsoring_future_reserves()
            .map_err(|e| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("end_sponsoring_future_reserves op construction failed: {e:?}"),
                })
            })?;

        self.operations.push(xdr_op);
        Ok(self)
    }

    /// Builds and signs the transaction envelope with multiple signers, returning
    /// the signed base64 XDR.
    ///
    /// For sponsored account creation, callers supply the funder first and
    /// each new channel account in derivation order. This method does not
    /// validate those roles or that order.
    /// Each signature covers the transaction payload, authorizing operations
    /// that require that signer's authority, including each channel's
    /// `EndSponsoringFutureReserves` operation.
    ///
    /// Delegates to [`crate::signing::envelope_signing::attach_signature`].
    /// Success makes one `sign_tx_payload` request per supplied entry, in
    /// caller order, and appends each resulting signature.
    /// An earlier error can prevent signing or stop a partial signing sequence.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Internal`] if no signers or no operations are supplied.
    /// - [`WalletError::Validation`] as in [`ClassicOpBuilder::build`].
    /// - Signing refusals from [`crate::signing::envelope_signing::attach_signature`].
    /// - [`WalletError::Protocol`] on XDR failures.
    /// - [`WalletError::Auth`] or [`WalletError::WalletState`] from any signer.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    /// use stellar_agent_network::SoftwareSigningKey;
    ///
    /// # async fn run() -> Result<(), stellar_agent_core::WalletError> {
    /// let builder = ClassicOpBuilder::new(
    ///     "GABC...FUNDER", 100, "Test SDF Network ; September 2015", 100,
    /// );
    /// let funder_key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
    /// let channel_key = SoftwareSigningKey::new_from_bytes([2u8; 32]);
    /// let signers: Vec<&dyn stellar_agent_network::signing::Signer> =
    ///     vec![&funder_key, &channel_key];
    /// let _signed_xdr = builder.build_and_sign_multi(&signers).await?;
    /// # Ok(()) }
    /// ```
    pub async fn build_and_sign_multi(
        self,
        signers: &[&dyn Signer],
    ) -> Result<String, WalletError> {
        if signers.is_empty() {
            return Err(WalletError::Internal(InternalError::UnexpectedState {
                detail: "build_and_sign_multi called with no signers".to_owned(),
            }));
        }

        let network_passphrase = self.network_passphrase.clone();

        let unsigned_b64 = self.build_baselib_envelope_b64()?;

        let mut current_b64 = unsigned_b64;
        for signer in signers {
            current_b64 = attach_signature(&current_b64, *signer, &network_passphrase).await?;
        }

        Ok(current_b64)
    }

    /// Sets the transaction memo.
    ///
    /// A text is stored as [`crate::memo::parse_memo_fields`] returns it, so an
    /// empty text is no memo. Every other memo is stored as supplied.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Validation`] wrapping [`ValidationError::MemoInvalidType`]
    ///   if a TEXT memo exceeds 28 bytes or is not UTF-8.
    /// - [`ValidationError::MemoControlCharacter`] if text contains a refused character.
    pub fn memo(&mut self, memo: &Memo) -> Result<&mut Self, WalletError> {
        let memo = if let Memo::Text(text) = memo {
            let text = std::str::from_utf8(text.as_slice()).map_err(|_| {
                WalletError::Validation(ValidationError::MemoInvalidType {
                    memo_type: "TEXT (invalid UTF-8)".into(),
                })
            })?;
            crate::memo::parse_memo_fields(Some(text), None, None, None)?
        } else {
            memo.clone()
        };
        self.memo = Some(memo);
        Ok(self)
    }

    /// On the mainnet passphrase, sets `min_time = 0` and `max_time` to the
    /// authorization clock's seconds plus
    /// [`PROTECTED_CLASSIC_DEADLINE_SECONDS`](crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS);
    /// other passphrases keep their preconditions.
    /// Profile-aware preparation uses [`Self::with_protection_deadline`].
    /// This compatibility adapter preserves its passphrase-only selection.
    ///
    /// # Errors
    ///
    /// Returns the mainnet clock error when the current time is unavailable.
    pub fn with_mainnet_deadline(&mut self) -> Result<&mut Self, WalletError> {
        if self.network_passphrase == stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE {
            self.set_classic_deadline()?;
        }
        Ok(self)
    }

    /// Sets fresh classic bounds from effective protection requirements.
    ///
    /// Protected requirements replace existing bounds with a zero minimum and
    /// the common clock's Unix seconds plus
    /// [`PROTECTED_CLASSIC_DEADLINE_SECONDS`](crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS).
    /// Standard requirements preserve preconditions without reading the clock.
    ///
    /// This setter retains the passphrase and accepts mismatched chains.
    /// Callers must validate their actual profile and context separately.
    /// Bounds grant no signing or submission authority, including feature-off
    /// mainnet builds. To preserve stored or presented bounds, callers must
    /// bypass this setter.
    ///
    /// # Errors
    ///
    /// Returns `wallet.clock_error` without changing bounds if the clock fails.
    pub fn with_protection_deadline(
        &mut self,
        requirements: stellar_agent_core::profile::ProtectionRequirements,
    ) -> Result<&mut Self, WalletError> {
        if requirements.is_protected() {
            self.set_classic_deadline()?;
        }
        Ok(self)
    }

    fn set_classic_deadline(&mut self) -> Result<&mut Self, WalletError> {
        let now_ms = crate::clock::now_ms()?;
        Ok(self.with_time_bounds(
            0,
            now_ms / 1000 + crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS,
        ))
    }

    /// Sets the time bounds to `0..=max_time`, the deadline the presented
    /// envelope carries.
    pub fn with_presented_deadline(&mut self, max_time: u64) -> &mut Self {
        self.with_time_bounds(0, max_time)
    }

    /// Sets explicit time bounds on the built transaction.
    ///
    /// Both `min_time` and `max_time` are absolute Unix seconds.
    /// `min_time = 0` means no lower bound; `max_time = 0` means no upper bound
    /// in the encoded bounds.
    ///
    /// The built envelope carries `Preconditions::Time(TimeBounds { min_time,
    /// max_time })`.
    ///
    /// # Byte-layout
    ///
    /// stellar-xdr: `TimeBounds { min_time: TimePoint(u64), max_time: TimePoint(u64) }`.
    /// `Preconditions::Time(TimeBounds)`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...SRC", 100, "Test SDF Network ; September 2015", 100,
    /// );
    /// // Set timeBounds to expire 60 seconds after the supplied timestamp.
    /// let current_unix = 1_800_000_000u64;
    /// builder.with_time_bounds(0, current_unix + 60);
    /// ```
    pub fn with_time_bounds(&mut self, min_time: u64, max_time: u64) -> &mut Self {
        use stellar_baselib::xdr::{TimeBounds, TimePoint};
        self.time_bounds = Some(TimeBounds {
            min_time: TimePoint(min_time),
            max_time: TimePoint(max_time),
        });
        self
    }

    /// Sets short time bounds using a 30-second window from `close_time`.
    ///
    /// Sets `min_time = 0` and `max_time = close_time + 30`, saturating
    /// `max_time` at `u64::MAX`.
    ///
    /// Supply a recent ledger close time, expressed as
    /// absolute Unix seconds.
    ///
    /// Callers that need a longer window call
    /// [`ClassicOpBuilder::with_time_bounds`] directly.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::ClassicOpBuilder;
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...SRC", 100, "Test SDF Network ; September 2015", 100,
    /// );
    /// let close_time: u64 = 1_800_000_000; // ledger close time
    /// builder.with_short_timebounds(close_time);
    /// ```
    pub fn with_short_timebounds(&mut self, close_time: u64) -> &mut Self {
        self.with_time_bounds(
            0,
            close_time.saturating_add(crate::builder::SHORT_TIMEBOUNDS_DELTA_SECS),
        )
    }

    /// Builds the unsigned `TransactionEnvelope` and returns it as a
    /// base64-encoded XDR string.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Internal`] if no operations have been added.
    /// - [`WalletError::Validation`] for more operations than a transaction can hold,
    ///   or a total fee above `u32::MAX`; see [`total_classic_fee`].
    /// - [`WalletError::Protocol`] wrapping [`ProtocolError::XdrCodecFailed`] for a
    ///   sequence with no successor, or on source-account construction, envelope
    ///   conversion or XDR serialization failure.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
    /// use stellar_agent_core::StellarAmount;
    ///
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...SRC", 100, "Test SDF Network ; September 2015", 100,
    /// );
    /// builder.payment("GDEF...DST", StellarAmount::from_stroops(10_000_000), &Asset::Native).unwrap();
    /// let _xdr = builder.build().unwrap();
    /// ```
    pub fn build(self) -> Result<String, WalletError> {
        self.build_baselib_envelope_b64()
    }

    /// Builds and signs the transaction envelope, returning the signed base64 XDR.
    ///
    /// Delegates to [`crate::signing::envelope_signing::attach_signature`].
    /// Success makes one `sign_tx_payload` request; an earlier error can
    /// prevent that request.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Internal`] if no operations have been added.
    /// - [`WalletError::Validation`] as in [`ClassicOpBuilder::build`].
    /// - Signing refusals from [`crate::signing::envelope_signing::attach_signature`].
    /// - [`WalletError::Protocol`] on XDR failures.
    /// - [`WalletError::Auth`] or [`WalletError::WalletState`] from the signer.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
    /// use stellar_agent_network::SoftwareSigningKey;
    /// use stellar_agent_core::StellarAmount;
    ///
    /// # async fn run() -> Result<(), stellar_agent_core::WalletError> {
    /// let mut builder = ClassicOpBuilder::new(
    ///     "GABC...SRC", 100, "Test SDF Network ; September 2015", 100,
    /// );
    /// builder.payment("GDEF...DST", StellarAmount::from_stroops(10_000_000), &Asset::Native)?;
    /// let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
    /// let _signed_xdr = builder.build_and_sign(&key).await?;
    /// # Ok(()) }
    /// ```
    pub async fn build_and_sign(self, signer: &dyn Signer) -> Result<String, WalletError> {
        let network_passphrase = self.network_passphrase.clone();

        let unsigned_b64 = self.build_baselib_envelope_b64()?;

        crate::signing::envelope_signing::attach_signature(
            &unsigned_b64,
            signer,
            &network_passphrase,
        )
        .await
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Internal helpers
    // ─────────────────────────────────────────────────────────────────────────

    /// Uses stellar-baselib to build the transaction and serialize the envelope
    /// to a base64 XDR string.
    fn build_baselib_envelope_b64(self) -> Result<String, WalletError> {
        if self.operations.is_empty() {
            return Err(WalletError::Internal(InternalError::UnexpectedState {
                detail: "ClassicOpBuilder::build called with no operations".to_owned(),
            }));
        }

        // `TransactionBuilder::build` of stellar-baselib panics on both fee faults,
        // and adds one to the sequence without an overflow check.
        total_classic_fee(self.fee, self.operations.len())?;
        require_sequence_successor(self.sequence_number)?;

        // stellar-baselib Account requires a mutable borrow for TransactionBuilder.
        let seq_str = self.sequence_number.to_string();
        let mut account = Account::new(&self.source_account, &seq_str).map_err(|e| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: format!("baselib Account::new failed: {e}"),
            })
        })?;

        let mut tx_builder = TransactionBuilder::new(&mut account, &self.network_passphrase, None);
        // stellar-baselib expects a per-operation fee and multiplies by the
        // operation count when building the XDR transaction fee.
        tx_builder.fee(self.fee);

        for op in self.operations {
            tx_builder.add_operation(op);
        }

        let memo_opt = self.memo;
        let time_bounds_opt = self.time_bounds;

        let mut tx: Transaction = tx_builder.build();

        // Inject memo after building. The baselib builder's add_memo only handles TEXT;
        // we set the field directly for all memo types.
        if let Some(memo) = memo_opt {
            tx.memo = Some(memo);
        }

        if let Some(tb) = time_bounds_opt {
            tx.time_bounds = Some(tb);
        }

        // to_envelope returns the signed envelope; since signatures is empty,
        // this gives us the unsigned V1 envelope.
        let envelope = tx.to_envelope().map_err(|e| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: format!("baselib to_envelope failed: {e}"),
            })
        })?;

        envelope.to_xdr_base64(Limits::none()).map_err(|e| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: format!("envelope XDR base64 encode failed: {e}"),
            })
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::err_expect,
        reason = "test-only; the OK type is not Debug, so .err().expect() is used instead of .expect_err()"
    )]

    use stellar_agent_core::StellarAmount;
    use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};

    use super::*;

    // A valid testnet G-strkey for test fixtures (seed [1u8;32] via ed25519-dalek).
    const TEST_SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    // Known-valid G-strkey from test-support (GBPXXOA5... verified in secret_patterns.rs).
    const TEST_DEST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

    #[test]
    fn asset_parse_native() {
        assert_eq!(Asset::parse("native").unwrap(), Asset::Native);
        assert_eq!(Asset::parse("XLM").unwrap(), Asset::Native);
        assert_eq!(Asset::parse("xlm").unwrap(), Asset::Native);
    }

    #[test]
    fn asset_parse_credit() {
        let issuer = TEST_SOURCE;
        let input = format!("USDC:{issuer}");
        let asset = Asset::parse(&input).unwrap();
        assert!(matches!(asset, Asset::Credit { ref code, .. } if code == "USDC"));
    }

    #[test]
    fn asset_parse_invalid_no_colon() {
        assert!(Asset::parse("USDC").is_err());
    }

    #[test]
    fn asset_parse_invalid_bad_issuer() {
        let err = Asset::parse("USDC:NOTASTRKEY").unwrap_err();
        assert!(
            matches!(
                &err,
                WalletError::Validation(ValidationError::AssetInvalid { field }) if field == "asset"
            ),
            "expected AssetInvalid with field 'asset', got: {err:?}"
        );
    }

    #[test]
    fn asset_parse_code_too_long() {
        let issuer = TEST_SOURCE;
        let input = format!("TOOLONGCODE123:{issuer}");
        assert!(Asset::parse(&input).is_err());
    }

    #[test]
    fn builder_payment_produces_decodable_xdr() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .unwrap();
        let xdr = builder.build().unwrap();
        TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
            .expect("must decode as a valid TransactionEnvelope");
    }

    #[test]
    fn builder_create_account_produces_decodable_xdr() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .create_account(TEST_DEST, StellarAmount::from_stroops(50_000_000))
            .unwrap();
        let xdr = builder.build().unwrap();
        TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
            .expect("must decode as a valid TransactionEnvelope");
    }

    /// A negative amount is refused by the rule, without the amount or the
    /// baselib error that holds it.
    #[test]
    fn negative_amounts_stay_out_of_the_error() {
        use stellar_agent_test_support::rejected_value::assert_no_marker;
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let negative = StellarAmount::from_stroops(-424_242);
        let error = builder
            .create_account(TEST_DEST, negative)
            .err()
            .expect("a negative starting balance must refuse");
        assert_eq!(
            error.to_string(),
            "XDR codec operation failed: create_account op construction failed: starting_balance must be \
             nonnegative"
        );
        assert_no_marker(&error, "424242");
        let error = builder
            .payment(TEST_DEST, negative, &Asset::Native)
            .err()
            .expect("a negative payment amount must refuse");
        assert_eq!(
            error.to_string(),
            "XDR codec operation failed: payment op construction failed: amount must be nonnegative"
        );
        assert_no_marker(&error, "424242");
        let asset = Asset::from_code_and_issuer("USDC", TEST_DEST).unwrap();
        let error = builder
            .change_trust(&asset, Some(-424_242))
            .err()
            .expect("a negative limit must refuse");
        assert_eq!(
            error.to_string(),
            "XDR codec operation failed: change_trust op construction failed: limit must be nonnegative"
        );
        assert_no_marker(&error, "424242");
    }

    /// The highest sequence has no successor, so no operation builds an
    /// envelope from it.
    #[test]
    fn the_highest_sequence_refuses_for_each_operation() {
        type AddOperation = fn(&mut ClassicOpBuilder) -> Result<&mut ClassicOpBuilder, WalletError>;
        let operations: [(&str, AddOperation); 8] = [
            ("payment", |b| {
                b.payment(TEST_DEST, StellarAmount::from_stroops(1), &Asset::Native)
            }),
            ("create_account", |b| {
                b.create_account(TEST_DEST, StellarAmount::from_stroops(1))
            }),
            ("change_trust", |b| {
                b.change_trust(&Asset::from_code_and_issuer("USDC", TEST_DEST)?, None)
            }),
            ("claim_claimable_balance", |b| {
                b.claim_claimable_balance(&"ab".repeat(32))
            }),
            ("begin_sponsoring_future_reserves", |b| {
                b.begin_sponsoring_future_reserves(TEST_SOURCE, TEST_DEST)
            }),
            ("create_account_sponsored", |b| {
                b.create_account_sponsored(TEST_SOURCE, TEST_DEST)
            }),
            ("end_sponsoring_future_reserves", |b| {
                b.end_sponsoring_future_reserves(TEST_DEST)
            }),
            ("set_options_flags", |b| b.set_options_flags(0x2, None)),
        ];
        for (name, add) in operations {
            let mut builder = ClassicOpBuilder::new(
                TEST_SOURCE,
                i64::MAX,
                "Test SDF Network ; September 2015",
                100,
            );
            add(&mut builder).unwrap();
            let error = builder.build().unwrap_err();
            assert_eq!(error.code(), "protocol.xdr_codec_failed", "{name}");
            assert_eq!(
                error.to_string(),
                "XDR codec operation failed: the source account's sequence has no successor",
                "{name}"
            );
        }
    }

    /// The signed payment and trustline carry the asset code as written, also
    /// a lower-case code that spells the native asset.
    #[tokio::test]
    async fn signed_operations_keep_the_written_asset_code() {
        use stellar_xdr::{AlphaNum4, AssetCode4, ChangeTrustAsset, OperationBody};

        let asset = Asset::parse(&format!("xlm:{TEST_DEST}")).unwrap();
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(TEST_DEST, StellarAmount::from_stroops(1), &asset)
            .unwrap()
            .change_trust(&asset, None)
            .unwrap();
        let key = crate::signing::software::SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let signed = builder.build_and_sign(&key).await.unwrap();
        let TransactionEnvelope::Tx(envelope) =
            TransactionEnvelope::from_xdr_base64(&signed, Limits::none()).unwrap()
        else {
            panic!("classic envelope expected")
        };
        assert_eq!(envelope.signatures.len(), 1);
        let named = AlphaNum4 {
            asset_code: AssetCode4(*b"xlm\0"),
            issuer: require_account_id(TEST_DEST, "issuer").unwrap(),
        };
        let [payment, trustline] = envelope.tx.operations.as_slice() else {
            panic!("two operations expected")
        };
        assert!(
            matches!(&payment.body, OperationBody::Payment(op)
                if op.asset == stellar_xdr::Asset::CreditAlphanum4(named.clone())),
            "{payment:?}"
        );
        assert!(
            matches!(&trustline.body, OperationBody::ChangeTrust(op)
                if op.line == ChangeTrustAsset::CreditAlphanum4(named.clone())),
            "{trustline:?}"
        );
    }

    /// A payment and a trustline refuse an asset that skipped
    /// [`Asset::parse`], before anything can panic on it.
    #[test]
    fn operations_refuse_an_invalid_asset_built_by_hand() {
        let key = [0xA4; 32];
        let contract = stellar_strkey::Contract(key).to_string();
        let muxed = stellar_strkey::ed25519::MuxedAccount {
            ed25519: key,
            id: 17,
        }
        .to_string();
        let muxed_field = format!("issuer ({MUXED_ISSUER_REASON})");
        for (code, issuer, expected) in [
            ("", TEST_DEST, "code"),
            ("US-DC", TEST_DEST, "code"),
            ("ABCDEFGHIJKLM", TEST_DEST, "code"),
            ("USDC", contract.as_str(), "issuer"),
            ("USDC", muxed.as_str(), muxed_field.as_str()),
        ] {
            let asset = Asset::Credit {
                code: code.to_owned(),
                issuer: issuer.to_owned(),
            };
            let mut builder =
                ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
            let payment = builder
                .payment(TEST_DEST, StellarAmount::from_stroops(1), &asset)
                .err();
            let trustline = builder.change_trust(&asset, None).err();
            for error in [payment, trustline] {
                assert!(
                    matches!(
                        &error,
                        Some(WalletError::Validation(ValidationError::AssetInvalid { field }))
                            if field == expected
                    ),
                    "{code}:{issuer}: {error:?}"
                );
            }
        }
    }

    /// The payment and trustline built here equal those of `stellar-baselib`
    /// for upper-case codes on both sides of each code length bound, for G and
    /// M destinations with the lowest, a middle and the highest ID, and for a
    /// zero amount and limit.
    #[test]
    fn payment_and_trustline_equal_the_baselib_operations() {
        use stellar_baselib::asset::{Asset as BaselibAsset, AssetBehavior};

        let muxed = [0, 17, u64::MAX].map(|id| {
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [0xA4; 32],
                id,
            }
            .to_string()
        });
        let mut assets = vec![(Asset::Native, BaselibAsset::native())];
        for code in ["X", "USDC", "TOKEN", "ABCDEFGHIJKL"] {
            assets.push((
                Asset::from_code_and_issuer(code, TEST_DEST).unwrap(),
                BaselibAsset::new(code, Some(TEST_DEST)).unwrap(),
            ));
        }
        for (asset, baselib) in assets {
            for units in [0, 1, i64::MAX] {
                let mut builder = ClassicOpBuilder::new(TEST_SOURCE, 101, "custom network", 100);
                let mut expected = Vec::new();
                for destination in
                    std::iter::once(TEST_DEST).chain(muxed.iter().map(|m| m.as_str()))
                {
                    builder
                        .payment(destination, StellarAmount::from_stroops(units), &asset)
                        .unwrap();
                    expected.push(
                        BaselibOperation::new()
                            .payment(destination, &baselib, units)
                            .unwrap(),
                    );
                }
                if asset != Asset::Native {
                    for limit in [Some(units), None] {
                        builder.change_trust(&asset, limit).unwrap();
                        expected.push(
                            BaselibOperation::new()
                                .change_trust(&baselib, limit)
                                .unwrap(),
                        );
                    }
                }
                assert_eq!(builder.operations, expected, "{asset:?} {units}");
            }
        }
    }

    /// Each account field of the three sponsorship operations refuses an M
    /// address by its name, because the operation cannot carry the ID.
    #[test]
    fn sponsorship_fields_refuse_a_muxed_account() {
        let muxed = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [0xA4; 32],
            id: 17,
        }
        .to_string();
        let muxed = muxed.as_str();
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        for (field, error) in [
            (
                "op_source",
                builder
                    .begin_sponsoring_future_reserves(muxed, TEST_DEST)
                    .err(),
            ),
            (
                "sponsored_id",
                builder
                    .begin_sponsoring_future_reserves(TEST_SOURCE, muxed)
                    .err(),
            ),
            (
                "op_source",
                builder.create_account_sponsored(muxed, TEST_DEST).err(),
            ),
            (
                "destination",
                builder.create_account_sponsored(TEST_SOURCE, muxed).err(),
            ),
            (
                "op_source",
                builder.end_sponsoring_future_reserves(muxed).err(),
            ),
        ] {
            let error = error.expect("a muxed account must refuse");
            assert_eq!(error.code(), "validation.address_invalid");
            assert_eq!(
                error.to_string(),
                format!("{field} requires AccountId; a muxed ID cannot be encoded")
            );
        }
    }

    #[test]
    fn builder_create_account_invalid_destination_returns_validation_error() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let result = builder.create_account("NOTASTRKEY", StellarAmount::from_stroops(50_000_000));
        assert!(result.is_err(), "invalid destination must return an error");
        // Use .err().expect() to extract the error without requiring
        // ClassicOpBuilder: Debug (T: Debug bound on unwrap_err).
        let err = result
            .err()
            .expect("checked is_err above; must be an error variant");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid, got: {err:?}"
        );
    }

    #[test]
    fn builder_build_no_ops_returns_internal_error() {
        let builder = ClassicOpBuilder::new(TEST_SOURCE, 100, "Test", 100);
        let err = builder.build().unwrap_err();
        assert!(matches!(
            err,
            WalletError::Internal(InternalError::UnexpectedState { .. })
        ));
    }

    /// Each `Memo` variant survives building, decoding and re-encoding with
    /// the same memo value and base64 XDR. An empty text is no memo.
    #[test]
    fn memo_bridge_round_trip_all_variants() {
        use stellar_xdr::Memo as CurrMemo;
        use stellar_xdr::{Hash, Limits, ReadXdr, TransactionEnvelope, WriteXdr};

        let mut variants: Vec<(CurrMemo, CurrMemo)> = [
            CurrMemo::None,
            CurrMemo::Text("hello".as_bytes().to_vec().try_into().unwrap()),
            CurrMemo::Id(42),
            CurrMemo::Hash(Hash([0xABu8; 32])),
            CurrMemo::Return(Hash([0xCDu8; 32])),
        ]
        .map(|memo| (memo.clone(), memo))
        .into();
        variants.push((CurrMemo::Text(Default::default()), CurrMemo::None));

        for (memo, encoded) in variants {
            let mut builder =
                ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
            builder
                .payment(
                    TEST_DEST,
                    StellarAmount::from_stroops(10_000_000),
                    &Asset::Native,
                )
                .expect("payment op");
            builder.memo(&memo).expect("memo");
            let xdr_b64 = builder.build().expect("build");

            let envelope = TransactionEnvelope::from_xdr_base64(&xdr_b64, Limits::none())
                .expect("round-trip decode must succeed");
            let decoded_memo = match &envelope {
                TransactionEnvelope::Tx(v1) => &v1.tx.memo,
                other => panic!("expected V1 envelope for memo {memo:?}, got: {other:?}"),
            };
            assert_eq!(decoded_memo, &encoded, "the memo built from {memo:?}");
            let re_encoded = envelope
                .to_xdr_base64(Limits::none())
                .expect("re-encode must succeed");

            assert_eq!(
                xdr_b64, re_encoded,
                "baselib→workspace XDR bridge must be byte-for-byte stable for memo {memo:?}"
            );
        }
    }

    #[tokio::test]
    async fn build_and_sign_produces_one_signature() {
        use crate::signing::software::SoftwareSigningKey;

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .unwrap();

        let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let signed_xdr = builder.build_and_sign(&key).await.unwrap();

        let env =
            TransactionEnvelope::from_xdr_base64(&signed_xdr, Limits::none()).expect("must decode");

        match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.signatures.len(), 1, "exactly one signature expected");
                assert_eq!(v1.signatures[0].signature.0.len(), 64);
            }
            other => panic!("expected Tx envelope, got: {other:?}"),
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn mainnet_time_bounds_builder_sets_the_window_on_mainnet_only() {
        use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
        use stellar_xdr::{Limits, Preconditions, ReadXdr as _, TransactionEnvelope};
        let now = 1_800_000_000_123;
        let _clock = crate::clock::set_now_ms_for_test(now);
        for passphrase in [MAINNET_PASSPHRASE, TESTNET_PASSPHRASE, "custom network"] {
            let mut builder = ClassicOpBuilder::new(TEST_SOURCE, 101, passphrase, 100);
            builder
                .payment(TEST_DEST, StellarAmount::from_stroops(10), &Asset::Native)
                .unwrap();
            builder.with_mainnet_deadline().unwrap();
            let TransactionEnvelope::Tx(tx) =
                TransactionEnvelope::from_xdr_base64(builder.build().unwrap(), Limits::none())
                    .unwrap()
            else {
                panic!("classic envelope expected");
            };
            if passphrase == MAINNET_PASSPHRASE {
                let Preconditions::Time(bounds) = tx.tx.cond else {
                    panic!("deadline expected")
                };
                assert_eq!(bounds.min_time.0, 0);
                assert_eq!(
                    bounds.max_time.0,
                    now / 1000 + crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS
                );
            } else {
                assert_eq!(tx.tx.cond, Preconditions::None);
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn protected_classic_default_bounds_matrix() {
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting, caip2::*};
        use stellar_xdr::{Preconditions, TimeBounds, TimePoint};
        for now in [1_800_000_000_123, 0, u64::MAX] {
            let _clock = crate::clock::set_now_ms_for_test(now);
            for (chain, setting, protected) in [
                (
                    Caip2::Testnet,
                    Some(ProtectionSetting::MainnetEquivalent),
                    true,
                ),
                (Caip2::Mainnet, None, true),
                (Caip2::Testnet, None, false),
                (Caip2::Testnet, Some(ProtectionSetting::Standard), false),
            ] {
                let requirements = ProtectionRequirements::derive(chain, setting).unwrap();
                for passphrase in [TESTNET_PASSPHRASE, MAINNET_PASSPHRASE, "custom network"] {
                    for existing in [None, Some((17, 91))] {
                        let mut builder = ClassicOpBuilder::new(TEST_SOURCE, 101, passphrase, 100);
                        builder
                            .payment(TEST_DEST, StellarAmount::from_stroops(10), &Asset::Native)
                            .unwrap();
                        if let Some((min, max)) = existing {
                            builder.with_time_bounds(min, max);
                        }
                        builder.with_protection_deadline(requirements).unwrap();
                        assert_eq!(builder.network_passphrase, passphrase);
                        let TransactionEnvelope::Tx(tx) = TransactionEnvelope::from_xdr_base64(
                            builder.build().unwrap(),
                            Limits::none(),
                        )
                        .unwrap() else {
                            panic!("classic envelope expected")
                        };
                        let expected = if protected {
                            Some((
                                0,
                                now / 1000
                                    + crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS,
                            ))
                        } else {
                            existing
                        };
                        assert_eq!(
                            tx.tx.cond,
                            expected.map_or(Preconditions::None, |(min, max)| Preconditions::Time(
                                TimeBounds {
                                    min_time: TimePoint(min),
                                    max_time: TimePoint(max)
                                }
                            )),
                            "requirements={requirements:?}, passphrase={passphrase}, now={now}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn protected_default_clock_failure_is_atomic() {
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting, caip2::*};
        let _clock = crate::clock::set_clock_error_for_test();
        for (chain, setting, protected) in [
            (
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
                true,
            ),
            (Caip2::Mainnet, None, true),
            (Caip2::Testnet, None, false),
            (Caip2::Testnet, Some(ProtectionSetting::Standard), false),
        ] {
            let requirements = ProtectionRequirements::derive(chain, setting).unwrap();
            for passphrase in [TESTNET_PASSPHRASE, MAINNET_PASSPHRASE, "custom network"] {
                for existing in [false, true] {
                    let mut builder = ClassicOpBuilder::new(TEST_SOURCE, 101, passphrase, 100);
                    if existing {
                        builder.with_time_bounds(17, 91);
                    }
                    let before = builder.time_bounds.clone();
                    let result = builder.with_protection_deadline(requirements);
                    if protected {
                        assert_eq!(result.err().unwrap().code(), "wallet.clock_error");
                    } else {
                        assert!(result.is_ok(), "standard must not read the clock");
                    }
                    assert_eq!(builder.time_bounds, before, "clock failure must be atomic");
                    assert_eq!(builder.network_passphrase, passphrase);
                    let legacy = builder.with_mainnet_deadline();
                    if passphrase == MAINNET_PASSPHRASE {
                        assert_eq!(legacy.err().unwrap().code(), "wallet.clock_error");
                    } else {
                        assert!(legacy.is_ok(), "legacy custom/testnet must not read clock");
                    }
                    assert_eq!(builder.time_bounds, before);
                    builder.with_presented_deadline(42);
                    assert_eq!(builder.time_bounds.as_ref().unwrap().max_time.0, 42);
                    assert_eq!(builder.time_bounds.as_ref().unwrap().min_time.0, 0);
                    builder.with_short_timebounds(42);
                    assert_eq!(builder.time_bounds.as_ref().unwrap().max_time.0, 72);
                }
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn protected_bounds_keep_actual_network_and_transaction_terms() {
        use sha2::{Digest as _, Sha256};
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting, caip2::*};
        use stellar_xdr::{
            Hash, Preconditions, TransactionSignaturePayload,
            TransactionSignaturePayloadTaggedTransaction,
        };
        let now = 1_800_000_000_123;
        let _clock = crate::clock::set_now_ms_for_test(now);
        let build = |setting| {
            let mut builder = ClassicOpBuilder::new(TEST_SOURCE, 101, TESTNET_PASSPHRASE, 137);
            builder
                .payment(TEST_DEST, StellarAmount::from_stroops(234), &Asset::Native)
                .unwrap();
            builder.memo(&stellar_xdr::Memo::Id(45)).unwrap();
            builder
                .with_protection_deadline(
                    ProtectionRequirements::derive(Caip2::Testnet, setting).unwrap(),
                )
                .unwrap();
            assert_eq!(builder.network_passphrase, TESTNET_PASSPHRASE);
            TransactionEnvelope::from_xdr_base64(builder.build().unwrap(), Limits::none()).unwrap()
        };
        let standard = build(None);
        let protected = build(Some(ProtectionSetting::MainnetEquivalent));
        let TransactionEnvelope::Tx(mut bounded) = protected.clone() else {
            panic!("classic")
        };
        let Preconditions::Time(bounds) = &bounded.tx.cond else {
            panic!("protected bounds required")
        };
        assert_eq!(
            (bounds.min_time.0, bounds.max_time.0),
            (
                0,
                now / 1000 + crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS
            )
        );
        assert_eq!(bounded.tx.operations.len(), 1);
        assert!(bounded.signatures.is_empty());
        let payload = TransactionSignaturePayload {
            network_id: Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into()),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(
                bounded.tx.clone(),
            ),
        };
        let expected: String = Sha256::digest(payload.to_xdr(Limits::none()).unwrap())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let actual =
            crate::submit::compute_local_tx_hash_hex(&protected, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(actual, expected);
        assert_ne!(
            actual,
            crate::submit::compute_local_tx_hash_hex(&protected, MAINNET_PASSPHRASE).unwrap()
        );
        bounded.tx.cond = Preconditions::None;
        assert_eq!(TransactionEnvelope::Tx(bounded), standard);
    }

    /// A close time of 1,800,000,000 encodes a zero minimum and a maximum
    /// 30 seconds later in `Preconditions::Time`.
    #[test]
    fn builder_with_short_timebounds_encodes_correct_max_time() {
        use stellar_xdr::{Limits, Preconditions, ReadXdr, TransactionEnvelope};

        let close_time: u64 = 1_800_000_000;
        let expected_max_time = close_time + 30;

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.with_short_timebounds(close_time);
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
            .expect("must decode as a valid TransactionEnvelope");

        let cond = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.cond,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        match cond {
            Preconditions::Time(tb) => {
                assert_eq!(
                    tb.min_time.0, 0,
                    "min_time must be 0 for with_short_timebounds"
                );
                assert_eq!(
                    tb.max_time.0, expected_max_time,
                    "max_time must be close_time + 30 = {expected_max_time}; got {}",
                    tb.max_time.0
                );
            }
            other => panic!("expected Preconditions::Time, got: {other:?}"),
        }
    }

    /// `with_time_bounds(min, max)` encodes both values correctly.
    #[test]
    fn builder_with_time_bounds_encodes_both_fields() {
        use stellar_xdr::{Limits, Preconditions, ReadXdr, TransactionEnvelope};

        let min_time: u64 = 1_700_000_000;
        let max_time: u64 = 1_800_000_000;

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.with_time_bounds(min_time, max_time);
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
            .expect("must decode as a valid TransactionEnvelope");

        let cond = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.cond,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        match cond {
            Preconditions::Time(tb) => {
                assert_eq!(tb.min_time.0, min_time);
                assert_eq!(tb.max_time.0, max_time);
            }
            other => panic!("expected Preconditions::Time, got: {other:?}"),
        }
    }

    /// A builder with no explicit bounds encodes `Preconditions::None`.
    #[test]
    fn builder_without_time_bounds_encodes_preconditions_none() {
        use stellar_xdr::{Limits, Preconditions, ReadXdr, TransactionEnvelope};

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
            .expect("must decode as a valid TransactionEnvelope");

        let cond = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.cond,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        assert!(
            matches!(cond, Preconditions::None),
            "expected Preconditions::None when no time bounds set; got: {cond:?}"
        );
    }

    /// Confirms `ClassicOpBuilder::new(source, current_seq, ...)` produces an
    /// envelope with `seq_num = current_seq + 1`.
    /// This test supplies sequence number 100 and checks that the envelope carries 101.
    #[test]
    fn builder_envelope_seq_num_is_caller_seq_plus_one() {
        let mut b =
            ClassicOpBuilder::new(TEST_SOURCE, 100, "Test SDF Network ; September 2015", 100);
        b.create_account(TEST_DEST, StellarAmount::from_stroops(50_000_000))
            .unwrap();
        let xdr = b.build().unwrap();
        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).unwrap();
        let seq = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.seq_num.0,
            other => panic!("expected V1 envelope, got {:?}", other),
        };
        assert_eq!(
            seq, 101,
            "expected current_seq(100) + 1; got {seq}. \
            TransactionBuilder::build auto-increments (transaction_builder.rs:187); \
            passing current_seq+1 to ClassicOpBuilder::new produces current_seq+2 \
            in the envelope, which Stellar core rejects with TxBadSeq."
        );
    }

    /// `change_trust` with `limit = None` produces a decodable `ChangeTrust`
    /// envelope with `limit = i64::MAX`.
    ///
    #[test]
    fn change_trust_default_limit_produces_decodable_xdr() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let issuer = TEST_SOURCE;
        let asset = Asset::from_code_and_issuer("USDC", issuer).unwrap();

        let mut builder =
            ClassicOpBuilder::new(TEST_DEST, 101, "Test SDF Network ; September 2015", 100);
        builder.change_trust(&asset, None).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
            .expect("must decode as a valid TransactionEnvelope");

        let op = match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.tx.operations.len(), 1);
                v1.tx.operations.into_vec().remove(0)
            }
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        match op.body {
            OperationBody::ChangeTrust(ct) => {
                assert_eq!(ct.limit, i64::MAX, "default limit must be i64::MAX");
            }
            other => panic!("expected ChangeTrust, got: {other:?}"),
        }
    }

    /// `change_trust` with an explicit limit encodes that limit in the XDR.
    #[test]
    fn change_trust_explicit_limit_encodes_correctly() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let issuer = TEST_SOURCE;
        let asset = Asset::from_code_and_issuer("USDC", issuer).unwrap();
        let explicit_limit: i64 = 100_000_000_000; // 10,000 USDC at 7 decimals

        let mut builder =
            ClassicOpBuilder::new(TEST_DEST, 101, "Test SDF Network ; September 2015", 100);
        builder.change_trust(&asset, Some(explicit_limit)).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");

        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        match op.body {
            OperationBody::ChangeTrust(ct) => {
                assert_eq!(ct.limit, explicit_limit);
            }
            other => panic!("expected ChangeTrust, got: {other:?}"),
        }
    }

    /// `claim_claimable_balance` builds a single-op `ClaimClaimableBalance`
    /// transaction whose op body decodes back to the same 32-byte hash.
    #[test]
    fn claim_claimable_balance_builds_decodable_xdr() {
        use stellar_xdr::{ClaimableBalanceId, OperationBody, ReadXdr, TransactionEnvelope};

        let hash_hex = "ab".repeat(32);

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder.claim_claimable_balance(&hash_hex).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none())
            .expect("must decode as a valid TransactionEnvelope");

        let op = match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(v1.tx.operations.len(), 1);
                v1.tx.operations.into_vec().remove(0)
            }
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        match op.body {
            OperationBody::ClaimClaimableBalance(op) => match op.balance_id {
                ClaimableBalanceId::ClaimableBalanceIdTypeV0(hash) => {
                    assert_eq!(hash.0, [0xab_u8; 32]);
                }
            },
            other => panic!("expected ClaimClaimableBalance, got: {other:?}"),
        }
    }

    /// `claim_claimable_balance` with a malformed (non-64-hex) id string
    /// returns `WalletError::Protocol(XdrCodecFailed)`.
    #[test]
    fn claim_claimable_balance_invalid_hex_returns_xdr_codec_failed() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let result = builder.claim_claimable_balance("not-valid-hex");
        let is_xdr_codec_failed = matches!(
            result,
            Err(WalletError::Protocol(ProtocolError::XdrCodecFailed { .. }))
        );
        assert!(
            is_xdr_codec_failed,
            "expected Err(ProtocolError::XdrCodecFailed) for a malformed hex id"
        );
    }

    /// `change_trust` with `Asset::Native` returns `ValidationError::AssetInvalid`.
    ///
    /// The Stellar protocol does not permit trustlines for the native asset.
    #[test]
    fn change_trust_native_returns_asset_invalid() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let result = builder.change_trust(&Asset::Native, None);
        let is_asset_invalid = matches!(
            result,
            Err(WalletError::Validation(
                ValidationError::AssetInvalid { .. }
            ))
        );
        assert!(
            is_asset_invalid,
            "expected Err(ValidationError::AssetInvalid) for Asset::Native"
        );
    }

    /// `set_options_flags` with `set_flags = 0x0A` (RevocableFlag | ClawbackEnabledFlag)
    /// produces a decodable `SetOptions` envelope with those flags set.
    ///
    /// `SetOptionsOp { set_flags: Option<u32>, clear_flags: Option<u32>, ... }` (stellar-xdr schema).
    /// `RevocableFlag = 0x2`, `ClawbackEnabledFlag = 0x8` from `AccountFlags`.
    #[test]
    fn set_options_flags_set_clawback_and_revocable() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        // AUTH_REVOCABLE_FLAG(0x2) | AUTH_CLAWBACK_ENABLED_FLAG(0x8)
        let set_flags: u32 = 0x2 | 0x8;

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder.set_options_flags(set_flags, None).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");

        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        match op.body {
            OperationBody::SetOptions(so) => {
                assert_eq!(so.set_flags, Some(0x0A), "set_flags must be 0x0A");
                assert_eq!(so.clear_flags, None, "no flags cleared");
                assert!(so.inflation_dest.is_none());
                assert!(so.master_weight.is_none());
                assert!(so.low_threshold.is_none());
                assert!(so.med_threshold.is_none());
                assert!(so.high_threshold.is_none());
                assert!(so.home_domain.is_none());
                assert!(so.signer.is_none());
            }
            other => panic!("expected SetOptions, got: {other:?}"),
        }
    }

    /// `set_options_flags` sets both `set_flags` and `clear_flags` when
    /// `clear_flags` is `Some`.
    #[test]
    fn set_options_flags_with_clear_flags() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        // set AUTH_IMMUTABLE(0x4) and clear AUTH_REVOCABLE(0x2)
        builder.set_options_flags(0x4, Some(0x2)).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");

        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };

        match op.body {
            OperationBody::SetOptions(so) => {
                assert_eq!(so.set_flags, Some(0x4));
                assert_eq!(so.clear_flags, Some(0x2));
            }
            other => panic!("expected SetOptions, got: {other:?}"),
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Asset::parse variants
    // ─────────────────────────────────────────────────────────────────────────

    /// A credit code of 5 to 12 alphanumeric characters produces `Asset::Credit`
    /// with the correct code stored.  Codes of 5 to 12 ASCII alphanumeric
    /// characters use `AssetCode12` in XDR; `Asset::parse` accepts them.
    #[test]
    fn asset_parse_alphanum12_code() {
        let issuer = TEST_SOURCE;
        let input = format!("LONGTOKEN:{issuer}");
        let asset = Asset::parse(&input).unwrap();
        match asset {
            Asset::Credit { code, issuer: iss } => {
                assert_eq!(code, "LONGTOKEN");
                assert_eq!(iss, issuer);
            }
            other => panic!("expected Asset::Credit, got: {other:?}"),
        }
    }

    /// An empty code segment before `:` is rejected with `AssetInvalid`.
    #[test]
    fn asset_parse_empty_code_is_invalid() {
        let issuer = TEST_SOURCE;
        let input = format!(":{issuer}");
        let err = Asset::parse(&input).unwrap_err();
        assert!(
            matches!(
                &err,
                WalletError::Validation(ValidationError::AssetInvalid { field }) if field == "asset"
            ),
            "expected AssetInvalid with field 'asset' for empty code, got: {err:?}"
        );
    }

    /// A non-alphanumeric character in the code segment is rejected.
    #[test]
    fn asset_parse_non_alphanumeric_code_is_invalid() {
        let issuer = TEST_SOURCE;
        let input = format!("US-DC:{issuer}");
        let err = Asset::parse(&input).unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AssetInvalid { .. })
            ),
            "expected AssetInvalid for non-alphanumeric code, got: {err:?}"
        );
    }

    /// Exactly 12 alphanumeric characters is the maximum accepted code length.
    #[test]
    fn asset_parse_exactly_12_char_code_accepted() {
        let issuer = TEST_SOURCE;
        let input = format!("ABCDEFGHIJKL:{issuer}");
        let asset = Asset::parse(&input).unwrap();
        assert!(matches!(asset, Asset::Credit { ref code, .. } if code == "ABCDEFGHIJKL"));
    }

    /// `"native"` with any capitalization resolves to `Asset::Native`.
    #[test]
    fn asset_parse_native_case_variants() {
        assert_eq!(Asset::parse("NATIVE").unwrap(), Asset::Native);
        assert_eq!(Asset::parse("Native").unwrap(), Asset::Native);
        assert_eq!(Asset::parse("Xlm").unwrap(), Asset::Native);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Asset::from_code_and_issuer error paths
    // ─────────────────────────────────────────────────────────────────────────

    /// An empty code string is rejected with `AssetInvalid`.
    #[test]
    fn from_code_and_issuer_empty_code_is_invalid() {
        let err = Asset::from_code_and_issuer("", TEST_SOURCE).unwrap_err();
        assert!(
            matches!(
                &err,
                WalletError::Validation(ValidationError::AssetInvalid { field }) if field == "code"
            ),
            "expected AssetInvalid with field 'code' for empty code, got: {err:?}"
        );
    }

    /// A code longer than 12 characters is rejected.
    #[test]
    fn from_code_and_issuer_code_too_long_is_invalid() {
        let err = Asset::from_code_and_issuer("ABCDEFGHIJKLM", TEST_SOURCE).unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AssetInvalid { .. })
            ),
            "expected AssetInvalid for 13-char code, got: {err:?}"
        );
    }

    /// A code with non-alphanumeric characters is rejected.
    #[test]
    fn from_code_and_issuer_non_alphanumeric_code_is_invalid() {
        let err = Asset::from_code_and_issuer("US-DC", TEST_SOURCE).unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AssetInvalid { .. })
            ),
            "expected AssetInvalid for non-alphanumeric code, got: {err:?}"
        );
    }

    /// An invalid issuer G-strkey is rejected even when the code is valid.
    #[test]
    fn from_code_and_issuer_bad_issuer_is_invalid() {
        let err = Asset::from_code_and_issuer("USDC", "NOTASTRKEY").unwrap_err();
        assert!(
            matches!(
                &err,
                WalletError::Validation(ValidationError::AssetInvalid { field }) if field == "issuer"
            ),
            "expected AssetInvalid with field 'issuer' for bad issuer, got: {err:?}"
        );
    }

    /// Happy path: 1-char code and valid issuer produces `Asset::Credit`.
    #[test]
    fn from_code_and_issuer_single_char_code_accepted() {
        let asset = Asset::from_code_and_issuer("X", TEST_SOURCE).unwrap();
        assert!(matches!(asset, Asset::Credit { ref code, .. } if code == "X"));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Asset::to_xdr_trust_line_asset
    // ─────────────────────────────────────────────────────────────────────────

    /// `Asset::Native` converts to `TrustLineAsset::Native`.
    #[test]
    fn to_xdr_trust_line_asset_native() {
        use stellar_xdr::TrustLineAsset;
        let asset = Asset::Native;
        let tla = asset.to_xdr_trust_line_asset().unwrap();
        assert!(
            matches!(tla, TrustLineAsset::Native),
            "expected TrustLineAsset::Native"
        );
    }

    /// A 4-character code produces `TrustLineAsset::CreditAlphanum4` with the
    /// code bytes zero-padded to 4 bytes in the XDR.
    #[test]
    fn to_xdr_trust_line_asset_alphanum4_code_bytes() {
        use stellar_xdr::{AssetCode4, TrustLineAsset};
        let asset = Asset::from_code_and_issuer("USDC", TEST_SOURCE).unwrap();
        let tla = asset.to_xdr_trust_line_asset().unwrap();
        match tla {
            TrustLineAsset::CreditAlphanum4(an4) => {
                let expected = AssetCode4(*b"USDC");
                assert_eq!(an4.asset_code, expected, "AssetCode4 bytes must match");
            }
            other => panic!("expected CreditAlphanum4, got: {other:?}"),
        }
    }

    /// A code shorter than 4 characters is zero-padded to 4 bytes (`AssetCode4`).
    #[test]
    fn to_xdr_trust_line_asset_alphanum4_short_code_zero_padded() {
        use stellar_xdr::TrustLineAsset;
        let asset = Asset::from_code_and_issuer("XLM", TEST_SOURCE).unwrap();
        let tla = asset.to_xdr_trust_line_asset().unwrap();
        match tla {
            TrustLineAsset::CreditAlphanum4(an4) => {
                assert_eq!(an4.asset_code.0[0], b'X');
                assert_eq!(an4.asset_code.0[1], b'L');
                assert_eq!(an4.asset_code.0[2], b'M');
                assert_eq!(an4.asset_code.0[3], 0x00, "must be zero-padded");
            }
            other => panic!("expected CreditAlphanum4, got: {other:?}"),
        }
    }

    /// A 5-character code produces `TrustLineAsset::CreditAlphanum12` with the
    /// code bytes zero-padded to 12 bytes in the XDR.
    #[test]
    fn to_xdr_trust_line_asset_alphanum12_code_bytes() {
        use stellar_xdr::TrustLineAsset;
        let asset = Asset::from_code_and_issuer("TOKEN", TEST_SOURCE).unwrap();
        let tla = asset.to_xdr_trust_line_asset().unwrap();
        match tla {
            TrustLineAsset::CreditAlphanum12(an12) => {
                assert_eq!(&an12.asset_code.0[..5], b"TOKEN");
                assert_eq!(&an12.asset_code.0[5..], &[0u8; 7]);
            }
            other => panic!("expected CreditAlphanum12, got: {other:?}"),
        }
        let max_asset = Asset::from_code_and_issuer("ABCDEFGHIJKL", TEST_SOURCE).unwrap();
        let max_tla = max_asset.to_xdr_trust_line_asset().unwrap();
        match max_tla {
            TrustLineAsset::CreditAlphanum12(an12) => {
                assert_eq!(&an12.asset_code.0, b"ABCDEFGHIJKL");
            }
            other => panic!("expected CreditAlphanum12 for 12-char code, got: {other:?}"),
        }
        let over_max = Asset::Credit {
            code: "ABCDEFGHIJKLM".to_owned(),
            issuer: TEST_SOURCE.to_owned(),
        };
        assert!(matches!(
            over_max.to_xdr_trust_line_asset().unwrap_err(),
            WalletError::Protocol(ProtocolError::XdrCodecFailed { .. })
        ));
    }

    // ─────────────────────────────────────────────────────────────────────────
    // payment with credit asset
    // ─────────────────────────────────────────────────────────────────────────

    /// A payment with the four-character credit asset `USDC` encodes `OperationBody::Payment`
    /// with `Asset::CreditAlphanum4` in the XDR.
    #[test]
    fn payment_credit_asset_encodes_correct_asset_in_xdr() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let asset = Asset::from_code_and_issuer("USDC", TEST_SOURCE).unwrap();
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(TEST_DEST, StellarAmount::from_stroops(5_000_000), &asset)
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match op.body {
            OperationBody::Payment(pay) => {
                assert_eq!(pay.amount, 5_000_000, "amount must be 5_000_000 stroops");
                match pay.asset {
                    stellar_xdr::Asset::CreditAlphanum4(an4) => {
                        assert_eq!(&an4.asset_code.0, b"USDC");
                    }
                    other => panic!("expected CreditAlphanum4 asset, got: {other:?}"),
                }
            }
            other => panic!("expected Payment op, got: {other:?}"),
        }
    }

    /// A payment with an invalid destination returns `ValidationError::AddressInvalid`.
    #[test]
    fn payment_invalid_destination_returns_address_invalid() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let err = builder
            .payment(
                "BADADDRESS",
                StellarAmount::from_stroops(100),
                &Asset::Native,
            )
            .err()
            .expect("expected error");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid for bad destination, got: {err:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // begin_sponsoring_future_reserves
    // ─────────────────────────────────────────────────────────────────────────

    /// `begin_sponsoring_future_reserves` with valid addresses produces a
    /// decodable `BeginSponsoringFutureReserves` operation in the XDR.
    #[test]
    fn begin_sponsoring_future_reserves_produces_decodable_xdr() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .begin_sponsoring_future_reserves(TEST_SOURCE, TEST_DEST)
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match op.body {
            OperationBody::BeginSponsoringFutureReserves(bsfr) => {
                let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(TEST_DEST).unwrap();
                let expected_pk =
                    stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(pk_bytes.0));
                // AccountId is a newtype wrapper: AccountId(PublicKey).
                assert_eq!(
                    bsfr.sponsored_id.0, expected_pk,
                    "sponsored_id must encode TEST_DEST public key"
                );
            }
            other => panic!("expected BeginSponsoringFutureReserves op, got: {other:?}"),
        }
    }

    /// An invalid `op_source` returns `ValidationError::AddressInvalid`.
    #[test]
    fn begin_sponsoring_future_reserves_invalid_op_source_returns_address_invalid() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let err = builder
            .begin_sponsoring_future_reserves("BADADDRESS", TEST_DEST)
            .err()
            .expect("expected error");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid for bad op_source, got: {err:?}"
        );
    }

    /// An invalid `sponsored_id` returns `ValidationError::AddressInvalid`.
    #[test]
    fn begin_sponsoring_future_reserves_invalid_sponsored_id_returns_address_invalid() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let err = builder
            .begin_sponsoring_future_reserves(TEST_SOURCE, "BADADDRESS")
            .err()
            .expect("expected error");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid for bad sponsored_id, got: {err:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // create_account_sponsored
    // ─────────────────────────────────────────────────────────────────────────

    /// `create_account_sponsored` with valid addresses produces a decodable
    /// `CreateAccount` operation with `starting_balance = 0` in the XDR.
    #[test]
    fn create_account_sponsored_produces_zero_balance_create_account() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .create_account_sponsored(TEST_SOURCE, TEST_DEST)
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match op.body {
            OperationBody::CreateAccount(ca) => {
                assert_eq!(
                    ca.starting_balance, 0,
                    "sponsored create_account starting balance must be 0"
                );
            }
            other => panic!("expected CreateAccount op, got: {other:?}"),
        }
    }

    /// An invalid `op_source` in `create_account_sponsored` returns `AddressInvalid`.
    #[test]
    fn create_account_sponsored_invalid_op_source_returns_address_invalid() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let err = builder
            .create_account_sponsored("BADADDRESS", TEST_DEST)
            .err()
            .expect("expected error");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid for bad op_source, got: {err:?}"
        );
    }

    /// An invalid `destination` in `create_account_sponsored` returns `AddressInvalid`.
    #[test]
    fn create_account_sponsored_invalid_destination_returns_address_invalid() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let err = builder
            .create_account_sponsored(TEST_SOURCE, "BADADDRESS")
            .err()
            .expect("expected error");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid for bad destination, got: {err:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // end_sponsoring_future_reserves
    // ─────────────────────────────────────────────────────────────────────────

    /// `end_sponsoring_future_reserves` with a valid address produces a
    /// decodable `EndSponsoringFutureReserves` operation in the XDR, and the
    /// per-op source account matches the supplied address.
    #[test]
    fn end_sponsoring_future_reserves_produces_decodable_xdr() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder.end_sponsoring_future_reserves(TEST_DEST).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        assert!(
            matches!(op.body, OperationBody::EndSponsoringFutureReserves),
            "expected EndSponsoringFutureReserves op body, got: {:?}",
            op.body
        );
        let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(TEST_DEST).unwrap();
        let expected_source = stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(pk_bytes.0));
        assert_eq!(
            op.source_account,
            Some(expected_source),
            "per-op source account must match supplied TEST_DEST"
        );
    }

    /// An invalid `op_source` in `end_sponsoring_future_reserves` returns `AddressInvalid`.
    #[test]
    fn end_sponsoring_future_reserves_invalid_op_source_returns_address_invalid() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let err = builder
            .end_sponsoring_future_reserves("BADADDRESS")
            .err()
            .expect("expected error");
        assert!(
            matches!(
                err,
                WalletError::Validation(ValidationError::AddressInvalid { .. })
            ),
            "expected AddressInvalid for bad op_source, got: {err:?}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // build_and_sign_multi
    // ─────────────────────────────────────────────────────────────────────────

    /// `build_and_sign_multi` with zero signers returns
    /// `WalletError::Internal(InternalError::UnexpectedState)`.
    #[tokio::test]
    async fn build_and_sign_multi_no_signers_returns_internal_error() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .unwrap();
        let err = builder.build_and_sign_multi(&[]).await.unwrap_err();
        assert!(
            matches!(
                err,
                WalletError::Internal(InternalError::UnexpectedState { .. })
            ),
            "expected InternalError::UnexpectedState with no signers, got: {err:?}"
        );
    }

    /// `build_and_sign_multi` with two signers produces exactly two signatures
    /// in the XDR envelope.
    #[tokio::test]
    async fn build_and_sign_multi_two_signers_produces_two_signatures() {
        use crate::signing::Signer;
        use crate::signing::software::SoftwareSigningKey;

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(10_000_000),
                &Asset::Native,
            )
            .unwrap();

        let key1 = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let key2 = SoftwareSigningKey::new_from_bytes([2u8; 32]);
        let signers: Vec<&dyn Signer> = vec![&key1, &key2];
        let signed_xdr = builder.build_and_sign_multi(&signers).await.unwrap();

        let env =
            TransactionEnvelope::from_xdr_base64(&signed_xdr, Limits::none()).expect("must decode");

        match env {
            TransactionEnvelope::Tx(v1) => {
                assert_eq!(
                    v1.signatures.len(),
                    2,
                    "exactly two signatures expected for two signers"
                );
                assert_eq!(v1.signatures[0].signature.0.len(), 64);
                assert_eq!(v1.signatures[1].signature.0.len(), 64);
                // These fixture keys have different four-byte signature hints.
                assert_ne!(
                    v1.signatures[0].hint, v1.signatures[1].hint,
                    "hints for distinct keys must differ"
                );
            }
            other => panic!("expected Tx envelope, got: {other:?}"),
        }
    }

    /// `build_and_sign_multi` with one signer produces the same envelope as
    /// `build_and_sign`.
    #[tokio::test]
    async fn build_and_sign_multi_one_signer_matches_build_and_sign() {
        use crate::signing::Signer;
        use crate::signing::software::SoftwareSigningKey;

        let key = SoftwareSigningKey::new_from_bytes([7u8; 32]);

        let mut b1 =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        b1.payment(
            TEST_DEST,
            StellarAmount::from_stroops(10_000_000),
            &Asset::Native,
        )
        .unwrap();
        let signed_single = b1.build_and_sign(&key).await.unwrap();

        let mut b2 =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        b2.payment(
            TEST_DEST,
            StellarAmount::from_stroops(10_000_000),
            &Asset::Native,
        )
        .unwrap();
        let signers: Vec<&dyn Signer> = vec![&key];
        let signed_multi = b2.build_and_sign_multi(&signers).await.unwrap();

        assert_eq!(
            signed_single, signed_multi,
            "build_and_sign and build_and_sign_multi(1 signer) must produce the same envelope"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // fee encoding
    // ─────────────────────────────────────────────────────────────────────────

    /// Two operations at 100 stroops per operation encode a total fee of 200.
    #[test]
    fn fee_is_per_op_fee_times_op_count() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(5_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder
            .create_account(TEST_SOURCE, StellarAmount::from_stroops(50_000_000))
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let fee = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.fee,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        assert_eq!(
            fee, 200,
            "fee must be per-op-fee(100) * op-count(2) = 200; got {fee}"
        );
    }

    /// A two-operation envelope contains exactly two operations in the
    /// `operations` array.
    #[test]
    fn multi_op_transaction_contains_correct_op_count() {
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(5_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder
            .create_account(TEST_SOURCE, StellarAmount::from_stroops(50_000_000))
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let op_count = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.len(),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        assert_eq!(
            op_count, 2,
            "two operations must be present in the envelope"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // memo()
    // ─────────────────────────────────────────────────────────────────────────

    /// Conversion from bytes to `StringM<28>` accepts 28 bytes and rejects 29.
    #[test]
    fn string_m_28_enforces_memo_text_28_byte_boundary() {
        let ok: Result<stellar_xdr::StringM<28>, _> = "a".repeat(28).into_bytes().try_into();
        assert!(ok.is_ok(), "28 bytes must be accepted by StringM::<28>");
        assert_eq!(ok.unwrap().len(), 28);

        let too_long: Result<stellar_xdr::StringM<28>, _> = "a".repeat(29).into_bytes().try_into();
        assert!(
            too_long.is_err(),
            "StringM::<28> must reject a 29-byte input"
        );
    }

    /// `builder.memo()` with a `Memo::None` leaves the transaction memo as
    /// `Memo::None` in the XDR.
    #[test]
    fn builder_memo_none_leaves_no_memo_in_xdr() {
        use stellar_xdr::{Memo as CurrMemo, ReadXdr, TransactionEnvelope};

        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(1_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.memo(&CurrMemo::None).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let memo = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.memo,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        assert!(
            matches!(memo, CurrMemo::None),
            "Memo::None must be encoded as Memo::None in XDR"
        );
    }

    /// `builder.memo()` with a `Memo::Id` encodes the ID correctly in the XDR.
    #[test]
    fn builder_memo_id_encodes_correctly_in_xdr() {
        use stellar_xdr::{Memo as CurrMemo, ReadXdr, TransactionEnvelope};

        let expected_id: u64 = 0xDEAD_BEEF_1234_5678;
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(1_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.memo(&CurrMemo::Id(expected_id)).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let memo = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.memo,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match memo {
            CurrMemo::Id(id) => {
                assert_eq!(id, expected_id, "memo ID must survive XDR round-trip");
            }
            other => panic!("expected Memo::Id, got: {other:?}"),
        }
    }

    /// `builder.memo()` with a `Memo::Hash` encodes the 32-byte hash in the XDR.
    #[test]
    fn builder_memo_hash_encodes_correctly_in_xdr() {
        use stellar_xdr::{Hash, Memo as CurrMemo, ReadXdr, TransactionEnvelope};

        let hash_bytes = [0xAB_u8; 32];
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(1_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.memo(&CurrMemo::Hash(Hash(hash_bytes))).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let memo = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.memo,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match memo {
            CurrMemo::Hash(h) => {
                assert_eq!(
                    h.0, hash_bytes,
                    "memo Hash bytes must survive XDR round-trip"
                );
            }
            other => panic!("expected Memo::Hash, got: {other:?}"),
        }
    }

    /// `builder.memo()` with a `Memo::Return` encodes the 32-byte return hash.
    #[test]
    fn builder_memo_return_encodes_correctly_in_xdr() {
        use stellar_xdr::{Hash, Memo as CurrMemo, ReadXdr, TransactionEnvelope};

        let return_bytes = [0xCD_u8; 32];
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(1_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.memo(&CurrMemo::Return(Hash(return_bytes))).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let memo = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.memo,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match memo {
            CurrMemo::Return(h) => {
                assert_eq!(
                    h.0, return_bytes,
                    "memo Return bytes must survive XDR round-trip"
                );
            }
            other => panic!("expected Memo::Return, got: {other:?}"),
        }
    }

    /// `builder.memo()` with a `Memo::Text` encodes the text bytes in the XDR.
    #[test]
    fn builder_memo_text_encodes_correctly_in_xdr() {
        use stellar_xdr::{Memo as CurrMemo, ReadXdr, TransactionEnvelope};

        let text = b"hello-memo";
        let string_m: stellar_xdr::StringM<28> = text.to_vec().try_into().expect("fits in 28");
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(1_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.memo(&CurrMemo::Text(string_m)).unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let memo = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.memo,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match memo {
            CurrMemo::Text(t) => {
                assert_eq!(
                    t.as_slice(),
                    text,
                    "memo Text bytes must survive XDR round-trip"
                );
            }
            other => panic!("expected Memo::Text, got: {other:?}"),
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // with_short_timebounds saturation at u64::MAX
    // ─────────────────────────────────────────────────────────────────────────

    /// `with_short_timebounds(u64::MAX)` saturates at `u64::MAX`.
    #[test]
    fn with_short_timebounds_near_max_u64_saturates() {
        use stellar_xdr::{Preconditions, ReadXdr, TransactionEnvelope};

        let close_time = u64::MAX;
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(1_000_000),
                &Asset::Native,
            )
            .unwrap();
        builder.with_short_timebounds(close_time);
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let cond = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.cond,
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match cond {
            Preconditions::Time(tb) => {
                assert_eq!(
                    tb.max_time.0,
                    u64::MAX,
                    "max_time must saturate at u64::MAX, not wrap to {}",
                    tb.max_time.0
                );
            }
            other => panic!("expected Preconditions::Time, got: {other:?}"),
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // create_account payment amount round-trip
    // ─────────────────────────────────────────────────────────────────────────

    /// `create_account` encodes the exact starting balance in the XDR.
    #[test]
    fn create_account_starting_balance_encodes_correctly() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let starting_balance_stroops: i64 = 25_000_000; // 2.5 XLM
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .create_account(
                TEST_DEST,
                StellarAmount::from_stroops(starting_balance_stroops),
            )
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match op.body {
            OperationBody::CreateAccount(ca) => {
                assert_eq!(
                    ca.starting_balance, starting_balance_stroops,
                    "starting balance must encode as {starting_balance_stroops} stroops"
                );
            }
            other => panic!("expected CreateAccount op, got: {other:?}"),
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Native payment amount encoding
    // ─────────────────────────────────────────────────────────────────────────

    /// A native-asset payment encodes `OperationBody::Payment` with
    /// `Asset::Native` in the XDR and the exact stroops amount.
    #[test]
    fn payment_native_asset_amount_round_trip() {
        use stellar_xdr::{OperationBody, ReadXdr, TransactionEnvelope};

        let amount: i64 = 12_345_678;
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        builder
            .payment(
                TEST_DEST,
                StellarAmount::from_stroops(amount),
                &Asset::Native,
            )
            .unwrap();
        let xdr = builder.build().unwrap();

        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).expect("must decode");
        let op = match env {
            TransactionEnvelope::Tx(v1) => v1.tx.operations.into_vec().remove(0),
            other => panic!("expected V1 envelope, got: {other:?}"),
        };
        match op.body {
            OperationBody::Payment(pay) => {
                assert_eq!(
                    pay.amount, amount,
                    "payment amount must encode as {amount} stroops"
                );
                assert!(
                    matches!(pay.asset, stellar_xdr::Asset::Native),
                    "asset must be Native"
                );
            }
            other => panic!("expected Payment op, got: {other:?}"),
        }
    }

    /// stellar-baselib panics on 101 operations and on a total fee above `u32::MAX`,
    /// so the builder refuses both before it. The limits themselves build.
    #[test]
    fn a_transaction_beyond_the_protocol_limits_is_refused() {
        let build = |fee_per_op: u32, op_count: usize| {
            let mut builder = ClassicOpBuilder::new(
                TEST_SOURCE,
                101,
                "Test SDF Network ; September 2015",
                fee_per_op,
            );
            for _ in 0..op_count {
                builder
                    .payment(TEST_DEST, StellarAmount::from_stroops(1), &Asset::Native)
                    .unwrap();
            }
            builder.build()
        };
        for (fee_per_op, op_count) in [(100, 100), (u32::MAX, 1), (u32::MAX / 3, 3)] {
            build(fee_per_op, op_count).unwrap();
        }
        let too_many = build(100, 101).unwrap_err();
        assert!(
            matches!(
                too_many,
                WalletError::Validation(ValidationError::OperationCountExceeded {
                    op_count: 101,
                    max_ops: 100,
                })
            ),
            "{too_many:?}"
        );
        let too_expensive = build(u32::MAX / 3 + 1, 3).unwrap_err();
        assert!(
            matches!(
                too_expensive,
                WalletError::Validation(ValidationError::FeeTotalOverflow { op_count: 3 })
            ),
            "{too_expensive:?}"
        );
    }

    use stellar_agent_test_support::rejected_value::assert_no_marker;

    #[test]
    fn a_seed_as_payment_destination_is_not_echoed() {
        let marker = stellar_agent_test_support::rejected_value::seed_marker();
        let mut builder =
            ClassicOpBuilder::new(TEST_SOURCE, 101, "Test SDF Network ; September 2015", 100);
        let err = builder
            .payment(&marker, StellarAmount::from_stroops(100), &Asset::Native)
            .err()
            .unwrap();
        assert_no_marker(&err, &marker);
        assert!(err.to_string().contains("destination"));
    }
}
