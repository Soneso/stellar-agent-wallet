//! Typed value descriptor that the value criteria read.
//!
//! [`ValueClass`] describes what a tool call does to on-chain value, so the
//! criteria share one classification of its movements. A commit call
//! derives it from the arguments bound to the signed envelope. A simulate call
//! derives it from the caller's arguments and signs nothing.

use serde_json::Value;

use crate::envelope_decode::ClassicMemo;
use crate::policy::v1::EvalContext;
use crate::policy::v1::asset_equivalence::assets_equivalent;
use crate::policy::v1::bundle::InnerOpDescriptor;
use crate::policy::v1::criteria::amount_extract::{
    AmountTool, resolve_pay_or_create_account_stroops,
};
use crate::policy::v1::criteria::counterparty_allowlist::RecipientClass;
use crate::policy::{DenyReason, ToolValueKind};

/// What a tool call does to on-chain value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueClass {
    /// No value effect was derived. Value criteria do not apply to a read-only
    /// tool. For a single call of a tool that moves value, [`classify_value`]
    /// turns this into a denial.
    ReadOnly,
    /// Moves value with these resolved effects.
    Value(ValueEffects),
    /// Signs material whose value effect the dispatch site cannot resolve, so
    /// no criterion can size it.
    Opaque(OpaqueReason),
}

impl ValueClass {
    /// Constructs a [`ValueClass::Value`] from one [`ValueLeg`].
    #[must_use]
    pub fn single(leg: ValueLeg) -> Self {
        Self::Value(ValueEffects::single(leg))
    }

    /// Returns the leg of a [`ValueClass::Value`] with exactly one leg.
    ///
    /// A path payment has a second, informational leg, so it returns `None`. A
    /// caller must not read `None` as "moves no value".
    #[must_use]
    pub fn sole_value_leg(&self) -> Option<&ValueLeg> {
        match self {
            Self::Value(effects) if effects.legs.len() == 1 => effects.legs.first(),
            _ => None,
        }
    }
}

/// The value effects of one tool call, as one leg per movement.
///
/// A call can move value on several legs; the criteria sum them per asset. The
/// legs must not be empty, because a call without legs passes every criterion
/// that iterates over them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueEffects {
    /// The per-leg effects. Code that sets them must keep them non-empty.
    pub legs: Vec<ValueLeg>,
    memo: Option<ClassicMemo>,
    recipient_class: Option<RecipientClass>,
}

impl ValueEffects {
    /// Constructs the effects from a non-empty leg vector.
    ///
    /// # Panics
    ///
    /// Panics in a debug build when `legs` is empty. A release build accepts
    /// the empty vector, so the caller must uphold the invariant.
    #[must_use]
    pub fn new(legs: Vec<ValueLeg>) -> Self {
        debug_assert!(
            !legs.is_empty(),
            "ValueEffects must carry at least one leg for a value-moving call"
        );
        Self {
            legs,
            memo: None,
            recipient_class: None,
        }
    }

    /// Constructs a single-leg [`ValueEffects`].
    #[must_use]
    pub fn single(leg: ValueLeg) -> Self {
        Self::new(vec![leg])
    }

    /// Returns the legs.
    #[must_use]
    pub fn legs(&self) -> &[ValueLeg] {
        &self.legs
    }

    /// Returns the effects with the transaction's memo set.
    ///
    /// The memo must come from the same source as the legs. `None` means that
    /// the dispatch site knows no memo, and `memo_binding` then refuses a
    /// payment to a bound destination.
    #[must_use]
    pub fn with_memo(mut self, memo: Option<ClassicMemo>) -> Self {
        self.memo = memo;
        self
    }

    /// Returns the transaction's memo, or `None` when no memo fact was
    /// supplied.
    #[must_use]
    pub fn memo(&self) -> Option<&ClassicMemo> {
        self.memo.as_ref()
    }

    /// Returns the effects with the evaluated recipient class set.
    ///
    /// The engine sets the class of a permitted decision, so the accounting of
    /// a single call uses the class that the decision used. The accounting of a
    /// bundle classifies each inner again.
    #[must_use]
    pub fn with_recipient_class(mut self, class: Option<RecipientClass>) -> Self {
        self.recipient_class = class;
        self
    }

    /// Returns the recipient class the evaluation assigned, or `None` when the
    /// effects did not come from a permitted decision with a counterparty
    /// criterion.
    #[must_use]
    pub fn recipient_class(&self) -> Option<RecipientClass> {
        self.recipient_class
    }
}

/// One value-moving leg of a tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueLeg {
    /// The kind of on-chain action this leg performs.
    pub kind: ActionKind,
    /// The amount in stroops, or in the smallest unit of a contract token.
    ///
    /// `None` when the leg moves no known amount, such as a claim, or when the
    /// dispatch site could not resolve it. A criterion that sizes a debit leg
    /// refuses it without an amount.
    pub amount: Option<i128>,
    /// The asset as [`asset_normalise`] returns it: `"native"`,
    /// `"CODE:GISSUER"`, or a contract address. `None` for a claim, for a pool
    /// share trustline, and for an unresolved asset.
    pub asset: Option<String>,
    /// The recipient as a G, M, C, or W strkey.
    pub destination: Option<String>,
}

/// The kind of on-chain action a [`ValueLeg`] performs.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    /// A classic payment (`stellar_pay`).
    Payment,
    /// A create-account operation (`stellar_create_account`).
    AccountCreation,
    /// Claiming a claimable balance, which brings funds in.
    Claim,
    /// A change-trust (trustline) operation.
    Trustline,
    /// A DEX trade. The debit leg carries the asset that leaves the wallet.
    DexTrade,
    /// A supply or repayment to a lending pool.
    Lend,
    /// A withdrawal or a loan from a lending pool, which brings funds in.
    ///
    /// A loan is not summed into a value cap when it is taken. The caps count
    /// the borrowed funds when they leave the wallet. No value criterion bounds
    /// the debt itself.
    LendWithdraw,
    /// A deposit into a vault.
    VaultDeposit,
    /// A withdrawal from a vault, which brings funds in.
    VaultWithdraw,
    /// An x402 payment.
    X402Payment,
    /// A metered pay-per-call (MPP) charge.
    MppCharge,
    /// A generic Soroban contract invocation that moves value.
    ContractInvoke,
    /// What the recipient of a path payment receives, or for a strict send the
    /// least amount.
    ///
    /// The wallet's debit is the paired [`ActionKind::Payment`] leg, which
    /// carries the send side. Caps skip this leg, but `asset_allowlist` checks
    /// its asset.
    PathPaymentReceive,
}

impl ActionKind {
    /// Whether a leg of this kind takes funds out of the wallet.
    ///
    /// Caps and budgets skip every other leg. `minimum_reserve` adds no amount
    /// for one, but it counts the reserve of a trustline leg.
    #[must_use]
    pub fn carries_debit(self) -> bool {
        match self {
            Self::Payment
            | Self::AccountCreation
            | Self::DexTrade
            | Self::Lend
            | Self::VaultDeposit
            | Self::X402Payment
            | Self::MppCharge
            | Self::ContractInvoke => true,
            Self::Claim
            | Self::Trustline
            | Self::LendWithdraw
            | Self::VaultWithdraw
            | Self::PathPaymentReceive => false,
        }
    }
}

impl ValueLeg {
    /// Whether this leg takes native XLM out of the wallet.
    ///
    /// The asset contract of XLM on the network of `network_passphrase` counts
    /// as native.
    #[must_use]
    pub fn is_native_debit(&self, network_passphrase: &str) -> bool {
        self.kind.carries_debit()
            && self
                .asset
                .as_deref()
                .is_some_and(|asset| assets_equivalent(asset, "native", network_passphrase))
    }
}

/// Why the dispatch site cannot resolve the value effect of a call.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpaqueReason {
    /// A contract call whose value effect cannot be measured.
    UnvaluedContractCall,
    /// A wallet-authorized multicall call whose value effect cannot be sized.
    UnvaluedBundleCall,
    /// The tool signs a caller-supplied transaction envelope that the wallet
    /// does not decode into sized effects.
    RawTransactionSignature,
    /// The tool signs a caller-supplied Soroban authorization entry.
    RawAuthEntrySignature,
}

impl OpaqueReason {
    /// Stable snake_case label for audit rows and telemetry.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UnvaluedContractCall => "unvalued_contract_call",
            Self::UnvaluedBundleCall => "unvalued_bundle_call",
            Self::RawTransactionSignature => "raw_transaction_signature",
            Self::RawAuthEntrySignature => "raw_auth_entry_signature",
        }
    }
}

/// Maps the native aliases `"native"` and `"XLM"`, in any ASCII case, to
/// `"native"` and leaves every other asset unchanged.
///
/// The result does not equate a classic asset with its asset contract;
/// [`crate::policy::v1::asset_equivalence::assets_equivalent`] does.
#[must_use]
pub fn asset_normalise(asset: &str) -> String {
    if asset.eq_ignore_ascii_case("native") || asset.eq_ignore_ascii_case("xlm") {
        "native".to_owned()
    } else {
        asset.to_owned()
    }
}

/// Derives the value class of a tool call from its arguments.
///
/// This covers the classic tools, whose arguments describe the whole effect,
/// and the SEP-43 signing tools, which are opaque. At commit time `args` must
/// be the HMAC-bound arguments, so the legs describe the envelope that is
/// signed.
///
/// An amount that does not parse becomes `None` instead of an error, so a rule
/// without a value criterion is unaffected. A criterion that sizes the leg
/// refuses it.
///
/// Any other tool derives [`ValueClass::ReadOnly`], also a single-shot contract
/// tool that moves value. Such a tool resolves its effects in its handler and
/// must use
/// [`PolicyEngine::evaluate_with_value`](crate::policy::PolicyEngine::evaluate_with_value);
/// without that, [`classify_value`] denies it.
#[must_use]
pub fn derive_value_class(tool_name: &str, args: &Value) -> ValueClass {
    let value = match tool_name {
        "stellar_pay" | "stellar_pay_commit" => {
            let amount =
                resolve_pay_or_create_account_stroops(AmountTool::Pay, args).map(i128::from);
            let asset = args
                .get("asset")
                .and_then(Value::as_str)
                .map(asset_normalise);
            let destination = args
                .get("destination")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let debit_leg = ValueLeg {
                kind: ActionKind::Payment,
                amount,
                asset,
                destination: destination.clone(),
            };

            // Only a path payment carries the destination fields. The receive
            // leg is not a debit, so a cap sizes the send side alone. The
            // envelope decoder writes the amount as a string. Other JSON types
            // supply no amount.
            let dest_amount = args
                .get("dest_amount_stroops")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<i64>().ok())
                .map(i128::from);
            let dest_asset = args
                .get("dest_asset")
                .and_then(Value::as_str)
                .map(asset_normalise);

            if dest_amount.is_some() || dest_asset.is_some() {
                let receive_leg = ValueLeg {
                    kind: ActionKind::PathPaymentReceive,
                    amount: dest_amount,
                    asset: dest_asset,
                    destination,
                };
                ValueClass::Value(ValueEffects::new(vec![debit_leg, receive_leg]))
            } else {
                ValueClass::single(debit_leg)
            }
        }
        "stellar_create_account" | "stellar_create_account_commit" => {
            let amount = resolve_pay_or_create_account_stroops(AmountTool::CreateAccount, args)
                .map(i128::from);
            let destination = args
                .get("destination")
                .and_then(Value::as_str)
                .map(str::to_owned);
            ValueClass::single(ValueLeg {
                kind: ActionKind::AccountCreation,
                amount,
                asset: Some("native".to_owned()),
                destination,
            })
        }
        // These tools move value, so they need a leg: without one
        // [`classify_value`] would deny them. Neither leg is a debit.
        "stellar_claim" | "stellar_claim_commit" => ValueClass::single(ValueLeg {
            kind: ActionKind::Claim,
            amount: None,
            asset: None,
            destination: None,
        }),
        "stellar_trustline" | "stellar_trustline_commit" => {
            let asset = args
                .get("asset")
                .and_then(Value::as_str)
                .map(asset_normalise)
                .or_else(|| {
                    let code = args.get("asset_code")?.as_str()?;
                    let issuer = args.get("asset_issuer")?.as_str()?;
                    Some(asset_normalise(&format!("{code}:{issuer}")))
                });
            ValueClass::single(ValueLeg {
                kind: ActionKind::Trustline,
                amount: None,
                asset,
                destination: None,
            })
        }
        // The wallet does not decode what these tools sign.
        "stellar_sep43_sign_transaction" | "stellar_sep43_sign_and_submit_transaction" => {
            ValueClass::Opaque(OpaqueReason::RawTransactionSignature)
        }
        "stellar_sep43_sign_auth_entry" => ValueClass::Opaque(OpaqueReason::RawAuthEntrySignature),
        _ => ValueClass::ReadOnly,
    };
    match value {
        ValueClass::Value(effects) => {
            ValueClass::Value(effects.with_memo(ClassicMemo::from_policy_args(args)))
        }
        other => other,
    }
}

/// What a value criterion must do with a call.
pub enum ValueGate<'a> {
    /// The value criterion does not apply (a genuinely read-only call).
    NotApplicable,
    /// Size the call against these resolved effects.
    Effects(&'a ValueEffects),
    /// Deny: the effect cannot be sized.
    Deny(DenyReason),
}

/// Returns the value effects a criterion must check, or the reason there are
/// none.
///
/// An opaque call is denied. So is a single call of a tool that moves value but
/// has no resolved effects, because a dispatch site that forgot them must not
/// bypass the criterion. A rule with `allow_opaque_signing` replaces the opaque
/// class before this check.
#[must_use]
pub fn classify_value<'a>(ctx: &'a EvalContext<'_>) -> ValueGate<'a> {
    match &ctx.value {
        ValueClass::Value(effects) => ValueGate::Effects(effects),
        ValueClass::Opaque(_) => {
            if ctx.bundle.is_some() {
                ValueGate::Deny(DenyReason::UnsizableValueEffect {
                    detail: "a multicall call whose value effect the wallet cannot size; only a transfer from the wallet is valued; a value rule matched it without allow_opaque_signing".to_owned(),
                })
            } else {
                ValueGate::Deny(DenyReason::UnsizableValueEffect {
                    detail: format!(
                        "tool '{}' signs opaque material whose value effect cannot be \
                         sized; a value rule matched it without allow_opaque_signing",
                        ctx.tool.name
                    ),
                })
            }
        }
        ValueClass::ReadOnly => {
            if ctx.tool.value_kind == ToolValueKind::MovesValue && ctx.bundle.is_none() {
                ValueGate::Deny(DenyReason::UnsizableValueEffect {
                    detail: format!(
                        "tool '{}' is classified MovesValue but the dispatch site resolved \
                         no value effects; refusing rather than sizing it as read-only",
                        ctx.tool.name
                    ),
                })
            } else {
                ValueGate::NotApplicable
            }
        }
    }
}

/// Maps one inner call of a bundle to its value class.
///
/// A call other than a recognized token transfer is opaque, so a per-inner
/// value criterion denies it unless the rule sets `allow_opaque_signing`.
#[must_use]
pub fn value_class_for_inner(inner: &InnerOpDescriptor) -> ValueClass {
    match inner {
        InnerOpDescriptor::TokenTransfer {
            asset, to, amount, ..
        } => ValueClass::single(ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(*amount),
            asset: Some(asset_normalise(asset)),
            destination: Some(to.clone()),
        }),
        _ => ValueClass::Opaque(OpaqueReason::UnvaluedBundleCall),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use serde_json::json;

    use super::*;
    use crate::profile::caip2::TESTNET_PASSPHRASE;

    #[test]
    fn read_only_and_value_and_opaque_construct_and_compare() {
        let leg = ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(100),
            asset: Some("native".into()),
            destination: Some("GAAA".into()),
        };
        let a = ValueClass::single(leg.clone());
        let b = ValueClass::Value(ValueEffects::new(vec![leg]));
        assert_eq!(a, b);
        assert_ne!(a, ValueClass::ReadOnly);
        assert_ne!(
            ValueClass::Opaque(OpaqueReason::RawTransactionSignature),
            ValueClass::Opaque(OpaqueReason::RawAuthEntrySignature)
        );
    }

    #[test]
    fn value_effects_single_has_exactly_one_leg() {
        let effects = ValueEffects::single(ValueLeg {
            kind: ActionKind::AccountCreation,
            amount: Some(50),
            asset: Some("native".into()),
            destination: None,
        });
        assert_eq!(effects.legs().len(), 1);
        assert_eq!(effects.legs()[0].kind, ActionKind::AccountCreation);
    }

    #[test]
    fn asset_normalise_maps_native_and_xlm_but_preserves_non_native() {
        assert_eq!(asset_normalise("native"), "native");
        assert_eq!(asset_normalise("XLM"), "native");
        assert_eq!(asset_normalise("xlm"), "native");
        let usdc = "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        assert_eq!(asset_normalise(usdc), usdc);
    }

    #[test]
    fn derive_pay_builds_payment_leg_from_authoritative_args() {
        let args = json!({
            "amount_stroops": "1500000000",
            "asset": "native",
            "destination": "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
        });
        let vc = derive_value_class("stellar_pay", &args);
        let ValueClass::Value(effects) = vc else {
            panic!("expected Value, got {vc:?}");
        };
        assert_eq!(effects.legs().len(), 1);
        let leg = &effects.legs()[0];
        assert_eq!(leg.kind, ActionKind::Payment);
        assert_eq!(leg.amount, Some(1_500_000_000_i128));
        assert_eq!(leg.asset.as_deref(), Some("native"));
        assert_eq!(
            leg.destination.as_deref(),
            Some("GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL")
        );
    }

    #[test]
    fn derive_pay_commit_reads_authoritative_args_shape() {
        let args = json!({
            "source": "GAAA",
            "destination": "GBBB",
            "amount_stroops": "500000000",
            "asset": "XLM",
        });
        let vc = derive_value_class("stellar_pay_commit", &args);
        let ValueClass::Value(effects) = vc else {
            panic!("expected Value");
        };
        let leg = &effects.legs()[0];
        assert_eq!(leg.amount, Some(500_000_000_i128));
        // "XLM" normalises to the canonical "native".
        assert_eq!(leg.asset.as_deref(), Some("native"));
    }

    /// A path-payment `authoritative_args` shape (carrying `dest_asset` /
    /// `dest_amount_stroops` alongside the send-side `amount_stroops` /
    /// `asset`) derives TWO legs: a debit `Payment` leg sized from the send
    /// side, and a non-debit `PathPaymentReceive` leg carrying the
    /// destination-side asset/amount for informational/counterparty use.
    #[test]
    fn derive_pay_commit_path_payment_shape_builds_debit_and_receive_legs() {
        let args = json!({
            "source": "GAAA",
            "destination": "GBBB",
            "amount_stroops": "6000000",
            "asset": "XLM",
            "dest_amount_stroops": "5000000",
            "dest_asset": "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
        });
        let vc = derive_value_class("stellar_pay_commit", &args);
        let ValueClass::Value(effects) = vc else {
            panic!("expected Value, got {vc:?}");
        };
        assert_eq!(effects.legs().len(), 2, "must derive exactly two legs");

        let debit = &effects.legs()[0];
        assert_eq!(debit.kind, ActionKind::Payment);
        assert!(debit.kind.carries_debit(), "the send-side leg must debit");
        assert_eq!(debit.amount, Some(6_000_000_i128));
        assert_eq!(debit.asset.as_deref(), Some("native"));
        assert_eq!(debit.destination.as_deref(), Some("GBBB"));

        let receive = &effects.legs()[1];
        assert_eq!(receive.kind, ActionKind::PathPaymentReceive);
        assert!(
            !receive.kind.carries_debit(),
            "the receive-side leg must NOT debit"
        );
        assert_eq!(receive.amount, Some(5_000_000_i128));
        assert_eq!(
            receive.asset.as_deref(),
            Some("USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN")
        );
        assert_eq!(
            receive.destination.as_deref(),
            Some("GBBB"),
            "the recipient is the same account regardless of which asset is debited"
        );
    }

    #[test]
    fn derive_create_account_builds_native_account_creation_leg() {
        let args = json!({
            "starting_balance_stroops": "50000000",
            "destination": "GBBB",
        });
        let vc = derive_value_class("stellar_create_account", &args);
        let ValueClass::Value(effects) = vc else {
            panic!("expected Value");
        };
        let leg = &effects.legs()[0];
        assert_eq!(leg.kind, ActionKind::AccountCreation);
        assert_eq!(leg.amount, Some(50_000_000_i128));
        assert_eq!(leg.asset.as_deref(), Some("native"));
        assert_eq!(leg.destination.as_deref(), Some("GBBB"));
    }

    #[test]
    fn derive_pay_with_malformed_amount_yields_none_amount_leg() {
        let args = json!({ "amount_stroops": "not-a-number", "asset": "native" });
        let vc = derive_value_class("stellar_pay", &args);
        let ValueClass::Value(effects) = vc else {
            panic!("expected Value");
        };
        // Malformed amount collapses to None; the criterion treats a pay/create
        // leg with amount None as unresolvable (error), matching the args path.
        assert_eq!(effects.legs()[0].amount, None);
    }

    #[test]
    fn derive_unknown_tool_is_read_only() {
        let args = json!({ "any": "thing" });
        assert_eq!(
            derive_value_class("stellar_balances", &args),
            ValueClass::ReadOnly
        );
    }

    #[test]
    fn derive_claim_builds_non_debit_claim_leg() {
        // stellar_claim is MovesValue, so it must derive a populated Value (guard),
        // but the leg is a non-debit inbound Claim that caps and counterparty skip.
        let args = json!({ "balance_id": "00000000abcdef" });
        let ValueClass::Value(effects) = derive_value_class("stellar_claim", &args) else {
            panic!("stellar_claim must derive a Value to satisfy the population guard");
        };
        assert_eq!(effects.legs().len(), 1);
        let leg = &effects.legs()[0];
        assert_eq!(leg.kind, ActionKind::Claim);
        assert!(!leg.kind.carries_debit());
        assert_eq!(leg.amount, None);
    }

    #[test]
    fn derive_trustline_builds_non_debit_trustline_leg_with_asset() {
        let args =
            json!({ "asset": "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN" });
        let ValueClass::Value(effects) = derive_value_class("stellar_trustline_commit", &args)
        else {
            panic!("stellar_trustline must derive a Value to satisfy the population guard");
        };
        let leg = &effects.legs()[0];
        assert_eq!(leg.kind, ActionKind::Trustline);
        assert!(!leg.kind.carries_debit());
        assert_eq!(
            leg.asset.as_deref(),
            Some("USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN")
        );
    }

    #[test]
    fn approval_decoded_trustline_commit_preserves_asset() {
        use stellar_xdr::{
            AccountId, AlphaNum4, AssetCode4, ChangeTrustAsset, ChangeTrustOp, Limits, Memo,
            MuxedAccount, Operation, OperationBody, Preconditions, PublicKey, SequenceNumber,
            Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM,
            WriteXdr,
        };
        let issuer = stellar_strkey::ed25519::PublicKey([4; 32]).to_string();
        let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                source_account: MuxedAccount::Ed25519(Uint256([2; 32])),
                fee: 100,
                seq_num: SequenceNumber(1),
                cond: Preconditions::None,
                memo: Memo::None,
                operations: vec![Operation {
                    source_account: None,
                    body: OperationBody::ChangeTrust(ChangeTrustOp {
                        line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                            asset_code: AssetCode4(*b"USDC"),
                            issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([4; 32]))),
                        }),
                        limit: 1_000_000,
                    }),
                }]
                .try_into()
                .unwrap(),
                ext: TransactionExt::V0,
            },
            signatures: VecM::default(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let args = crate::envelope_decode::decode_authoritative_args(
            &envelope,
            "stellar_trustline_commit",
        )
        .unwrap();
        assert!(args.get("asset").is_none());
        let value = derive_value_class("stellar_trustline_commit", &args);
        let leg = value.sole_value_leg().unwrap();
        assert_eq!(leg.asset, Some(format!("USDC:{issuer}")));
        assert!(!leg.kind.carries_debit());

        let args =
            json!({"asset": "native", "asset_code": "USDC", "asset_issuer": issuer.as_str()});
        assert_eq!(
            derive_value_class("stellar_trustline_commit", &args)
                .sole_value_leg()
                .unwrap()
                .asset
                .as_deref(),
            Some("native")
        );
    }

    #[test]
    fn inner_token_transfer_maps_to_payment_leg() {
        let inner = InnerOpDescriptor::TokenTransfer {
            asset: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA".into(),
            from: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".into(),
            to: "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL".into(),
            amount: 1_000_000_000,
        };
        let ValueClass::Value(effects) = value_class_for_inner(&inner) else {
            panic!("token transfer must map to a value leg");
        };
        let leg = &effects.legs()[0];
        assert_eq!(leg.kind, ActionKind::Payment);
        assert_eq!(leg.amount, Some(1_000_000_000_i128));
        assert_eq!(
            leg.asset.as_deref(),
            Some("CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA")
        );
        assert_eq!(
            leg.destination.as_deref(),
            Some("GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL")
        );
    }

    // ── classify_value fail-closed matrix ────────────────────────────────────

    use crate::policy::v1::{EvalContext, PolicyStateStore};
    use crate::policy::{McpToolRegistration, ToolValueKind};
    use crate::profile::schema::Profile;

    fn tool_with_kind(name: &'static str, kind: ToolValueKind) -> crate::policy::ToolDescriptor {
        crate::policy::ToolDescriptor::from_registration(&McpToolRegistration {
            name,
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: kind,
        })
    }

    #[test]
    #[serial_test::serial]
    fn classify_value_value_effects_are_sized() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = tool_with_kind("stellar_pay", ToolValueKind::MovesValue);
        let profile = Profile::builder_testnet("alice", "acct", "n-svc", "n-acct").build();
        let args = json!({});
        let store = PolicyStateStore::new();
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::single(ValueLeg {
                kind: ActionKind::Payment,
                amount: Some(1),
                asset: Some("native".into()),
                destination: None,
            }));
        assert!(matches!(classify_value(&ctx), ValueGate::Effects(_)));
    }

    #[test]
    #[serial_test::serial]
    fn classify_value_moves_value_tool_without_effects_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // A MovesValue tool whose dispatch site resolved ReadOnly is a forgotten
        // population; fail-closed deny rather than a silent pass.
        let tool = tool_with_kind("stellar_blend_lend", ToolValueKind::MovesValue);
        let profile = Profile::builder_testnet("alice", "acct", "n-svc", "n-acct").build();
        let args = json!({});
        let store = PolicyStateStore::new();
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000);
        assert!(matches!(
            classify_value(&ctx),
            ValueGate::Deny(DenyReason::UnsizableValueEffect { .. })
        ));
    }

    #[test]
    #[serial_test::serial]
    fn classify_value_read_only_tool_is_not_applicable() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let tool = tool_with_kind("stellar_balances", ToolValueKind::ReadOnly);
        let profile = Profile::builder_testnet("alice", "acct", "n-svc", "n-acct").build();
        let args = json!({});
        let store = PolicyStateStore::new();
        let ctx = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000);
        assert!(matches!(classify_value(&ctx), ValueGate::NotApplicable));
    }

    #[test]
    #[serial_test::serial]
    fn classify_value_opaque_denies_on_single_tx_and_in_bundle() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::policy::v1::bundle::{BundleStateOverlay, BundleView, InnerOpDescriptor};

        let tool = tool_with_kind("stellar_sep43_sign_transaction", ToolValueKind::OpaqueSign);
        let profile = Profile::builder_testnet("alice", "acct", "n-svc", "n-acct").build();
        let args = json!({});
        let store = PolicyStateStore::new();

        let single = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Opaque(OpaqueReason::RawTransactionSignature));
        assert!(matches!(
            classify_value(&single),
            ValueGate::Deny(DenyReason::UnsizableValueEffect { .. })
        ));

        let inners: Vec<InnerOpDescriptor> = vec![];
        let overlay = BundleStateOverlay::default();
        let view = BundleView {
            inners: &inners,
            overlay: &overlay,
        };
        let bundled = EvalContext::new(&tool, &args, "alice", &profile, &store, 1_700_000_000_000)
            .with_value(ValueClass::Opaque(OpaqueReason::RawTransactionSignature))
            .with_bundle(&view);
        let ValueGate::Deny(DenyReason::UnsizableValueEffect { detail }) = classify_value(&bundled)
        else {
            panic!("opaque bundle call must deny");
        };
        assert_eq!(
            detail,
            "a multicall call whose value effect the wallet cannot size; only a transfer from the wallet is valued; a value rule matched it without allow_opaque_signing"
        );
    }

    #[test]
    fn carries_debit_and_native_debit_classification() {
        assert!(ActionKind::Payment.carries_debit());
        assert!(ActionKind::VaultDeposit.carries_debit());
        assert!(
            ActionKind::Lend.carries_debit(),
            "Blend supply/repay is an outflow"
        );
        assert!(!ActionKind::Claim.carries_debit());
        assert!(!ActionKind::Trustline.carries_debit());
        assert!(
            !ActionKind::VaultWithdraw.carries_debit(),
            "vault withdrawal returns funds; not a spendable-balance debit"
        );
        assert!(
            !ActionKind::LendWithdraw.carries_debit(),
            "Blend withdrawal/borrow returns funds; not a spendable-balance debit"
        );

        let native = ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(1),
            asset: Some("XLM".into()),
            destination: None,
        };
        assert!(
            native.is_native_debit(TESTNET_PASSPHRASE),
            "XLM normalises to native debit"
        );

        let token = ValueLeg {
            kind: ActionKind::Payment,
            amount: Some(1),
            asset: Some("USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN".into()),
            destination: None,
        };
        assert!(
            !token.is_native_debit(TESTNET_PASSPHRASE),
            "a token move is not a native debit"
        );

        let claim = ValueLeg {
            kind: ActionKind::Claim,
            amount: None,
            asset: Some("native".into()),
            destination: None,
        };
        assert!(
            !claim.is_native_debit(TESTNET_PASSPHRASE),
            "an inbound claim is not a debit"
        );
    }

    #[test]
    fn inner_generic_maps_to_opaque() {
        let inner = InnerOpDescriptor::Generic {
            target: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA".into(),
            fn_name: "do_something".into(),
        };
        assert_eq!(
            value_class_for_inner(&inner),
            ValueClass::Opaque(OpaqueReason::UnvaluedBundleCall)
        );
    }
}
