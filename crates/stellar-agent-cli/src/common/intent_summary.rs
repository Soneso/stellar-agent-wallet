//! Prints a stored intent in the terminal.

use super::render::escape_for_terminal as esc;
use std::io::Write;
use stellar_agent_core::amount::amount_with_stroops;
use stellar_agent_core::approval::{
    ClassicIntent,
    view::{IntentPayloadView, IntentView},
};
use stellar_agent_core::envelope_decode::{ClassicOperation, ClassicSummary};

/// The labeled fee parts of a contract payment. Every other operation has none.
pub(crate) fn contract_fee_parts(summary: &ClassicSummary) -> Vec<(&'static str, String)> {
    let ClassicOperation::SacTransfer {
        inclusion_fee_stroops,
        resource_fee_stroops,
        ..
    } = &summary.operation
    else {
        return Vec::new();
    };
    let part = |fee: &Option<u32>| {
        fee.map_or_else(|| "unknown".to_owned(), |fee| format!("{fee} stroops"))
    };
    vec![
        ("Simulated fee", part(&Some(summary.fee_stroops))),
        ("Inclusion fee", part(inclusion_fee_stroops)),
        ("Resource fee", part(resource_fee_stroops)),
    ]
}

/// The amount of a classic asset in units and in stroops, escaped for the terminal.
///
/// The code alone can imitate another asset, so a caller also shows the full asset.
pub(crate) fn stroop_amount(amount_stroops: impl Into<i128>, asset: &str) -> String {
    esc(&amount_with_stroops(amount_stroops.into(), asset))
}

/// Writes the facts of `intent`: first what the owner compares with their request, then the chain,
/// the source, the policy and the fees.
///
/// For a contract payment, `envelope` adds the fee parts of the envelope that was presented with
/// it. Every stored text is escaped for the terminal.
pub(crate) fn write(
    intent: &ClassicIntent,
    envelope: Option<&ClassicSummary>,
    output: &mut impl Write,
) -> std::io::Result<()> {
    let view = IntentView::new(intent);
    let (action, amount, asset, address) = match view.payload() {
        IntentPayloadView::Pay {
            destination,
            asset,
            amount_stroops,
        } => (
            "Pay",
            format!("Amount: {}", stroop_amount(*amount_stroops, asset)),
            format!("Asset: {}", esc(asset)),
            format!("Destination: {}", esc(destination)),
        ),
        IntentPayloadView::CreateAccount {
            destination,
            asset,
            starting_balance_stroops,
        } => (
            "Create account",
            format!(
                "Starting balance: {}",
                stroop_amount(*starting_balance_stroops, asset)
            ),
            format!("Asset: {}", esc(asset)),
            format!("Destination: {}", esc(destination)),
        ),
        IntentPayloadView::Trustline {
            issuer,
            code,
            limit,
            ..
        } => (
            "Trustline",
            format!("Limit: {}", esc(limit)),
            format!("Code: {}", esc(code)),
            format!("Issuer: {}", esc(issuer)),
        ),
        IntentPayloadView::Claim {
            balance_id_strkey,
            asset,
            amount_stroops,
            claimant,
        } => (
            "Claim",
            format!(
                "Amount (ledger entry): {}",
                stroop_amount(*amount_stroops, asset)
            ),
            format!("Asset (ledger entry): {}", esc(asset)),
            format!(
                "Balance ID (ledger entry): {}\nClaimant (selected source in ledger entry): {}",
                esc(balance_id_strkey),
                esc(claimant)
            ),
        ),
        IntentPayloadView::ContractPay {
            destination,
            asset,
            amount_stroops,
            ..
        } => (
            "Contract payment",
            format!("Amount: {}", stroop_amount(*amount_stroops, asset)),
            format!("Asset: {}", esc(asset)),
            format!("Destination: {}", esc(destination)),
        ),
    };
    writeln!(
        output,
        "Action: {action}\n{amount}\n{asset}\n{address}\nMemo: {}\n\
         Chain: {}\nSource: {}\nPolicy: {}\nFee at most: {} stroops",
        esc(&view.memo().display()),
        esc(view.chain_id()),
        esc(view.source()),
        esc(view.policy_digest_short()),
        view.fee_at_most_stroops(),
    )?;
    if let IntentPayloadView::ContractPay {
        explicit_inclusion_bid_stroops,
        ..
    } = view.payload()
    {
        writeln!(
            output,
            "Inclusion bid: {}",
            explicit_inclusion_bid_stroops.map_or_else(
                || "chosen by the wallet".to_owned(),
                |bid| format!("{bid} stroops")
            ),
        )?;
        for (label, fee) in envelope.map(contract_fee_parts).unwrap_or_default() {
            writeln!(output, "{label}: {fee}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test assertions")]
mod tests {
    /// The terminal text of a payment: what the owner compares stands before
    /// the chain, the source, the policy and the fee.
    #[test]
    fn a_payment_shows_its_amount_and_asset_before_the_chain_facts() {
        use stellar_agent_core::approval::{
            ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact,
        };
        let source = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        let destination = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        for (code, amount_stroops, amount) in [
            ("USDC", 2_000_000_000, "200 USDC (2000000000 stroops)"),
            ("USDC", 1, "0.0000001 USDC (1 stroops)"),
            // The code of the native asset, issued by an account.
            ("XLM", 2_000_000_000, "200 XLM (2000000000 stroops)"),
        ] {
            let intent = ClassicIntent::new(
                IntentBase::new(
                    "stellar:testnet".into(),
                    source.into(),
                    [1; 32],
                    500,
                    MemoFact::Id(7),
                )
                .unwrap(),
                IntentPayload::Pay {
                    destination: destination.into(),
                    asset: IntentAsset::Issued {
                        code: code.into(),
                        issuer: source.into(),
                    },
                    amount_stroops,
                },
            )
            .unwrap();
            let mut out = Vec::new();
            super::write(&intent, None, &mut out).unwrap();
            assert_eq!(
                String::from_utf8(out).unwrap(),
                format!(
                    "Action: Pay\nAmount: {amount}\nAsset: {code}:{source}\n\
                     Destination: {destination}\nMemo: id 7\nChain: stellar:testnet\n\
                     Source: {source}\nPolicy: 01010101...01010101\nFee at most: 500 stroops\n"
                )
            );
        }
    }

    #[test]
    fn claim_labels_identify_exact_ledger_facts() {
        use stellar_agent_core::approval::{
            ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact,
        };
        let source = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        for asset in [
            IntentAsset::Native,
            IntentAsset::Issued {
                code: "UsD".into(),
                issuer: source.into(),
            },
        ] {
            let intent = ClassicIntent::new(
                IntentBase::new(
                    "stellar:testnet".into(),
                    source.into(),
                    [1; 32],
                    500,
                    MemoFact::None,
                )
                .unwrap(),
                IntentPayload::Claim {
                    balance_id: format!("00000000{}", "ab".repeat(32)),
                    claimant: source.into(),
                    asset: asset.clone(),
                    amount_stroops: 71,
                },
            )
            .unwrap();
            let mut out = Vec::new();
            super::write(&intent, None, &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("\nBalance ID (ledger entry): B"), "{text}");
            assert!(
                text.contains(&format!(
                    "Claimant (selected source in ledger entry): {source}"
                )),
                "{text}"
            );
            let (code, asset) = match asset {
                IntentAsset::Native => ("XLM".to_owned(), "XLM".to_owned()),
                IntentAsset::Issued { code, issuer } => (code.clone(), format!("{code}:{issuer}")),
            };
            assert!(
                text.starts_with(&format!(
                    "Action: Claim\nAmount (ledger entry): 0.0000071 {code} (71 stroops)\n\
                     Asset (ledger entry): {asset}\n"
                )),
                "{text}"
            );
            assert!(text.contains("Fee at most: 500 stroops"), "{text}");
        }
    }
}
