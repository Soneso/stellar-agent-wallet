//! Terminal rendering of the same lasting facts shown by the consent page.

use std::io::Write;
use stellar_agent_core::approval::{
    ClassicIntent,
    view::{IntentPayloadView, IntentView},
};

pub(crate) fn write(intent: &ClassicIntent, output: &mut impl Write) -> std::io::Result<()> {
    use super::render::escape_for_terminal as esc;
    let view = IntentView::new(intent);
    writeln!(
        output,
        "Chain: {}\nSource: {}\nPolicy: {}\nMemo: {}\nFee at most: {} stroops",
        esc(view.chain_id()),
        esc(view.source()),
        esc(view.policy_digest_short()),
        esc(&view.memo().display()),
        view.fee_at_most_stroops(),
    )?;
    match view.payload() {
        IntentPayloadView::Pay {
            destination,
            asset,
            amount_stroops,
        } => writeln!(
            output,
            "Action: Pay\nDestination: {}\nAsset: {}\nAmount: {amount_stroops} stroops",
            esc(destination),
            esc(asset),
        ),
        IntentPayloadView::CreateAccount {
            destination,
            asset,
            starting_balance_stroops,
        } => writeln!(
            output,
            "Action: Create account\nDestination: {}\nAsset: {}\nStarting balance: {starting_balance_stroops} stroops",
            esc(destination),
            esc(asset),
        ),
        IntentPayloadView::Trustline {
            issuer,
            code,
            limit,
            ..
        } => writeln!(
            output,
            "Action: Trustline\nIssuer: {}\nCode: {}\nLimit: {}",
            esc(issuer),
            esc(code),
            esc(limit),
        ),
        IntentPayloadView::Claim {
            balance_id_strkey,
            asset,
            amount_stroops,
            claimant,
        } => writeln!(
            output,
            "Action: Claim\nBalance ID (ledger entry): {}\nAsset (ledger entry): {}\nAmount (ledger entry): {amount_stroops} stroops\nClaimant (selected source in ledger entry): {}",
            esc(balance_id_strkey),
            esc(asset),
            esc(claimant),
        ),
        IntentPayloadView::ContractPay {
            destination,
            asset,
            amount_stroops,
            explicit_inclusion_bid_stroops,
        } => writeln!(
            output,
            "Action: Contract payment\nDestination: {}\nAsset: {}\nAmount: {amount_stroops} stroops\nInclusion bid: {}",
            esc(destination),
            esc(asset),
            explicit_inclusion_bid_stroops.map_or_else(
                || "chosen by the wallet".to_owned(),
                |bid| format!("{bid} stroops")
            ),
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test assertions")]
mod tests {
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
            super::write(&intent, &mut out).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.contains("Action: Claim\nBalance ID (ledger entry): B"),
                "{text}"
            );
            assert!(text.contains("Amount (ledger entry): 71 stroops"), "{text}");
            assert!(
                text.contains(&format!(
                    "Claimant (selected source in ledger entry): {source}"
                )),
                "{text}"
            );
            let asset = match asset {
                IntentAsset::Native => "XLM".into(),
                IntentAsset::Issued { code, issuer } => format!("{code}:{issuer}"),
            };
            assert!(
                text.contains(&format!("Asset (ledger entry): {asset}")),
                "{text}"
            );
            assert!(text.contains("Fee at most: 500 stroops"), "{text}");
        }
    }
}
