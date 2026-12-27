# Deposits and withdrawals

Read when the owner wants to turn money from a bank or cash into an asset on Stellar,
or to pay an asset out.

An anchor is the company that does the exchange. The owner chooses it. Do not present
one from a web search as safe.

1. `stellar_sep6_deposit_info` with the domain of the anchor shows its assets, fees,
   and limits. Tell the owner the fee before you go on.
2. `stellar_sep24_interactive_url` starts the deposit or withdrawal. It needs `jwt`,
   the token of a login at the anchor, and no tool of this wallet gets one there. Ask the
   owner for it before you call. If they have none, they can start on the website of
   the anchor instead.
3. Give the owner `handoff_note` and the address of the page. They fill it in
   themselves, because it asks for personal and bank data. Do not open it.
4. Keep `transaction_id`. It is a number of the anchor, not a transaction hash, so
   `stellar_transaction_status` does not know it. The anchor's page shows the state.

The ready rules of a mainnet profile do not cover step 2 and refuse it with
`policy.deny.no_matching_rule`. The owner can still use the website of the anchor.

**Deposit.** The account needs a trustline for the asset before the money comes. Ask
the owner, then use `stellar_trustline`. If the anchor pays as a claimable balance,
collect it with `stellar_claim`.

**Withdrawal.** The anchor names an address, an amount, and usually a memo. Let the
owner give you all three, then pay in the
[four steps](../SKILL.md#move-money-in-four-steps). The anchor recognizes the payment
by its memo, and without the right one the money can be lost.
