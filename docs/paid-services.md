# Paid services

After this page, you can let your agent pay for web services that charge per
request. There are two ways, and the service decides which one it offers.

| | x402 | MPP (Machine Payments Protocol) |
|---|---|---|
| How it works | The service answers "payment required" with a price. The agent signs one payment for this price and asks again. | The service asks for one charge, and the agent authorizes it. |
| Who pays the network fee | The service | The service |
| Where it works | Testnet and mainnet | Testnet only |

## What you allow

Every [preset](rules.md#choose-a-preset) covers x402, with the same limits as normal
payments and one common count. The recipient is the address that the service names.
So either [allow that address](rules.md#allow-a-recipient), or choose an `api`
preset with an unlisted budget. MPP is not in the presets; use a testnet profile
that checks no rules, as in
[Getting started](getting-started.md#3-create-a-test-profile).

If a payment waits for you, the approval page shows the recipient. It can also show
the domain that the service proved. "Unauthenticated" means that the service proved
nothing: compare the address with one from the website of the service.

## What to know before you pay

- You pay before you get something. The wallet cannot check whether the answer is
  worth it, and there is no refund.
- After an error with x402, the signed payment can still go through until its
  signature expires, usually within five minutes. Let the agent pay again only when
  it has checked that the signature has expired, and you do not find the payment in a
  public Stellar explorer. An unchanged balance alone proves nothing.
- A receipt from the service is only its own claim. For MPP, this checks on the
  network whether the payment took place. It reads the transaction hash from a file:

  ```bash
  stellar-agent mpp settlement reconcile --profile trial --authorization-id ID --reference-file hash.txt
  ```
