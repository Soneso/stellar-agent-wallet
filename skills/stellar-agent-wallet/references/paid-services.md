# Paid services: x402 and MPP

Read when a service answers "402 Payment Required", or the owner wants to use a
service that charges per request.

The price and the recipient come from the service. Before the first payment, tell the
owner what it costs and who gets the money. Ask again when either one changes. If the
owner gave you a budget for the service, add up what you spend and stay within it.

## x402

1. The 402 answer holds a list `accepts`. Choose the entry with `scheme` `exact`, the
   network of the wallet, and `extra.areFeesSponsored` `true`. x402 writes
   `stellar:pubnet` for mainnet, but your `chain_id` stays `stellar:mainnet`. If no
   entry fits, this wallet cannot pay the service.
2. Check the price. `amount` is in the smallest unit: `"100000"` is 0.01 USDC. `asset`
   is the contract of the token. For USDC on mainnet, it is
   `CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75`.
3. Call `stellar_x402_create_payment` with a new `business_id` and this one entry as
   text, not the whole answer. If the owner wants proof of who runs the service, use
   `stellar_x402_authenticated_payment` with the domain from the owner. Look at
   `payto_anchored` in its answer before you go on. `not_anchored` means that the
   service does not list this recipient as its own. The payment is already signed then,
   but not sent: keep it to yourself, and ask the owner whether to send it.
4. If the answer holds `approval`, wait for the owner as
   [SKILL.md](../SKILL.md#the-payment-waits-for-approval) says. Then repeat the same
   call with `approval_nonce`.
5. Send your HTTP request again, once, with `paymentSignature` as the header
   `PAYMENT-SIGNATURE`. After an authenticated payment, also send `authorization` as the
   header `Authorization`. Send both only to this service, and do not show or log them,
   because whoever has them can use them.
6. Give the header `PAYMENT-RESPONSE` of the reply to `stellar_x402_parse_receipt`.
   The receipt is only the word of the service, so check its transaction hash with
   `stellar_transaction_status`.

The service, not the wallet, sends the payment. So count every signed payment as
spent. After an error, a timeout, or a reply without a receipt, the money can still
leave the account. Do not sign a second payment, however long you have waited, until you
know both of these:

- **The signature has expired.** If the error holds
  `error.details.signature_expiration_ledger`, compare it with `latest_ledger` from
  `stellar_fee_stats`. It has expired once `latest_ledger` is higher.
- **The first payment did not arrive.** After that, the owner looks for it in a public
  Stellar explorer.

A successful answer of the wallet does not show the expiration ledger. If you cannot
establish both, the outcome stays open. Say so, and let the owner decide.

If the code is `policy.deny.counterparty_denied`, the rules do not list the recipient.
Give the owner the whole address, and ask them to compare it with the website of the
service. They can then
[allow it](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/rules.md#allow-a-recipient).

## MPP

MPP works only on a testnet profile without protections.

1. Call `stellar_mpp_charge_prepare` with the challenge of the service. Keep
   `authorization_id`, because every later step needs it.
2. If the answer holds `approval_id`, wait for the owner.
3. Call `stellar_mpp_charge_commit`. It takes no approval id. Its `expires_at_unix_ms`
   is `nonce_expires_at_unix_ms` of the preparation, not `expires_at_unix`.
4. Send the credential once, with the request that the challenge was for.
5. Store the receipt with `stellar_mpp_record_receipt`. Then give its `reference` to
   `stellar_mpp_reconcile_transaction` as the transaction hash. Only the outcome
   `settled` means paid.

After any error, ask `stellar_mpp_authorization_status` first. Unless the status is
`prepared`, `approval_pending`, or `ready`, do not prepare or pay again: the service
may already hold a valid payment.
