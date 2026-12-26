- `pay` and `stellar_pay` refuse a payment when the endpoint answers the memo
  requirement lookup with the entry of another account or name.
- A send or a confirmation that ends without an outcome reports
  `submission.tx_timeout` with the transaction hash for contract deployment and
  smart-account governance commands too.
- A send answered with `ERROR` and the result of a success reports
  `submission.tx_timeout` with the transaction hash instead of
  `submission.tx_malformed`.
- An underfunded payment names the asset of the payment instead of XLM.
- An endpoint URL whose path or query contains a mainnet name is no longer
  refused as mainnet. The host decides.
- An HTTP 401 or 403 answer to a transaction, health, ledger or simulation read
  reports `network.rpc_credential_refused`. This covers `tx status`,
  `stellar_transaction_status`, `pool init`, `tx receipt clear`,
  `mpp charge authorize`, `mpp settlement reconcile`,
  `stellar_mpp_charge_prepare`, `stellar_mpp_charge_commit`,
  `stellar_mpp_reconcile_transaction`, `stellar_sep47_discover`, and
  `stellar_sep48_preview_invocation`.
- A malformed transaction hash reports `validation.config_invalid`.
- A confirmed transaction without a reported ledger stores no ledger in its
  receipt instead of ledger 0.
- After a refusal that shows the sequence number as unused, the next MCP read no
  longer waits for that number.
- A cross-check answer beyond the length limit reports an invalid answer
  instead of a transport failure.
- A send answered with `ERROR` and the inner result of a fee bump, for a
  transaction that is none, reports `submission.tx_timeout` with the transaction
  hash.
