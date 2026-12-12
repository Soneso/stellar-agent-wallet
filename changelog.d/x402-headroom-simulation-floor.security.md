- Protected and mainnet x402 payments count ledger headroom from the highest
  of the `getLatestLedger` read, the unsigned simulation's ledger, and the
  ledgers of the payment library's two readiness checks, before mint and
  after signing. A readiness check that an MCP tool runs before the library
  and the oracle's ledger are not counted. A read from a backend behind any
  counted ledger no longer passes a payment with less than the 6-ledger rule.
