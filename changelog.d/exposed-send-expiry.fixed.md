- Keep exposed submissions unresolved when a send deadline or pre-send check
  refuses, including signing intents without a durable identity. Retain recorded
  receipts, reservations, pending audit rows and spent approvals for recovery.
  Repair approval consumption from exposure evidence on testnet and mainnet;
  leave durably unsent attempts unconsumed. Mainnet classic `sent_outcome_unknown`
  operations require checked outcome or non-inclusion evidence, or an explicit
  operator clear.
  On mainnet, an eligible `tx receipt clear --acknowledge` cancels the unknown
  operation whose authenticated exposure names the cleared receipt's envelope,
  after clearing that receipt; a transaction hash alone selects no operation.
  Untimed holds on every network, and on mainnet eligible sent untimed receipts
  or untimed `sent_outcome_unknown` operations without a hold, also require
  `--acknowledge-unbounded`. Cancellation commits an
  `unknown` native release at the time bound, or unconditionally when untimed.
  The receipt remains. Unlinked untimed window entries stop counting, and only
  then does the clear report `reservation_released: true`; a hold that accounting
  expiry ends during the clear reports `false`. Bounded entries keep
  their accounting horizon. Classified bound signed-intent window legs count
  through witnessed ledger expiry plus their admitted window, extended by longer
  queried windows; a timelock schedule also needs its terminal witness. Intents
  without an authenticated purpose or execution bound never close and count
  indefinitely. Total-budget debits and any pending audit row
  remain, and approval is not restored. A refused transition preflight changes
  nothing; an interrupted cancellation finishes on a rerun with the required flags.
  An interrupted untimed clear without a remaining hold resumes on its
  authenticated clear row and reports that row's `reservation_released`.
  A `pending` or `ambiguous` receipt, recovered or not, still passes the
  applicable endpoint, oracle and orphan-retention checks before that resume.
  A recovered receipt that records `success` resumes its interrupted clear
  without them.
