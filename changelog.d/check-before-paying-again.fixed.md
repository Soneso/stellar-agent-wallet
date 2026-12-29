- Several refusals and tool descriptions no longer advise to prepare or retry a
  payment before the first attempt is checked. This covers expired and used
  nonces, a commit that no longer matches its preparation or comes too late for
  its deadline, an unknown or missing `business_id`, a transaction that was
  already submitted, a signature that left the wallet, and an approval that is
  gone. The help of `--business-id` says that a repeat on a normal testnet
  profile is a new payment.
