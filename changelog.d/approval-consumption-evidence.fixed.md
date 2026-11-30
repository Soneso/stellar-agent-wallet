- Collect expired pending, attested and rejected approval payloads without
  evidence. Require independent durable consumption evidence for consumed
  tombstones. In `approve gc` off mainnet, accept the protected time floor at
  or past the expiry of a consumed x402 payment, rule, payment or trustline
  approval as that evidence. Insertion pruning accepts only receipt evidence.
  Refuse a restored testnet payment or trustline approval whose
  expiry lies at or below that floor. Preserve replay protection through
  collection, deletion and restoration. Count every retained payload and recovery binding
  toward the 4,096-nonce cap.
