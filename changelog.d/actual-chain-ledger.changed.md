- Apply durable authorization minting, claims, consumption and accounting to
  the profile's actual Stellar chain in both builds. Reject mismatched or
  unsupported profile passphrases before ledger and pending-write effects,
  and validate them during inspection and hydration. Storage receipts grant
  no signing authority; protected-testnet execution remains unavailable.
- Preserve protected integrity and reset authority checks in either build.
  Precommit refusals preserve committed state. A persistence failure can leave
  a prepared image; readers accept only an image matching the committed counter.
