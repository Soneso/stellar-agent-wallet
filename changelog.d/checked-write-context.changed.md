- The library provides a checked protected-testnet profile context in both builds.
  Checked contexts compare stored protection, all endpoint roles, canonical
  passphrase and credential metadata, and bind oracle enablement to the selected
  profile. Their oracle clients check protected providers before credential reads or
  client construction. Mainnet context construction still refuses without `mainnet-write`.
  Public protected-testnet writes remain unavailable.
