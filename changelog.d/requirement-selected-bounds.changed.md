- Classic preparation selects fresh transaction bounds from effective protection
  requirements. Protected testnet uses a zero minimum and a 120-second deadline;
  standard defaults and actual network identity remain unchanged.
  The public builder adds `with_protection_deadline(requirements)` and retains
  `with_mainnet_deadline()` as the compatible passphrase-selected adapter.
  Stored envelopes and presented deadlines retain their bounds.
  Protected-testnet runtime writes remain latched; existing unsigned CLI pay
  and claim build-only paths retain their prerequisite checks.
