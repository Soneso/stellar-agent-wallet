- Correct approval storage regression fixtures for version 21 and legacy images.
  Consent fixtures record consent while the linked operation remains live.
  New and repeated consent require a nonterminal linked operation and no approval
  closure marker, including when a receipt predates the waiting expiry.
  Explicit approval origin selects version 21 and preserves its committed floor.
