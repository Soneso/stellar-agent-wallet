- Validate and preserve presented deadlines in protected classic MCP envelope
  rebuilds in both builds. Keep standard rebuild compatibility, actual-chain
  identity, nonce binding, and the protected-testnet public write latch.
- Select the trustline envelope commit's signed fee check by effective protection:
  protected checks follow policy and attestation, and standard checks precede source reads.
- Return the nonce-expiry business response for claim commit builder failures,
  matching the other classic commits. Claim preparation keeps its protocol errors.
