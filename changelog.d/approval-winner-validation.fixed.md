- Validate every retained CLI and MCP approval winner against its durable identity,
  signed payload and applicable intervals. Refuse revoked, consumed, expired or
  ended-link approvals before evidence effects and again at reservation.
  Reread authenticated approval state before reuse. Check a selected recovery
  binding's identity before persisting expiry, preserving foreign bindings.
  An inbox attestation without authenticated consent cannot extend waiting for
  integrated recovery; committed consent retains its execution interval.
  Captured payment intervals still persist an observed recovery binding expiry.
  When an MCP winner is missing, prepare the operation again under a new
  `business_id`.
