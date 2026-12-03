- Preserve rule-commit refusal order before attestation-key access.
  Preparation runs without approval store locks. Final validation reads the
  current expiry and clock under both locks before publishing consumption.
- Share read-only rule-toolset grant lookup locks so concurrent approved
  commits install once and the loser reports `policy.approval_consumed`.
  An active install or grant writer returns `toolset.coordination_busy`.
