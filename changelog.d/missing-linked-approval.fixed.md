- Return `approval.not_found` when CLI or MCP winner validation finds a missing
  or collected linked payload after authenticated status and recovery identity
  checks, including after waiting expiry. Integrated CLI admission runs first
  and preserves its authenticated `approval.expired` refusal. Retries retain
  the committed record and create no replacement approval after restart.
