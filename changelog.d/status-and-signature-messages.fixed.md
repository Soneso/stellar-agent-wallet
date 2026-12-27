- `stellar-agent tx status` says why it cannot settle a payment, for example because the
  running MCP server uses the audit log. `recovery.refusal` has the new field `message`.
- `policy.owner_signature_invalid` says that the policy file does not match its signature and
  how to go on.
