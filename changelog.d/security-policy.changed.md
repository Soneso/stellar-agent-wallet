- The security policy is a short page about supported releases, private
  reporting through GitHub security advisories, coordinated disclosure, and
  scope. Only the latest published release receives security fixes.
- The docs and the skill references describe attestation bindings, the Noop
  engine on mainnet, Ledger passkey consent, and mainnet reservation
  reconciliation as the code implements them.
- The security summary scopes the platform-keyring requirement to running
  `profile enable-mainnet` in any mode and signing mainnet transactions,
  payment authorizations, or SEP-10 challenges.
  The linked concepts explain spending release per limit; audit guidance
  distinguishes recovery commits from receipt projection and MCP from CLI
  synthesized-profile writer checks.
- Accounting-expiry guidance uses stored and admitted windows, retaining any
  longer recorded horizon. Queried windows apply only while exposure remains
  open, and accounting expiry keeps total-budget debits charged.
  Untimed exposure stays counted until checked inclusion or an operator clear
  with `--acknowledge --acknowledge-unbounded`; checked recovery cannot prove
  its non-inclusion. The clear keeps total-budget debits charged.
