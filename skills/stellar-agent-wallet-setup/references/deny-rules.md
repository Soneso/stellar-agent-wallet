# Deny rules

Read when the owner agreed that you take the administration commands away from yourself.

These are the rules for Claude Code. Add them to `permissions.deny` in `~/.claude/settings.json`,
and keep what is already there. If the owner wants them for one folder only, use
`.claude/settings.local.json` in that folder. If Claude Code refuses to let you write the file, try
no other way: give the owner the full list and the full path of the file, and let them add it.

The rules cover approvals, the lift of a stop, keys, rules, the setup of the profile, the repair of
the log, the closing and deletion of payment records, toolsets, and `pool init`, which pays without a
check of the rules. Each command stands there twice, because `stellar agent` starts the same program.

```json
{
  "permissions": {
    "deny": [
      "Bash(stellar-agent accounts generate-key *)",
      "Bash(stellar agent accounts generate-key *)",
      "Bash(stellar-agent approve *)",
      "Bash(stellar agent approve *)",
      "Bash(stellar-agent profile resume *)",
      "Bash(stellar agent profile resume *)",
      "Bash(stellar-agent profile enroll-signer *)",
      "Bash(stellar agent profile enroll-signer *)",
      "Bash(stellar-agent profile enroll-owner-key *)",
      "Bash(stellar agent profile enroll-owner-key *)",
      "Bash(stellar-agent profile bind-signer *)",
      "Bash(stellar agent profile bind-signer *)",
      "Bash(stellar-agent profile enable-protections *)",
      "Bash(stellar agent profile enable-protections *)",
      "Bash(stellar-agent profile enable-mainnet *)",
      "Bash(stellar agent profile enable-mainnet *)",
      "Bash(stellar-agent profile enroll-rpc-credential *)",
      "Bash(stellar agent profile enroll-rpc-credential *)",
      "Bash(stellar-agent profile sign-policy *)",
      "Bash(stellar agent profile sign-policy *)",
      "Bash(stellar-agent profile rotate-nonce-key *)",
      "Bash(stellar agent profile rotate-nonce-key *)",
      "Bash(stellar-agent profile rotate-attestation-key *)",
      "Bash(stellar agent profile rotate-attestation-key *)",
      "Bash(stellar-agent profile rotate-audit-key *)",
      "Bash(stellar agent profile rotate-audit-key *)",
      "Bash(stellar-agent profile rotate-counterparty-key *)",
      "Bash(stellar agent profile rotate-counterparty-key *)",
      "Bash(stellar-agent counterparty rotate-hmac-key *)",
      "Bash(stellar agent counterparty rotate-hmac-key *)",
      "Bash(stellar-agent profile rotate-policy-state-key *)",
      "Bash(stellar agent profile rotate-policy-state-key *)",
      "Bash(stellar-agent profile reset-window-state *)",
      "Bash(stellar agent profile reset-window-state *)",
      "Bash(stellar-agent profile reset-mpp-state *)",
      "Bash(stellar agent profile reset-mpp-state *)",
      "Bash(stellar-agent pool init *)",
      "Bash(stellar agent pool init *)",
      "Bash(stellar-agent credentials add-passkey *)",
      "Bash(stellar agent credentials add-passkey *)",
      "Bash(stellar-agent credentials delete *)",
      "Bash(stellar agent credentials delete *)",
      "Bash(stellar-agent audit reanchor *)",
      "Bash(stellar agent audit reanchor *)",
      "Bash(stellar-agent audit acknowledge-outbox-loss *)",
      "Bash(stellar agent audit acknowledge-outbox-loss *)",
      "Bash(stellar-agent audit bind-carriers *)",
      "Bash(stellar agent audit bind-carriers *)",
      "Bash(stellar-agent tx receipt clear *)",
      "Bash(stellar agent tx receipt clear *)",
      "Bash(stellar-agent mpp state prune *)",
      "Bash(stellar agent mpp state prune *)",
      "Bash(stellar-agent toolsets pack *)",
      "Bash(stellar agent toolsets pack *)",
      "Bash(stellar-agent toolsets install *)",
      "Bash(stellar agent toolsets install *)",
      "Bash(stellar-agent toolsets uninstall *)",
      "Bash(stellar agent toolsets uninstall *)",
      "Bash(stellar-agent profile init *)",
      "Bash(stellar agent profile init *)",
      "Bash(stellar-agent profile delete *)",
      "Bash(stellar agent profile delete *)",
      "Bash(stellar-agent profile apply-fragment *)",
      "Bash(stellar agent profile apply-fragment *)",
      "Bash(stellar-agent profile policy add-counterparty *)",
      "Bash(stellar agent profile policy add-counterparty *)",
      "Bash(stellar-agent profile policy set-limit *)",
      "Bash(stellar agent profile policy set-limit *)"
    ]
  }
}
```

Leave `stellar-agent profile halt` out, so that you can always stop.
