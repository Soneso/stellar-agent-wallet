- Messages that a testnet profile with mainnet protections also receives name mainnet only where they mean mainnet; `mainnet protections` stays the name of the protection level. The error codes stay the same. Update scripts and log filters that match one of these texts:
  - `the mainnet write was refused before submission; nothing was sent`: `the protected write was refused before submission; nothing was sent`
  - `the mainnet write was refused` in an answer about a signed request: `the protected write was refused`
  - `mainnet authorization refused` in the log: `protected authorization refused`
  - `mainnet authorization cleanup failed` in the log: `protected authorization cleanup failed`
  - `the mainnet profile sets no oracle_provider_url; mainnet enablement and mainnet writes require ...`: `the profile sets no oracle_provider_url; enablement and protected writes require ...`
  - `the mainnet profile sets oracle_provider_url without a providers.oracle record; mainnet enablement and mainnet writes require ...`: `the profile sets oracle_provider_url without a providers.oracle record; enablement and protected writes require ...`
  - `mainnet enablement unreadable`: `enablement unreadable`
  - `mainnet signer pin absent`: `signer pin absent`
  - `holds a mainnet enablement nonce`: `holds an enablement nonce`
  - `sign a v2 policy before enabling mainnet`: `sign a v2 policy before enabling the protections`
  - `A Ledger key cannot be enrolled as the mainnet signer`: `A Ledger key cannot be enrolled as the profile's signer`
  - `This pending kind has no mainnet consent path.`: `This pending kind has no passkey consent path.`
  - Details about the protections table of a policy: a key has no `mainnet.` prefix, because it can be in `[protections]` or `[mainnet]`, so `mainnet.approval_credentials must be ...` is `approval_credentials must be ...`; an unknown key reports `unknown key; the table of the mainnet protections accepts ...`; and a text about the table itself names `[protections] or [mainnet]`, as in `the [protections] or [mainnet] table is missing`

  The same wording applies to log messages below `warn`, details of internal errors, details of an inconsistent approval entry, keyring conflicts, help texts, the passkey enrollment page, and the instructions and tool descriptions of the MCP server.
