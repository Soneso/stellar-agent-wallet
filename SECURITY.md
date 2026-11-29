# Security policy

## Supported versions

This project is a pre-1.0 public alpha.
Only the latest published release receives security fixes; older releases are unsupported and get no backports.
Report issues against the latest release or the current source.

## Reporting a vulnerability

Report vulnerabilities through GitHub private security advisories.
Never report a vulnerability in a public issue, discussion, or pull request.

1. Go to the repository [Security tab](https://github.com/Soneso/stellar-agent-wallet/security/advisories).
2. Choose "Report a vulnerability".
3. Submit the advisory.

An advisory includes:

- A description of the vulnerability and its impact.
- Steps to reproduce, including the profile configuration.
- The release tag or source commit, and the output of `stellar-agent --version`.
- Your operating system and architecture.
- Whether you used the CLI or the MCP server, and the keyring backend.
- Your install path: release archive, `cargo binstall`, `cargo install`, or source.
- Relevant inputs, proof of concept, or log excerpts, with secrets redacted.
  A redacted account ID or the SHA-256 digest of an envelope is enough to identify it.

Never include real seeds, private keys, or keyring secrets.

## How reports are handled

Reports follow coordinated disclosure.
The maintainers acknowledge and triage reports in good faith as promptly as possible.
They send updates while they investigate and prepare a fix.
Allow reasonable time for remediation before public disclosure.

## Scope

The following are in scope:

- Signing, submission, or payload release when policy should deny it, require approval, or record it.
- Mainnet signing, payload release, or submission without the required authorization.
- Consent that does not bind the action or terms shown to the operator.
- Audit-log tampering that the documented checks fail to detect.
- Secret material reaching logs, errors, or output.

A prompt injection that only makes the agent request an action the policy allows is not a vulnerability.
A prompt injection that bypasses the policy, approval, or audit controls is a vulnerability.

Defects in the reporter's own keyring backend, operating system, RPC endpoint, or anchor are out of scope.
Attacks requiring the wallet's keyring secrets are out of scope.
The documented limits for code running as the same OS user are also out of scope:

- [Direct keyring access](docs/maintainers/security-internals.md#security-internals), including [keyring-state restoration](docs/maintainers/audit-log-recovery.md#1-tip-anchor-mismatch).
- [Limits of passkey consent](docs/maintainers/security-internals.md#mainnet-presence-consent).
  User verification proves the authenticator's verification ceremony, not that the operator read or understood the transaction.
  A compromised authenticator or browser, or an operator error, can defeat consent.
  The wallet does not certify authenticator hardware.
  A misleading localhost consent page and an exposed owner seed remain risks.
- [Audit-tag forgery by an audit-key holder](docs/maintainers/security-internals.md#keyring-held-tip-anchor) and [loss of unreferenced queued audit rows](docs/maintainers/audit-log-recovery.md#86-queue-under-owner-state).

## Security model summary

- [Key custody](docs/concepts.md#key-custody-and-the-unlock-window) uses the platform keyring by default.
  Running `profile enable-mainnet` in any mode and signing mainnet transactions, payment authorizations, or SEP-10 challenges require the platform keyring; its access controls protect the secrets and trust records stored there.
- The [policy engine](docs/concepts.md#the-policy-engine) allows, denies, or requires operator approval for gated actions.
  Required approvals bind the authorized request.
- [Mainnet consent](docs/maintainers/security-internals.md#mainnet-presence-consent) binds a fresh, user-verified passkey assertion from a credential in the owner-signed policy.
  The CLI and approval inboxes run this ceremony when policy requires approval.
- [Mainnet writes](docs/getting-started.md#mainnet-configurations-and-scope) require the `mainnet-write` build feature and authorization for the action.
  The owner-signed policy binds the primary and oracle hosts; required cross-check witnesses come from the signed oracle host.
- [Submission accounting](docs/concepts.md#v1-engine) keeps the spending it recorded under the profile's policy counted against its limits.
  An endpoint failure, a missing answer, or a reported timestamp alone never releases it.
- The [audit log](docs/concepts.md#the-hash-chained-audit-log) provides tamper evidence through chained entries, keyed tags, and keyring-held anchors.
  Its documented checks and limits define the evidence it provides.
- [Diagnostics](docs/maintainers/security-internals.md#security-internals) across errors, guidance, logs, MCP stderr, and CLI output name the failed check without repeating rejected values.
