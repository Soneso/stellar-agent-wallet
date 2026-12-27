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

- [Direct keyring access](docs/security-model.md#what-no-wallet-of-this-kind-stops), including the restoration of an older keyring state.
- [Limits of passkey consent](docs/security-model.md#on-a-protected-profile-an-approval-needs-a-passkey).
  User verification proves the authenticator's verification ceremony, not that the operator read or understood the transaction.
  A compromised authenticator or browser, or an operator error, can defeat consent.
  The wallet does not certify authenticator hardware.
  A misleading localhost consent page and an exposed owner seed remain risks.
- [Audit-tag forgery by an audit-key holder](docs/security-model.md#the-audit-log-shows-tampering), and loss of queued audit rows that no record refers to.

## Security model

[Security model](docs/security-model.md) states what the wallet guarantees, against whom, and where each guarantee ends.
