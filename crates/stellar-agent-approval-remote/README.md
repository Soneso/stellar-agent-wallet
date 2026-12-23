# stellar-agent-approval-remote

TLS-protected, passkey-authenticated approval from another device.

Standard-testnet authorization checks the live profile allowlist and enrolled operator key.
Mainnet and protected Stellar Testnet require a signed approval origin and leaf SPKI pin.
Signed login and decisions trust current policy credentials alone; the canonical operator store supplies counters.
Preparation and startup reread stored scope, profile identity, enabled remote configuration and RP.
Startup checks the actual TLS bytes and one-shot binding before opening the socket.
An ordinary listener refuses consent after protection is enabled; it requires a restart into signed mode.
Each verified login, approval or rejection enforces the counter once, allowing zero after zero.
Receipt verification and commit do not update counters.

Configure explicit `cert_path` and `key_path` for protected profiles.
Standard testnet alone can provision default certificates.
The SPKI pin hashes the leaf key structure, not the full certificate fingerprint.
The browser separately trusts a public CA or an installed private CA.
Restart after policy signing or certificate replacement; running listeners never reload TLS.
Issuance, renewal automation and TLS-terminating proxies are outside this crate's scope.

Persistent serving uses `approve serve --remote --confirm-remote-exposure`.
Protected testnet uses the signed origin and protected remote admission checks in both builds.
`approve credential enroll --origin-from` enrolls from an unsigned candidate policy.
Signed-origin serving accepts `--no-open` and needs no display or browser opener.
One-shot consent requires enabled remote configuration and prints the signed approval link without a token.
It scopes every route to one entry and closes on completion, cancellation, expiry or interruption.
A one-shot consent or enrollment listener whose socket is occupied reports `approval.listener_busy` and directs the operator to the running inbox.
Persistent serving reports the bind failure as `internal.unexpected_state`.
See the repository's remote approval guide for setup and refusal codes.

## Status

Pre-release alpha. APIs may change between alpha releases without notice.

## License

Apache-2.0. See the repository LICENSE file.

https://github.com/Soneso/stellar-agent-wallet
