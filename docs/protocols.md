# Protocols and integrations

See [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This page lists the Stellar ecosystem protocols and venues the wallet speaks, what it does on each, and the deliberate refusals that keep an autonomous agent safe.

Three principles shape every integration:

- Privacy-first. The wallet does not transmit KYC fields, does not log argument values (only key names in the [audit log](concepts.md#the-hash-chained-audit-log)), and hands interactive flows back to the operator rather than scraping them.
- Fail-closed. Validation refuses on any failed check rather than proceeding on a guess. Unknown discriminants, ambiguous tokens, missing slippage floors, and stale oracle reads are refused before signing.
- Never auto-submit untrusted requests. Inbound requests (a SEP-7 URI, a contract invocation) are parsed into a preview for the operator and policy engine. The wallet does not sign or submit on a dApp's behalf without going through the policy engine and [approval spine](concepts.md#the-approval-spine).

The scope table defines mainnet admission for each build configuration. Public SEP-43 signing and generic SEP-45 and SEP-53 signing are excluded on mainnet in every build. Wallet entry guards use `network.mainnet_write_forbidden`; library refusals retain their namespaced codes. The wallet guard covers `mpp charge authorize` and all four MPP write tools. Other `mpp` commands and the status tool use `mpp.network_forbidden`. See the [submit-layer contract](maintainers/security-internals.md#ordinary-submission-order) for network binding and authorized submission.

## SEP protocols

### SEP-7: `web+stellar:` URI parsing

- Spec: SEP-7 (`sep-0007.md`).
- Capability: Parses an inbound `web+stellar:tx?...` or `web+stellar:pay?...` URI from an untrusted dApp into a structured preview, and optionally verifies the dApp's origin-domain signature.
- Side: Client/wallet (receiving side). Surfaced as the `stellar_sep7_parse_uri` MCP tool.
- Refusals and constraints:
  - Never signs a URI, never auto-POSTs to a `callback` endpoint, never auto-submits.
  - Origin-domain signature verification always fetches a fresh `stellar.toml`; it is never cached.
  - A URI with any parameter after `signature`, a trailing `&` included, or with a percent-encoded `signature` name, refuses with `sep7.invalid_param_value`; the verified payload therefore covers every parameter the preview shows.
  - A `tx` or `pay` URI whose decoded `msg` exceeds 300 Unicode scalar values refuses with `sep7.msg_too_long`. The limit counts scalar values.
  - A `tx` URI with more than seven levels of nested `chain` refuses with `sep7.too_many_chain_levels`. The first nested URI is level one.
  - The preview shows `origin_domain` only when `signature_status` is `verified`. In every other state it is `null`, because anyone can write a domain into a link.
  - A `pay` destination is a G or M account, or a federation address `name*domain` with a public domain. The name holds no white space, control character, `,`, `<`, or `>`. Any other destination refuses with `sep7.invalid_param_value`.
  - An `asset_issuer` without an `asset_code`, or with the code `XLM`, refuses with `sep7.invalid_param_value`.
  - Stateless with no replay protection: SEP-7 signatures carry no nonce or timestamp, so idempotency is the operator/host's responsibility.

### SEP-10: Stellar Web Authentication

- Spec: SEP-10 version 3.4.1.
- Capability: Client-side Web Auth: fetch the challenge transaction, run the full 13-point challenge validation, and submit the signed challenge to obtain a JWT session. A per-request ephemeral ed25519 key flow is also provided.
- Side: Client side (obtains a JWT session from an anchor or server).
- Refusals and constraints:
  - Challenge validation is fail-closed on every check.
  - Successful challenge and token answers are capped at 64 KiB (65,536 bytes); larger answers are refused.
  - The server-issued JWT signature is not verified by the client; the JWT is trusted via TLS.
  - Ephemeral keys are generated fresh per call from the OS RNG and zeroized on drop.
  - Ordinary ephemeral authentication refuses a mainnet passphrase before key generation. Mainnet challenge signing requires the authorized completion used by bound x402 identity authentication.
  - `auth_with_ephemeral_key` refuses mainnet before generating an ephemeral key. The ordinary SEP-10 signing entry refuses a mainnet passphrase with `sep10.mainnet_signing_forbidden`.
  - `sign_challenge_for_test` exists only with the `test-helpers` feature and signs with a caller-supplied key. It refuses mainnet before signing.
  - `prepare_ephemeral_auth` generates the ephemeral key, fetches and validates the challenge, and seals its digest and validated network before authorization. It does not sign the challenge.
  - `web_auth_domain_for_endpoint` derives the web-auth domain from the endpoint's host.
  - `Sep10Client::new` accepts only an HTTPS endpoint on a public domain without a user name or password; any other endpoint refuses with `sep10.invalid_web_auth_endpoint`. A host name that resolves to a private or reserved address refuses with `sep10.http_error`.
  - The challenge must name the requested account and memo, and no memo when none is requested. Otherwise `fetch_challenge` refuses with `sep10.challenge_request_mismatch`. The authorized completion checks the account again before signing.
  - The session must name exactly the ephemeral account. A token for `ACCOUNT:MEMO` refuses with `sep10.session_account_mismatch`.
  - A challenge answer for another network refuses with `sep10.network_passphrase_mismatch`. An answer without `network_passphrase` is accepted; the server signature binds the network.
  - `complete_ephemeral_auth_authorized` consumes the prepared challenge and checks it against the message-use receipt before signing and submitting it. It accepts a Testnet receipt in both builds. A Mainnet receipt requires `mainnet-write`.
  - `sep10.protected_authorization_refused` reports that the authorized SEP-10 completion refused before submitting a signed challenge.

### SEP-24 and SEP-6: anchor deposit/withdraw

- Spec: SEP-6 (discovery) and SEP-24 (interactive).
- Capability:
  - SEP-6 discovery is `GET {transfer_server}/info` only: it reads the anchor's capability set and `authentication_required` flags.
  - SEP-24 interactive obtains the anchor's interactive deposit/withdraw URL via `POST .../transactions/{op}/interactive` (using a SEP-10 or SEP-45 JWT supplied by the caller) and returns that URL to the operator for browser hand-off. It works only on standard testnet.
- Side: Client side, privacy-first. Surfaced as the `stellar_sep6_deposit_info` and `stellar_sep24_interactive_url` MCP tools.
- Refusals and constraints:
  - Structurally incapable of calling `/deposit`, `/withdraw`, `/deposit-exchange`, `/withdraw-exchange`, `/customer` (SEP-12), `/fee`, or `/transaction(s)`.
  - Transmits no SEP-9 KYC field.
  - Does not auto-open, scrape, or follow the SEP-24 interactive URL.
  - Refuses an interactive URL that is not HTTPS or carries a user name or password, with `anchor.sep24_invalid_interactive_url`.
  - Returns an interactive URL on a host outside the anchor domain with a hand-off note that names the host. SEP-24 sets no rule for the host.
  - Does not perform the SEP-10/SEP-45 authentication itself; the caller supplies an opaque JWT string.
  - Same-domain SSRF bind: the resolved `TRANSFER_SERVER*` host must equal the operator-typed anchor domain or be a subdomain of it. The anchor domain is validated as a public FQDN first.
  - A host name that resolves to a private or reserved address refuses with `anchor.fetch_failed`.
  - An anchor whose stellar.toml declares another network than `chain_id` refuses with `sep24.chain_anchor_network_mismatch`, before `GET /info` and before the interactive session. A direct URL or a file without `NETWORK_PASSPHRASE` passes, and `warnings` says that the network was not checked.

### SEP-29: memo-required accounts

- Spec: SEP-29 (`sep-0029.md`).
- Capability: Before a classic payment is signed, reads the destination account's `config.memo_required` data entry. Only the value ASCII `1` requires a memo; an absent entry, an absent account, or any other value requires none, and another value logs a warning that carries its length and never its bytes.
- Side: Payer side. Applies to CLI `pay` in every stage and to the MCP `stellar_pay` and `stellar_pay_commit` tools.
- Refusals and constraints:
  - A payment without a memo to a G account whose entry requires one refuses with `validation.memo_required` before signing. The full pipeline and `--build-only` refuse before the envelope is built; `--sign-only` and `--submit-only` refuse before signing or sending.
  - A text, id, hash, or return memo reads nothing. An M destination reads nothing either: the payment carries its mux id, and a signed `memo_binding` on its G base still applies.
  - A failed read of the entry refuses with the read's own code; the check never passes on a read error.
  - When a cross-check witness is required, the oracle re-reads the flag, and a different answer refuses with `network.rpc_divergence`.
  - Only the on-chain data entry is read. A memo hint in the destination's `stellar.toml` is not consulted.

### SEP-43: Wallet Protocol (message and transaction signing)

- Spec: SEP-43 version 1.2.1.
- Capability: Agent-side `ModuleInterface` dispatch over five methods: `get_address`, `sign_transaction`, `sign_auth_entry`, `sign_message`, `get_network`. The library module reports errors with the spec's wire codes in the `{ code, message, ext? }` JSON shape. The MCP tools return them as `sep43.*` codes in the standard envelope.
- Side: Agent/wallet (signer) side. Surfaced as six MCP tools: one per method (`stellar_sep43_get_address`, `stellar_sep43_sign_transaction`, `stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_message`, `stellar_sep43_get_network`) and `stellar_sep43_sign_and_submit_transaction`, which signs and submits.
- Refusals and constraints:
  - Does not implement the optional `submit`/`submitUrl` options of `signTransaction`; `sign_transaction` returns the transaction signed and never submits it. The separate `stellar_sep43_sign_and_submit_transaction` tool submits through the profile's RPC endpoint.
  - The two MCP transaction tools decide each payment of the transaction under its payment tool's policy rule before signing, and read the wallet and recipient accounts over the profile's RPC endpoint for that decision. They also read the signer set of each other operation source and count its operations only when the set lists the wallet key. The MCP auth-entry tool decides each token transfer its signer's account authorizes under the `stellar_pay_commit` rule and reads the same accounts when the entry holds such a transfer. The library `ModuleInterface` itself evaluates no policy; its `validate_soroban_auth_entry` runs the auth-entry input checks without a signer.
  - No multi-signer quorum. `sign_auth_entry` signs the base64 `HashIdPreimage` of a single-signer authorization entry with one ed25519 G-key and returns the raw signature; the requester assembles the credentials. Both Soroban authorization preimage types are signed for the wallet's own G-key: envelope type 9 (`SorobanAuthorization`) and envelope type 10 (`SorobanAuthorizationWithAddress`, CAP-71). The preimage does not carry the credential arm: a type 10 preimage is signed only when it is bound to the signing key's `ScAddress::Account`, whichever credential type the entry uses, and a preimage bound to any other address is refused with `sep43.invalid_address`. Every other preimage case is refused with `sep43.malformed_auth_entry`, and bytes that are not the canonical XDR encoding with `sep43.invalid_xdr`.
  - The five-method module opens no HTTP/HTTPS connections; interop is stdio via MCP only.

### SEP-45: Web Authentication for Contract Accounts

- Spec: SEP-45 version 0.1.1.
- Capability: Client-side Web Auth for contract (C-) accounts: fetch the challenge, validate the authorization entries, and submit the signed challenge to obtain a JWT session. Both an ephemeral-key flow and a persistent-signer flow are provided.
- Side: Client side (obtains a SEP-45 JWT session).
- Refusals and constraints:
  - Fail-closed on any validation step. Steps 1 through 12 of the 13-point validation are enforced; step 13 (footprint `read_write` keys) is deferred because it requires simulation results unavailable at challenge-fetch time.
  - Successful challenge and token answers are capped at 64 KiB (65,536 bytes); larger answers are refused.
  - The JWT signature is not verified; the JWT is trusted via TLS.
  - HTTPS-only floor enforced at the transport layer.
  - Does not access the keyring or wallet seed (pure decode and validate). The ephemeral path suits only contracts that accept the ephemeral public key or need no client signature.

### SEP-47: Contract Interface Discovery

- Spec: SEP-47 (Contract Interface Discovery).
- Capability: Discovers the SEPs a contract claims to implement by reading the `sep` entry of its `contractmetav0` metadata.
- Side: Agent/wallet (read side). Surfaced as the `stellar_sep47_discover` MCP tool. Shipped together with SEP-48.
- Refusals and constraints: Read-only discovery; submits nothing and modifies no chain state. A missing RPC credential of the profile refuses with `auth.keyring_not_found`, and an unusable one with `network.rpc_credential_refused`. An endpoint that answers HTTP 401 or 403 refuses with the same code.

### SEP-48: Contract Interface Specification

- Spec: SEP-48 (Contract Interface Specification).
- Capability: Renders a typed-argument preview of an `InvokeHostFunction` XDR against the on-chain contract spec.
- Side: Agent/wallet (read/preview side). Surfaced as the `stellar_sep48_preview_invocation` MCP tool.
- Refusals and constraints:
  - Does not submit transactions or modify chain state.
  - A missing RPC credential of the profile refuses with `auth.keyring_not_found`, and an unusable one with `network.rpc_credential_refused`. An endpoint that answers HTTP 401 or 403 refuses with the same code.
  - Does not validate spec semantics beyond a bounded XDR parse; upstream contract specs are treated as trusted.
  - Refuses a function that declares two parameters of one name with `sep48.render_failed`.
  - The typed preview is non-authoritative display only and does not gate signing.

### SEP-53: message signing

- Spec: SEP-53 (`sep-0053.md`).
- Capability: Canonical prefixed message sign and verify. Signing computes `SHA-256("Stellar Signed Message:\n" ‖ message)` and ed25519-signs the 32-byte digest, producing a 64-byte signature; verification recomputes the digest and ed25519-verifies it.
- Side: Both signing and verification. Surfaced as the `stellar_sep53_sign_message` and `stellar_sep53_verify_message` MCP tools.
- Refusals and constraints:
  - Pure off-chain scheme; submits no transaction.
  - Does not base64-encode the message; that is the caller's responsibility.
  - Message length is capped at 64 KiB (65,536 bytes); larger messages are refused.

## Agent payments (x402)

### x402 v2 Exact Stellar: payer side

- Spec: x402 v2 wire format, Exact Stellar scheme; wire-compatible with the published `@x402/stellar` package.
- Capability: Payer-side construction and signing of a `PAYMENT-SIGNATURE` payload through a validate, identify, build, simulate, cross-check, sign, re-simulate, finalize flow. Protected payments use an approved intent for signing and a separate authorization for payload release; on mainnet they need a feature-enabled build. Authenticated payments first consume a bound SEP-10 message authorization.
- Side: Payer/client only.
- Refusals and constraints:
  - Payer-only; no payee or facilitator logic.
  - Stellar only, no EVM or other chains.
  - The `exact` scheme only, no `upto`.
  - No HTTP retry loop; the host orchestrates the HTTP exchange.
  - Targets x402 v2, not v3.x.
  - Both x402 payment tools use the retained mainnet payment flow on protected testnet in either build.
  - Both tools support [owner approval](mcp.md#x402) on protected profiles and standard testnet.
    Supply `approval_nonce` when the policy requires approval, on either network.
    Protected Allow without proof pays in one call. A supplied proof must verify.
  - Both tools preserve the full G, C, M, or W payee, including mux ids. W requires protocol 30 or later and a facilitator that accepts W. The released `@x402/stellar` 2.30.0 facilitator accepts G, C, and M only.
  - On a protected profile, both tools verify startup freshness after write admission and before opening an operation. The later approval and authority checkpoints still recheck freshness.
  - After entry admission, W eligibility runs before policy evaluation, operation records, approvals, and SEP-10. Endpoint identity and the protected-profile supported-protocol range apply first; a supported endpoint below 30 returns `x402.muxed_contract_protocol_unsupported`.
    Before dispatch, a standard testnet call with `approval_nonce` maps this refusal to `policy.approval_required`.
    A later protocol refusal keeps `x402.muxed_contract_protocol_unsupported`.
  - Simulation decides whether the C asset accepts W. A transfer error identifies the W payee form and simulation phase under `x402.rpc_simulate_failed`.
  - Protected M and eligible W payments follow the rule's Allow or two-call RequireApproval flow. Standard-testnet RequireApproval queues an intent for owner approval. An unlisted `budget` admits unattended payments within both shared allowance bounds. On a protected profile, excess requests per-payment approval and counts in full when approved. Standard testnet denies excess. Hard caps, rate limits, and total allocations still apply.
  - Authenticated anchoring compares M by its base G. A matching account is `anchored`, an absent account in a non-empty list is `not_anchored`, and an empty list is `unknown`. C and W remain `unknown`.
  - Before signing, the first simulation must return exactly one authorization entry. It carries legacy `Address` credentials for the payer, a zero expiration ledger, and no signature.
  - That entry's root invocation must equal the SAC `transfer` the wallet built, contract and every argument included, with no nested calls. Any other answer refuses before signing.
  - The signed re-simulation must return exactly one decodable result, whose authorization entries are empty or equal to the signed entry. Any other answer refuses, and no payment payload is returned.
  - The requirements are validated before any request. Requirement validation checks the scheme, network, profile passphrase, asset, sponsorship, amount, recipient, and timeout. It requires a C-strkey asset, a strict `areFeesSponsored: true`, a positive amount, a G-, C-, M-, or W-strkey `payTo`, and a `maxTimeoutSeconds` of at least one.
  - You can call `exact::create_payment_authorized` with a checked testnet context in both builds. A mainnet context requires `mainnet-write`. The ordinary entry `validate_requirements` refuses a mainnet passphrase or a mainnet-pattern endpoint before any request.
  - Header fields named in an error are escaped and cut at 200 characters. A header that does not decode reports the JSON error class and position, not its values.
  - The MCP tools build one primary client from the profile when they first need it and pass it to the library for both simulations. Local approval preparation without a network read builds no client and starts no readiness deadline. W-payee eligibility, payer preparation, and execution entry share one lazily started early 30-second readiness deadline. Its first request is `getNetwork`, followed by shared operational readiness (`getHealth` healthy and latest ledger closed within 60 seconds of the host clock) before SEP-10, window admission, or simulation. A matching `balance_floor` rule for a payee other than W runs payer preparation first on a protected profile. The payment's first request is then `getHealth`, and the endpoint identity check (`getNetwork`) runs after the payer read. Library preparation work (identity, readiness, unsigned simulation, witness, later readiness, and pre-mint headroom) ends at the earlier of 30 seconds after it starts and the deadline the tool passes, independent of `submit_timeout_seconds`. On the checked path, `stellar_x402_create_payment` passes the shared early deadline, so its preparation ends with that deadline. The other paths pass a fresh 30-second deadline. Preparation rechecks the original preparation deadline and wall-clock `send_by_ms` after persistence/pre-sign callbacks return, immediately before signing. Before the first simulation of an authorized payment, the library checks that the primary endpoint serves the chain in the checked context. The ordinary path retains its endpoint network restrictions: an endpoint serving another network, reporting mainnet, not ready, or not identified before the preparation deadline refuses with its `network.*` code (or `wallet.clock_error` on clock failure) before any simulation.
  - The first simulation must hold exactly one result. When the amount reaches the asset's cross-check threshold and the profile names an oracle, the oracle simulates the same unsigned transfer before the payer signs. Its answer must hold the same authorization entries apart from the nonce and the expiration. Its `minResourceFee` lies between 1 and 10,000,000 stroops. Its ledger trails the primary's by at most two and lies before the expiration ledger. A disagreement refuses with `simulation.divergence`. The results carry `cross_check`, and the `x402_payment_authorized` audit row carries a passed witness when the payment required one. Checked witness thresholds combine the signed policy and profile. A required witness compares the oracle's unsigned simulation before the payer signs.
  - `maxTimeoutSeconds` is clamped to 300 seconds as input; the requirement names a maximum, so a shorter validity meets it. With the five-second ledger estimate, the clamped value gives a window of `ceil(min(t, 300) / 5)` ledgers, from 1 to 60. The window counts ledger advances, not a guaranteed wall-clock lifetime.
  - The expiration ledger is the unsigned simulation's latest ledger plus the window; an overflow refuses. Shared operational readiness (`getHealth` healthy and latest ledger closed within 60 seconds of the host clock) runs again on the same endpoint under the preparation budget before signing. Authorized payments require six ledgers of headroom. Before creating the authorization and again after signing, the x402 library reads `getLatestLedger`. It measures headroom from the highest ledger it has seen, including the unsigned simulation, both readiness checks, the oracle, the fresh reads and any earlier ledger passed through `with_observed_ledger`. With fewer than six ledgers left, the library returns `X402Error::Margin`. With exactly six left before authorization, `send_by_ms == observed_at_ms`, so it returns `X402Error::Deadline` without creating an authorization or reserving funds. Both errors use `network.protected_authorization_refused`. Seven ledgers allow the payment to proceed if the deadline has not passed. Signed re-simulation is the first transmission of signed bytes and is bounded by the earlier of `signed_phase_start + submit_timeout_seconds` (default 60 seconds) and the fixed `send_by_ms`, rechecking the unchanged wall-clock `send_by_ms` before the first transmission and before every busy retry; no ledger read runs after exposure, and release checks only the wall clock against `send_by_ms`.
  - The unsigned simulation's ledger is above zero and at most one ledger ahead of the readiness ledger. The re-simulation's ledger is at most one ledger behind the readiness ledger. The readiness and re-simulation ledgers lie before the expiration ledger.
  - A `maxTimeoutSeconds` of five seconds or less gives a one-ledger window on standard testnet; such a payment refuses when the endpoint's ledger advances between the simulation and the readiness check or re-simulation. For authorized library calls, a `maxTimeoutSeconds` of 30 seconds or less (6 ledgers or fewer) refuses before mint, whatever ledger the headroom read reports.
  - Primary-endpoint ledger checks allow expiration at most 61 ledgers beyond readiness and 62 beyond re-simulation, accommodating different ledger heights from servers behind one endpoint.
    The independent oracle must be at most two ledgers behind the primary simulation and strictly before signature expiration; primary readiness separately checks ledger close-time freshness.
    The authorized library path needs this oracle ledger even below the amount threshold for a full simulation comparison.
    Below threshold, the oracle answers `getNetwork` and `getLatestLedger`; otherwise its simulation supplies the ledger.
    Missing `oracle_provider_url` returns `network.witness_unavailable` at the admitted library witness entry.
    Without `mainnet-write`, a mainnet witness request first refuses with `network.mainnet_write_forbidden`.
    Standard testnet reads the oracle ledger only when comparison is required.
  - Both simulations' `minResourceFee` lies between 1 and 10,000,000 stroops, and the resource fee their transaction data embeds lies between zero and that minimum. The ceiling is a local sanity bound, separate from any facilitator fee policy.
  - A restore preamble in either simulation refuses, and so do archived entries in either simulation's transaction data, which mark a restoration inside the simulation. On this path they come from an archived asset contract instance or the archived balance of a contract-address recipient.
  - The wallet has no restore path, and a restoration made elsewhere unblocks the payment. The reference client checks only the restore preamble; refusing the in-simulation restoration as well is an intentional difference.
  - The nonce, the resource data, and the fee still come from the configured RPC; the oracle's answer is compared, never signed or used.

The `payment_required` input of both tools is one selected `accepts[]` element of the server's `PAYMENT-REQUIRED` answer, as raw JSON or base64-encoded JSON, not the whole 402 envelope. Field names are camelCase, and `areFeesSponsored` sits inside `extra`:

```json
{
  "scheme": "exact",
  "network": "stellar:testnet",
  "asset": "<C-strkey of the asset contract>",
  "amount": "10000000",
  "payTo": "<G-, C-, M-, or W-strkey>",
  "maxTimeoutSeconds": 60,
  "extra": { "areFeesSponsored": true }
}
```

`network` is `stellar:testnet` or `stellar:pubnet`, and `amount` counts the token's atomic units. A field that is missing, misnamed, or outside the rules above refuses with an `x402.*` requirement code, such as `x402.invalid_payment_required`, before any request.

### x402 SEP-10 counterparty-identity gate

- Spec: SEP-10 identity gate layered onto x402 v2 Exact Stellar.
- Capability: Wallet-side pre-payment identity gate. Before building a payment, it resolves the server's identity via SEP-10, verifies the challenge, and returns the JWT Bearer token the server issued over TLS. The wallet parses the JWT's claims but does not verify its signature. Surfaced as the `stellar_x402_authenticated_payment` MCP tool.
- Side: Payer/client only.
- Refusals and constraints:
  - The identity is bound only as an HTTP-layer companion (`Authorization: Bearer <jwt>`). The Soroban transaction XDR, the SAC auth-entry, and the payment memo are never mutated to carry the JWT.
  - The ephemeral SEP-10 key is unfunded and is not the payment funding signer.
  - No SEP-45, no payee or facilitator logic, no caching or session reuse (a fresh ephemeral key per call), no on-chain submission.
  - A refused challenge or token answer reports the HTTP method, the status, and the web-auth endpoint's host. The wallet does not read the answer body.
  - A `stellar.toml` syntax error reports its line and character column when available, otherwise `position unknown`. It never includes the offending source line or value.
  - The token must be a compact JWT of at most 8192 bytes, with base64url characters in every segment. Any other token refuses.
  - A mismatched SEP-10 challenge passphrase is reported as the public testnet or mainnet passphrase, or `<other network>`, including for multibyte input.
  - On an admitted mainnet server, one approval binds the payment intent and home domain. On the signing call, primary endpoint readiness runs before SEP-10; call 2 then prepares and validates the SEP-10 challenge, consumes its message authorization, and completes authentication before building the payment on the same primary client.
  - `resolve_and_verify_counterparty` and its transport seam, which exists only with the `test-helpers` feature, refuse mainnet before fetching `stellar.toml`. An ordinary x402 identity entry reports `identity.mainnet_signing_forbidden` before any request.
  - `resolve_and_verify_counterparty_authorized` takes `CheckedIdentityInputs` and returns `CheckedCounterpartySession`. Its `into_parts` method transfers the session and receipt to the payment caller.
  - `identity.protected_authorization_refused` reports that the bound identity authentication refused before submitting a signed challenge.
  - The authorized library function accepts a checked testnet context in either build. A mainnet context requires `mainnet-write`.

## Machine Payments Protocol (MPP)

- Protocol pins: MPP HTTP/native-MCP payment challenge and credential shapes
  validated against the released `@stellar/mpp` 0.7.1 SDK behavior; Stellar
  settlement uses SEP-41 transfer semantics and SEP-43 authorization signing.
- Capability: Payer-side, testnet-only sponsored `charge` authorization for
  one classic G-account. The wallet binds the challenge to the exact HTTP or MCP
  request context, simulates, evaluates value policy, optionally obtains a
  dedicated approval, signs once, re-simulates, and returns a credential.
- Surfaces: `stellar-agent mpp ...` and five `stellar_mpp_*` MCP tools.
- Boundary: The wallet does not send the paid request or submit the
  transaction. The trusted host protects and delivers the credential, records
  any receipt, and invokes reconciliation when ledger proof is required.
- Unsupported: mainnet, unsponsored and push payment modes, smart-account
  payers, automatic transport, channels, and toolset routing.

MPP and x402 are separate wire protocols. x402 returns an x402 v2
`PAYMENT-SIGNATURE`; MPP returns an HTTP `Payment` or native MCP credential bound
to a Payment challenge. See [Agent payments with MPP](agent-payments.md).

## DeFi venues

Each DeFi venue is a signing adapter behind a common interface. They share a posture: no raw-vector or opaque-calldata signing, a venue/WASM pin verified before any signing, and predicted post-op figures shown for display only, never as a signing gate. See [DeFi and pool commands](cli-reference/defi-and-pool.md) for the CLI surface.

### Blend: not shipped

The wallet ships no Blend lending integration, and the project publishes no new
`stellar-agent-blend` crate versions. A lending verb would depend on Blend's
backstop insurance capital for depositor protection. Integration requires a
published post-mortem, a backstop rebuilt on an audited AMM, and an integration
review of the rebuilt protocol.

### Soroswap: trade (`trade`, `stellar_dex_quote`)

- Protocol: Soroswap router-direct swap.
- Capability: Real on-chain swap with an absolute `amount_out_min`, plus a read-only quote. The `trade` (signing) verb is dispatched through both MCP and the CLI. The read-only quote is the MCP `stellar_dex_quote` tool; the CLI has no separate `quote` subcommand, so CLI price discovery happens inside `trade` via the on-chain `router_get_amounts_out` re-check at signing time.
- Refusals and constraints:
  - Slippage must be an absolute floor (`amount_out_min`). A percent-string slippage is refused, fail-closed.
  - An on-chain `router_get_amounts_out` re-fetch runs immediately before signing; an absent quote or a quote below the absolute floor refuses the swap. This re-check is a front-run floor using the same routine the swap uses, not an independent price oracle.
  - Token inputs are SEP-41/SAC canonicalized; ambiguous inputs (bare code, non-canonicalizing code+issuer) are refused before signing.
  - The swap deadline is a Unix timestamp that the wallet sets 300 seconds ahead after settling open reservations and before checking the router pin when the caller omits it. A deadline at or before the current time, or more than 3600 seconds ahead, is refused.
  - The swap path is an explicit address vector; it is never auto-routed.
  - Soroswap is the only wired venue; routes through an un-allowlisted venue are refused. `trade` verifies the router WASM pin before it reads the router; `stellar_dex_quote` does not verify it.
  - The Soroswap aggregator, Aquarius/Phoenix execution, classic SDEX limit orders (`CreatePassiveSellOffer`), and oracle price-deviation checks are out of scope.

### DeFindex: vault (`vault`)

- Protocol: DeFindex vault.
- Capability: Typed deposit and withdraw preview and submit, with four-role disclosure (Manager, EmergencyManager, RebalanceManager, VaultFeeReceiver), self-managed versus delegated detection, and Blend-strategy detection by WASM hash. The `vault` verb is dispatched through MCP and the CLI.
- Refusals and constraints:
  - No raw-vector or opaque-calldata signing; a minimum-output floor is required (`amounts_min` on deposit, `min_amounts_out` on withdraw), and its absence is a structural pre-sign refusal.
  - Per-network WASM pins.
  - The ordered trust gate refuses an `Upgradable:true` vault by default; an opt-in override logs one `vault.upgradable_override` warning and writes no audit row. A self-managed vault, whose depositor controls every fund-affecting role, is exempt.
  - Flash-loan, zapper, and `rebalance` are out of scope.

## Support matrix

| Protocol | What is supported | Surface |
|---|---|---|
| SEP-7 | Parse inbound `web+stellar:` URI into a preview; optional fresh-`stellar.toml` origin-signature verify; never signs or submits | MCP |
| SEP-10 | Client Web Auth (fetch, 13-point validate, submit) with an ephemeral key; authorized completion with a message-use receipt, used by the x402 identity gate on testnet and mainnet | (used by the x402 identity gate; anchor tools take a caller-supplied JWT) |
| SEP-6 | Discovery only, `GET /info` capability set | MCP |
| SEP-24 | Interactive deposit/withdraw URL via `POST .../interactive`; returned to operator, never followed | MCP |
| SEP-29 | Refuse a memo-less payment to a G account whose `config.memo_required` entry is `1` (on-chain entry only) | CLI, MCP |
| SEP-43 | Agent `ModuleInterface`: `get_address`, `sign_transaction`, `sign_auth_entry`, `sign_message`, `get_network`, none of which submits; plus `stellar_sep43_sign_and_submit_transaction`, which signs and submits | MCP |
| SEP-45 | Client Web Auth for contract accounts (steps 1 to 12); ephemeral and persistent-signer flows | no workspace consumer; refuses mainnet signing |
| SEP-47 | Discover SEPs a contract claims via `contractmetav0` | MCP |
| SEP-48 | Typed-argument preview of `InvokeHostFunction` (display-only, does not gate signing) | MCP |
| SEP-53 | Sign and verify prefixed off-chain messages | MCP |
| x402 v2 Exact Stellar | Payer-side payment construction, authorized mainnet signing, and authorized payload release (Stellar-only, `exact`-only) | MCP |
| x402 identity gate | Bound SEP-10 authentication for an approved x402 payment; returns a Bearer JWT companion outside the payment XDR | MCP |
| MPP sponsored Stellar charge | Testnet G-account payer authorization; returns one HTTP/native-MCP credential, records a host receipt, and independently reconciles settlement | CLI, MCP |
| Blend | not shipped (see above) | n/a |
| Soroswap | `trade` (signing, CLI + MCP) and the read-only `stellar_dex_quote` (MCP only); absolute slippage floor, pre-sign re-verify, WASM-pinned | CLI, MCP |
| DeFindex | `vault` deposit/withdraw; minimum-output floor required, role disclosure, `Upgradable:true` refused by default unless self-managed | CLI, MCP |

## Related pages

- [Stellar operations CLI reference](cli-reference/stellar-ops.md): core on-chain commands.
- [DeFi and pool commands](cli-reference/defi-and-pool.md): `trade`, `vault`, and channel-account pool commands.
- [MCP server](mcp.md): the `stellar-agent-mcp` stdio server and its tool catalog.
- [Toolsets](toolsets.md): how toolset-routed capabilities reach signing-adjacent tools under the first-invoke gate. Payment consent follows the composed policies; rule creation requires approval.
