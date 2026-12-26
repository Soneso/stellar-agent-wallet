# Protocols (SEP and x402)

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

The supported Stellar ecosystem protocols, the wallet surface for each, and the deliberate refusals that keep an autonomous agent safe. The `stellar-agent-mcp` stdio server exposes these capabilities as MCP tools, with two exceptions: SEP-10 runs inside the x402 identity gate, and SEP-45 has no tool. For the wider tool catalog see `./mcp-tools.md`; for keys, signers, and profiles see `./profiles-and-keys.md`.

## Three invariants

- Privacy first. No SEP-9 KYC field is ever transmitted. The audit log records argument key names only, never argument values. Interactive flows are handed back to the operator, never scraped.
- Fail closed. Validation refuses on any failed check rather than guessing. Unknown discriminants, ambiguous tokens, missing floors, and stale reads are refused before signing.
- Never auto-submit untrusted requests. Inbound requests (a SEP-7 URI, a contract invocation) are parsed into a preview for the operator and policy engine. The wallet does not sign or submit on a dApp's behalf without the policy engine and approval flow.

The scope table defines mainnet operation admission. Public SEP-43 signing,
generic SEP-45 and SEP-53 signing, and MPP are excluded on mainnet in every build.
Wallet entry guards use `network.mainnet_write_forbidden`; library refusals
retain their namespaced codes. The wallet guard covers `mpp charge authorize` and all four MPP write tools. Other `mpp` commands and the status tool use `mpp.network_forbidden`. Read-only classification grants no signing
or transaction-write authority.

## Result envelope and conventions

- MCP result envelope: `{ ok, data | error, request_id }`. On success `ok` is true and the payload is in `data`; on failure `error` carries a stable wire code. `stellar_toolset_list` and four DeFi tools return a bare success payload. Every tool on this page uses the envelope for business errors. Arguments that do not match the tool's input schema return a tool result with `isError: true`. For a missing field or a field of the wrong type, the text is `<tool>: the arguments have a missing field or a field of the wrong type or value`. An unknown argument name refuses before that check, with the text `<tool>: unknown field "<name>"; allowed fields: <names>` or `<tool>: unknown field "<name>"; takes no fields`. In the `args` of a toolset call it refuses the same way, and `<tool>` is the routed tool. Arguments that match the schema but fail a value check, and a `chain_id` mismatch, return JSON-RPC error -32602.
- `chain_id` is the CAIP-2 chain id (`"stellar:testnet"` or `"stellar:mainnet"`) and is **required** by most tools. SEP-43 `get_address`/`get_network` accept it as optional and fall back to the active profile's chain; the WalletConnect host passes `{}`. `stellar_x402_parse_receipt` and the five `stellar_mpp_*` tools take no `chain_id`; the MPP tools refuse it as an unknown field. (Note: x402 uses the distinct wire-network string `stellar:pubnet` for mainnet in its `network` field.)
- Asset format: `"native"`/`"XLM"`, or `"CODE:GISSUER"`. Amounts are strings, never JSON numbers, encoded per protocol. Classic payment amounts carry a unit, e.g. `"10 XLM"`. An x402 requirement `amount` is an atomic-unit integer string. The SEP-24 `deposit_hint` is a unitless decimal string such as `"100.50"`.
- A `chain_id` that does not match the active profile is rejected by the dispatch gate as a JSON-RPC-level error before any signing. The x402 payment tools decode and validate `payment_required` first, so an `x402.*` requirement error comes before a chain mismatch.
- The SEP-43 auth-entry and message verbs, SEP-53 `sign_message`, and the DeFi tools (`stellar_dex_trade`, `stellar_defindex_vault_deposit`, `stellar_defindex_vault_withdraw`) are single-shot. If the policy engine returns `RequireApproval`, the tool is fail-closed with wire code `policy.approval_required_unsupported` (message mentions "no approval route") and **no signature is produced**. The SEP-43 transaction tools approve one payment, path payment, account creation, or trustline change in two calls. The first call returns `approval` and signs nothing. After `stellar-agent approve`, repeat the same `transaction_xdr` with `approval_nonce`. Other transaction shapes refuse with `policy.approval_required_unsupported`. The x402 payment tools queue RequireApproval on both networks. Protected Allow without proof pays in one call.

## SEP support matrix

| SEP | Spec version | Capability | Tool(s) | Read-only |
|---|---|---|---|---|
| SEP-7 | 0007 | Parse `web+stellar:` URI into a preview; optional fresh-`stellar.toml` origin-signature verify | `stellar_sep7_parse_uri` | yes |
| SEP-10 | 3.4.1 | Client Web Auth (fetch, 13-point validate, submit) → JWT; ephemeral-key flow; authorized completion with a message-use receipt, used by the x402 identity gate on testnet and mainnet | used by the x402 identity gate | n/a |
| SEP-6 | 0006 | Discovery only, `GET /info` capability set | `stellar_sep6_deposit_info` | yes |
| SEP-24 | 0024 | Interactive deposit/withdraw URL via `POST .../interactive`; returned for browser hand-off | `stellar_sep24_interactive_url` | no (uses JWT) |
| SEP-29 | 0029 | Refuse a memo-less payment to a G account whose `config.memo_required` entry is `1` | `stellar_pay`, `stellar_pay_commit`, CLI `pay` | n/a |
| SEP-43 | 1.2.1 | Wallet signing: address/network/sign tx/sign auth entry/sign message/sign+submit | six tools (below) | mixed |
| SEP-45 | 0.1.1 | Client Web Auth for contract (C-) accounts (steps 1 to 12); ephemeral + persistent-signer | no workspace consumer; refuses mainnet signing | n/a |
| SEP-47 | 0047 | Discover SEPs a contract claims via `contractmetav0` `sep` meta | `stellar_sep47_discover` | yes |
| SEP-48 | 0048 | Typed-argument preview of an `InvokeHostFunction` (display only) | `stellar_sep48_preview_invocation` | yes |
| SEP-53 | 0053 | Sign and verify prefixed off-chain messages | `stellar_sep53_sign_message`, `stellar_sep53_verify_message` | mixed |

## SEP-7: `web+stellar:` URI parsing

Parses an inbound `web+stellar:tx?...` or `web+stellar:pay?...` URI from an untrusted dApp into a structured preview, and optionally verifies the dApp's origin-domain signature.

Tool `stellar_sep7_parse_uri`:

| Arg | Type | Required | Notes |
|---|---|---|---|
| `chain_id` | string | yes | CAIP-2; e.g. `"stellar:testnet"` |
| `uri` | string | yes | the `web+stellar:` URI |
| `verify_origin` | bool | no (default `true`) | when `true`, fresh `stellar.toml` fetch + ed25519 verify if `origin_domain`+`signature` present; `false` = structural parse, no network I/O |

Preview fields: `operation` (`"tx"` or `"pay"`), parsed operation fields, `callback`, `origin_domain`, `origin_verified`, `signature_status`, `will_auto_submit` (always `false`), and `will_auto_post_callback` (always `false`). `callback` is `null` or `{ authority, is_https, is_private_or_loopback, is_dangerous_scheme, will_auto_post }`. `signature_status` is `verified`, `failed`, `missing_required`, `absent`, or `not_checked`. `not_checked` means `verify_origin` was `false` while `origin_domain` and `signature` were both present. `origin_domain` holds the domain only when `signature_status` is `verified`; otherwise it is `null`, because anyone can write a domain into a link. `is_private_or_loopback` covers private, reserved, and loopback addresses, `localhost`, every name below it, and `localhost.localdomain`.

A `pay` destination is a G or M account, or a federation address `name*domain` with a public domain. The name holds no white space, control character, `,`, `<`, or `>`. An `asset_issuer` without an `asset_code`, or with the code `XLM`, refuses. These refusals use `sep7.invalid_param_value`.

A URI with any parameter after `signature`, a trailing `&` included, or with a percent-encoded `signature` name, refuses with `sep7.invalid_param_value`; the verified payload therefore covers every parameter the preview shows.

Does NOT: sign a URI; auto-POST to a `callback`; auto-submit. Origin-domain verification always fetches a fresh `stellar.toml` (never cached). SEP-7 carries no nonce/timestamp, so replay protection is the host's responsibility. Parse and verify failures are business errors under the standard envelope with `sep7.*` wire codes (e.g. `sep7.malformed_uri`, `sep7.missing_required_param`, `sep7.invalid_param_value`, `sep7.msg_too_long` [`msg` max 300 chars], `sep7.too_many_chain_levels` [max 7], `sep7.toml_fetch_failed` [URL redacted], `sep7.signing_key_not_in_toml`, `sep7.signature_verification_failed`).

## SEP-10: Stellar Web Authentication

Client-side Web Auth: fetch the challenge transaction, run the 13-point challenge validation, submit the signed challenge to obtain a JWT session. A per-request ephemeral ed25519 key flow is provided. There is no standalone SEP-10 MCP tool; it is consumed internally by the x402 identity gate. The anchor tools take a caller-supplied JWT.

Does NOT: verify the server-issued JWT signature (the JWT is trusted via TLS). Challenge validation is fail-closed on every check. Ephemeral keys are generated fresh per call from the OS RNG and zeroized on drop.
A challenge answer for another network refuses with `sep10.network_passphrase_mismatch`. The text names each side as the public testnet or mainnet passphrase, or `<other network>`, including for multibyte input. An answer without `network_passphrase` is accepted; the server signature binds the network.

The web-auth endpoint must be an HTTPS URL on a public domain without a user name or password; otherwise the login refuses with `sep10.invalid_web_auth_endpoint`. A host name that resolves to a private or reserved address refuses with `sep10.http_error`.

Ordinary ephemeral authentication refuses a mainnet passphrase before key generation. Mainnet challenge signing requires the authorized completion used by bound x402 identity authentication.

- Ordinary SEP-10 signing refuses a mainnet passphrase with `sep10.mainnet_signing_forbidden` before it generates an ephemeral key.
- `sep10.protected_authorization_refused` reports that the authorized completion refused before submitting a signed challenge.
- The ordinary identity gate refuses mainnet with `identity.mainnet_signing_forbidden` before it fetches `stellar.toml`.
- `identity.protected_authorization_refused` reports that the bound identity authentication refused before submitting a signed challenge.
- The challenge must name the requested account and memo, and no memo when none is requested. Otherwise the login refuses with `sep10.challenge_request_mismatch` before any signature or message authorization. The authorized flow checks the account again before signing.
- The session must name exactly the ephemeral account. A token for `ACCOUNT:MEMO` refuses with `sep10.session_account_mismatch`.
- The SEP-10 library accepts a testnet receipt in both builds. The x402 identity library can issue that receipt using a checked testnet context. A mainnet context requires `mainnet-write`.

## SEP-6 and SEP-24: anchor deposit/withdraw

SEP-6 discovery is `GET {transfer_server}/info` only. SEP-24 obtains the anchor's interactive URL via `POST .../transactions/{op}/interactive` using a caller-supplied JWT and returns that URL for browser hand-off. It works only on standard testnet.

Tool `stellar_sep6_deposit_info` (read-only):

| Arg | Type | Required | Notes |
|---|---|---|---|
| `chain_id` | string | yes | CAIP-2 |
| `anchor_domain` | string | one of these two | resolve `TRANSFER_SERVER` from `stellar.toml`; takes precedence if both given |
| `transfer_server` | string | one of these two | direct URL; HTTPS + public FQDN required |
| `asset_code` | string | no | passed as `?asset_code=` |
| `lang` | string | no | RFC 4646; sent only when given |

Returns the capabilities of the anchor and `warnings`. When the anchor leaves out a feature, `features` holds the default of the standard: `account_creation` is `true` and `claimable_balances` is `false`.

Tool `stellar_sep24_interactive_url`:

| Arg | Type | Required | Notes |
|---|---|---|---|
| `chain_id` | string | yes | CAIP-2 |
| `anchor_domain` | string | one of these two | resolve `TRANSFER_SERVER_SEP0024` from `stellar.toml`; takes precedence if both given |
| `transfer_server_sep0024` | string | one of these two | direct URL; HTTPS + public FQDN required |
| `operation` | string | yes | `"deposit"` or `"withdraw"` |
| `asset_code` | string | yes | Stellar asset code |
| `asset_issuer` | string | no | issuer G-strkey |
| `account` | string | no | classic, contract, or muxed account id |
| `deposit_hint` | decimal string | no | maps to the wire param `amount`; positive decimal in `asset_code` units (e.g. `"100.50"`); rejects negatives, scientific notation, multiple/leading/trailing dots, zero, over-precision |
| `lang` | string | no | RFC 4646 |
| `claimable_balances_ok` | bool | no | deposit only; sent as `claimable_balance_supported` with the string `"true"` or `"false"` |
| `jwt` | string | yes | SEP-10 or SEP-45 Bearer JWT from web-auth; never logged |

Returns: `interactive_url`, `transaction_id`, `handoff_note`, `will_auto_open` (always `false`), `operation`, `asset_code`, and `warnings`. `interactive_url` is HTTPS and has no user name or password; any other address refuses with `anchor.sep24_invalid_interactive_url`. An anchor can host the page with a provider, so another host is no refusal. When the host is neither the anchor domain nor below it, `handoff_note` names the host. Show `handoff_note` to the person, and let them confirm the host with the anchor before they enter data.

Both tools compare the `NETWORK_PASSPHRASE` of the anchor's stellar.toml with `chain_id`. Another network refuses with `sep24.chain_anchor_network_mismatch`, before `GET /info` and before the interactive session. `warnings` is an array of strings and is empty after a match. A direct URL or a file without the field gives one warning: the network of the anchor was not checked. Show `warnings` to the person before they open the URL.

Both tools do NOT transmit any SEP-9 KYC field. The arg structs have none by design. SEP-6 is structurally incapable of calling `/deposit`, `/withdraw`, `/deposit-exchange`, `/withdraw-exchange`, `/customer` (SEP-12), `/fee`, or `/transaction(s)`. The wallet does not perform SEP-10/45 itself (the caller supplies the opaque JWT) and never opens, scrapes, or follows the interactive URL. Same-domain SSRF bind: the resolved transfer-server host must equal the operator-typed anchor domain or be a subdomain of it; the anchor domain is validated as a public FQDN first. A host name that resolves to a private or reserved address refuses with `anchor.fetch_failed`.

## SEP-29: memo-required accounts

Before a classic payment is signed, the wallet reads the destination account's `config.memo_required` data entry. A payment without a memo to a G account whose entry is `1` refuses with `validation.memo_required`. A payment with a memo, or to an M destination, reads nothing. A failed read refuses with the read's own code. When a cross-check witness is required, the oracle re-reads the flag, and a different answer refuses with `network.rpc_divergence`. See the `pay` section of `./cli-reference.md` for the stages.

## SEP-43: Wallet Protocol (signing)

Agent-side `ModuleInterface` dispatch. Results use the standard `{ ok, data | error, request_id }` envelope; the SEP-43 raw protocol payload (`{ address }`, `{ signedTxXdr, signerAddress }`, etc.) is carried inside `data` on success.

| Tool | Method | Read-only | Submits | Returns |
|---|---|---|---|---|
| `stellar_sep43_get_address` | `getAddress` | yes | no | `{ address }` |
| `stellar_sep43_get_network` | `getNetwork` | yes | no | `{ network, networkPassphrase }` |
| `stellar_sep43_sign_transaction` | `signTransaction` | no | no | `{ signedTxXdr, signerAddress }` |
| `stellar_sep43_sign_auth_entry` | `signAuthEntry` | no | no | `{ signedAuthEntry, signerAddress }` |
| `stellar_sep43_sign_message` | `signMessage` | no | no | `{ signedMessage (base64), signerAddress }` |
| `stellar_sep43_sign_and_submit_transaction` | sign + submit | no | yes (destructive) | `{ signedTxXdr, txHash, status }` |

Common signing args: `chain_id` (required), the payload field, optional `network_passphrase` (if provided must equal the profile passphrase exactly; mismatch → `sep43.invalid_network_passphrase`), optional `address` G-strkey (if provided must match the active signer; mismatch → `sep43.invalid_address`).

- `get_address` / `get_network`: `chain_id` is optional (chain-agnostic per spec); when omitted, the profile's chain is used. No keyring access.
- `sign_transaction`: arg `transaction_xdr` (base64 `TransactionEnvelope`). Signs only; the optional SEP-43 `submit`/`submitUrl` opts are NOT implemented here. A transaction with a payment reads the wallet and recipient accounts over the profile's RPC endpoint for its policy decision, and an operation of another source reads that source's signer set; it still never sends the transaction.
- `sign_auth_entry`: arg `auth_entry_xdr` (the base64 `HashIdPreimage` of the authorization entry, envelope type 9 `SorobanAuthorization` or type 10 `SorobanAuthorizationWithAddress`). Signs the SHA-256 of the received preimage with one ed25519 G-key and returns the raw signature; the requester assembles it into the entry. A type 10 preimage must be bound to the signing key's account; other addresses refuse with `sep43.invalid_address`; other preimage cases refuse with `sep43.malformed_auth_entry`. A preimage whose bytes are not its canonical XDR encoding refuses with `sep43.invalid_xdr`. The preimage does not carry the credential arm, so the address binding is the check whichever credential type the entry uses. No multi-signer quorum. Each token transfer the signing account authorizes is decided by the `stellar_pay_commit` rule; an entry with one reads the wallet and recipient accounts over the profile's RPC endpoint.
- `sign_message`: arg `message` (non-empty UTF-8). Signs the SEP-53 digest `sha256("Stellar Signed Message:\n" || message_bytes)`; result `signedMessage` is standard base64. Optional `network_passphrase` is a caller-intent gate only: it is not mixed into the signed bytes (message signing is network-independent).
- `sign_and_submit_transaction`: arg `transaction_xdr`. Signs, submits via Stellar RPC, and polls until ledger confirmation. `status` is `"success"` (confirmed; `txHash` is a hex64) or `"pending"` (the submission ended without a confirmed outcome: the polling deadline passed, the endpoint reported an unexpected status, or a transport failure struck during or after the send; `txHash` is the hex64 the wallet computed before the send, and the tx may still apply). For a pending transaction, settle it by passing `txHash` to `stellar_transaction_status`, and never resubmit. RPC endpoint/timeout errors strip the URL before surfacing.

SEP-43 wire codes (`error.code` under the standard envelope, from `Sep43Error::wire_code()`):

| Code | Meaning |
|---|---|
| `sep43.wallet_unlock_failed`, `sep43.signer_unavailable`, `sep43.xdr_serialization_failed`, `sep43.keyring_error` | Internal wallet error; `sep43.signer_unavailable` includes a locked keyring |
| `sep43.horizon_error`, `sep43.rpc_error` | External service error |
| `sep43.invalid_xdr`, `sep43.invalid_address`, `sep43.invalid_network_passphrase`, `sep43.missing_address`, `sep43.malformed_auth_entry`, `sep43.invalid_message` | Client-invalid request |
| `sep43.user_rejected` | The user declined on the hardware device |
| `sep43.mainnet_signing_forbidden` | Ordinary library signing path refused mainnet |
| `sep43.protected_signing_forbidden` | Library `signTransaction`, `signAuthEntry`, or `signMessage` refused a protected testnet profile |
| `sep43.protected_authorization_refused` | Authorized library signing path refused a checked Testnet or Mainnet authorization |

The transaction and auth-entry tools refuse XDR containing a muxed contract
address (W) with `sep43.invalid_xdr` before key access or storing a request.
The transaction tools refuse an envelope that already holds 20 signatures the
same way.

Every SEP-43 signing tool, the sign-and-submit tool included, refuses a mainnet profile before any key access. This structural refusal carries the canonical `network.mainnet_write_forbidden` code shared with every other signing surface, not a `sep43.*` code. All four SEP-43 signing tools refuse a protected testnet profile at the same point with `profile.protected_writes_unavailable`.

`sign_message` refusals before key load (an overlaid or out-of-scope signer, an unusable signer binding, or an unavailable audit writer) carry `profile.*`, `auth.*`, and `audit.*` codes, not `sep43.*` codes. An enrolled-signer mismatch at key load also keeps its `auth.*` code.

SEP-43 opens no HTTP/HTTPS connections of its own (interop is stdio via MCP); `sign_and_submit` is the only path that submits, via the profile-configured RPC. The two MCP transaction tools and the auth-entry tool read accounts over that RPC for their payment decision.

## SEP-45: Web Authentication for Contract Accounts

Client-side Web Auth for contract (C-) accounts: fetch the challenge, validate the authorization entries, submit the signed challenge to obtain a JWT. Both an ephemeral-key flow and a persistent-signer flow exist. No workspace crate depends on it. It refuses mainnet signing in every build with `sep45.mainnet_signing_forbidden`. The anchor tools take a caller-supplied JWT.

Steps 1 through 12 of the 13-point validation are enforced; step 13 (footprint `read_write` keys) is deferred because it requires simulation results unavailable at challenge-fetch time. Fail-closed on any step. The JWT signature is not verified (trusted via TLS). HTTPS-only at the transport layer. Does not access the keyring or wallet seed (pure decode and validate); the ephemeral path suits only contracts that accept the ephemeral public key or need no client signature.

## SEP-47: Contract Interface Discovery

Discovers the SEPs a contract claims to implement by reading the `sep` entry of its `contractmetav0` metadata (comma-separated, leading zeros stripped, e.g. `"41,40"`).

Tool `stellar_sep47_discover` (read-only): args `contract_id` (C-strkey, required), `chain_id` (required, resolves the RPC endpoint). Returns `{ supported_seps: ["40", "41"] }`, without duplicates, numbers first in numeric order and then other identifiers as text; returns `{ supported_seps: [] }` (not an error) when the contract has no `contractmetav0` section or no `sep` entry. Errors on invalid C-strkey, unreachable RPC, or unfetchable WASM. A missing RPC credential of the profile refuses with `auth.keyring_not_found`, and an unusable one with `network.rpc_credential_refused`. An endpoint that answers HTTP 401 or 403 refuses with the same code. Submits nothing; modifies no chain state.

## SEP-48: Contract Interface Specification

Renders a typed-argument preview of an `InvokeHostFunction` against the on-chain contract spec (`contractspecv0`).

Tool `stellar_sep48_preview_invocation` (read-only):

| Arg | Type | Notes |
|---|---|---|
| `transaction_xdr` | string, optional | Mode A: base64 `TransactionEnvelope` with an invoke op; contract/function/args decoded automatically |
| `contract_id` | string, optional | Mode B: C-strkey, used when `transaction_xdr` absent |
| `function` | string, optional | Mode B: function name |
| `chain_id` | string, required | resolves the RPC endpoint |

At least one of `transaction_xdr` or (`contract_id` + `function`) must be supplied; if both, `transaction_xdr` wins. Does NOT submit or modify chain state. A missing RPC credential of the profile refuses with `auth.keyring_not_found`, and an unusable one with `network.rpc_credential_refused`. An endpoint that answers HTTP 401 or 403 refuses with the same code. Does not validate spec semantics beyond a bounded XDR parse; upstream specs are treated as trusted. A function that declares two parameters of one name refuses with `sep48.render_failed`. The typed preview is non-authoritative display only and does not gate signing.

## SEP-53: signed messages

Canonical prefixed message sign and verify. Signing computes `SHA-256("Stellar Signed Message:\n" ‖ message)` and ed25519-signs the 32-byte digest, producing a 64-byte signature; verification recomputes the digest and ed25519-verifies it.

Tool `stellar_sep53_sign_message`:

| Arg | Type | Notes |
|---|---|---|
| `chain_id` | string, required | CAIP-2 |
| `message` | string, required | UTF-8 string, or standard base64 when `message_encoding="base64"` |
| `message_encoding` | string, optional | `"utf8"` (default) or `"base64"` |

Returns `{ signature (base64), signer_public_key (G...), message_encoding }`.

Tool `stellar_sep53_verify_message` (read-only): args `chain_id` (required, dispatch-gate compat, verification is chain-agnostic), `message`, `message_encoding` (`"utf8"`/`"base64"`, must match signing), `signature` (standard base64, 64-byte ed25519), `public_key` (G-strkey). Returns `{ valid: true }` or an error envelope on failure.

SEP-43 `signMessage` signs the same prefixed digest, so both tools return the same signature bytes for the same message and key. SEP-53 is a pure off-chain scheme; it submits no transaction, does not base64-encode the message for you, and caps message length at 64 KiB (65,536 bytes).

## x402 v2 Exact Stellar: agent payments

Both x402 payment tools use the retained mainnet payment flow on protected testnet in either build.

Payer-side construction and signing of a `PAYMENT-SIGNATURE` payload for the x402 v2 Exact Stellar scheme, wire-compatible with the published `@x402/stellar` package. The wallet is the **payer**; the MCP host performs the actual HTTP request/retry to the facilitator.

`payment_required` may be a base64-encoded `PAYMENT-REQUIRED` header value or a raw JSON `PaymentRequirements` object (the tool tries base64-decode first, then raw JSON). Pass ONE selected `accepts[]` element, not a full 402 envelope. Its fields are camelCase, and `areFeesSponsored` sits inside `extra`: `{"scheme": "exact", "network": "stellar:testnet", "asset": "<C-strkey>", "amount": "10000000", "payTo": "<G, C, M, or W strkey>", "maxTimeoutSeconds": 60, "extra": {"areFeesSponsored": true}}`. RPC URL and network passphrase always come from the active profile, never from the input.

### `stellar_x402_create_payment`

| Arg | Type | Required | Notes |
|---|---|---|---|
| `payment_required` | string | yes | base64 `PAYMENT-REQUIRED` or raw JSON `PaymentRequirements` |
| `chain_id` | string | yes | CAIP-2 `stellar:testnet` or `stellar:mainnet`; validated against the profile after the requirements |
| `address` | string | no | signer G-strkey; must match the active signer if given |
| `business_id` | string | on protected profiles | Use 1 to 64 printable ASCII characters without spaces. A retry resumes or replays the operation. Standard testnet validates and echoes a supplied id. |
| `approval_nonce` | string | no | omit it for the queueing call; under RequireApproval, supply it for call 2 |

After entry admission, the standard testnet flow validates the requirements, evaluates the policy, prepares the oracle client when a witness is required, and loads the signer. One primary RPC client is built lazily and reused through the entire payment. Under the fixed 30-second pre-send budget (independent of `submit_timeout_seconds`), it checks endpoint identity (`getNetwork`), W-payee eligibility (requiring protocol 30 or later), and shared operational readiness (`getHealth` healthy and latest ledger closed within 60 seconds of the host clock) BEFORE admitting the payment against the spending window (`record_x402_authorization`). A W protocol refusal, an initial primary identity refusal, or an unready primary before admission consumes no window budget; any failure after admission (including a later post-admission identity, readiness, or simulation refusal) retains admitted spend. On that same client, under one cumulative 30-second preparation budget, build the SAC transfer, simulate, and check restoration, fees, exactly one result, and the simulated authorization. When the witness is required, the oracle simulates the same unsigned transfer and the answers are compared. Run shared operational readiness again (replacing the legacy standalone health read) and check the ledger bounds. Sign the auth entry and write the `x402_payment_authorized` audit row, which records the signature expiration ledger. Run bounded signed re-simulation under the earlier of `signed_phase_start + submit_timeout_seconds` (default 60 seconds) and the observation-time `send_by_ms`, check restoration, fees, the re-simulated authorization, and the ledger bounds, then serialize and check the wall-clock `send_by_ms` before release (no ledger read runs after exposure). The re-simulation sends the signed authorization to the profile's RPC, so the row is written first; if it cannot be written, the tool answers the `audit.*` code and the signature never leaves the wallet. A failure after the row adds an `x402_authorization_withheld` row with the same request id. Returns `{ paymentSignature, payer, asset, amount, payTo, network, cross_check }`. The `paymentSignature` is the standard-base64 `PAYMENT-SIGNATURE` header value, and `asset` is the SAC C-strkey. The `amount` is the atomic-unit string from `PaymentRequirements`, and `cross_check` is the witness outcome. The `x402_payment_authorized` row carries a passed witness when the payment required one. Errors carry per-variant codes `x402.<reason>` (for example `x402.invalid_payment_required`, `x402.unsupported_scheme`, `x402.rpc_simulate_failed`, `x402.unexpected_auth_entries`, `x402.transmit_gate_refused`) in the standard `{ok:false, error:{code, message}, request_id}` envelope with `isError` set. A readiness refusal keeps `network.endpoint_not_ready`, a clock error keeps `wallet.clock_error`, a deadline or margin refusal keeps `network.protected_authorization_refused`, and a witness refusal keeps its own code: `simulation.divergence`, `network.witness_unavailable`, `network.rpc_credential_refused`, or the oracle credential read's keyring code (`auth.keyring_*`). Header fields named in an error are escaped and cut at 200 characters. A header that does not decode reports the JSON error class and position, not its values.

On a protected profile, `stellar_x402_create_payment` verifies startup freshness after write admission and before opening an operation. Call 1 omits `approval_nonce` and names the payment with `business_id`. A call without an id refuses with `validation.business_id_required`. Call 1 validates the requirements and `chain_id`, loads the enrolled signer, and evaluates local policy. A matching `minimum_reserve` or `balance_floor` lazily builds the single primary client, checks shared operational readiness, and reads the enrolled payer first, and a breach refuses before any approval is stored. Under an Allow rule, call 1 checks startup freshness and pays as call 2 does, without an approval. Under RequireApproval, local no-read approval preparation builds zero RPC clients, reads enrollment and local policy state, sends no simulation or SEP-10 request, and performs no signing (W payees check eligibility with `getNetwork` under the 30-second readiness budget). It returns `data.approval` without a payment payload, with `approval_nonce`, `profile`, `chain_id`, `expires_at_unix_ms`, `reason`, `endpoint_host`, `signer`, `summary` (`payTo`, `amount`, `asset`), and `instructions`.

On a protected profile, the operator approves x402 payments through the local browser opened by `stellar-agent approve --id <nonce> --profile <name>` or through the local inbox. A policy with a signed approval origin uses its HTTPS listener for this consent. The signing call is call 1 under Allow, and under RequireApproval it is call 2, which repeats the request with `approval_nonce`. It rechecks startup freshness, verifies the approval a supplied nonce names, reuses one lazily built primary client for shared operational readiness before payment construction, and runs the payment build under one cumulative 30-second preparation budget (independent of `submit_timeout_seconds`): endpoint check, shared readiness, unsigned simulation, witness, later shared readiness, pre-mint `getLatestLedger` headroom check (requiring at least 6 ledgers: 5 refuses with `Margin`, 6 refuses before mint at `send_by_ms == observed_at_ms` with zero authorization or hold, 7 passes when wall-clock permits), intent mint (checked before and after `resolve_soroban_intent` without cancelling or time-limiting its interior; post-return expiry invalidates unconsumed authority), attempt `send_by_ms` persistence, signing, post-sign `getLatestLedger` headroom and `send_by_ms` checks, audit row, intent consumption, exposure recording, and bounded signed re-simulation (`min(signed_phase_start + submit_timeout_seconds, send_by_ms)`). On a protected profile the oracle checks height agreement against the simulation's ledger for every payment (not primary wall-clock freshness).
Below the threshold it answers `getNetwork` and `getLatestLedger` and simulates nothing.
A protected profile without `oracle_provider_url` refuses at write admission with `profile.protected_oracle_required`. The intent binds the entry's nonce and signature expiration ledger and signs once. Each authorization it mints lasts at most 120 seconds. No ledger read runs after signed re-simulation (exposure); the tool encodes the payload, checks the wall clock against `AuthorizedPayment::send_by_ms` before consuming the release authorization, consumes any pending approval, rechecks the wall clock and records release before returning `{ paymentSignature, payer, asset, amount, payTo, network, cross_check }`. Authorization, deadline, and margin refusals use `network.protected_authorization_refused`. Readiness uses `network.endpoint_not_ready`, and clock errors use `wallet.clock_error`. Policy denials keep `policy.deny.*` or the balance floor's `account.*` code. Other payment errors keep their own codes. After the signed simulation starts, each protected x402 error reply appends `; the signed authorization may have reached the configured RPC and is valid through ledger <L>`. The authorization can still settle until ledger `L`, so a retry before then can pay twice.

The `x402_authorization_withheld` stages are `anchor_unavailable`,
`resimulation`, `response_processing`, `encoding`, `payload_release`,
`terminal_approval`, and `release_record`. A failed exposure write counts as `response_processing` before signed re-simulation.
A failed release write counts as `release_record` after re-simulation. The wallet withholds the payment and retains the debit.
The transmit gate checks the anchor before and after its
authorization row. At `anchor_unavailable`, the signature stays in the wallet.
On standard testnet, the spend that policy admitted earlier in the call remains. A protected profile retains the debit
after intent consumption. Refusal before signing invalidates the open intent.
After signing, the intent stays charged until it is consumed or leaves the
spending windows.

### `stellar_x402_authenticated_payment`

Runs the SEP-10 counterparty-identity gate BEFORE building the payment. Any identity-gate failure aborts before the payment build runs: no `PaymentPayload`, no SAC auth entry, no nonce is generated.

| Arg | Type | Required | Notes |
|---|---|---|---|
| `payment_required` | string | yes | as above |
| `chain_id` | string | yes | CAIP-2, as above |
| `home_domain` | string | yes | operator-supplied domain for SEP-10 identity verification (e.g. `"testanchor.stellar.org"`); the gate resolves its `stellar.toml`, extracts `WEB_AUTH_ENDPOINT` + `SIGNING_KEY`, verifies the SSRF bind, and runs the SEP-10 ephemeral challenge/response |
| `address` | string | no | signer G-strkey; must match the active signer if given |
| `business_id` | string | on protected profiles | as for `stellar_x402_create_payment` |
| `approval_nonce` | string | no | as for `stellar_x402_create_payment` |

Returns `{ paymentSignature, authorization, payer, asset, amount, payTo, home_domain, network, payto_anchored, cross_check }`. Approval, audit, endpoint identity, readiness (`network.endpoint_not_ready`), deadline/margin (`network.protected_authorization_refused`), clock (`wallet.clock_error`), witness, and signer-load refusals answer their own codes, and so does `x402.muxed_contract_protocol_unsupported`. Any other genuine build failure answers `x402.payment_build_failed`. `authorization` is the `Bearer <jwt>` value for the HTTP `Authorization:` header. The JWT is an HTTP-layer companion only: the Soroban transaction XDR, the SAC auth entry, and the payment memo are NEVER mutated to carry it. The SEP-10 ephemeral key is unfunded, fresh per call, not persisted, and not the payment funding signer. `payto_anchored` is a display signal (`"anchored"`/`"not_anchored"`/`"unknown"`) of whether `payTo` appears in the verified domain's `stellar.toml` `ACCOUNTS` list; the tool does NOT hard-deny on `"not_anchored"`.

On an admitted protected server, the tool runs the same calls as `stellar_x402_create_payment`: one under Allow, two under RequireApproval. Call 1 validates `home_domain` as a lowercase LDH name before the approval names it; another value refuses with `identity.home_domain_invalid`. The authenticated approval subject binds the payment intent digest and home domain. Changing the home domain requires a matching approval, so keep the approved home domain unchanged. The signing call verifies any approval, lazily builds the single primary client, and checks primary endpoint readiness BEFORE the SEP-10 identity exchange. It then prepares and validates the SEP-10 challenge, consumes its message authorization, and signs and submits the challenge. The returned message-use receipt continues into the payment on that same primary client, which runs the endpoint check, simulation, witness, later readiness, headroom/send-by checks, payer signature, bounded signed re-simulation, and wall-clock release checks. Authorization, deadline, and margin refusals identify the withheld payment payload. Policy, audit, endpoint identity, readiness, clock, and witness errors keep their codes, and so does `x402.muxed_contract_protocol_unsupported`. Other payment-build failures use `x402.payment_build_failed`. The tool maps `identity.mainnet_signing_forbidden` and `identity.protected_authorization_refused` to `network.mainnet_write_forbidden` and `network.protected_authorization_refused`, respectively.

A refused challenge or token answer reports the HTTP method, the status, and the web-auth endpoint's host; the wallet does not read the answer body. A stellar.toml syntax error reports its line and column. The token must be a compact JWT of at most 8192 bytes with base64url characters in every segment; any other token refuses.

### `stellar_x402_parse_receipt`

Read-only. Arg `payment_response` (base64 `PAYMENT-RESPONSE` header value or raw JSON `SettleResponse`). Returns `{ success, transaction, payer, network, errorReason }` (`payer` and `errorReason` are `null` when absent). Text fields are escaped and cut at 200 characters. No keyring or network access.

### x402 constraints

Both tools preserve G, C, M, and W payees in full. W requires protocol 30 or
later and a facilitator that accepts W payees. The facilitator decides which
payee kinds it accepts; the wallet does not check the facilitator's package version.
The W check runs before records, approvals, spending admission, and SEP-10.
Endpoint identity and the protected-profile supported-protocol check precede it.
Protected testnet enforces the range in both builds; mainnet write probes
require `mainnet-write` before any request. Simulation decides whether the
asset accepts a muxed contract payee.
Protected M and eligible W payments follow Allow or the two-call RequireApproval flow.
Standard-testnet RequireApproval queues every supported address form. An unlisted
`budget` admits unattended payments within both allowance bounds. Protected
excess requests per-payment approval and counts in full when approved;
standard-testnet excess denies.
Hard caps, rate limits, and total allocations still
apply. M anchoring compares its base G with
SEP-1 `ACCOUNTS`; C, W, and empty account lists give `unknown`.

- Payer/client only, no payee or facilitator logic.
- Stellar only, no EVM or other chains.
- `exact` scheme only, no `upto`.
- Targets x402 v2, not v3.x.
- No HTTP retry loop; the host orchestrates the HTTP exchange. The wallet produces the signed payload (and, for the authenticated variant, the Bearer token); it does not submit.
- Validation runs before the dispatch gate and consumes no spending window on a refusal. The ordinary entry `validate_requirements` also refuses a mainnet passphrase or a mainnet-pattern endpoint; the authorized path validates the same fields without refusing the mainnet network itself. It refuses when `scheme != "exact"`, `network` is not `"stellar:pubnet"`/`"stellar:testnet"`, or the x402 `network` passphrase mismatches the profile. It also refuses an asset that is not a C-strkey, `extra.areFeesSponsored != true`, and an `amount` that is not a positive `i128`. A `payTo` that is not a G-, C-, M-, or W-strkey and a `maxTimeoutSeconds` of zero refuse too.
- The endpoint identity check and shared operational readiness run on the single lazily built primary client BEFORE SEP-10, window admission, or simulation, sharing one lazily started early 30-second readiness deadline across W-payee eligibility, payer preparation, and execution entry (never `submit_timeout_seconds` or `maxTimeoutSeconds`). On the ordinary path, an endpoint serving another network, reporting mainnet, not ready, or not identified before the preparation deadline refuses with its `network.*` code (or `wallet.clock_error` on clock failure) without consuming window budget. A later post-admission identity, readiness, or simulation refusal retains admitted spend. The authorized path checks that the endpoint serves the profile's network and passes shared operational readiness before SEP-10 and before its first simulation; intent minting follows the endpoint, simulation, witness, later readiness, and pre-mint headroom checks, and the original preparation deadline and wall-clock `send_by_ms` are rechecked after persistence/pre-sign callbacks return, immediately before signing.
- `maxTimeoutSeconds` is clamped to 300 seconds as input; the requirement names a maximum, and a shorter validity meets it. With the five-second ledger estimate this gives a window of `ceil(min(t, 300) / 5)` ledgers, 1 to 60. The window counts ledger advances, not a guaranteed wall-clock lifetime.
- Shared operational readiness (`getHealth` healthy and latest ledger closed within 60 seconds of the host clock) runs again before signing under the preparation budget. The unsigned simulation's ledger is above zero and at most one ledger ahead of the readiness ledger, and the re-simulation's ledger at most one behind it. The readiness and re-simulation ledgers lie before the expiration ledger. For authorized payments, the library checks for at least six ledgers of headroom before authorization and again after signing. It counts from the highest ledger observed, including the oracle and any earlier readiness ledger supplied by the caller. With exactly six ledgers left before authorization, the send deadline has already arrived. The library checks `send_by_ms` before the first signed transmission and every busy retry. It reads no further ledger after exposure. The oracle's ledger trails the primary's by at most two and lies before the expiration ledger, checking height agreement (not primary wall-clock freshness, which comes from the operational readiness close-time check). On protected profiles, bound Soroban checks require this for every payment: the oracle's simulation carries the ledger at or above the threshold, and its `getLatestLedger` answer below it. On standard testnet it holds when the witness is required. The nonce, the resource data, and the fee still come from the primary.
- Both simulations' `minResourceFee` lies between 1 and 10,000,000 stroops, and the embedded resource fee lies between zero and that minimum. The ceiling is a local sanity bound, separate from facilitator fee policy.
- A restore preamble, or archived entries in the transaction data, in either simulation refuses. On this path they come from an archived asset contract instance or the archived balance of a contract-address recipient. The wallet has no restore path; a restoration made elsewhere unblocks the payment. The reference client checks only the preamble.
- Before signing, `create_payment` refuses a simulation whose authorization is not one unsigned legacy `Address` entry for the payer, with a root invocation equal to the built SAC `transfer` and no nested calls. After the signed re-simulation, it refuses authorization entries other than the signed entry. It also refuses an answer that does not hold exactly one decodable result.

### x402 owner approval

These approval steps apply to protected profiles and standard testnet.
Supply `approval_nonce` when the policy requires approval, on either network.
On standard testnet, a clock reading before approval creation refuses the approval without consuming it.

When the policy requires approval, the tool queues the payment and returns
`data.approval` with the approval nonce. Nothing is signed.
The owner approves with `stellar-agent approve`. The repeated call with `approval_nonce` pays.
Whoever sends that nonce receives the payment, so it belongs to the agent alone.
Queueing reads no signing seed and runs no SEP-10 exchange.

The approval binds the network, asset, payer, payee including its mux id, and amount.
The authenticated tool also binds the home domain.
On a protected profile, a call that reuses a retained business id for a different payment intent, x402 tool or home domain answers `operation.business_id_conflict`.
On a protected profile, reusing a completed payment's id and intent returns the recorded outcome before proof verification.
A proof that fails verification because its terms changed or it expired answers `policy.approval_required` and signs nothing. Final verification follows attestation and payer-key reads,
immediately before the signing primitive, with no intervening I/O or await.

An approval releases at most one signed authorization.
A failed or interrupted call can spend it without returning a payment payload.
On standard testnet a protected spent marker answers `policy.approval_consumed`, including after payload collection or restoration.
Expired markers can be pruned; the protected time floor refuses a restored expired payload with `policy.approval_required`.
On a protected profile, if verification runs, a repeated proof of a completed payment answers `policy.approval_required`. Only a submission receipt or a proof of another operation answers `policy.approval_consumed`.
The authorization expires within 60 ledgers of the paying call's simulation ledger.
The protocol estimates five seconds per ledger.

On a protected profile, Allow without `approval_nonce` pays in one call under policy authority.
A supplied proof must verify, even under Allow.
On standard testnet, Allow pays without owner approval and ignores a supplied `approval_nonce` for valid terms.
Owner approval is required only when the policy requires it.

Before standard testnet dispatch, a call with `approval_nonce` answers `policy.approval_required` for invalid network,
asset, amount, or payee terms, including a W payee on an unsupported protocol.
A later protocol refusal keeps `x402.muxed_contract_protocol_unsupported`.
On standard testnet, without `approval_nonce`, an address mismatch under RequireApproval
answers `policy.approval_required_unsupported`. Nothing is queued or signed.
On a protected profile, an address mismatch refuses with `x402.invalid_payment_required`
before the policy decision.

The CLI labels spent x402 approvals with `payment digest`.
On a protected profile, this hashes the final envelope's base64 text.
On standard testnet, this hashes the XDR vector of signed authorization entries.
Standard testnet spends approval inside the transmit gate before its authorized audit row and signed RPC request.
Protected payments retain consumption in authorization state after releasing the consent payload.

## MPP sponsored Stellar charges

MPP is a separate Payment challenge/credential protocol, validated against the
released `@stellar/mpp` 0.7.1 behavior. The wallet supports only
`method="stellar"`, `intent="charge"`, a classic G-account payer, testnet, and
sponsored pull settlement. It uses one SEP-41 transfer authorization and SEP-43
Ed25519 signing.

The surfaces are `stellar-agent mpp` and five MCP tools:
`stellar_mpp_charge_prepare`, `stellar_mpp_charge_commit`,
`stellar_mpp_record_receipt`, `stellar_mpp_reconcile_transaction`, and
`stellar_mpp_authorization_status`. Only status works on protected testnet.
The four writes refuse with `profile.protected_writes_unavailable`.

Flow: prepare with the exact HTTP or native MCP request context, wait for
operator approval when required, commit once, then give the returned credential
to the trusted host. The host sends the exact bound paid request over TLS and the
server sponsors/submits. Record its receipt separately and reconcile the final
transaction for ledger proof. The outcome `failed` speaks about the named
transaction, not about the charge. The server can still settle the charge with
another transaction until the signature expires.

Unsupported: mainnet, unsponsored, push, smart-account payer, automatic
transport/retry, channels, and toolset routing. The wallet never sends the paid
request or submits the server-sponsored transaction. The configured RPC sees
the signed authorization during mandatory re-simulation.
