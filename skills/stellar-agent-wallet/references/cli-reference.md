# CLI reference

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

`accounts create --generate` with `--output table` refuses before the profile loads
with `accounts.create.generate_requires_json`.
The four classic CLI writes reconcile the profile, check structural/build
refusal, validate endpoint flags, then check disk halt and the loaded protections.
Mainnet staged pay/claim refuses in both builds. Protected testnet staged pay and claim refuse
with `profile.protected_writes_unavailable` before flags or halt. Mainnet Friendbot creation returns
`network.friendbot_mainnet_forbidden` before flags or halt in both builds.
Without `mainnet-write`, full classic writes return `network.mainnet_write_forbidden`
with `this mainnet write is structurally refused` before flags or halt.
Network mismatch precedes protected endpoint-override refusal.
Trustline has no endpoint flags. Standard testnet pay build-only and claim build-only
keep their halt exemption.

Use MCP tools for agent payments, account creation, trustlines, and claims.
Their paired commit tools carry the pending-store approval loop; see
[MCP tools](mcp-tools.md). The CLI serves reads, setup, and operator ceremonies.
The CLI itself is operator authority. Delegated execution runs through it
under the on-chain rules of the agent's key.

## Signing and approval coverage

On testnet, CLI payment and claim commands evaluate policy and refuse approval
decisions with `policy.approval_required`, directing callers to MCP. Sponsored
account creation, trustline, trade, and vault commands use the same refusal.
On testnet these commands create no pending policy approval. On mainnet, trade
and vault commands refuse with `network.mainnet_write_forbidden`. Full-mode
payment, claim, sponsored creation, and trustline commands sign `Allow` without
a passkey ceremony. `RequireApproval` creates a pending entry and runs the
passkey ceremony. Setup, signed policy minimums, and sealed authorization
remain required. Use their MCP tools for agent actions; DeFi tools also refuse
policy approval decisions without a pending loop.

Other CLI signing paths have these checks:

| Signing action | Wallet policy behavior |
|---|---|
| Smart-account multicall | Requires V1. Only Allow proceeds; approval refuses with public code `sa.multicall_failed` and audit code `multicall.approval_required`. |
| Delegated smart-account execution | It is sized as an unvalued contract call before signing. A matching value rule without `allow_opaque_signing` refuses it, and count limits charge it. On-chain context rules authorize the invocation. |
| Smart-account administration | Rule and signer mutations, verifier migration, and timelock `cancel` count against matching V1 rate limits before signing. Timelock `schedule` and `execute` are sized as unvalued contract calls. Each requires its on-chain authority. |
| Contract deployment | Account, verifier, and policy deployment bypass wallet policy and require a deployer signer. |
| Channel-pool initialization | Bypasses wallet policy; uses the agent's enrolled MCP signer and derived channel keys to create accounts with sponsored reserves and zero starting balances. |

Rule creation also has an MCP proposal-and-commit pair requiring operator approval.
DeFi actions have MCP tools; SEP signing and x402 authorization are MCP-only
signing surfaces. MPP has both CLI and MCP flows.

CLI and MCP check prepare and commit policy before opening MPP state.
A denial or error stops preparation. Otherwise, if either rule requires
consent, the wallet records a pending approval. The CLI returns
`mpp.approval_required`. After operator approval, it resumes the stored
authorization and verifies consent before signing.
CLI trustline clawback opt-in creates separate pending consent after policy
allows the action. A trustline removal needs no opt-in.
Passkey registration creates a pending ceremony entry too.
Every transaction-signing or submitting verb checks halt unless it refuses earlier.
Smart-account writes and `pool init` refuse mainnet and protected testnet.
This includes deployment with `--dry-run`.
Reads, key, policy, and approval ceremonies, and CLI state recording and
reconciliation stay usable while halted or on a protected testnet profile.

On standard testnet, CLI approval checks the local OS identity; it reads consent from
standard input or `--yes` and does not establish that a human confirmed. On
mainnet it refuses `--yes` and terminal input and requires a verified passkey
assertion from an approval credential in the owner-signed policy.
A process running as the operator's OS user holds the operator's authority.
MCP alone offers no operator approval tool. See [the safety model](../SKILL.md#9-safety-model).

## Protected profile selection

A mainnet profile or a protected testnet profile loads only through `--profile <name>`. `STELLAR_AGENT_PROFILE` never selects one, and a protected `default.toml` needs `--profile default`. Keep the filename: its identity is bound to its keyring entries.

Unset the `STELLAR_AGENT_*` variable the refusal names. On every chain that covers `STELLAR_AGENT_CHAIN_ID`, `STELLAR_AGENT_PROTECTIONS`, `STELLAR_AGENT_AUDIT_LOG_PATH`, every `*_KEY_ID` variable, and every other key outside the overlay classes. On mainnet and protected testnet profiles it also covers `STELLAR_AGENT_RPC_URL`, `STELLAR_AGENT_SECONDARY_RPC_URL`, `STELLAR_AGENT_ORACLE_PROVIDER_URL`, `STELLAR_AGENT_MCP_SIGNER_DEFAULT`, and the other standard-testnet-only keys. Remove refused keys from programmatic overlays too, and set needed values in the profile file. Then run `stellar-agent profile show --profile <name>` to confirm the file's chain, protections, and endpoint. Correct the profile file if any value differs from the intended configuration.

| Wire code | Meaning |
|---|---|
| `profile.non_overlayable_field` | An overlay named a key outside its class, or set `mcp_disabled` to anything but `true`, including an equal value. Overlays may set `submit_timeout_seconds` on every chain, the standard-testnet-only endpoint, signer, fee, threshold, and scan-bound keys on standard testnet profiles, and `mcp_disabled = true`; every other key (`protections` included) comes from the file. Remove that environment value, overlay, or flag, and set the value in the profile file. |
| `profile.network_flag_mismatch` | `--network` differs from the loaded chain. Remove the flag or select a profile on that chain. |
| `auth.enrolled_signer_unpinned` | A protected profile's enrolled pin is a placeholder or malformed. Correct a malformed `mcp_signer_default.account`, then run `stellar-agent profile enroll-signer --profile <name>`. |
| `auth.enrolled_signer_mismatch` | The derived key differs from the enrolled identity. Use the enrolled seed, Ledger account, or keyring entry. |
| `profile.protected_requires_explicit_profile` | A mainnet profile or a protected testnet profile was selected by the environment or the default source. Supply `--profile <name>`. |
| `profile.protected_writes_unavailable` | This action is unsupported on protected testnet. |
| `profile.protections_enablement_invalid` | Check the binding named in the message. If the stored profile gained mainnet protections, restart the command or server. |

## Invocation and global model

The binary is `stellar-agent` on `PATH`. When `stellar` is installed it is also reachable as a plugin: `stellar agent <command> ...`. Examples below use the direct form.

The top-level command accepts `-h`/`--help` and `-V`/`--version`. Network, profile, RPC URLs, and signer source are declared per subcommand. Run `stellar-agent --help` for the live subcommand list and `stellar-agent <command> --help` for a group's flags.

`stellar-agent mcp serve [--profile <NAME>]` runs the MCP stdio server with the same profile rules as `stellar-agent-mcp`.
See the [MCP tools reference](mcp-tools.md#transport-and-identity) for those rules.

### Output envelope and exit codes

Every command prints one JSON object on stdout by default. With `--output table`, a command that accepts the option prints its result as a table and a refusal as the line `Error: <code> — <message>`, apart from these exceptions. `profile init` and `smart-account rules`, `list-rules` and `list-intents` print their result as JSON in both formats. `profile init` and the `smart-account` commands other than `execute` print refusals as JSON in both formats, and `smart-account execute` does so for a submission whose outcome is unknown. `audit verify`, `pool init`, `tx status` and `tx receipt clear` print one `name: value` line per field of `data`, such as `per_file.0.path: ...`; null and an empty list print as `-`. Usage errors of the option parser stay JSON. Exit code `0` means success, and exit code `1` means an error. Three `profile` commands add codes: `profile policy-check` exits `3` or `65`, `profile apply-fragment` exits `65` on a refusal, and `profile enable-mainnet --state` exits `3` when the enablement is absent. `stellar-agent-mcp` exits `2` on a usage refusal and `3` on a second shutdown event. The standard envelope is:

```json
{"ok": true, "data": { ... }, "request_id": "..."}
{"ok": false, "error": {"code": "...", "message": "..."}, "request_id": "..."}
```

The `credentials` and `toolsets` groups use this same envelope; a `credentials.*` or `toolsets.*` / `toolset.*` wire code identifies the specific refusal.

### Value formats

- Amounts are decimal strings with an explicit unit, e.g. `"10 XLM"`, `"10.5 USDC"`, `"5 XLM"`. Bare numbers and raw stroop strings are rejected on user-facing amount flags. The DeFi commands `vault` and `trade` take raw integer base-unit amounts (`i128`, through `--amount-in`, `--amounts-desired`, `--shares`, and related flags) with no unit.
- Assets are `native`, `XLM`, or `CODE:ISSUER_GSTRKEY` (e.g. `USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN`). Contract addresses are C-strkeys; classic accounts are G-strkeys; secret keys are S-strkeys.
- `--fee <STROOPS|auto[:pNN]>`: an integer sets explicit stroops; `auto` selects the p95 percentile from `getFeeStats`; `auto:pNN` selects an explicit percentile (`p50`, `p75`, `p95`, `p99`). Without `--fee`, `pay`, `claim`, sponsored `accounts create`, and `trustline` use the profile's `classic_fee_per_op_stroops`, then 100 stroops. Contract deployments and `smart-account multicall` default to 100 stroops. Soroban resource fees are added by simulation. (`smart-account multicall` accepts only an integer `--fee`; `auto` is rejected there.)

### Shared flags

These recur with the same meaning across groups:

| Flag | Meaning | Default |
|---|---|---|
| `--profile <NAME>` | Selects the per-environment TOML profile (binds CAIP-2 chain, RPC, keyring entry references, thresholds, policy engine). Holds no keys; an endpoint URL can still embed a credential. | resolves `--profile` → `STELLAR_AGENT_PROFILE` → `"default"` on every command that loads a profile (`fees stats` loads one only when the flag or the variable names it; `accounts deploy-c` opens its writer only with the flag) |
| `--network <NETWORK>` | Optional assertion; must match the profile chain | profile chain |
| `--rpc-url <URL>` | Standard-testnet override; refused on protected profiles; credentials refused; gets the keyring credential only when it equals the profile's `rpc_url` | profile endpoint |
| `--secondary-rpc-url <URL>` | Standard-testnet override; refused on protected profiles; credentials refused; sends no keyring credential | profile secondary |
| `--timeout-seconds <SECONDS>` | Bounds submission and simulation. On `pay`, `claim`, sponsored `accounts create`, and `trustline`, it bounds the send and the confirmation poll; each CLI endpoint identity check and readiness check (including mainnet's post-consent pre-mint readiness check) gets its own fixed 30-second budget. The submit layer's identity probe and signer-set read share a separate 30-second budget. On a protected profile, an earlier signed send-by deadline ends that submission budget with `network.protected_authorization_refused` | `60`; on those four, the profile's `submit_timeout_seconds`, then `60` |
| `--output <FORMAT>` | `json` (default) or `table`; not accepted on every command | `json` |
| `--business-id <ID>` | Names one value operation on `pay`, `claim`, `trustline` and `accounts create`; required on a protected profile, validated when supplied on standard testnet | none |

Success output from these verbs echoes a supplied id in `data.business_id`
on mainnet and testnet. The field is omitted when no id is supplied.

### Signer source

Signing commands take a mutually exclusive signer-source group (exactly one):

- The secret-env flag: the **name of an environment variable** holding the source-account S-strkey. The operator sets the variable as [Pass a secret seed](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#pass-a-secret-seed) shows; pass the variable name, never the secret. Spelled `--secret-env` on `pay`, `claim`, and `accounts create`, `--deployer-secret-env` on `accounts deploy-c` and the `smart-account deploy-*` verbs (`deploy-webauthn-verifier`, `deploy-ed25519-verifier`, `deploy-spending-limit-policy`), `--signer-secret-env` on the `smart-account` commands, and `--rule-signer-ed25519-secret-env` on `smart-account execute`. Protected profiles (mainnet and protected testnet) refuse runtime environment seeds with `validation.protected_secret_env_refused` before identity preflight, keyring reads, or requests.
- `--sign-with-ledger`: sign with a connected Ledger hardware device.
- `--account-index <INDEX>`: BIP-44 account index for the Ledger derivation path. Default `0`.

In the operator's terminal, run this line on its own, paste the source-account seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent pay GDEST...WXYZ "10 XLM" --source GSRC...WXYZ --secret-env WALLET_SK
unset WALLET_SK
```

### Mainnet write behavior

Builds with default features carry `mainnet-write`; a `--no-default-features`
build omits it. These builds admit full-mode `pay`, `claim`, sponsored
`accounts create`, and `trustline` after installation setup. `Allow` grants
policy authority without a passkey ceremony; `RequireApproval` runs passkey
consent for the action. Build-only, sign-only, submit-only,
Friendbot creation, generated-account creation, and relayer paths are excluded on mainnet.

Select an explicit nondefault mainnet profile with matching stored configuration.
Enroll signer and owner identities, enable the installation, and sign a v2 policy.
Valid pin and audit state, required witnesses, and per-action authorization remain
necessary. [The policy guide](profiles-and-keys.md#mainnet-policy-body) lists the fields.

On a protected profile the four verbs require `--business-id <ID>`: 1 to 64 printable
ASCII characters without a space. The run looks the id up before the
confirmation ceremony. A retained operation prints its stored state and does
no new work. Its `data` holds `status: "replayed"`, `business_id`, `operation`
(`id`, `state`, `tx_hash`, `ledger`, `error_code`) and `next`.
`--output table` prints one line, and `trustline` prints JSON only. The run
exits `0` for a succeeded operation and `1` otherwise. A waiting record continues
with its stored intent and signs an envelope rebuilt after the confirmation; a
record that an earlier version opened over its exact envelope signs that stored
envelope. Another intent
under the same id refuses with `operation.business_id_conflict`. A claim names
its balance id and claimant, so a rerun prints the stored claim after the
balance left or its predicate expired.

Mainnet consent requires a fresh WebAuthn assertion, with user presence and
user verification, from an approval credential listed in the owner-signed
policy ([approval credentials](profiles-and-keys.md#approval-credentials)). Terminal input, a
pseudo-terminal, `--yes`, and the local process identity supply no mainnet
consent.

Without a signed approval origin, mainnet consent uses the localhost passkey page.
Without a display, mainnet consent refuses unless `--open-by-operator` prints the URL.
`--yes`, `--no-open` on the local inbox, and remote mainnet approval then refuse.
With a signed approval origin, the HTTPS listener serves consent using an owner-pinned credential.
The CLI prints the signed approval link without opening a browser or requiring a display.
Ledger signing also requires this passkey ceremony when the CLI policy requires approval.
After the ceremony the CLI verifies the consent against its durable record and exits 1 before signing on any refusal.
An unreadable receipt store refuses with `submission.record_unavailable`, and a submission receipt that names the nonce or a record of another operation with `approval.consumed`.
A receipt whose attempt is a checked non-inclusion of the admitted canonical operation does not refuse.
The record check refuses with `approval.not_found`, `approval.revoked`, `approval.expired`, `approval.presence_required`, `approval.presence_invalid`, `approval.presence_policy_unavailable`, `approval.attestation_invalid`, `approval.wrong_kind`, or `approval.binding_mismatch`.
An unreadable wall clock refuses with `approval.clock_error`; window store, keyring, and audit evidence failures keep their own codes.

An MCP mainnet commit under `allow` signs without an approval.
A supplied approval, and every approval under `require_approval`, must be a
version 5 approval of an exact envelope, or version 6 of an intent stored under
the business id, with its verified presence receipt. An invalid proof refuses
with `policy.approval_required`.
Each challenge lasts at most 120 seconds. The command waits until pending
expiry. A canceled authenticator prompt ends the ceremony; retry the command
for a fresh challenge.
Standard testnet approvals retain version 4 and their terminal and remote paths.

`approval.presence_required`: `Protected consent requires a verified assertion from an approval credential in the owner-signed policy; use the local passkey approval page.`

`approve.yes_refused_on_mainnet`: `approve --yes is refused on a mainnet profile; approve with a pinned passkey in the local browser.`

Protected testnet refuses `--yes` with `approval.presence_required`:
`approve --yes is refused on a protected testnet profile; approval requires a verified assertion from a passkey in the owner-signed policy.`

`network.mainnet_write_forbidden` means the build, operation, or selected mainnet
context has no admitted path, or the mainnet policy has no protections table.
`network.protected_write_refused` means the write lacks its V1 engine, verified
policy, enablement, or profile context, or one of them changed since the start.
The message names the prerequisite. Resolver refusal uses
`network.protected_authorization_refused`. Its core message is
`the protected write was refused before submission; nothing was sent`.

`network.protected_keyring_backend_unsupported` means
`STELLAR_AGENT_KEYRING_BACKEND` is set to any value. `profile enable-mainnet`
refuses such a process before the keyring initializes. Protected write readiness
refuses it before any signature.
Running `profile enable-protections` (alias `enable-mainnet`) in any mode and signing transactions, payment authorizations, or SEP-10 challenges on a protected profile require the platform keyring. Standard testnet is unaffected.

For `network.protected_authorization_refused`, the CLI identifies the stage that refused the write.

- At the signature stage, it reports `the protected write was refused; the signature was withheld and nothing was sent`.
- At the submission stage, it reports `the protected write was refused; the submission was refused after signing and nothing was sent`.

Other signature-stage errors append `The signature was withheld and nothing was sent.`
Other post-signing errors retain their own outcome semantics. A signer can run
before signature verification rejects its result. Submission refusal can follow
signing. Classic MCP renders the core message without these stage replacements.

Read-only inspection remains available. `tx` signs nothing. Smart-account writes,
DeFi, and pool submission are excluded on mainnet. `smart-account rules verify-pins`,
`signers list`, and `signers refresh` retain local audit writes without signing.
A persisted profile therefore needs its audit key initialized.
Friendbot reports `network.friendbot_mainnet_forbidden`.
Both fresh and resumed `mpp charge authorize` calls exit 1 with
`network.mainnet_write_forbidden` on mainnet or
`profile.protected_writes_unavailable` on protected testnet.
Other `mpp` commands report `mpp.network_forbidden` on mainnet. On standard testnet, a conflicting `--network mainnet` flag
reports `profile.network_flag_mismatch` when the command checks network flags.
Smart-account writes and `accounts deploy-c` check halt and profile support first.
They refuse mainnet with `network.mainnet_write_forbidden` and protected testnet
with `profile.protected_writes_unavailable`, even with conflicting flags.

The wallet's own signing paths sign mainnet payloads only under mainnet
authorization. The library signers enforce it too: every `Signer`, the public
keyring handle included, signs a mainnet transaction or Soroban authorization
payload only under a mainnet authorization. Code running as the same OS user
with access to a keyring entry can read its seed directly. The keyring entry
is the custody boundary.

Ordinary submission refuses the declared mainnet passphrase or known mainnet host before RPC.
Authorized signing and submission independently check sealed authorization.

All four full-mode verbs include numeric `total_fee_stroops`, equal to unsigned
`tx.fee`, in policy arguments on both networks. `pay --build-only` and
`claim --build-only` include it too, so `minimum_reserve` counts the fee of the
envelope they return. Mainnet action checks use the
effective signed/profile fee cap and thresholds; the resolver reevaluates them.

On testnet and mainnet, a matched `balance_floor` makes `pay`, `claim`, `trustline`, and
sponsored `accounts create` check endpoint readiness and read the operating account
before policy evaluation. `accounts create` reads the sponsoring account.
Testnet `pay` and `claim` check floors in full and build-only mode under
`stellar_pay` and `stellar_claim`. Sign-only and submit-only check decoded
envelopes under `stellar_pay_commit` and `stellar_claim_commit`.
Staged `pay` and `claim` check floors only on standard testnet.
The additional trustline floor read includes the requested trustline.
Typed classic floor denials retain their code and use
`<verb> operation denied by operator policy` as the CLI message.
The message of an `account.unread` denial adds
`; the operation can be repeated after 300 seconds`.
At the mainnet signature stage, the message also says:
`The signature was withheld and nothing was sent.`

### Submit-layer network binding

The submit layer does not take the declared network on trust. Before sending, it asks the endpoint which network it serves and which protocol it runs, on the client that sends. That answer is authoritative. `pay`, `claim`, sponsored `accounts create`, `trustline`, and `pool init` ask the same question earlier, on that same client, before the first read whose answer they sign or gate on. That read is the fee, the sequence, the claim entry, a policy view, or the reservation reconcile. Ordinary submission refuses a mainnet endpoint with `network.mainnet_write_forbidden`. Authorized submission verifies its bound context. One reporting a different network than declared is refused with `network.endpoint_network_mismatch`. One whose identity cannot be established is refused with `network.endpoint_identity_unavailable`, and a submit-layer read that does not answer within the 30-second pre-send budget with `network.pre_send_timeout`. A signed simulation may already have reached the endpoint. One that answers the identity request with HTTP 401 or 403 is refused with `network.rpc_credential_refused`. The check is retried with bounded backoff inside the pre-send budget and never falls back to the declaration. An answer with broken JSON or wrong fields, and a 401 or 403 answer, is not retried. A body that starts with neither `{` nor `[`, such as HTML or an empty body, is retried like a transport failure. After the identity check the same verbs except `pool init` check that the endpoint reports a healthy status and that its latest ledger closed within 60 seconds of the host clock, and refuse with `network.endpoint_not_ready` (or `wallet.clock_error` on clock failure) otherwise. The check runs before the first account read, and on mainnet all four verbs re-check readiness after operator consent immediately before authorization minting. Mainnet `pay`, `claim`, and sponsored `accounts create` also repeat it with a fresh deadline after reservation reconciliation, policy reload, and operation start. The source account read shares that fresh deadline. On testnet and mainnet, a matched floor on these four verbs adds a readiness check and observed source read under a separate readiness deadline. The mainnet summary of a canonical record renders the stored intent and has no ledger line. The summary of an envelope record names the ledger of the last check before the build.

An endpoint refusal precedes every refusal that follows a read: a missing account or claim entry, a policy denial, the audit pre-flight, and the fee checks of the full pipelines. `pool init` runs its audit pre-flight before the check. The full payment pipeline validates the asset and amount before endpoint identity and reservation reconciliation. A sponsored creation also validates both accounts there; on standard testnet it reads the sponsor before the reconcile. Fee validation follows reconciliation. A `claim` or `trustline` refused at the early check carries no preview. Each check gets a budget of its own: the 30-second pre-send budget on `pay`, `claim`, `accounts create`, and `trustline`, and `--timeout-seconds` on `pool init`. `--build-only` checks before its reads. `--sign-only` checks before the account reads of an envelope it decodes, and makes no request for an envelope it cannot decode.

This release supports protocol versions 29 and 30. Profile-aware probes enforce this range on protected testnet and mainnet. Standard testnet and matching custom-passphrase probes log a warning outside it. Ordinary submission refuses mainnet before this rule. Public mainnet write probes without `mainnet-write` refuse before any request.

It verifies every decorated signature against the endpoint network id. Verification uses the ed25519 signer sets of the transaction source and each operation source. An account absent from the ledger reports `network.account_not_found`. A signature that fails under the endpoint network but verifies under mainnet uses `network.envelope_signed_for_mainnet`. Verification under neither uses `network.envelope_signature_unverifiable`. Missing signatures use `network.envelope_unsigned`, including either fee-bump signature set. Every signature must pass and each signature set must have at least one, so an envelope signed for one network cannot be submitted under another network's passphrase.

---

## accounts

Account-management group. Subcommands: `create`, `deploy-c`.

### `accounts create [NEW_G_STRKEY] [flags]`

Creates a new account in one of two mutually exclusive modes: sponsored `CreateAccount`, or Friendbot funding. Sponsored mode signs with the sponsor key. Friendbot mode signs nothing and needs no key. Configured sponsored mainnet creation requires feature-enabled authorization. Friendbot refuses mainnet with `network.friendbot_mainnet_forbidden` and protected testnet with `profile.protected_writes_unavailable`. Sponsored creation on a protected profile requires an existing destination G-strkey. On protected testnet and on mainnet with `mainnet-write`, `--generate` returns `accounts.create.generate_refused_on_protected` after the signer flags and protected write context pass. Without `mainnet-write`, mainnet refuses first with `network.mainnet_write_forbidden`.

Argument groups (parser-enforced): mode (exactly one) `--sponsor` xor `--fund-with-friendbot`; account (exactly one) positional `<NEW_G_STRKEY>` xor `--generate`; signer (sponsored, at most one) `--secret-env` xor `--sign-with-ledger`. Standard testnet needs a signer flag. A protected profile without one signs with the enrolled keyring seed.

| Flag / arg | Meaning | Default |
|---|---|---|
| `<NEW_G_STRKEY>` (positional) | G-strkey of the account to create | none |
| `--generate` | Mint a fresh ed25519 keypair in-process; only JSON output returns the S-strkey (`data.secret_key`, or `error.details.secret_key` after a sent request; never logged); `--output table` refuses with `accounts.create.generate_requires_json` | `false` |
| `--sponsor <G_STRKEY>` | Sponsor/source for `CreateAccount` | none |
| `--starting-balance <AMOUNT>` | Starting balance with units, e.g. `"5 XLM"` (sponsored mode); at least two base reserves (1 XLM) | none |
| `--secret-env <VAR>` | Env-var name holding sponsor S-strkey; refused on protected profiles | none |
| `--sign-with-ledger` / `--account-index <INDEX>` | Ledger signer / BIP index | `false` / `0` |
| `--fund-with-friendbot` | Fund via Friendbot (standard testnet only) | `false` |
| `--friendbot-url <URL>` | Friendbot endpoint (Friendbot mode); validated against the allow-list (`friendbot.stellar.org`, `friendbot-futurenet.stellar.org`), refusing others with `network.rpc_unreachable` | `https://friendbot.stellar.org` |
| `--network` / `--fee` / `--timeout-seconds` / `--rpc-url` / `--output` | shared (sponsored mode) | as above |

The sponsor public key must match the public key derived from the signer. An invalid `--sponsor` refuses with `validation.address_invalid` before any request. A sponsored creation refuses a starting balance below two base reserves (1 XLM), zero and negative amounts included, with `validation.starting_balance_below_reserve` before any request. After the policy decision, a sponsor that cannot spend the starting balance and the fee above its own reserve refuses with `ledger.insufficient_balance`. This check precedes the fee cap. If the signed policy changes between its evaluation and the submission record on standard testnet, the creation refuses with `submission.record_unavailable` before the signer. On a protected profile the business id lookup precedes the sponsor read and the fee read. A repeated id resumes an operation that can still go on, such as one waiting for approval; the run then reads the sponsor and an `auto` fee again and can sign and send. For any other operation it prints the stored state without those reads.

`--generate` prints the new account's seed in `data.secret_key`; the command output holds the seed, so do not write it to a log or a shared terminal. A run that fails after the send or the Friendbot request can still create the account. Its error then holds the seed in `error.details.secret_key` and the G-strkey in `error.details.account_id`: store the seed before anything else, because a new run creates another key. An earlier failure returns no key. An interrupted run and an output that cannot be written lose the seed. To exclude that loss, create and save the key first and pass its G-strkey.

In the operator's terminal, run this line on its own, paste the sponsor seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'SPONSOR_SK seed: ' && read -rs SPONSOR_SK && echo && export SPONSOR_SK
```

```bash
stellar-agent accounts create --generate --sponsor GABC...WXYZ \
  --secret-env SPONSOR_SK --starting-balance "5 XLM"
unset SPONSOR_SK
```

Sponsored creation checks its selected fee against
`classic_max_fee_per_op_stroops` before the witness. A cap refusal names the fee source.
One sponsor observation on the primary feeds the witness and envelope
sequence. Policy uses it unless a matched balance floor requires another
observed sponsor read with retained reservations.
On a protected profile, the rebuild before signing reads the sponsor again for
the sequence and the witness. The authorization resolver then reads it once more
for the policy.
The submission separately reads the sponsor's signer set to
verify the signature binding. The starting balance determines whether the
witness is required, with a native floor of 1000 XLM.

The result includes `cross_check` with `passed`, `skipped`, or `not_required`.
Table output prints its witness line. Friendbot results omit the field.
The pending audit row carries a passed witness.
A sponsored confirmation timeout reports `error.details.envelope_hash` from the
signed envelope, without returning the envelope. A failure before signing has
no envelope hash.

### `accounts deploy-c [flags]`

Deploys a new OpenZeppelin smart-account (C-account) contract via `CreateContractV2`; the genesis signer is installed through the contract `__constructor`. Signs source-account credentials with the deployer key (except `--dry-run`, which derives the C-strkey deterministically with no signing or RPC). Deployment refuses mainnet and protected testnet, including `--dry-run`.

Argument groups: deployer (exactly one) `--deployer-secret-env` xor `--sign-with-ledger`; salt (at most one) `--salt-hex` xor `--salt-random` (random when neither given); genesis signer source (exactly one) `--initial-signer` xor `--signer-webauthn` xor `--signer-ed25519` xor `--signer-external` (with `--signer-key-data`). `__constructor` takes a single-element signer vec, so exactly one genesis signer is ever installed.

| Flag | Meaning | Default |
|---|---|---|
| `--initial-signer <G_STRKEY>` | Delegated (native) genesis signer | none |
| `--signer-webauthn <CRED_NAME>` | Genesis signer = an already-registered passkey, resolved from the local passkeys registry; needs a WebAuthn verifier already deployed (`deploy-webauthn-verifier`). Stored metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a 1-to-191-byte credential id (at most 256 bytes combined). Malformed entries refuse as `validation.address_invalid` before the audit writer and signer load | none |
| `--signer-ed25519 <HEX_PUBKEY_64>` (optional `--verifier <C_STRKEY>` override) | Genesis signer = raw 32-byte ed25519 pubkey, verified by the Ed25519 verifier resolved from `--verifier` when supplied, else the verifier registry | none |
| `--signer-external <C_STRKEY>` + `--signer-key-data <HEX>` | Genesis signer = verified by this verifier contract with this key data | none |
| `--accept-no-delegated-fallback` | Required with any non-`--initial-signer` genesis source: acknowledges NO G-key fallback exists at genesis (`validation.passkey_only_rule_no_delegated_fallback` otherwise) | `false` |
| `--deployer-secret-env <VAR>` | Env-var name holding deployer S-strkey | none |
| `--sign-with-ledger` / `--account-index <INDEX>` | Ledger deployer / BIP-44 index | `false` / `0` |
| `--salt-hex <HEX64>` | 32-byte salt as 64-char lowercase hex (re-deploy a known C-strkey) | none |
| `--salt-random` | Fresh random 32-byte salt | random default |
| `--profile <NAME>` | Profile whose audit writer receives deploy entries | none |
| `--network` / `--rpc-url` / `--fee` / `--timeout-seconds` / `--output` | shared | as above |
| `--dry-run` | Derive C-strkey only; no signing, no RPC | `false` |

A genesis signer that is not Delegated cannot itself authorize any further rule mutation (`smart-account rules`, `smart-account signers`) through this CLI: the CLI signs those writes with a Delegated G-key. A deployment using `--signer-webauthn`, `--signer-ed25519`, or `--signer-external` therefore cannot gain a Delegated administrator through `smart-account signers add` or `smart-account rules add-policy`. Deploy with `--initial-signer` when the account needs CLI administration.

In the operator's terminal, run this line on its own, paste the deployer seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'DEPLOYER_SK seed: ' && read -rs DEPLOYER_SK && echo && export DEPLOYER_SK
```

```bash
stellar-agent accounts deploy-c --initial-signer GABC...WXYZ \
  --deployer-secret-env DEPLOYER_SK --salt-random
unset DEPLOYER_SK
```

---

## pay

`pay <DESTINATION> <AMOUNT> [ASSET] [flags]`: sends a classic payment, enforcing SEP-29 memo-required before signing. By default builds, signs, and submits in one invocation. Configured mainnet full mode requires feature-enabled authorization. Staged modes are excluded on protected profiles. `--use-oz-relayer` is not implemented and declines.

Staged pipeline (mutually exclusive): `--build-only` emits unsigned envelope XDR and exits; `--sign-only <XDR>` signs a prebuilt envelope and emits signed XDR; `--submit-only <XDR>` submits a pre-signed envelope.

A version 2 policy's `memo_binding` criterion can require an exact memo kind and value for a destination and its muxed addresses. Built envelopes are evaluated with the parsed memo flag, staged envelopes with their encoded memo. A missing or different memo refuses `policy.deny.memo_binding_mismatch`.

| Flag / arg | Meaning | Default |
|---|---|---|
| `<DESTINATION>` (positional) | Destination G, M or C address | none |
| `<AMOUNT>` (positional) | Use `"10 XLM"` for native or the exact, case-sensitive asset code for issued assets, such as `"10.5 USDC"` with `USDC:<issuer>` (raw stroop strings rejected). | none |
| `[ASSET]` (positional) | `native`, `XLM`, or `CODE:ISSUER` | `native` |
| `--source <G_STRKEY>` | Source account; required for signing | none |
| `--memo-text <STRING>` | Memo text (UTF-8, up to 28 bytes; control characters, Unicode format characters, and line or paragraph separators are refused with `validation.memo_control_character`) | none |
| `--memo-id <U64>` | Memo ID (u64 decimal) | none |
| `--memo-hash <64_HEX>` / `--memo-return <64_HEX>` | Memo hash / return hash (32 bytes) | none |
| `--secret-env <VAR>` | Env-var name holding source S-strkey; protected profiles refuse this flag and default to the enrolled keyring seed | none |
| `--sign-with-ledger` / `--account-index <INDEX>` | Ledger signer / BIP index | `false` / `0` |
| `--build-only` / `--sign-only <XDR>` / `--submit-only <XDR>` | Stage selection (at most one) | none |
| `--profile <NAME>` | Profile whose policy engine, keys, and audit writer to use | `STELLAR_AGENT_PROFILE`, else `default` |
| `--use-oz-relayer` | Not implemented. Prints an AGPL-3.0 disclosure to stderr and exits `1` with `validation.relayer_not_implemented` | `false` |
| `--fee` / `--network` / `--timeout-seconds` / `--rpc-url` / `--output` | shared | as above |

Memo flags are a mutually exclusive group (at most one).

Under `policy.engine = "v1"` `pay` evaluates operator policy before signing. The staged `--sign-only` / `--submit-only` stages gate too: they decode the supplied envelope and match rules under the `stellar_pay_commit` tool name, and deny `policy.deny.unsizable_value_effect` on an envelope the decoder cannot size unless the matched rule sets `allow_opaque_signing = true`. `allow_opaque_signing` never permits an envelope with a contract call on `pay` or `claim`. `--sign-only` requires a contract envelope without signatures.

On `pay` and `claim`, both stages refuse an envelope that no ledger accepts with `validation.amount_malformed`, before the policy and any request. The fee without the resource fee is at least 100 stroops for each operation, a fee bump counts as one more operation, and its fee per operation is at least that of its inner transaction. Each amount of a payment and of a path payment is at least 1 stroop.

A C destination is paid through the asset's contract, in XLM or a classic issued asset. An envelope with any other contract call is refused with `validation.contract_payment_invalid`, a memo with `validation.contract_payment_memo_unsupported`, and a W address with `validation.contract_payment_unavailable`. On a protected profile the mode refusal of `--build-only`, `--sign-only` and `--submit-only`, and on mainnet the mainnet-write feature refusal, come first. The contract refusal precedes the keyring and any request. For a C address, `--fee` is the inclusion bid, and the total contract transfer cap limits the whole fee.

`--submit-only` runs the endpoint identity check before the policy gate and before the audit-key pre-flight, on the client that later reconciles, reads the gate's account views, and sends. An `--rpc-url` pointing at a different network than `--network` is therefore refused early. The check reads the endpoint's protocol version too and applies the same protocol rule as the submit layer, under its own pre-send budget; the submission then starts a fresh one. It also requires an already-signed envelope: handing it the unsigned XDR that `--build-only` emitted is refused with `network.envelope_unsigned` before anything is sent. `claim --submit-only` behaves the same way.

After the policy decision, full `pay` and `--build-only` check that the source can
spend the amount and the fee above its own reserve. A source that cannot refuses
with `ledger.insufficient_balance`. A source without a trustline for the asset
refuses with `ledger.trustline_missing`, unless it issued the asset. The fee cap
follows. For a C address the order is: total cap present, amount and trustline,
simulation, total within the cap, policy, amount with the total fee.

After the policy gate every `pay` stage checks the per-operation fee against the
effective signed/profile `classic_max_fee_per_op_stroops`: the selected fee in the full
pipeline and `--build-only`, the decoded envelope fee in `--sign-only` and
`--submit-only`. A fee above the cap exits 1 with `fees.percentile_exceeds_cap`,
and the message names the fee's source and the remedy. A protected profile reaches
this check only in the full pipeline of `pay`. A protected action without
its required cap refuses with `validation.classic_fee_cap_required`.
Protected signed checks require a signed cap even when the profile sets one.
The total contract transfer cap replaces this cap for a payment to a C address.

The full pipeline, `--sign-only`, and `--submit-only` then obtain the
cross-check witness before the audit pre-flight, the signer, and the send. The
oracle re-reads the source account and the source trustline of an issued send
asset, valued on the source debit leg. For a G or M address it also re-reads the
destination, and the SEP-29 flag when it was read. For a C address it simulates
the transfer, and it reads no trustline when the source issues the asset. A
disagreement exits 1 with `simulation.divergence`, or
`network.rpc_divergence` for the SEP-29 flag; an oracle fault refuses with
`network.witness_unavailable`. Sponsored create, trustline, and sending pool
initialization also use `simulation.divergence` and `network.witness_unavailable`.
A credential refusal keeps
`network.rpc_credential_refused`. The result carries `cross_check` (`passed`,
`skipped`, or `not_required`), and `--output table` prints a `Cross-check:`
line. `--build-only` has no witness and no `cross_check`. The full pipeline
and `--build-only` read the destination's SEP-29 flag when no memo flag is
given and the destination is a G account, and a destination that requires a
memo refuses with `validation.memo_required` before the envelope is built.
`--sign-only` and
`--submit-only` read the destination's SEP-29 flag when the decoded transaction
carries no memo and pays a plain G account. A destination that requires a memo
refuses with `validation.memo_required` before signing or sending.

On standard testnet, when policy supplies value effects, `pay` reloads the signed policy before recording a full or `--submit-only` payment. A changed policy digest stops the payment with `submission.record_unavailable` before reservation or submission. The full command has already signed. Review the current policy before retrying.

Before the transaction is sent, `pay` records it as submitted with an unknown outcome: a submission receipt, a spending-window reservation under a policy with a stateful criterion, and a `value_action_pending` audit row. On a protected profile, a primary-only `SUCCESS` answer is an observation: the receipt remains `pending` without a final ledger and the operation remains `sent_outcome_unknown` until checked paired recovery establishes the outcome. A submission that ends without a confirmed outcome (the deadline passed, the endpoint reported an unexpected status, or a transport failure struck during or after the send) exits 1 with `submission.tx_timeout`, keeps that record, and carries the full transaction hash in `error.details`. The transaction may still apply. Resolve it with `tx status <HASH>`, never by rebuilding and re-sending: on standard testnet, a second submission for the same source account and sequence is refused with `submission.tx_already_submitted` while the first stands, and so is a resend of the same signed bytes the spending window already holds. On mainnet, an unresolved owner at that source and sequence refuses before signing with `submission.tx_already_submitted`, carrying only the blocking owner's `error.details.tx_hash` (including an owner without a receipt) and `recovery.retry_time_unavailable: "MissingBound"`, with no losing `envelope_hash` or losing bound. The same applies to `claim`, `accounts create`, `trustline`, `trade` and `vault`.

In the operator's terminal, run this line on its own, paste the source-account seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent pay GDEST...WXYZ "10 XLM" --source GSRC...WXYZ \
  --secret-env WALLET_SK --memo-text "invoice-42"
unset WALLET_SK
```

---

## mpp

Testnet-only sponsored MPP charge authorization for the profile's classic
G-account signer. The wallet returns a credential; it does not send the paid
request or submit the server-sponsored transaction.

```bash
stellar-agent mpp charge authorize --profile default --input-file challenge.json
stellar-agent mpp charge authorize --profile default --input-stdin < challenge.json
stellar-agent mpp charge authorize --profile default --approval-id <approval-id>
stellar-agent mpp authorization status --profile default --authorization-id <id>
stellar-agent mpp receipt record --profile default --authorization-id <id> \
  --transport http --receipt-file receipt.txt
stellar-agent mpp settlement reconcile --profile default --authorization-id <id> \
  --reference-file transaction-hash.txt
stellar-agent mpp state prune --profile default --reason-file reason.txt
```

`mpp state prune` requires `--profile <NAME>`. The other four subcommands
resolve `--profile`, then `STELLAR_AGENT_PROFILE`, then `default`.
The stdin forms are `--input-stdin`, `--receipt-stdin`, `--reference-stdin`,
and `--reason-stdin`. `receipt record` also requires `--transport <http|mcp>`.
Each input operation requires exactly one stdin/file source; files must be
bounded regular non-symlinks. If prepare and commit policy both
succeed and either requires consent, `authorize` returns
`mpp.approval_required`. The operator approves the returned ID through an
approval surface. Resume the stored authorization with `--approval-id`.
Omit the challenge on resume. Approval is verified before signing.
Credential output is one-shot and sensitive. Agents use the paired MPP tools
described in [MCP tools](mcp-tools.md).

Receipt observation does not prove settlement. Reconcile requires the lowercase
transaction hash and verifies the exact envelope and payer authorization through
RPC. The outcome `failed` speaks about the named transaction, not about the
charge. The server can still settle the charge with another transaction until the
signature expires. Prune is audited, requires a bounded reason, retains indeterminate records,
and removes only terminal markers older than 30 days.

---

## balances

`balances [flags]`: reads native XLM balance and trustlines via RPC `getLedgerEntries`. Read-only; no mainnet gate. It reads no signing key; with a profile it can read the key of the endpoint. `--account` is required; omitting it exits `1` with `validation.usage_error`. In each `balances` entry, `asset.asset_type` is `native`, `credit_alphanum4`, or `credit_alphanum12`. Credit assets carry `asset.code` and `asset.issuer`; native XLM omits both. Codes of 1 to 4 characters use `credit_alphanum4`; codes of 5 to 12 characters use `credit_alphanum12`.

| Flag | Meaning | Default |
|---|---|---|
| `--account <G_OR_M_STRKEY>` (required) | G base account to read; JSON echoes the full canonical G/M address | none |
| `--asset <CODE:ISSUER>` | At most 100 raw entries, including repeats and case-insensitive native/XLM aliases; absent credit trustlines are omitted | none |
| `--profile <NAME>` | Profile whose endpoint is read; a mainnet or protected testnet profile needs this flag | `STELLAR_AGENT_PROFILE`, else none |
| `--rpc-url <URL>` | Stellar RPC endpoint in place of the profile's; a mainnet or protected testnet profile refuses it, and a URL with embedded credentials is refused | profile endpoint, else `https://soroban-testnet.stellar.org` |
| `--output <FORMAT>` | `json` or `table` | `json` |

Native aliases use the account entry's balance; they never request native trustlines. Account reads accept each requested ledger key at most once. Native trustlines, substituted accounts or assets, and unrequested, duplicate, or conflicting entries return `network.rpc_response_malformed`.
After argument parsing and the profile selection, account validation precedes the raw count limit, asset parsing, client construction, and fetching.
Invalid accounts return `validation.address_invalid` naming `--account`; excess entries return `validation.config_invalid` naming `--asset`, the count, and 100.
Table output flushes after writing and sanitizes error messages. JSON escapes format characters without changing parsed values; a failed JSON or table write or flush exits `1`.
`--rpc-url` accepts HTTP. A named profile that cannot be loaded is an error. Without a name the read uses no profile and sends no credential; the separate startup advisory can consult the default profile.

```bash
stellar-agent balances --account GABC...WXYZ \
  --asset USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN
```

---

## trustline

`trustline [flags]`: creates or removes a classic trustline (`ChangeTrust`) behind an ordered trust gate. The steps run in this order: the limit check, denomination resolution (USDT hard-refusal, a known-lookalike denylist, and pinned-issuer checks), the endpoint checks, a live issuer-flag fetch that fail-closes on error, and the source-account read. Fee resolution and the unsigned envelope build follow, then operator policy evaluation, the audit pre-flight, and the clawback gate with its typed preview. The witness, signing, and submission come last. Builds, signs, submits, waits atomically, with no staged pipeline. Network derives from the profile; there is no `--network` flag. A USDT line cannot be opened or changed, only removed.

`--limit-stroops 0` with `CODE:ISSUER` removes a held line of any asset, including USDT, a known lookalike, and a line whose issuer account is gone. It needs no clawback opt-in. A bare `USDT` is refused also with limit 0. An explicit code keeps its case: `yUSDC` and `YUSDC` are different assets.

The command resolves the fee and builds the envelope before policy evaluation,
so the policy counts the fee. The fee cap applies after the preview gate on
testnet and before the audit pre-flight on mainnet. After the gate proceeds,
the command obtains an unvalued witness of the source, its trustline for the asset
and the issuer flags before loading the signer.
Its default fee comes from `classic_fee_per_op_stroops`, or 100 when unset. Cap refusals distinguish the profile fee from the built-in default.
Only an absent issuer produces `trustline.gate_refused`, except for a removal; other issuer read
errors retain their own codes and scrubbed messages.
The issuer and source reads end at the readiness deadline and then refuse with
`network.endpoint_not_ready`.
On standard testnet, when policy supplies value effects, the command reloads the
signed policy after signing. A changed policy digest refuses with
`trustline.submit_failed` before reservation or submission.
The profile's keyring signer must be the `--from` account. Any other key, such
as an additional signer of the account, is refused: on standard testnet with
`auth.signer_key_mismatch` when the signer loads, and on mainnet
earlier with `auth.enrolled_identity_unusable`, before the confirmation.
For any change except a removal, mainnet reads the clawback opt-in again after
the confirmation. When no valid
opt-in is left, the command refuses with
`trustline.clawback_opt_in_required` before it loads the signer.
The JSON result includes `cross_check`; the pending row carries a passed
witness.
Witness, signing, and submission refusals carry `error.details.preview` after preview approval.
A testnet fee-cap refusal carries it too. Fee resolution, the envelope build,
and the mainnet fee cap run before the gate and carry no preview.

| Flag | Meaning | Default |
|---|---|---|
| `--from <G_STRKEY>` (required) | Account that will hold the trustline | none |
| `--asset <ASSET>` (required) | `USDC` (bare, pin table), `CODE:ISSUER`, or a `C...` SAC address (deferred, typed error) | none |
| `--limit-stroops <I64>` | Explicit limit; `0` removes the trustline, a negative value refuses with `trustline.invalid_limit` | unlimited (`i64::MAX`) |
| `--profile <NAME>` | Profile to load | `STELLAR_AGENT_PROFILE`, else `default` |
| `--fee` | shared | profile `classic_fee_per_op_stroops`, else 100 |
| `--timeout-seconds <SECONDS>` | Send and confirmation poll timeout | profile `submit_timeout_seconds`, else `60` |

One JSON envelope: once the clawback gate passes, the typed preview is in `data.preview` on success and in `error.details.preview` when a later step (witness, signing, submission, or the testnet fee cap) fails.

The send and the confirmation poll run under `--timeout-seconds`, else the profile's `submit_timeout_seconds`, else 60 seconds. Each CLI endpoint identity check and readiness check gets its own 30-second budget. The submit layer's identity probe and signer-set read share a separate 30-second budget. On a protected profile, an earlier signed send-by deadline ends that submission budget with `network.protected_authorization_refused`.

```bash
stellar-agent trustline --from GABC...WXYZ --asset USDC --profile default
```

---

## claim

`claim <BALANCE_ID> [flags]` builds, signs and submits a claim by default.
Full and build modes prepare the preview and envelope, evaluate `stellar_claim`
and check claimant membership, predicate, issued trustline, fee cap and spendable
XLM in that order. Buying liabilities reduce the room left on the trustline.
An issuer that claims its own asset needs no trustline.
On standard testnet, a signed policy digest change between evaluation and
recording blocks submission. Mainnet full mode requires feature-enabled authorization.
Only standard testnet accepts `--build-only`, `--sign-only` and `--submit-only`.
For decoded claims, `balance_id` and `balance_id_hex72` give policy the same ID.

| Flag / arg | Meaning | Default |
|---|---|---|
| `<BALANCE_ID>` (positional) | A `B...` strkey, canonical 72-hex id, or bare 64-hex hash | none |
| `--source <G_STRKEY>` (required) | Claiming account; also the transaction source | none |
| `--fee <STROOPS\|auto[:pNN]>` | Classic fee selector | profile `classic_fee_per_op_stroops`, else 100 |
| `--secret-env <VAR>` | Env-var name holding source S-strkey; protected profiles refuse this flag and default to the enrolled keyring seed | none |
| `--sign-with-ledger` / `--account-index <INDEX>` | Ledger signer / BIP index | `false` / `0` |
| `--build-only` / `--sign-only <XDR>` / `--submit-only <XDR>` | Stage selection (at most one) | none |
| `--profile <NAME>` | Profile whose policy engine, keys, and audit writer to use | `STELLAR_AGENT_PROFILE`, else `default` |
| `--network <NETWORK>` | Optional assertion; must match the profile chain (mainnet requires configured full mode) | profile chain |
| `--timeout-seconds` / `--rpc-url` / `--output` | shared | as above |

Under `policy.engine = "v1"` `claim` evaluates operator policy before signing. The staged `--sign-only` / `--submit-only` stages gate too: they decode the supplied envelope and match rules under the `stellar_claim_commit` tool name, and deny `policy.deny.unsizable_value_effect` on an envelope the decoder cannot size unless the matched rule sets `allow_opaque_signing = true`.

An envelope with a contract call refuses with
`validation.contract_payment_invalid` before the policy. Other
fee bumps, multiple operations and other operation kinds follow opaque
policy without claim guards, the fee cap or a witness. The network minimums
hold for them too. Full claims and
decoded sign and submit stages check the cap and obtain an unvalued witness before
the signer and the send. Mainnet full claims check audit readiness before the
witness and stage canonical consent after it succeeds. Other claim stages
check audit readiness after witnessing. The full pipeline compares the
source account, the complete claimable-balance record, and, for an asset that
the source does not issue, its trustline. Decoded stages compare the source
account. The refusal codes and the `cross_check` field are those of `pay`.

Canonical consent labels the balance ID, asset and amount as ledger-entry facts,
and the claimant as the selected source in that entry.
Retained facts must match the witnessed record before consent reuse and signing,
including every rebuild. Different facts refuse with `simulation.divergence`,
leaving the operation and approval unchanged. Use a new business ID for changed facts.
Standalone `approve --id` and inbox consent show stored facts without a witness
read; the wallet checks them against the second endpoint before signing.
Ordinary testnet keeps skipped comparisons and legacy preparation remains unwitnessed.

Wrong response keys, internal IDs, entry kinds, malformed XDR and extra entries
refuse with `protocol.xdr_codec_failed`. Asset codes are nonempty ASCII alphanumeric
with trailing zero padding: 1-4 characters in four bytes or 5-12 in twelve bytes.
Validation precedes trustline lookup and witnessing.

The build stage computes a typed preview (balance id, asset, amount, claimants, `is_claimant`, predicate verdict) before the guards run. The command prints one JSON envelope: the preview is in `data.preview` on success and in `error.details.preview` when a guard or any later step refuses, so the operator sees the balance disclosure either way. `--sign-only` and `--submit-only` build no preview.

In the operator's terminal, run this line on its own, paste the claiming account's seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent claim BAAD...WXYZ --source GSRC...WXYZ --secret-env WALLET_SK
unset WALLET_SK
```

---

## friendbot

`friendbot [flags]`: funds a testnet or futurenet account via the Friendbot HTTP endpoint. No local signing. `--network` accepts `testnet`/`futurenet`/`mainnet` at the parser but `mainnet` is refused at dispatch (`network.friendbot_mainnet_forbidden`). The endpoint is allow-list validated (`friendbot.stellar.org`, `friendbot-futurenet.stellar.org`) unless `--friendbot-url-unchecked`. The command follows no redirect: a redirecting endpoint exits `1` with `network.rpc_unreachable` and its HTTP status. Friendbot creates a new account with its starting balance, 10,000 XLM on the SDF testnet. Friendbot pays the same amount to an existing account whose XLM balance is below the starting balance. HTTP 400 containing `already funded` or `createAccountAlreadyExist`, ignoring ASCII case, exits `1` with `network.friendbot_account_already_funded`. The account may hold the starting balance or exist from an earlier attempt. Check its balance before continuing. After a successful Friendbot answer, the command polls `--rpc-url` until the account is queryable and reports `data.funding_confirmed_after_ms`. If the account never becomes queryable, it exits `1` with `network.friendbot_funding_not_confirmed`.

| Flag | Meaning | Default |
|---|---|---|
| `--account <G_STRKEY>` (required) | Account to fund | none |
| `--network <NETWORK>` | `testnet`, `futurenet`, or `mainnet` (mainnet refused at dispatch); reads no profile | `testnet` |
| `--friendbot-url <URL>` | Endpoint override; the account is still verified through `--rpc-url` | follows `--network`: `https://friendbot.stellar.org` or `https://friendbot-futurenet.stellar.org` |
| `--friendbot-url-unchecked` | Bypass URL allow-list (dev/test escape hatch) | `false` |
| `--rpc-url <URL>` | RPC endpoint polled to verify that funding landed | follows `--network`: `https://soroban-testnet.stellar.org` or `https://rpc-futurenet.stellar.org` |
| `--output` | shared | `json` |

```bash
stellar-agent friendbot --account GABC...WXYZ --network testnet
```

---

## fees

Fee-statistics group. Subcommand: `stats`.

### `fees stats [flags]`

Fetches RPC fee statistics for classic fee selection. Read-only; no mainnet gate. When `--profile` or `STELLAR_AGENT_PROFILE` names a profile, it loads first and the shared endpoint rules apply: on standard testnet `--rpc-url` replaces the profile's endpoint, and protected profiles refuse it with `profile.non_overlayable_field`. The profile's primary credential goes only to a URL equal to its `rpc_url`. When neither names one, use `--rpc-url`, else the testnet endpoint, with no credential. That `--rpc-url` must be an HTTPS URL without credentials; an `http` URL refuses with `validation.config_invalid`. An HTTP 401 or 403 answer reports `network.rpc_credential_refused`.

| Flag | Meaning | Default |
|---|---|---|
| `--profile <NAME>` | Profile whose RPC URL to use | `STELLAR_AGENT_PROFILE`, else none |
| `--rpc-url <URL>` | Endpoint override. Replaces a standard-testnet profile's endpoint and is refused with a protected profile; without a named profile, an HTTPS URL without credentials | profile endpoint, or testnet without a named profile |
| `--output` | shared | `json` |

Table output flushes after writing and sanitizes error messages; failed JSON or table writes and flushes exit `1` without panicking.

```bash
stellar-agent fees stats --output table
```

---

## counterparty

Manages the per-profile cache of `stellar.toml` bindings backing the counterparty allowlist policy. None of these sign a transaction; entries are HMAC-protected and skipped on read if verification fails. Subcommands: `list`, `refresh`, `evict`, `warm-up`, `rotate-hmac-key`.

| Subcommand | Form | Notes |
|---|---|---|
| `list` | `counterparty list [--profile NAME] [--json]` | Lists only live cached bindings (home domain, fetched/expiry timestamps). `--json` is a no-op; JSON is the only shape. Does not change the cache. Refuses a `counterparty_cache_key_id` that names a policy pin (`validation.policy_pin_coordinate`), an owner key (`validation.key_matches_owner_public_key`) or the installation's service (`validation.installation_key_coordinate`), and so do `refresh` and `warm-up`. |
| `refresh` | `counterparty refresh <HOME_DOMAIN> [--profile NAME]` | Force-fetches `https://<domain>/.well-known/stellar.toml`, HMAC-protects, writes atomically. The home domain must be lowercase LDH ASCII, 1 to 255 bytes, with labels of 1 to 63 bytes. IDN and homoglyph domains are rejected. |
| `evict` | `counterparty evict <HOME_DOMAIN> [--profile NAME]` | Deletes one cached binding; exits `0` even if already absent. |
| `warm-up` | `counterparty warm-up [--profile NAME]` | Refreshes domain candidates from allowlist criteria containing `HOME_DOMAIN`. Skips strkeys and `CODE:ISSUER` values; exits `1` if any remaining candidate fails or the policy file cannot be read. A missing policy file means no domains. |
| `rotate-hmac-key` | `counterparty rotate-hmac-key [--profile NAME]` | Rotates the per-profile cache HMAC key and writes a `keyring_key_written` audit row; existing files then fail verification and need refresh. Refuses with `counterparty.writer_locked` during a refresh and keeps the key; retry after it. |

A `HOME_DOMAIN` binding is evidence for one hour from its fetch. An entry
whose fetch time lies more than five minutes in the future counts as expired.
Expired entries satisfy neither the `HOME_DOMAIN` kind of
`counterparty_allowlist` nor `home_domain_resolved`. A policy that relies on
the `HOME_DOMAIN` kind needs `counterparty warm-up` on a schedule shorter than
one hour. Warm-up refreshes only the domains named in `counterparty_allowlist`
criteria that contain `HOME_DOMAIN`. A policy that uses `home_domain_resolved`
keeps each domain it relies on live with a scheduled
`stellar-agent counterparty refresh <domain> --profile <name>` per domain.

`--profile` resolves `--profile` → `STELLAR_AGENT_PROFILE` → `default` for this group.

```bash
stellar-agent counterparty refresh testanchor.stellar.org --profile default
```

---

## smart-account

Invoke as `stellar-agent smart-account <verb>` or via the shorter `sa` alias. Administration of an on-chain OpenZeppelin smart-account: context rules, signer sets and thresholds, policy contracts, supporting infrastructure (verifier registry, multicall router registry, upgrade timelock), and multicall submission. Context-rule-authorized operations sign the smart-account auth digest, binding the authorizing rule ids. Timelock writes use direct G-key Soroban authorization. Signing verbs take a signer source (exactly one of `--signer-secret-env <VAR>` or `--sign-with-ledger`, plus `--account-index <INDEX>`, default `0`). `--output` is available on `rules`, `execute`, `list-rules`, `list-verifiers`, `list-intents`, `deploy-webauthn-verifier`, `deploy-ed25519-verifier`, `deploy-spending-limit-policy`, and `deploy-policy` (`json` default, `table` where offered). The `signers`, `timelock`, `migrate-verifier`, `multicall`, `register-multicall`, and `unregister-multicall` verbs do not accept it.

Smart-account transactions refuse mainnet and protected testnet. This includes `--dry-run` for all four deploy verbs.

Every verb's exact flags, the network restrictions, signer-kind discriminators, WASM-hash pinning and override flags, and worked examples live in [`smart-accounts.md`](smart-accounts.md). Per-verb index:

| Verb | Purpose |
|---|---|
| `rules create` | Install a context rule; returns the minted `rule_id`. At least one signer required; `--signer-delegated` takes a G-strkey or a C-strkey. The confirmed rule is recorded as its signer-set baseline, or the command exits `sa.install_state_mismatch` / `sa.baseline_write_failed` with the rule on chain. `sa.pin_record_write_failed`: the rule is on chain and can lack its pin record; run `rules verify-pins` (see [smart accounts](smart-accounts.md)) |
| `rules get` | Read one rule (read-only, mainnet OK) |
| `rules set-name` | Rename a rule |
| `rules set-valid-until` | Change a rule's expiry ledger |
| `rules delete` | Remove a rule |
| `rules verify-pins` | Verify pinned verifier/policy WASM hashes vs on-chain in all 32 bytes (drift; read-only, exit `1` on drift); reports `pinned_*_hashes` / `observed_*_hashes` as full hex and names pinned and observed external-reference executables; a pin record of eight-byte prefixes reports `unavailable` with `sa.wasm_pin_incomplete` |
| `rules add-policy` | Attach a policy (`--kind raw`/`spending-limit`/`simple-threshold`/`weighted-threshold`); cap 5. Needs a matching version-2 baseline of the rule for any policy, compared under the rule's lock. On a pinned rule the new policy is probed and pinned (`--accept-mutable-verifier` / `--accept-unknown-verifier`). The simple-threshold policy records `SaThresholdChangedV2` |
| `rules remove-policy` | Detach a policy by id; needs a matching version-2 baseline of the rule for any policy, compared under the rule's lock; on a pinned rule its pin is dropped. The simple-threshold policy records its cleared threshold; removing one of two simple-threshold policies repairs the rule, and removing a third policy from such a rule refuses with `sa.threshold_policy_identification_failed` |
| `rules list` / `list-rules` | Enumerate active rules by on-chain scan (read-only, mainnet OK). Protected profiles require an explicit G source; standard testnet permits omission (see [Rule enumeration](smart-accounts.md#rule-enumeration)); each rule's `baseline` (`none`, `v1`, `v2`, `unreadable`, `unknown`) is its signer-set baseline in the audit log, and a rule reporting `none` refuses signing until `signers list --rule-id N` |
| `rules get-spending-limit` | Read an installed spending-limit policy's rolling-window budget (read-only; amounts are decimal strings) |
| `rules set-spending-limit` | Retune a spending-limit cap without resetting history. `--auth-rule-id` default 0: the retuned CallContract rule cannot authorize its own retune: name an admin-capable rule. Period is immutable |
| `signers list` | Read the on-chain signer set; baselines if none, otherwise reports `baseline` (`matched`, `diverged`, `not_comparable`) |
| `signers refresh` | Compare with the signer-set baseline and re-anchor it; run it once on a rule reporting `v1` (`sa.signer_set_baseline_legacy`); a changed set needs `--accept-divergence`, only after the operator compared the signers, the threshold and the policies with the intended state and they match. Pins a live verifier when the record pins none (`sa.pinned_verifier_absent`). Probes as `rules create` does (`--accept-mutable-verifier` / `--accept-unknown-verifier`), and refuses to pin a verifier the allowlist marks revoked or retired (`sa.verifier_wasm_revoked` / `sa.verifier_wasm_retired`); repair such a rule with `migrate-verifier` to an allowed verifier, or remove the rule. With no `External` signer, drops the sole verifier pin. Reports `verifier_pinned` |
| `signers add` | Add one signer (cap 15). `--signer-ed25519` is the recommended agent-key shape. On a pinned rule, writes `SaContextRulePinsUpdatedV2` for an External signer, one pin per distinct full hash and executable reference; `--accept-mutable-verifier` / `--accept-unknown-verifier` apply to a new verifier. A simulated return value that is not the new signer id refuses before signing (`sa.deployment_failed`). Completes a `migrate-verifier` pair from its `pending_add.recovery_command` |
| `signers remove` | Remove a signer; refuses if it would drop below threshold, and on a rule whose policies include no simple-threshold policy (`sa.threshold_policy_identification_failed`) |
| `signers set-threshold` | Change a simple-threshold policy's threshold (authorizer is `--rule-id`) |
| `signers set-weighted-threshold` | Change a weighted-threshold policy's threshold (use an admin `--auth-rule-id` when `--rule-id` is scoped) |
| `signers set-signer-weight` | Change one signer's weight in a weighted-threshold policy |
| `signers batch-add` | Add multiple signers in one transaction (cap 15). A rule without a simple-threshold policy accepts a batch. Pin-record update and override flags as `signers add` |
| `execute` | Submit one `CallContract` invocation authorized by a rule and signed by an External-Ed25519 rule signer (the delegation verb); `--auth-rule-id` has NO default; no MCP equivalent. Refuses before signing with `sa.signer_set_missing_baseline` when a rule has no signer-set baseline, and `sa.audit_log` on an audit-log integrity error. It refuses with `sa.verifier_hash_drift` / `sa.policy_hash_drift` when a rule's verifier or policy differs from its pin, and `sa.pin_check_unavailable` when the drift check cannot run. `sa.pinned_policy_absent` refuses a rule whose record holds policy pins while the rule has no policy on chain. `sa.policy_pin_missing` refuses a rule with a live policy whose record pins none. `sa.pinned_verifier_absent` refuses a rule holding an `External` signer while its record pins no verifier. `sa.verifier_wasm_revoked` / `sa.verifier_wasm_retired` refuses a rule whose pin record pins a verifier hash the allowlist marks revoked or retired. `sa.signer_set_diverged` refuses a rule whose signers differ from its baseline |
| `multicall` | Submit an atomic bundle of 1 to 50 invocations through the registered router; requires `--secondary-rpc-url` (flag or profile, else `smart_account.ledger_witness_unavailable`). Requires `policy.engine = "v1"`: the bundle is evaluated as `wallet_multicall` against the profile's signed policy, a Noop profile refuses with `policy.engine_required`, and a policy that cannot load refuses with `policy.engine_unavailable`. A policy refusal or a refused pre-submission check of a `--rule-id` other than `0` is `sa.multicall_failed` at phase `policy_gate` |
| `deploy-webauthn-verifier` | Deploy the OZ WebAuthn-verifier WASM; idempotent |
| `deploy-ed25519-verifier` | Deploy the OZ Ed25519-verifier WASM (backs `--signer-ed25519`) |
| `deploy-spending-limit-policy` | Deploy the OZ spending-limit-policy WASM (per-network singleton) |
| `deploy-policy` | Deploy any of the three OZ policy contracts via one `--kind`; recommended |
| `migrate-verifier` | Move all External signers from one verifier to another across rules; mainnet and protected testnet allow only the read-only `--dry-run`. Each remove/add pair runs under the rule's lock against its version-2 state and records `SaSignerRemovedV2`, `SaContextRulePinsUpdatedV2` (pinned rule, names the destination's full hash), `SaSignerAddedV2`, `SaVerifierMigrated`; checks each migrating rule's policies before signing. A failure after a removal was sent returns `pending_add` and prints the `signers add` (or refresh then add) that completes the pair |
| `list-verifiers` | Enumerate the compile-time verifier allowlist and audit-status taxonomy (read-only, no network) |
| `list-intents` | List the profile's signed smart-account intents from the verified window state (read-only, mainnet OK, writes nothing) |
| `register-multicall` / `unregister-multicall` | Edit the local multicall-router registry |
| `timelock schedule` / `cancel` / `execute` / `list-pending` | OpenZeppelin upgrade-timelock lifecycle; write verbs refuse mainnet and protected testnet, `list-pending` is read-only |

Flags for every verb: see [`smart-accounts.md`](smart-accounts.md).

---

## DeFi: vault, trade

`vault deposit`, `vault withdraw`, and `trade` are signing commands. Before signing, each loads the profile and refuses a mainnet profile with `network.mainnet_write_forbidden` before signer access and any RPC call. Each pins the target contract by WASM hash, evaluates the operator policy engine, and signs and submits. `vault` verifies the vault WASM hash before policy evaluation. `trade` verifies the router WASM hash inside the adapter, after policy evaluation and the signer load. All three require standard testnet and a secondary RPC on another host, supplied by `--secondary-rpc-url` or the profile. A `Deny` refuses `policy.deny.<code>`. A `RequireApproval` refuses `policy.approval_required`, because neither the CLI nor the MCP server has an approval path for these verbs. The MCP tools refuse the same decision with `policy.approval_required_unsupported`. An unbuildable engine refuses `policy.engine_unavailable` (fail closed). These commands do not accept `--output`; they always emit JSON. Per-network contract pins constrain them as well. DeFi amounts are raw integer base units (no decimal/unit string).

Every venue's flags, trust gate, refusal codes, and examples live in [`defi.md`](defi.md). Per-verb index:

| Verb | Venue | Purpose |
|---|---|---|
| `vault deposit` | DeFindex | Deposit into a DeFindex vault; `--amounts-min` required; upgradable-vault refusal |
| `vault withdraw` | DeFindex | Redeem shares from a DeFindex vault; `--min-amounts-out` required |
| `trade` | Soroswap | Swap via the Soroswap router; price discovery is inside `trade` (no separate `quote`) |

Flags for every verb: see [`defi.md`](defi.md).

---

## pool

The channel pool is a set of channel accounts derived from a single pool master seed at `m/44'/148'/<index>'`, used to submit transactions concurrently (not a DeFi venue). The master seed lives only in the OS keyring; channel private keys are re-derived on demand. Subcommands: `init`, `list`, `status`. All accept `--profile` (resolves `--profile` → `STELLAR_AGENT_PROFILE` → `default`) and `--output` (`json` default or `table`).

| Verb | Purpose | Extra flags |
|---|---|---|
| `init` | Create `N` channels via one CAP-33 sponsored-reserve sandwich; signing. Each starts without XLM and cannot pay a fee before someone sends XLM to it; the result's `note` says so. The master seed and a public `[pool_initialization]` checkpoint are persisted before the transaction is sent; `--resume` completes a pending initialization with the same keys. Refuses if a master exists (message `pool.already_initialised:`, fail-closed on ambiguous probe) unless `--force` (which orphans prior channels); `--force` refuses while initialization is pending. | `--size <N>` (required unless `--resume`, `1..=19`); `--force`; `--resume`; `--timeout-seconds` (default `120`) |
| `list` | List channels (BIP-44 index, public G-strkey, live sequence). Read-only; requires an initialized pool (else `internal.unexpected_state` with `pool.not_initialised:`). | none |
| `status` | Report `initialised`, `pool_size`, `free`, `in_flight`. Read-only, no network (reads persisted `PoolConfig`). While initialization is pending, reports `resume_with`, and `clear_with` for an ambiguous or failed receipt. `in_flight:0` is not "safe to flood"; it reflects a stateless process. | (none) |

Pool refusals surface as `error.code` `internal.unexpected_state` with the specific reason (e.g. `pool.size_out_of_range:`, `pool.already_initialised:`) in `error.message`.

```bash
stellar-agent pool init --size 5 --profile default
```

---

## profile

Creates, lists, shows, migrates, and deletes profiles. It also enrolls and rotates the
keyring-backed keys a profile names, signs and checks policies, enables protections,
resets window and MPP state, and halts and resumes a profile's agent actions.
A profile is a per-environment TOML config with schema version 2 (or version 3
for a protected testnet profile).
Keyring references hold no keys, though endpoint URLs can embed credentials.
These commands use the `{ok, data, request_id}` envelope.

`init`, enrollment, and `sign-policy` accept `--profile <NAME>`.
Selection resolves through `--profile`, `STELLAR_AGENT_PROFILE`, then `default`.
Mainnet and protected testnet selection require an explicit flag.
`show`, `migrate`, rotation, `reset-window-state`, `reset-mpp-state`, `halt`, and
`resume` accept exactly one selector:
a positional name or `--profile`, without a default.
`delete` requires a positional name, takes no `--profile`, and resolves no default.
`list` takes none. `enable-mainnet` requires an explicit nondefault profile.
`bind-signer`, `policy-check`, `apply-fragment`, and `policy add-counterparty`
require `--profile <NAME>`, without a default.
`reset-mpp-state` requires `--acknowledge`; `enable-mainnet` offers `--check`,
`--state`, and `--rotate`. These commands operate on local configuration and keyring state.

| Verb | Form | Notes |
|---|---|---|
| `delete <NAME>` | `profile delete default` | Removes owned keys and files after typed-name confirmation. See below. |
| `init` | `profile init --profile default --network testnet` | Writes a profile, creates the audit, nonce, and attestation keys, and enrolls the signer from a hidden prompt or `--secret-env <VAR>`. On protected V1 it also writes the policy draft of a spending preset after a stderr preview; see below. |
| `list` | `profile list` | Read-only. Returns known profile names sorted as a JSON array. Takes no profile selector. An unreadable directory exits `1` with `validation.config_invalid`. |
| `show <NAME>` | `profile show default` | Read-only. URL fields (`rpc_url`, `secondary_rpc_url`, `oracle_provider_url`) show scheme, host, and port only. Resolved config (including effective `protections`); keyring refs appear as opaque `{service, account}`, secrets never read. Exits `1` with `validation.profile_not_found` when the profile does not exist. A mainnet file without `rpc_url` exits with `validation.mainnet_rpc_url_required`. An invalid provider attestation exits with `validation.provider_attestation_invalid`; correct the named field in the profile file. An endpoint URL that breaks the endpoint rule, an unsupported schema version, or another unreadable file exits with `validation.config_invalid`. Also reports `halted`, `halted_at`, and `halt_reason`; an unreadable halt marker shows `halted: true` and `halt_marker_error`. |
| `migrate <NAME>` | `profile migrate default` | State-changing (atomic temp+rename). No-op if already schema version 2 or 3 (`status:"no_op"`); else `status:"migrated"` with `from_version`/`to_version`/`path`. A refused migration exits `1`. Every refusal except `io.profile_save` writes nothing and leaves the v1 file unchanged. A missing profile file: `validation.profile_not_found`. A v1 mainnet file without `rpc_url`: `validation.mainnet_rpc_url_required`, because mainnet has no default endpoint; add `rpc_url` to the v1 file and run the command again. An endpoint URL that breaks the endpoint rule, or a file that cannot be read: `validation.config_invalid`. The same code refuses a version other than 1, 2, or 3, and a v1 file with a key that version 1 does not have; the message counts the unknown keys, never shows them, and lists the known ones. A failed save: `io.profile_save`; the new file can already be in place. Another command is changing the file: `profile.busy`; run the command again. |
| `enroll-signer` | `profile enroll-signer --profile default --secret-env WALLET_SK` | State-changing (keyring, and the profile TOML when the account is still a placeholder). Imports the operator's `S...` ed25519 seed from the named env var and stores it verbatim at the profile's `mcp_signer_default` coordinate (the signer every MCP fund-movement tool and keyring-signing CLI verb resolves). Classification uses the raw on-disk value: the literal placeholder `"default"` is pinned to the derived G-strkey before the keyring write; a pinned G-strkey mismatch refuses; any other value refuses as malformed (`enroll_signer.account_malformed`). The pin changes only that value and keeps comments and order. It refuses with `profile.signer_already_pinned` when the file names another address, with `profile.busy` while another command changes the file, and with `io.profile_save` when the file cannot be saved. After a refused keyring write, a re-run with the same seed completes the enrollment. `--secret-env <VAR>` (the variable name; required unless `--repair-identity`, which it conflicts with), `--profile <NAME>` (resolves `--profile` → `STELLAR_AGENT_PROFILE` → `default`), `--expected-address <G_STRKEY>`, `--force`, `--repair-identity` (writes only the identity record; conflicts with `--force`). |
| `enroll-rpc-credential` | `profile enroll-rpc-credential --profile default --role primary --header X-API-Key` | State-changing (keyring, and the profile TOML when the record names no reference). Stores an RPC provider key at the keyring entry the role's provider record names, or at the default `stellar-agent-rpc-<profile>` / `<role>`, and adds `credential` and `placement` to a record without them. Reads the key from a hidden prompt, or from standard input with `--stdin`; the key is never printed. The role's URL and record must exist; the loader's credential checks run on the record before anything is written. `--role <primary\|secondary\|oracle>` (required), `--header <NAME>` \| `--query <NAME>` \| `--path` (required when the record names no placement), `--stdin`, `--force`. Refusals: `enroll_rpc_credential.record_missing`, `.placement_required`, `.placement_mismatch`, `.entry_exists`, `.terminal_required`, `.input_unreadable`, `validation.provider_attestation_invalid`, `network.rpc_credential_refused`, `profile.busy` (another command is changing the file; run the command again), `validation.config_invalid` (the record changed while the command ran), `io.profile_save` (the file cannot be saved). See [Provider credentials](profiles-and-keys.md#provider-credentials). |
| `enroll-owner-key` | `profile enroll-owner-key --profile default --secret-env WALLET_OWNER_SK` | State-changing (keyring). Derives the owner ed25519 public key from an operator `S...` seed and stores it at `policy_owner_key_id` (the key the V1 engine verifies against) as its G-strkey, a form no 32-byte symmetric-key loader accepts. Owner readers refuse a base64 owner entry; enroll the owner public key again to store its G-strkey form. The seed is never stored. `--expected-address`, `--force`. When an enablement nonce or a policy pin exists at the profile's window-state entry, or an enablement nonce exists at its default entry, whatever chain the profile file names, a key other than the pinned owner requires an installed policy carrying a valid previous-owner rotation statement; re-enrolling the pinned owner's key needs none. |
| `halt <NAME>` | `profile halt default --reason "agent sent unexpected payments"` | State-changing (writes the halt marker and one audit row). Operator-only. See [Profile halt and resume](#profile-halt-and-resume). |
| `resume <NAME>` | `profile resume default` | State-changing (writes one audit row and removes the halt marker). Operator-only. |
| `reset-mpp-state <NAME>` | `profile reset-mpp-state default --acknowledge --reason "MPP state recovery"` | State-changing (MPP authorization state). Recovers MPP state after rollback or a generation mismatch. Takes `<NAME>` or `--profile <NAME>`, and requires `--reason <REASON>` and `--acknowledge`. A blank reason refuses with `validation.reason_empty` before anything changes. It keeps the records of a state file that authenticates and closes charges not yet committed; when no snapshot authenticates, it discards every replay marker. The result reports `discarded_generation`, `carried_records`, `carried_generation`, `stale_carry`, and `warnings`. |
| `sign-policy` | `profile sign-policy --profile default --secret-env WALLET_OWNER_SK` | State-changing (advances an existing policy pin, then writes the policy file atomically). Signs `<state_dir>/policies/<profile>.toml` (or `--file`) with the owner seed and writes the `[signature]` table. The authoring guard holds `<policy_path>.authoring.lock` from read through replacement and binds no earlier preview. Lock refusals use `sign_policy.authoring_lock_busy` or `sign_policy.authoring_lock_io`. Older base64 entries refuse with `sign_policy.owner_key_older_form`; enroll the owner public key again. Mismatch errors identify enrolled bytes by fingerprint. Requires the enrolled seed, or `--previous-owner-secret-env VAR` to authorize the new owner with the previous seed. That seed must match the pinned owner, or the enrolled owner when no pin exists or the pin already names the new owner. A `--file` signature advances the live pin too, so the installed policy refuses until that file replaces it. A pin entry in the keyring recreates a missing window-state directory and lock file. A version 1 body over a present pin refuses with `policy.sequence_rollback`. A replace that fails after the advance refuses with `sign_policy.policy_file_write_failed`; run the same command again with the same seeds. |
| `policy add-counterparty` | `profile policy add-counterparty --profile <NAME> --recipient <ADDRESS>` | State-changing (writes the policy file, atomic). Adds one G, M, C, or W recipient to every address list of the target payment rules, after a stderr preview. Edits a draft without a seed; a signed policy is signed again after a hidden seed prompt, and an existing pin advances to it. See [`profile policy add-counterparty`](#profile-policy-add-counterparty). |

`profile delete <NAME> [--protected]` removes owned keys and files after typed-name confirmation.
It requires terminals on stdin and stderr, accepts no `--profile`, and resolves no default.
Mainnet and protected testnet require `--protected`; standard testnet refuses that unused flag.
Stop every MCP server and command using the profile first; deletion cannot stop a running server.
Keep a signer backup if you need the seed again.
Deletion searches only the active keyring backend, which the preview and `backend` in the result name; copies in another store stay.
`removed` lists a keyring entry only when that backend held it, and a file only when it was there. `not_found` names an owned, enrolled signer that it did not hold.
Before the prompt, the preview warns about such a signer.
If its key is in the headless store, cancel and set the profile's usual keyring variables; if it is in the platform keyring, cancel and unset `STELLAR_AGENT_KEYRING_BACKEND`.
A resumed deletion stays with the recorded backend; an interrupted run may already have removed the signer key.
Shared resources, installation state, external files, and unlocatable temporary files stay.
Audit paths that are empty, contain dot segments, or name custom locations inside the data root refuse deletion.
Relative audit paths delete only when they resolve to the default path.
Custom external audit paths refuse unresolved locations and Windows verbatim, device, or drive-relative prefixes.
Custom audit paths equal to or inside either root spelling refuse, even through outward links; external paths resolving into the canonical root also refuse.
Document paths drop repeated and trailing separators before resolution; dangling links still refuse with a trailing separator.
On Windows, document paths refuse rooted paths without a drive or share, reserved `?` or `.` UNC servers, and components ending in a period or space or containing a colon.
Explicit TLS paths stay; references to locations deletion removes, writes, locks, or creates refuse, including absent targets and headless keyring files.
Empty TLS paths, dot segments, unsupported Windows prefixes, dangling links, loops, and undetermined locations or identities refuse before confirmation, after confirmation, and on resume.
Absent external audit and TLS paths below absent directories stay named. Recorded TLS paths are absolute before canonicalization and resolve again on resume.
An interrupted deletion leaves a record blocking loads and saves; repeat the command to resume with the same backend.
A process that already loaded the profile and holds no lock can still write; final verification deletes what reappears once.
The preview uses stderr, the result uses a JSON envelope on stdout, and deletion writes no audit entry.

With an enrolled owner, the profile's `[policy] engine` must match the verified
signed policy's top-level `engine`. An omitted signed selector means `v1`.
Policy version 2 accepts `engine = "v1"` and `engine = "noop"`.
Version 1 rejects an explicit selector.

To switch from `v1` to `noop`, stop MCP and edit the version 2 policy file.
Set top-level `engine = "noop"`, outside every table. Load the owner seed into
`WALLET_OWNER_SK`, then sign:

```bash
stellar-agent profile sign-policy --profile <NAME> --secret-env WALLET_OWNER_SK
unset WALLET_OWNER_SK
```

Set `engine = "noop"` in the profile's `[policy]` table, then restart MCP.
To switch back, set the signed policy's top-level `engine = "v1"`, run the
same signing command, set the profile selector to `v1`, and restart MCP.
Each re-sign assigns a higher sequence from the body and pin.
Signing advances an existing pin to the signed body, then writes the policy atomically.
Intermediate mismatches refuse with `policy.engine_selection_unsigned`;
the message names the engine selection. Selection refusal never advances the pin.
Both CLI and MCP verify the signature, scope, sequence, pin, and owner rotation.
Authorized Noop supplies no runtime proofs and grants no mainnet write authority.
Ownerless profiles keep their engine behavior; unreadable owner state refuses.

`profile init` writes a new profile TOML with per-profile keyring references.
It then creates the audit, nonce, and attestation keys, each with its audit row,
and keeps a key that exists. A key that exists and cannot be used refuses.
`next_steps` names what is left.

`--secret-env <VAR>` names the variable that holds the signer's `S...` secret
key. Without the flag, a terminal asks for it without echo; an empty answer
leaves the signer to `profile enroll-signer`. Without a terminal nothing is
asked. The operator supplies this secret, never the agent. After an enrollment
`data` carries `signer_address`. Without one, `mcp_signer_default.account`
stays the placeholder `"default"`.

`--profile <NAME>` resolves through `STELLAR_AGENT_PROFILE`, then `default`.
`--network <testnet|mainnet>` defaults to `testnet`. `--protections <standard|mainnet-equivalent>` sets the protection level: on
testnet, `mainnet-equivalent` writes schema version 3 with
`protections = "mainnet-equivalent"`.
Engine `noop` writes no policy. Engine `v1` authors an unsigned version 2 draft
with `[protections]`, `chain = "stellar:testnet"` and a planned classic cap of
10000 stroops. Enrollment, binding and owner signing remain explicit ceremonies.
On mainnet,
`standard` refuses with `validation.config_invalid`, and `mainnet-equivalent`
writes the same version 2 profile as omitting the flag.
`--rpc-url <URL>` is optional on testnet and required on mainnet, which has no
default endpoint. `--engine <v1|noop>` defaults to `v1`. Mainnet profiles and
protected testnet V1 profiles receive `classic_max_fee_per_op_stroops = 10000`. The success envelope includes
the effective `protections` level.

On V1, the MCP server starts once the owner key is enrolled and the
owner-signed policy loads. The rest of the
[V1 setup](profiles-and-keys.md#opt-in-to-v1) gates approvals and signing.
A testnet `noop` profile supports server startup, read access, and payment
simulation immediately, and signs once its signer is enrolled.

On a protected V1 profile, `init` also writes the unsigned
`version = 2` policy body of a spending preset to `policies/<NAME>.toml`:

- `--preset <NAME>` defaults to `api-day`; each `-week` preset fits an agent
  left unattended for a week.
- `--asset <USDC|XLM>` defaults to `USDC`. XLM takes `--tolerated-loss` and
  `--typical-payment`.
- `--unlisted-budget <yes|no>` lets an api preset pay unlisted recipients from
  one unattended budget shared by all payment tools. Mainnet requests
  per-payment approval beyond either bound. Approved payments count in full;
  hard caps, rate limits, and total allocations still apply.
- `--total-budget <yes|no>` defaults to `yes`.
- `--output <FORMAT>` sets the stderr preview to `json` (default) or `table`.

Elsewhere, these flags refuse with `validation.usage_error`. At a terminal,
`init` asks for a missing XLM amount, unlisted choice, or total budget choice.
Without one, the total budget is chosen and other missing inputs refuse with
`profile.preset_input_required`. The payment rules list G, M, and C
recipients in one empty list.

Before any write, `init` writes the preview to stderr: the draft
`spending_summary` and the funding `plan`. The policy file follows, then the
profile, the keys, and the signer. The envelope's `data` adds both. An existing policy file of equal
bytes is kept, so a rerun continues; other content refuses with
`profile.policy_already_exists`. The protected V1 policy-review step starts with
``Review the generated policy file `policies/<NAME>.toml` ``.

The flag parser refuses a malformed or credential-bearing `--rpc-url` with
exit `1` and `validation.usage_error`. Later refusals also exit `1`. In order,
these are an unsafe profile name (`validation.config_invalid`), `--network
mainnet` with `--protections standard` (`validation.config_invalid`), a missing
mainnet endpoint (`validation.mainnet_rpc_url_required`), and an existing
profile file that differs from the one this run would write, or a place of the
file that cannot be read (`validation.profile_already_exists`). An equal file
is kept, so the same command finishes an interrupted setup. A new name whose
state files another profile uses, as `a.b` and `a_b` do, refuses with
`validation.profile_state_name_taken`; choose another name. While an interrupted
deletion still holds those files, it refuses with `profile.deletion_pending`. An endpoint that
breaks the URL rule then refuses with `validation.config_invalid`. The rule requires `http`
or `https`, and on protected profiles `https` with no username or password. Then come
a preset flag outside protected V1 (`validation.usage_error`), the variable of
`--secret-env` (`validation.secret_env_not_set`,
`validation.secret_env_invalid`), a refused preset
input (`profile.preset_invalid`, `profile.preset_input_required`), the signer
prompt (`profile.signer_prompt_unreadable`, `profile.signer_secret_invalid`), an
unwritable preview (`profile.spending_preview_unwritable`), and the policy
file (`profile.policy_already_exists`, `profile.preset_write_failed`). These
write nothing, except that a policy file is kept when the profile write fails.
Refusals after the preview carry it at `error.details.preview`. A failed
profile write, or an unknown profile directory, exits `1` with
`io.profile_save`; the profile file can already be in place, and a second run of
the same command continues. It exits with `profile.busy` while another command
holds the lock of the profile file. The refusals of the key writes and of the enrollment follow, under the codes of the rotate commands and
`enroll-signer`. An existing nonce or attestation key that cannot be used refuses
with a `nonce.*` or `approval.*` code. Each message says what exists and what to
run next, unless the refusal names its own remedy or the same command would meet
it again.

`enroll-signer` reads the signer seed once from the shell environment into a
zeroizing snapshot, derives its public address and persists that same snapshot. `enroll-owner-key`, `sign-policy`, and `bind-signer` read the owner seed from that environment. The operator supplies each seed as [Pass a secret seed](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#pass-a-secret-seed) shows, only for those commands, and unsets it afterward. `policy add-counterparty` prompts for the owner seed on the terminal without echo. It does not read the owner seed from an environment variable. Of the policy owner key, the MCP server holds only the enrolled public key. It reads no seed from its environment.

### `profile bind-signer`

```bash
stellar-agent profile bind-signer --profile operator --owner-secret-env WALLET_OWNER_SK
unset WALLET_OWNER_SK
```

Binds an enrolled signer on a profile with mainnet protections (mainnet or protected
testnet) to its profile, chain, seed coordinate, and established owner. Both flags
are required: `--profile <NAME>` selects the profile and `--owner-secret-env <VAR>`
names the environment variable holding the owner's S-strkey. Binding is an operator
ceremony available in both builds and grants no runtime write authority.

Validation of profile protection, canonical signer service, and pinned G-strkey
precedes keyring initialization, owner-env reads, metadata reads, and locking. The
owner signs the binding through the protected seed ceremony, and legacy owner-entry
bytes stay in zeroizing memory. The agent seed is never read. The command reads the
identity record before locking for early conflict refusal, then rereads and
revalidates it under the window-state lock before idempotency checks or writes. A
valid binding to this owner stays unchanged and returns `bound: false`; a write
returns `bound: true`.

The signer service must be `stellar-agent-signer-<NAME>` and its account must
pin a G-strkey. The record must name that key, and any v2 binding must name
this profile and chain. The owner seed must match the policy pin's owner when
a pin exists; the enrolled owner public key is used only when no pin exists. A
profile rename or copy cannot adopt the signer's binding.

The five binding refusals are:

- `profile.bind_signer_protected_required`: the profile does not have mainnet protections.
- `profile.bind_signer_coordinate_not_canonical`: the signer service is not canonical.
- `profile.bind_signer_record_conflict`: the account is not a G-strkey pin, the record is absent or malformed, or it names another key, profile or chain.
- `profile.bind_signer_owner_mismatch`: the owner seed differs from the established owner.
- `profile.bind_signer_owner_is_signer`: the owner key equals the agent key.

An owner seed variable that is unset, invalid, or fails to load refuses with `profile.bind_signer_owner_seed`. A keyring failure keeps its `auth.keyring_*`
code; a window-state lock, policy pin or owner-entry content failure refuses
with `profile.bind_signer_storage`. After an owner rotation advances
the policy pin through the verified rotation statement, run this verb with
the new owner's seed to rebind. The old owner's seed refuses. The
`signer_identity_enrolled` audit row uses tool `profile_bind_signer`.

Mainnet setup runs `enroll-signer`, `enroll-owner-key`, `sign-policy`,
`bind-signer`, then `enable-mainnet`. `bind-signer` comes first because
`enable-mainnet` checks the signer binding: an unbound signer fails its
`enrolled_signer` check, which names the `bind-signer` command. For existing
mainnet enrollments, run `bind-signer` once before signing or starting an
enabled MCP server in a build with mainnet writes. For an enabled testnet
profile with mainnet protections, run `bind-signer` after signer and owner
enrollment and before starting the MCP server in either build.

### `profile policy-check`

```bash
stellar-agent profile policy-check --profile mainnet < policy.toml
stellar-agent profile policy-check --origin --profile mainnet < policy.toml
```

Reads stdin and validates schema, scope, and network against the reconciled profile.
It verifies no signature, reads no policy pin or keyring entry, and writes nothing.
A present `[protections]` or `[mainnet]` table receives bootstrap validation: origin and pin must appear together.
Stdout carries one JSON envelope. Valid input exits 0 and returns `valid: true`, `signed_origin`, and `contract_transfer_fee_cap`.
With `--origin`, valid input declaring an origin exits 3, signed or unsigned.
Invalid input exits 65 with its policy code and a message that names what is wrong in the file. Profile access and input errors exit 1.
Without `--origin`, input with `sep10_session_active` or `sep45_session_active` exits 65: the wallet keeps no login session. Remove the criterion the message names.
`--origin` only reports where approvals happen and accepts both criteria, because a policy that is already signed with one still loads.
A version 2 body may omit `sequence`. The check then validates the body with `sequence = 1`.
A `[protections]` or `[mainnet]` table on a standard testnet profile exits 65 with `policy.protections_table_on_standard`.

### `profile policy add-counterparty`

Syntax, with placeholders in angle brackets and optional repeated parts in
square brackets:

```text
stellar-agent profile policy add-counterparty --profile <NAME> --recipient <ADDRESS> [--tool <TOOL>]...
```

Adds one payment recipient to `<state_dir>/policies/<profile>.toml`.
`--recipient` takes a G, M, C, or W address; another form refuses with
`profile.policy_recipient_invalid` before any read, without repeating it.
`--tool` selects a payment tool and repeats; without it every payment tool is
selected. A value outside the payment tools refuses with `validation.usage_error`.
A policy file that is not valid TOML refuses with `profile.policy_body_invalid`
(`the policy body does not parse at byte <n>`), and the file is unchanged.

A body without a root `signature` key is a draft; any `signature` value selects
the signed path. Each selected tool targets its first matching rule, and every
address list of those rules gains the recipient and, when missing, its kind.
A list that also selects `HOME_DOMAIN` splits off an address list. The refusals
keep the core codes: `profile.policy_recipient_list_missing`,
`profile.policy_recipient_kind_conflict`, `profile.policy_recipient_list_unsupported`
for a `KNOWN_ISSUER` list or a domain list with `unlisted`,
`profile.policy_network_unknown`, and `profile.policy_counterparty_ambiguous`.
An ambiguity adds one hint about `--tool`.

A recipient every target list already covers, directly or through its G or C
base, exits `0` with `changed = false` and `covered_by`; nothing is signed,
prompted, locked, or written. An entry admits the address under the policy; it
does not change which destination forms a payment command accepts. A W entry
takes effect when the wallet pays W destinations, and stderr and
`destination_note` say so.

Before the guard, the prompt, and any write, stderr carries one JSON preview
line with `spending_summary` and `edit_scope`, one `{rule, tools, wildcard}`
object per target rule, including a target rule without an address list, which
gains nothing; the selected tools that target it appear in `ungated_tools`. An unwritable preview refuses with
`profile.spending_preview_unwritable`. Later refusals carry the preview at
`error.details.preview`.

Signed path: the body must verify against the enrolled owner (its `policy.*`
code otherwise; review the body, then run `profile sign-policy`). A pending
owner rotation refuses with `profile.policy_owner_rotation_pending`, a body
without `version = 2` with `profile.policy_version_required`, and a body below
or forking the pin with `policy.sequence_rollback` or `policy.sequence_fork`.
Every `sign-policy` check follows. Without a terminal it refuses with
`profile.policy_owner_prompt_required`; `profile sign-policy --secret-env`
covers unattended signing. Under the authoring guard it rereads the file, the
profile, the pin, and the prepared body; a difference refuses with
`profile.policy_changed_during_edit` before the prompt. It then prompts
`Policy owner seed (hidden): ` and repeats those checks before it signs. It
verifies the rendered text and reloads the profile. Under the policy-state lock
it compares the pin, rereads the file, advances an existing pin to the signed
body, and replaces the file. The lock order is the
authoring lock, then the policy-state lock. The lock of the profile file, which
this command does not take, comes last. Ctrl-C at the prompt can leave echo
off; `stty sane` restores it. It does not read the owner seed from an
environment variable.

Draft path: no keyring, pin, seed, or terminal. The edited draft must pass the
unsigned loader checks (`sign_policy.policy_body_invalid` otherwise), keeps its
sequence, and gains no signature. Under the guard it rereads the file and the
profile before the replace. Stderr and `next_steps` name
`stellar-agent profile sign-policy --profile <NAME> --secret-env <VAR>`.

Output: `profile`, `recipient`, `kind`, `changed`, `signed`, `policy_path`,
`updated_rules`, `kinds_added`, `split_rules`, `edit_scope`, `ungated_tools`,
`denied_tools`, `spending_summary`, and `warnings`. A signed change adds
`owner_address`, `previous_sequence`, `sequence`, and `digest`. Before the
replace the file is unchanged; after it the change is complete. The signed
path advances an existing pin, a keyring entry, to the signed body. With a pin
entry, a window-state directory or lock file missing at the first pin read or
at the pin read of a recheck around the seed prompt refuses with
`policy.pin_absent` and creates nothing. When they go missing between such a
pin read and the body preparation after it, the preparation recreates both,
reads the same pin, and the command goes on; a later refusal leaves them
recreated. The publication recreates them when they go missing after the last
recheck. After a replace that fails past the advance, run
`profile sign-policy`, then this command again.
The draft path writes no pin or keyring entry. Window counters and the audit
log stay untouched. A stdout failure after the replace exits `1` with the change
written.

The signed result recomputes `spending_summary` at verified authority from
the previewed body. Configured bounds stay the same. A configured
`contract_transfer_fee_cap` changes from `requires_signature` with no
effective cap in the preview to `verified` with its configured effective cap.

### `profile apply-fragment`

```bash
stellar-agent profile apply-fragment --profile mainnet < providers.toml
```

Accepts only `oracle_provider_url`, `providers`, and `remote_approval`.
Each supplied value replaces the whole stored value; omitted top-level fields remain.
The candidate passes the profile loader before an atomic rename.
Unrelated fields, comments, and remote TLS paths stay in the document.
The file is mode 0600. Runtime overlays never become stored fields.

Success exits 0 with one JSON envelope. The last stderr line is
`credential-roles:`, followed by credential-bearing roles in `primary secondary oracle` order.
Refusal exits 65 with one stderr line `refused: <code>` and an error envelope.
Loader refusals retain their validation codes. Protected keys use
`profile.fragment_key_refused`. Profile access and I/O failures exit 1.
An I/O failure is `profile.fragment_io_failed`, and its message names the cause.
So does `profile.busy`, while another command changes the profile file; run the command again.

### `profile enable-mainnet`

Use `profile enable-protections`; `enable-mainnet` is its visible compatibility alias.
Both spellings share all four modes and the same explicit profile selector.

The authoring guard starts after the preview and stays through the pin, audit row, nonce, and policy replacement.
Changed bodies or authority state refuse with `profile.enable_protections_precondition`, carrying the preview.
The details are `policy_file: changed during enablement` and `policy_state: changed during enablement`.
The pin step can still refuse after the preview. `--check` and `--state` take no guard.

```bash
stellar-agent profile enable-protections --profile operator
stellar-agent profile enable-protections --profile operator --check
stellar-agent profile enable-protections --profile operator --state
stellar-agent profile enable-protections --profile operator --rotate
```

Requires an explicit, nondefault protected profile, matching stored and merged
chain and RPC URL, engine v1, an enrolled owner key and signer identity, an
oracle, and no key-scope findings. A profile without `oracle_provider_url` is
refused with `profile.protected_oracle_required` before any keyring entry is
read, and no nonce, pin, policy change, or audit row is written. A profile
that sets `oracle_provider_url` without its `providers.oracle` record does not
load, and the ceremony refuses it with `profile.enable_protections_precondition`
and the loader's message.
An enabled profile whose oracle is removed refuses every protected CLI write
with `profile.protected_oracle_required` before any signature, until the oracle
is set again. For a target that opened protected,
`tx status` and `tx receipt clear` refuse with
`profile.protections_enablement_invalid: on_disk_oracle_host` before any endpoint
is asked. A running MCP server keeps the profile it loaded at startup, and its
per-call freshness check verifies the enablement against the stored profile
again. A removed or moved oracle therefore refuses its value tools, its gate pass
and every status target that has a transaction hash with `network.protected_write_refused`. Its next start
refuses the enablement with `profile.protections_enablement_invalid:
on_disk_oracle_host`. Before the first nonce is written, a signed v2 policy
establishes the pin with its verified sequence, digest, and owner.
Create and sign that policy before running the ceremony. Only legacy mainnet may omit the protection table.
Protected testnet requires a table with `chain = "stellar:testnet"`.
On protected V1 profiles, `profile init` writes an actual-chain draft from a spending preset.
`--check` adds `spending_summary` for the installed signed policy, marked
`verified` when the verified load passed and `unavailable` otherwise.
A v1 policy refuses with `profile.enable_protections_precondition` and
`sign a v2 policy before enabling the protections`; an unsigned policy refuses with
`policy.policy_file_parse_failed`. Neither writes a nonce, pin, or audit row.
An existing pin stays in place, including during nonce rotation.
The ceremony records `mainnet_enablement_minted` through the
strict audit writer, stores an installation nonce, then atomically rewrites
the policy with the profile, the normalized endpoint host, the oracle host,
and the nonce digest. The row and the result report `rotated` as `true` only when
the ceremony replaced a stored nonce. With `--rotate` and no stored nonce they report `false`.
The oracle host is the host of `oracle_provider_url`,
normalized as the endpoint host is: lowercase, with a nondefault port. A bound
policy carries `profile`, `endpoint_host`, and `oracle_host` in its
`[protections]` or `[mainnet]` table.
Absence of any of `profile`, `endpoint_host` and `oracle_host` causes full binding.
Only legacy mainnet accepts a missing table; protected testnet requires a table with its matching chain.
A table containing those three keys retains its hosts during rotation and receives
a new nonce digest, regardless of the keys' value types. The result reports `endpoint_host`
and `oracle_host` as the written policy carries them, or `null` when a kept
field is not a string. A stored `oracle_provider_url` without a host does not
load, and the ceremony refuses it with `profile.enable_protections_precondition`
and the loader's message.
A full binding writes `classic_max_fee_per_op_stroops = 10000` when the
policy states none, and keeps an authored one.
Every enablement or rotation also inserts root
`contract_transfer_max_fee_stroops = 1000000` when absent and preserves explicit
values, including zero.
Every enablement or rotation also adds `"<asset>" = "1"` to `cross_check_thresholds` for each asset
other than XLM that a payment rule allows without an entry, and the result lists these assets in `cross_check_thresholds_added`.
Before its first write, the
ceremony writes the spending preview to stderr as one JSON line, with
`authority_status = "requires_signature"`. It summarizes the body
`profile sign-policy` signs from the written file. `window_state` beside it is
`recorded` when spending history exists and `no_history` otherwise; the result
repeats both. Window state that does not verify refuses before the preview,
mostly with `policy.window_state_unverifiable`. A pin whose lock file is missing
refuses there with `policy.pin_absent`. An unwritable preview refuses with
`profile.spending_preview_unwritable` and writes nothing. Later refusals carry
the preview at `error.details.preview`.
The `next` list checks the profile and policy read before the rewrite fills
defaults. It lists fee-cap, optional authorization TTL, cross-check threshold,
and approval-credential hints only while their settings are missing or invalid.
An empty threshold table also gets its hint, unless the rewrite added an entry.
The `profile sign-policy` hint appears whenever `policy_needs_signature` is
`true`.

See [the policy schema and minimum](profiles-and-keys.md#mainnet-policy-body) for
required signed fields and rules. After enablement, complete and sign the
policy, restart the MCP server, and then run `--check`.

Signing moves an existing pin to the signed body, and `--check` never moves
it. An MCP server started before the signing refuses protected commits with
`network.protected_write_refused` and the detail
`enablement or policy changed, restart the server`.

Binding failures name `mainnet_table`, `profile`, `source`, `default`, `on_disk`,
`chain_id`, `on_disk_host`, `merged_host`, `on_disk_oracle_host`,
`merged_oracle_host`, `oracle_provider`, `endpoint_host`, `oracle_host`, `nonce`, or `nonce_digest`. The signed policy fields remain
`endpoint_host` and `oracle_host`. The oracle bindings fail when the stored or
the merged `oracle_provider_url` is absent or names another host than the
signed `oracle_host`.

The signed policy binds both endpoints a mainnet signature trusts. A
cross-check witness passes only when its host equals the signed
`oracle_host` and differs from the primary host. Of the witness inputs, the
owner signs the oracle host and the per-asset `cross_check_thresholds`. For
an asset the signed table names, a profile threshold can only lower the
amount that requires a witness. For an asset the signed table does not name,
XLM and its SAC use at most 1000 XLM, and every other asset has no threshold and
refuses. The scheme, path, and credentials of `oracle_provider_url` and
the `providers.oracle` record are profile fields that the owner does not sign.
A protected write builds its post-send oracle client only when the stored
`oracle_provider_url` names the signed `oracle_host`, and refuses another
with `network.protected_authorization_refused` before any signature.

Unreadable stored `chain_id` or `rpc_url`
reports `profile chain and endpoint unreadable` with the path and cause.

On a bound policy (one whose `[protections]` or `[mainnet]` table carries
`profile`, `endpoint_host`, and `oracle_host`), `--rotate` replaces the nonce
and changes only the policy's nonce digest, apart from a missing contract fee
cap or cross-check threshold, which it adds. On any other policy, `--rotate`
binds in full, as the first run does. The old nonce is gone; sign the updated
policy before using its binding. This recovers a run that stored the nonce but
could not rewrite the policy. For a mainnet profile in a build without
`mainnet-write`, the `next` list adds that writes require such a build.

An installation that holds a nonce but no pin refuses every mainnet write,
and the ceremony refuses it with `policy.pin_absent`, with and without
`--rotate`, before writing anything: no wallet command establishes the pin of
an enabled installation. To recover, the operator removes the keyring entry
with service `stellar-agent-policy-window-<NAME>` and account
`default-mainnet-enablement` with the platform keyring tool, such as Keychain
Access on macOS, Seahorse on Linux, or Credential Manager on Windows. Then
`profile enable-mainnet --profile <NAME>` pins the installed signed policy and
stores a new nonce, and the owner signs the rebound policy at a higher
sequence; mainnet writes stay refused until then. That enablement trusts the
installed signed policy and its owner, as the first enablement of a new
installation does.
When only the policy-state lock file is missing and the pin entry exists,
the refusal names the lock file instead: a command that builds the V1 policy
engine, such as starting the MCP server, recreates it, and the nonce stays.

`--state` reports installation nonce presence, independent of policy validity.
It writes nothing and conflicts with both `--check` and `--rotate`.
States `enabled`, `absent`, and `unreadable` exit `0`, `3`, and `1`.
Only `unreadable` adds `"code":"profile.protections_enablement_invalid"` beside
`state` in `data`.

`--check` also adds `total_budget_usage`, the committed use of each signed
`total_budget` bound, and a check of the same name.

`--check` reports every check with the status `passed`, `failed`, or
`not_evaluated` and a detail, and exits `1` when any check failed. The checks
are the preconditions, `verified_policy`, `pin`, `enablement`, every minimum
restriction in either build, `oracle_provider_url`, and `total_budget_usage`.
A policy without approval credentials fails `verified_policy` with
`requirement=approval_credentials`, and its `approval_credentials` check fails.
The `oracle_provider_url` check fails when
the profile names no oracle, and its detail names what is missing. `--check`
reads the prerequisite state, keyring entries included, and writes no nonce,
pin, policy change, or audit row.
The restrictions are evaluated on the signed
document the load read, also when the verified load then fails. Without a
`[protections]` or `[mainnet]` table the fee cap and every table restriction fail. When the
verified load fails, `enablement` is `not_evaluated`. When no signed policy
was read, the restrictions are `not_evaluated`, except a failed
`approval_credentials`. The `enablement` check
fails with `profile.protections_enablement_invalid` and the name of the binding
that does not match, such as `on_disk_host`, `merged_oracle_host`, or
`nonce_digest`. The `pin`
check passes with the pinned sequence, or with `absent (first use)` when
neither a pin entry nor an enablement nonce exists. A pin entry without its
policy-state lock file or window-state directory fails with
`policy.pin_absent` and names the lock file. `verified_policy` fails with the
same code while the lock file is missing, so no earlier signed file passes.
A command that builds the V1 policy engine, such as starting the MCP server,
restores both: it creates the directory, and its load creates the lock file
and compares the pin, also when that load then refuses.
`profile sign-policy` also recreates both before it reads the owner seed.
An enablement nonce with no pin refuses with `policy.pin_absent`.
It fails when the pin cannot be read or
the comparison refuses, with `policy.sequence_rollback`,
`policy.sequence_fork`, `policy.owner_rotation_required`,
`policy.owner_rotation_invalid`, or the lock or pin error in its detail.
`--check` creates and changes nothing: no window-state directory or lock
file, and no policy, owner key, nonce, pin, or audit row.

Exits `1` on refusal:

- `profile.enable_protections_profile_flag_required`: supply `--profile`.
- `profile.enable_protections_default_refused`: select a dedicated profile.
- `profile.enable_protections_not_protected`: the selected profile is unprotected.
- `network.protected_keyring_backend_unsupported`: `STELLAR_AGENT_KEYRING_BACKEND` is set to any value.
- `profile.enable_protections_precondition`: a precondition or effect failed. The message names the failed check with its accepted form or cause, or carries the underlying error text.
- `profile.enable_protections_nonce_exists`: rerun with `--rotate` to replace the nonce.
- `sign_policy.policy_body_invalid`: the policy holds `sep10_session_active` or `sep45_session_active`, and nothing is written. Remove the criterion. Without a stored nonce, sign the policy, rerun, and sign the policy once more. With a stored nonce, rerun with `--rotate`, then sign the policy.
- `policy.pin_absent`: the installation holds a nonce but no pin; see the recovery above.
- `policy.pin_unusable`: the pin cannot be read or is malformed, and nothing is written.
- Strict audit errors retain their own codes.

### `profile sign-policy`

Sign the policy with the enrolled owner identity:

```bash
stellar-agent profile sign-policy --profile operator --secret-env WALLET_OWNER_SK
```

V2 signing assigns `max(pin, body) + 1`, returning `sequence` and
`previous_sequence`. Under the exclusive state lock, signing advances an
existing pin to the signed body, then replaces the file, so a restored
earlier file refuses with `policy.sequence_rollback`. Without a pin, the
first CLI value verb or MCP server start on the body establishes it;
`profile enable-mainnet --check` does not.
The pin is a keyring entry: when it exists, signing recreates a missing
window-state directory and lock file. Without it, signing creates no
window-state directory; in an existing one it can create the lock file. V1
warns about mainnet v2 requirements, and over a present pin refuses with
`policy.sequence_rollback` without writing. A protected testnet profile requires a
`[protections]` or `[mainnet]` table with `chain = "stellar:testnet"`, and a
mainnet profile accepts an absent `chain` or `chain = "stellar:mainnet"`.
Signing checks this rule before reading the owner seed and refuses a mismatch
with `policy.protections_chain_mismatch`.
Protected testnet refuses an absent protections table or an absent `chain` key. A supplied `chain` must match the actual profile chain. Mainnet permits an absent table chain.
A policy with `sep10_session_active` or `sep45_session_active` refuses with
`sign_policy.policy_body_invalid`: the wallet keeps no login session. Remove the
criterion the message names, then sign again.
A refusal names the policy file and
leaves it unwritten. Pin and lock errors retain their `policy.*` codes. With a pin
present, signing refuses `policy.owner_rotation_required` and
`policy.owner_rotation_invalid` before it writes; the verified load that
follows applies the same rules and also refuses `policy.pin_absent`.

To change the owner of a profile with a policy pin, follow
[Rotate the policy owner](profiles-and-keys.md#rotate-the-policy-owner).
An owner change advances the pin only with a policy that carries the
previous owner's statement, at signing or at a verified load.
`--previous-owner-secret-env` supplies the previous seed, which must match the
pinned owner, or the enrolled owner when no pin exists or the pin already names
the new owner.

### `profile enroll-signer --repair-identity`

`profile enroll-signer --repair-identity` repairs the seed-free identity record.
Before keyring initialization it validates the canonical protected signer service,
raw public-key pin, and any expected address. It classifies one stored identity
snapshot before seed access; an absent record or matching v2 record permits
verification of the existing seed against the pin. It creates only a missing
record and preserves a matching one.
A version 1 record refuses because repair does not prove ownership. On standard
testnet it needs a new enrollment with `--force`; on protected profiles it needs
`profile bind-signer`. Protected-testnet enrollment and binding remain operator
ceremonies in both builds. A record that names
another key or role, or holds malformed data, refuses and the repair writes nothing.
Remove that entry, then run the repair again. Enrollment refuses a foreign binding
even with `--force` (`enroll_signer.identity_bound_elsewhere`) and a noncanonical
protected-profile signer service (`enroll_signer.coordinate_not_canonical`).
Incomplete identity uses `profile.enroll_signer_identity_incomplete`.
Missing pin uses `enroll_signer.repair_unpinned`; conflicts use
`enroll_signer.identity_conflict`. Enrollment and repair record
`signer_identity_enrolled`.

### Profile halt and resume

`profile halt <NAME> [--reason <REASON>]` is the operator's emergency stop. It loads the profile, then writes `profiles/<name>.halt` in the data directory with `halted_at` and the reason, and records a `profile_halted` audit row. A profile that does not load is refused with the profile's load or reconciliation code and gets no marker; the reason is examined only after the profile loads. The marker is written before the row, so the halt holds even when the row cannot be written; `audit_row` in the result reports `written`, `queued`, or `not_written`. Halting again rewrites the marker. A secret key in the reason becomes `[REDACTED]` in the marker, the row, and the result; the limits apply to the reason as typed. A blank `--reason` refuses with `validation.reason_empty`; one over 128 characters or with a control character refuses with `validation.reason_invalid`. A marker write or removal failure refuses with `io.halt_marker`.

After applicable structural, build, and endpoint refusals, these refuse with `profile.halted` (exit `1`), before reading a signer or sending a request: `pay` and `claim` (each except `--build-only`), `accounts create` in both modes, `accounts deploy-c`, `trustline`, `trade`, `vault deposit` and `withdraw`, `mpp charge authorize`, `pool init`, `smart-account multicall` and `execute`, the `rules` and `signers` write verbs, `migrate-verifier` (except `--dry-run`), the four `deploy-*` commands, and `timelock schedule`, `cancel`, and `execute`. The MCP server refuses every tool that is not read-only from its next call. Read-only commands, `profile show`, `audit verify`, `profile sign-policy`, `profile policy add-counterparty`, the `enroll-*` and `rotate-*` subcommands, `approve`, and the verbs that only record or reconcile local state (`mpp receipt record`, `mpp settlement reconcile`, `mpp state prune`, `tx status`) keep working. An unreadable marker refuses the same actions with `profile.halt_unreadable`. On protected testnet, staged `pay` and `claim` modes, including `--build-only`, refuse with `profile.protected_writes_unavailable` before endpoint flags and halt.

`profile resume <NAME>` loads the profile, reads the marker, appends a `profile_resumed` row, and removes the marker only after the row is written or queued in the audit outbox. A queued row is reported as `queued`, and a dropped tail of queued rows that carry no reference, such as halt and resume, is not detected before delivery. On a halted profile a marker that cannot be read, such as a directory at its path, refuses with `profile.halt_unreadable` and writes no row; the operator repairs the file or removes the path by hand. A row that cannot be appended refuses with its audit code and keeps the marker. A marker that cannot be removed after the row refuses with `io.halt_marker` and keeps the halt; fix the file and run `profile resume` again. A `profile_resumed` row records that the command ran; the marker file decides the state. Exit code `1` means that the resume was refused, which leaves an existing marker in place, or that its output could not be written. In the second case stderr holds `writing the command output failed`, which does not say whether the marker was removed; `profile show` reports `halted`. Running `profile resume` again is safe: it removes a marker that is still there, and without one it only records another row. Resuming a profile that is not halted reports `halted: false` and `was_halted: false`, and exits `0` when the output is written.

```text
profile "default" is halted since 2026-10-31T12:00:00Z: agent sent unexpected payments; run "stellar-agent profile resume --profile default" to lift it
```

An agent that meets `profile.halted` stops and reports the message to the operator. It never runs `profile resume` itself.

### Key-rotation subcommands

Each generates a fresh 32-byte CSPRNG secret, atomically replaces one named keyring entry, and is not reversible. Each takes the profile as either a positional `<NAME>` or a `--profile <NAME>` flag (exactly one) and returns `profile` + `rotated`; some add `key_kind`.

The policy-file owner key is not rotated here: it is an ed25519 key enrolled with `enroll-owner-key` (public key stored) and used by `sign-policy` (seed supplied at sign time). All rotation subcommands below mint 32-byte HMAC keys.

| Subcommand | Keyring entry | Effect |
|---|---|---|
| `rotate-attestation-key` | approval-spine attestation HMAC (`attestation_key_id`) | Attestations minted under the old key fail verification; re-run the simulate-and-approve round trip for them. Unattested pending requests can still be approved under the new key. `key_kind:"hmac_32_bytes"`. |
| `rotate-audit-key` | audit-log chain-root HMAC (`audit_log_hash_chain_key_id`) | Before any key write, checks the log's entry tags under the old key and refuses with that check's code (`audit.entry_tag_invalid` among them). Once entry tags are in force it appends `audit_entry_tags_rekeyed` (cause `rotation`) under the new key before its `keyring_key_written` row; an interrupted rotation is repaired at the next keyed open. Re-signs every existing per-file chain-root sidecar with the new key, so `audit verify <LOG_PATH> --profile <NAME>` stays green and the old key stops verifying. Before the key write, it fences the drained outbox. A queue that holds a row refuses with `internal.unexpected_state` (`audit.outbox_unusable`), and unusable consent evidence refuses with `audit.outbox_evidence_unusable`. A failed read back of the new key and a failed re-sign report `internal.unexpected_state` (`audit.resign_incomplete`); rerun the command. Adds `key_kind:"hmac_32_bytes"` and `sidecars_resigned`. Takes the audit writer's exclusive lock, so it refuses while an MCP server holds the writer. A changed audit binding refuses with `audit.log_binding_changed` before the writer opens. A keyring refusal on the log's tip anchor or its companion entries, such as the carrier record, before the key write reports the keyring's `auth.*` code (`auth.keyring_platform_error`, `auth.keyring_interactive_session_required`) and leaves the key unchanged; this includes the write of an owed anchor. An owed anchor that cannot be written for another reason refuses with `audit.chain_key_unavailable` (`audit.tip_anchor_unavailable`). Both refusals of an owed anchor write say that the audit key was not rotated and name the command to rerun. |
| `rotate-nonce-key` | HMAC nonce key (`mcp_nonce_key_alias`) | Invalidates outstanding nonces. Returns only `profile` + `rotated`. |
| `rotate-counterparty-key` | `stellar.toml` cache-integrity HMAC (`counterparty_cache_key_id`) | Invalidates cached bindings. `counterparty refresh <domain>` rewrites one binding, and `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the policy allowlist. Refuses with `counterparty.writer_locked` during a refresh and keeps the key. Adds `key_kind:"hmac_32_bytes"` and `cache_invalidated:true`. |
| `rotate-policy-state-key` | policy-window-state HMAC (`policy_window_state_key_id`) | Re-signs the persisted window-state store under the new key, so accumulated `per_period_cap` / `rate_limit` history and unlisted and total-budget usage are preserved. Rotation refuses if the store does not verify under the current key. Integrity failures and missing authenticated network provenance have no recovery verb; create a profile under a new name. Before rotation, file I/O failures refuse without changing state; retry after access is restored. A running wallet process that holds the state's lock blocks the rotation, which then changes nothing; retry it. If a later step fails, the command exits `1` with `internal.unexpected_state`, and the message names the stored key. With "the old key is stored; retry the rotation", retry it. With "the new key is stored and verifies the state", no action is needed. With "the state may not verify", retry the rotation once: it changes nothing if the state does not verify. If it refuses, create a profile under a new name. A process that ends between the key write and the file write leaves a store that the stored key does not verify. No command recovers from that. Restore the old key entry from a backup of the keyring, or create a profile under a new name. Adds `key_kind:"hmac_32_bytes"`. |

```bash
stellar-agent profile rotate-attestation-key default
```

`profile reset-window-state` clears verified ordinary accrual and preserves stored total-budget entries.
Stop the MCP server and repair the audit log first. The command requires a usable keyed audit writer on every network,
including testnet. It acquires that writer before the window-store lock and
writes the reset row before minting a key, advancing the generation or replacing
the store. A reset whose row cannot be written does not happen.

While no window state exists, the command also replaces a malformed `policy_window_state_key_id` key.
A command that writes the window state keeps that key and refuses, and so does `profile rotate-policy-state-key`.
Both refusals name this command.

A profile with a policy pin or an enrolled owner requires the owner's signature,
including testnet and mainnet profiles without an enablement nonce.
Supply `--owner-secret-env <VAR>`; the variable holds the owner's `S...` strkey.
The flag takes the variable name, never the secret.
The present pin selects the owner; without a pin, the enrolled owner authorizes
a nonce-free reset. An enablement nonce always requires the pinned owner.
Unreadable or malformed authority refuses. Only genuinely ownerless profiles
retain unsigned resets.

The seed is unlocked before audit acquisition. Under the window lock, the store
reads authority and verifies the signature before the audit row or any mutation.
Stop MCP before the ceremony, load the owner seed into `WALLET_OWNER_SK`, then run:

```bash
stellar-agent profile reset-window-state <NAME> --reason "clear ordinary accrual" --owner-secret-env WALLET_OWNER_SK
unset WALLET_OWNER_SK
```

Missing owner authorization refuses with `profile.reset_window_state_owner_required`.
A different seed refuses with `profile.reset_window_state_owner_mismatch`.
A supplied seed without a pin or enrolled owner refuses with `policy.pin_absent`.
An unreadable pin refuses with `policy.pin_unusable`. A signature that does not verify over
the reset statement refuses with `profile.reset_window_state_signature_invalid`.
A request id matching the latest reset refuses with `policy.reset_consent_replayed`; run the reset again, and each run uses a fresh request id.
These refusals write no reset row and change no store, generation or key.
Owed accounting events the command delivers before the reset keep their rows
and acknowledgements when the reset refuses. Seed input errors report
`validation.secret_env_not_set`, `validation.secret_env_invalid` or
`wallet_state.unlock_failed` before acquiring either writer or store lock.

With the flag, the row adds `owner_authorization`: a redacted owner,
`store_sha256` (lowercase hex, or null for a missing file), `challenge` (64
lowercase hex characters) and a signature of 128 lowercase hex characters. The
selected owner signs `window_reset_digest` over the profile, chain, store digest,
generation pair, bounded recorded reason, request id and challenge. The store
draws a new challenge of 32 bytes under its lock for every reset, so a
signature authorizes one reset of one store. The recorded reason is redacted
and then bounded to 50 Unicode characters before signing, and the signed and
recorded bytes are identical. A secret key in the reason becomes `[REDACTED]`.
The result shows the redacted reason without that bound.
An ownerless reset without the flag omits this field.
The authenticated store retains one latest `reset_consent` record: request id,
statement digest, owner key fingerprint, and store-clock consumption time.
Each authorized reset replaces it; pruning retains it.
A request id matching the latest record refuses.
Reset preserves the total-budget entries the store holds and creates no epoch.
The wiped-accrual report counts only removed ordinary entries.

The reset requires a current tip anchor before and after its row. If repair
fails, `audit.chain_key_unavailable` carries `audit.tip_anchor_unavailable`,
and the window state and generation remain unchanged. A reset row can therefore
describe an attempted reset that did not take effect.

The `policy_window_state_reset` row carries the profile's chain, reason and
`wiped` record. The JSON result carries the same record. A verified store reports
live confirmed and pending counts and totals, scope specificity, bucket and
window, plus generations before and after. Pending records count regardless of
age. At most eight buckets appear, with bounded identifiers and a truncation flag;
the entry count covers all live records. An absent file with no protected
generation establishes a new empty store and reports no totals.

In either build, any verifiable store on mainnet or testnet (including after
disabling protections) that holds an effective open or claimed authorization
refuses reset with `profile.reset_window_state_open_authorizations` before any
sweep or mutation. Nonterminal operations refuse with `reset.operations_open`
and pending approvals with `reset.approvals_pending`. Once authorizations have
expired, the successor keeps every authorization record whose approval can still
be presented on the store clock, every unreleased obligation, every unresolved
pair-owning record, checked pair releases, and detached recovery obligations.
It converts claimed total-budget holds once, preserves terminal operations,
tombstones, provenance, and protected approval history on either chain, and settles already-expired records.
A reset preserves nonce reuse checks and sequence-pair exclusion, and prevents a completed continuation from
being repeated. `wiped.retained_authorizations` counts the kept records and is
absent when the reset keeps none.

A missing file with protected history, an unusable key, an integrity failure,
or a generation mismatch refuses before the reset row and changes no file, key,
or generation. In either build, protected profiles (mainnet or protected testnet)
report these defects with `policy.window_state_unverifiable`.
These checks grant no signing capability. Standard testnet profiles keep generic
integrity errors carrying the no-recovery
notice once. No verb recovers such state; create a profile under a new name. A different authenticated network refuses with
`policy.window_chain_mismatch`. Restore the profile's network, or create a
profile under a new name. Incomplete authenticated network provenance
refuses with `policy.window_chain_unverifiable`, including decoded versions 1 to 4.
No verb recovers missing provenance; create a profile under a new name.
Precommit refusals preserve the committed state. A persistence failure can leave
a prepared image; readers accept only an image matching the committed counter.
Retry after access is restored.
An authenticated newer format version refuses on every chain with
`profile.reset_window_state_newer_version` and changes nothing; use the build
that wrote it. The reset releases expired authorizations in memory before it
writes the row.

An MCP server acquires the profile's audit writer at the first operation that
needs it, such as a commit preflight. It normally holds the writer until the
server exits. While a server holds it, reset refuses with
`audit.chain_key_unavailable` and the message sub-code `audit.writer_locked`.
An append failure also refuses with its audit code, leaving the window file,
key and generation untouched. A first-use key mint is recorded through the held
writer after the reset row, including when the later store write fails.

A failure after the row but before the generation write leaves the old store
readable; the row's `generation_after` exceeds the keyring generation. Run reset
again. Once the generation is written, the successor is committed, even when
the file still carries the old body beside it. A first reset, with no store file,
writes the generation before the file. A failure between those two writes leaves
a missing file with a committed generation. Reset refuses that state.
No verb recovers such state; create a profile under a new name.
The reset is complete when the next command that opens the window store loads
the successor at `generation_after`. On a V1 profile, a value-moving command
and the MCP server's start open it. Generation equality alone does not establish
completion.
A blank `--reason` refuses with `validation.reason_empty` before anything changes.

A reset row without `wiped` or `owner_authorization` keeps its serialized form
and verifies unchanged. This build verifies reset rows with or without the
`wiped` and `owner_authorization` fields.
A `wiped` record without `retained_authorizations` keeps its serialized form.

The counterparty cache reads and mints its HMAC key at
`counterparty_cache_key_id`, the entry `profile rotate-counterparty-key` writes.
With an explicit reference, cached entries read as absent until a refresh
rewrites them. `counterparty refresh <domain>` rewrites the entry
for that domain. `counterparty warm-up` refreshes only the `HOME_DOMAIN`
entries of the policy allowlist.

---

## credentials

WebAuthn passkey lifecycle for a profile. The registry holds only public metadata (credential name, redacted credential ID, RP-ID, transports, registration timestamp); the private key never leaves the authenticator. `credential_id` is redacted to first-five-last-five base64url. Uses the standard `{ok, data|error, request_id}` envelope; failures carry a `credentials.*` wire code.

Two common flags: `--profile <NAME>` (resolves `--profile` → `STELLAR_AGENT_PROFILE` → `"default"`), `--rp-id <DOMAIN>` (default `localhost`; set the deployment domain for a self-hosted deployment; IP literals rejected; changing it after registration breaks existing passkeys).

`error.code` values across the group: the verb-specific codes in the table below, plus `credentials.invalid_profile_name` (any subcommand, malformed `--profile`), plus these codes shared from the underlying `CredentialsError`: `credentials.not_found`, `.duplicate_name`, `.invalid_name`, `.io_error`, `.registry_parse_failed`, `.registry_serialise_failed`, `.state_dir_unavailable`, `.approval_store_error`, `.approval_store_unavailable`, `.bridge_start_failed`, `.bridge_shutdown_failed`, `.atomic_write_failed`, `.signing_failed`, `.missing_public_key`, `.malformed_public_key`, `.registration_confirmation_mismatch`, `.registration_confirmation_expired`, `.audit_write_failed`, and a generic `.error` fallback. `add-passkey` additionally emits `.registration_tty_required`, `.registration_confirmation_canceled`, `.approval_store_dir_unavailable`, `.approval_store_open_failed`, and `.unknown_registration_outcome`, plus the audit refusals `audit.chain_key_unavailable`, `audit.log_binding_changed`, `audit.tip_anchor_mismatch`, and `audit.tip_anchor_missing`. `add-passkey` also refuses a profile it cannot load, with that load's code. Those codes include `profile.name_mismatch`, `profile.key_scope_conflict`, `profile.non_overlayable_field`, `profile.protected_requires_explicit_profile`, `validation.mainnet_rpc_url_required`, `validation.config_invalid`, and `validation.provider_attestation_invalid`. Switch on `error.code`, never on `error.message`.

| Verb | Form | Notes |
|---|---|---|
| `add-passkey <NAME>` | `credentials add-passkey laptop-key --rp-id wallet.example.com` | State-changing; requires terminals on stdin and stderr (else `credentials.registration_tty_required`). It also requires the profile's keyed audit writer (else the `audit.*` refusal, before the ceremony). Prints the bridge registration URL to stderr, opens it in the browser through a private redirect file (the launcher never receives the URL), and polls. If the browser does not show the page, open the printed URL. The bridge verifies the browser's response against the challenge it served, the page's exact origin and the relying-party ID. It checks user presence and verification, and matches the posted credential ID and key against the authenticator's response. The page then shows a confirmation code, and the command asks for it at the terminal. Nothing is registered until the typed code matches; the `passkey_registered` row is written before the registry. A wrong code, the deadline at the prompt, and end of input or Ctrl-C at the prompt surface as `credentials.registration_confirmation_mismatch` / `credentials.registration_confirmation_expired` / `credentials.registration_confirmation_canceled`. Anyone with the URL can attempt registration while the bridge accepts it. Registration requires the code from the operator's own page to match the code typed at the terminal. Keep it out of shared logs. Ctrl-C during polling ends with `credentials.registration_user_canceled`. `<NAME>`: 1 to 64 printable ASCII, no `/ \ :`. Extra flags: `--timeout-seconds` (default `300`), `--accept-rp-id-binding-risk`. First registration prompts `[y/N]` with an RP-ID binding warning unless the flag is set. On success `data` carries the registered credential's metadata. Timeout, user cancellation, a missing approval-store entry, or a declined binding warning surface as `ok:false` with `credentials.registration_timeout` / `credentials.registration_user_canceled` / `credentials.registration_entry_missing` / `credentials.rp_id_binding_warning_declined`. |
| `list` | `credentials list` | Read-only. Lists registered passkeys for the profile+RP-ID under `data.credentials`. |
| `show <NAME>` | `credentials show laptop-key` | Read-only. Metadata incl. transports. Exits `1` with `credentials.not_found` when not found. |
| `delete <NAME>` | `credentials delete laptop-key --yes` | State-changing; prompts `[y/N]` (skip with `--yes`/`-y`). Does not remove the on-chain signer. Declining exits `1` with `credentials.delete_canceled`. |

---

## approve

The operator-side half of the approval spine. When a signing-adjacent action needs out-of-band approval, the agent surface records a pending approval and returns an approval nonce. The wallet owner runs `approve --id <NONCE> --profile <name>` in a separate trusted context to inspect a wallet-controlled summary and consent. Canonical summaries render the stored intent; a canonical claim labels its stored ledger-entry facts without another witness read at consent. The wallet compares those facts with the second endpoint before signing. Legacy summaries decode the authoritative envelope, whose claim operation identifies only the balance. Approval is bound to the local user (recorded process uid must match at approve time). Uses the `{ok, data, request_id}` envelope.

### `approve --id <NONCE> --profile <name>`

State-changing (records an HMAC attestation, or for a toolset first-invoke gate mints a toolset grant and consumes the entry).

Consent operator-open requires a protected profile; standard testnet refuses with `approve.operator_open_protected_required`. Its policy-body classification grants no authority: the ceremony requires verified current policy, enablement and credentials.
Operator-open preserves verified presence and expiry.
With `--open-by-operator`, a signed-origin policy on either protected chain refuses before store access with `approval.origin_signed_remote`. Without that flag, either protected chain uses the verified current policy's signed origin and the shared remote admission path.

| Flag | Meaning |
|---|---|
| `--open-by-operator` | Protected local consent only. Prints the presence URL once on stderr; conflicts with `--yes`. |
| `--id <NONCE>` (required in this form) | Approval nonce from the agent surface's simulate response |
| `--profile <NAME>` | Profile whose attestation key + pending-approval store to use (resolves `--profile` → env → `default`) |
| `--yes` | Non-interactive auto-approve on a standard testnet profile; the summary is still printed, and a stderr that cannot be written does not stop the approval. Mainnet refuses with `approve.yes_refused_on_mainnet`; protected testnet refuses with `approval.presence_required`. Both refuse before store access. |

On a protected profile the command prints the summary and reads no terminal input. When the verified policy configures `approval_origin`, it prints the signed-origin approval link to stderr, on mainnet and protected testnet alike. Otherwise it opens the local passkey page. On a standard-testnet profile it interactively prompts `Approve? [y/N]:`; anything other than `y`/`yes` denies. When the summary cannot be written to stderr, it refuses before the prompt with `internal.unexpected_state` and `approve.summary_unwritable` in the message. Exits `1` when the nonce is unknown, expired, already attested, created by a different local user, denied, or on I/O error. On a protected profile, a payment, claim, trustline, or x402 approval without an authenticated durable record refuses with `approval.not_found`. A revoked, spent, or expired durable record refuses with `approval.revoked`, `approval.consumed`, or `approval.expired`. For a smart account rule proposal the response returns `approval_attestation`, which `stellar_rule_create_commit` takes. Every other approval prints `Approved. Repeat the request, or tell your agent to go on.` on stderr, and the agent repeats its call with the approval nonce alone.

The `approval_attested` row is written, or queued, before the approval is persisted. `audit` is `"written"`, or `"queued"` when a running MCP server holds the audit writer. The server appends the queued row to the log before any process loads a signing key for the approved action, unless the drain defers the batch; a protected consumption then refuses. The command exits `1` and persists nothing beside a process that does not drain the outbox (`audit.chain_key_unavailable` with the sub-code `audit.writer_locked` in its message) and on any other audit failure.

```bash
stellar-agent approve --id ABCxyzNonce --profile <name>
```

Queued success exits zero and includes `audit_code: audit.outbox_queued`; Written omits `audit_code`.
It returns immediately after persistence, without waiting for delivery.
Legacy queues commit a count and chain head; owner queues authenticate tagged rows and commit delivered batches.
Every mainnet approval kind enforces delivery: payment, which covers account creation, claim, trustline, and x402 payment.
An enforced kind additionally requires exact Delivered evidence before use.
For an enforced kind, recoverable delivery and evidence errors retry the existing grant without another ceremony.

```json
{"ok":true,"data":{"approval_nonce":"ABCxyzNonce","attested":true,"process_uid":"501","expires_at_unix_ms":1717000000000,"audit":"written"},"request_id":"..."}
```

A mainnet success adds `presence` with `method: "webauthn_uv"`, `credential_fingerprint`, and the consent `request_id`.

### `approve revoke`

```sh
stellar-agent approve revoke --id <nonce> --profile default
stellar-agent approve revoke --id <nonce> --profile default --output table
```

Revokes an existing durable approval by nonce in the selected profile.
Mainnet approval preparation in the CLI and MCP opens a durable approval record.
Public testnet preparation opens no durable record, so those nonces return `approval.not_found`.
Retained protected-testnet records can be revoked.
The command acts only on records that already exist.
The profile owner can revoke a pending record at any time, also after its waiting expiry, and consumed records inside execution, including after inbox collection.
The inbox's "Revoke approval" action requires an eligible pending entry and a live, unconsented pending durable record.
Signed-origin revocation requires a fresh current-policy passkey assertion.
A consumed record is revoked inside its window whatever the state of its operation.
Revoked records, and consumed records whose window ended, return a view without writes or audit rows.
The result excludes consent payloads and includes state, expiry, both deadlines and consent, revoked and closed times.
Unknown nonces return `approval.not_found` and exit 1; successful views exit 0.
Revocation blocks every later mint, the payment mint under a used SEP-10 message authorization and the x402 payload-release mint under a used Soroban intent authorization included. The record's closure time takes the revocation time; every other clock and the operation state stay.
A later consent commit refuses with `approval.revoked`. An x402 payload-release authorization minted before the revocation releases no payload; every other authorization minted before it and submissions already sent retain their behavior.
The `approval_revoked` audit event follows the state commit and names the durable record's approval kind.
While a running MCP server holds the audit writer, the row is queued in the audit outbox and the result adds `audit_row: queued`.
If neither the log nor the outbox takes the row, the command exits 1 with the code and the cause of that failure and states that the record is revoked. Retrying does not repair that row.

### `approve status <APPROVAL_ID>`

```sh
stellar-agent approve status <approval-id> --profile default
```

`approve status` inspects one approval by its nonce and consumes nothing.
It prints the JSON status view and exits `1` on a typed refusal.
`--profile <NAME>` selects the profile that owns the approval.
The view is the same JSON data as MCP `stellar_approval_status`.

The view requires `state` and `kind`. States are `pending`, `attested`,
`consumed`, `rejected`, `expired`, and `revoked`.
Payment, claim, trustline, and x402 approvals expose `verification` with
`supported`, `valid`, and `reason`. Other kinds report
`verification: {"supported":false}`.
Envelope approvals use `binding: "legacy-envelope"`; durable intent approvals
use `binding: "canonical-intent"`. Status grants no signing or retry authority
and reports `reusable:false` with `reuse_kind:"none"`.

Unknown and collected nonces return `approval.unknown`. Every inbox opening
failure returns `approval.store_open_failed` with a safe cause class.
Unreadable authenticated state refuses with `submission.record_unavailable`.

### `approve gc`

State-changing. Collects expired pending, attested and rejected payloads without evidence and reports `evicted_count`. When `gc` is present, `--id` is ignored. Collecting zero is a success. `--profile <NAME>` selects the store.

`--include-consumed` also collects consumed payloads before expiry. Every consumed tombstone requires independent durable evidence: a receipt marked submitted and approval-consumed, a protected nonce marker, authenticated durable Consumed state, or an MPP authorization that is Authorized, ReceiptObserved or in a terminal state (Settled, Failed, Refused, ExpiredUnresolved, AuthorizedWithheld or Indeterminate). On standard testnet, the protected time floor at or past the expiry of a consumed x402 payment, rule, payment or trustline approval is also evidence. This shortcut requires authenticated absence of retained protected origin and no protected entry evidence. Expired pending, attested and rejected payloads are collected without evidence. `evicted_count` counts each removed payload once.

```bash
stellar-agent approve gc --profile default
stellar-agent approve gc --profile default --include-consumed
```

### `approve list`

Read-only. Opens the profile's approval store, renders a redacted snapshot,
and exits. `pending` contains only non-tombstone entries. `resolved` contains
both tombstone kinds, `Consumed` and `Rejected`, distinguished by `kind_name`
with the same entry shape. Table output groups tombstones under `Resolved`
when any are listed. No keyring access, no network calls.

| Flag | Meaning | Default |
|---|---|---|
| `--profile <NAME>` | Profile whose store to read | `STELLAR_AGENT_PROFILE`, else `default` |
| `--output <FORMAT>` | `json` (default) or `table` | `json` |
| `--include-expired` | Include already-expired entries in `pending` and `resolved` | `false` |

`data.profile` is present only when the name resolves to a saved profile, in `approve list` and `approve gc` alike. `data.expired_count` always reports the number of expired entries regardless of `--include-expired`, so the operator can tell whether `approve gc` is due even when expired entries are hidden.

For a consumed x402 approval, the tombstone's `tx_hash` holds the payment digest. It is not a chain transaction hash. Protected payments hash the final envelope's base64 text. Standard testnet hashes the signed authorization entries' XDR vector. JSON reports it redacted in `summary.tx_hash_redacted`. Its table row reads `spent (X402Payment), payment digest <redacted digest>, outcome <outcome>`.

For a consumed MPP approval, `tx_hash` holds the charge digest: the SHA-256 that the approval's attestation covers. It is not a transaction hash either. The commit writes it before it signs, so the outcome is `unknown`. Whether the charge is paid is in `mpp authorization status`. Its table row reads `spent (MppChargeSimulated), charge digest <redacted digest>, outcome unknown`.

`attested` is `true` only for a request entry that holds unspent consent, and a `Consumed` entry reports `false`. To see that an approval was attested, read `approve status`, whose `state` is `attested` while the consent is unspent, or the `approval_attested` audit row.

```bash
stellar-agent approve list --profile default --output table
```

### `approve serve`

Binds a loopback-only HTTP server with a local web UI for the pending-approval queue. The operator can review and approve or reject entries in a browser. Runs until Ctrl-C.

Operator-open requires no display and launches no browser or private handoff.
The current policy is checked before browser handoff and binding.
A signed origin refuses with `approval.origin_signed_remote`; an invalid body retains its policy code.
Protected local `--no-open` refuses before presence state is loaded or policy pins advance. Protected-testnet `--remote` uses verified signed authority and requires explicit exposure consent.
Shutdown prints one JSON envelope in operator-open mode.
A clean shutdown exits `0`. An unclean one exits `1` and prints `approve serve: <cause>` on stderr, also with `--remote`; in operator-open mode the envelope carries the cause instead.

| Flag | Meaning | Default |
|---|---|---|
| `--open-by-operator` | Protected local consent only. Prints the bootstrap URL once on stderr; conflicts with `--remote` and `--no-open`. | `false` |
| `--profile <NAME>` | Profile whose store and attestation key to use | `STELLAR_AGENT_PROFILE`, else `default` |
| `--port <PORT>` | TCP port to bind on `127.0.0.1`, and on `[::1]` too for a protected profile; `0` picks an OS-assigned port | `0` |
| `--no-open` | Print the bootstrap URL instead of opening a browser, on standard testnet. A protected local inbox refuses it | `false` |
| `--notify <on\|off>` | Best-effort OS toast notification when the queue grows | `on` |
| `--bell` | Ring the terminal bell with each `approvals pending: N` notice on stderr. No effect with `--remote` | `false` |
| `--include-expired` | Show expired approvals on the page too. No effect with `--remote` | `false` |

On start the server mints a single-use bootstrap token. A standard-testnet inbox prints `http://127.0.0.1:<port>/bootstrap/<token>`. A protected inbox binds both `127.0.0.1` and `[::1]` on the port and serves `http://localhost:<port>/bootstrap/<token>`. Default protected mode prints only a startup notice and the port. `--open-by-operator` prints the URL once on stderr. Opening it exchanges the token for a session cookie and an origin-scoped session proof that the page keeps in the tab, then shows the inbox. Mutating requests require the session cookie, an origin-scoped session proof, and a CSRF value. Another loopback service the browser visits can receive the cookie and read what it authorizes, but cannot approve or reject without the proof. The inbox session expires after 15 minutes without operator activity or 8 hours after bootstrap. Background polling does not extend it. Restart `approve serve` to establish a new session. The browser opens through a private redirect file that only the current user can read, so the launcher never receives the bootstrap URL. On standard testnet, `--no-open` skips the launch, and if the browser does not open, use the printed URL. Default protected mode refuses `--no-open` and a browser-launch failure with `approval.presence_browser_required`. Until its first use or until the server stops, the printed URL grants an inbox session to whoever opens it, so keep it out of shared logs. Must run as the same OS user as the wallet's MCP server process: the attestation binds that user's id.

```bash
stellar-agent approve serve --profile default --port 7823
```

### `approve serve --remote`

Binds a TLS-protected, passkey-authenticated remote-approval surface instead of the loopback inbox, for approving from a device other than the wallet host. Refuses to start unless BOTH the profile has a `[remote_approval]` block with `enabled = true` AND `--confirm-remote-exposure` is also passed: the profile block alone is never sufficient consent. `--port` / `--no-open` / `--notify` / `--bell` / `--include-expired` are ignored in this mode.

| Flag | Meaning |
|---|---|
| `--remote` | Bind the remote surface instead of the loopback inbox |
| `--confirm-remote-exposure` | Required explicit consent, separate from the profile's `enabled` flag |

Every approve or reject on this surface requires a fresh WebAuthn passkey assertion bound to the exact pending entry, in addition to the session login. A protected profile (mainnet or protected testnet) requires a signed approval
origin for `--remote`. The
verified policy must also carry its SPKI pin. Without them, startup refuses with `approval.presence_remote_unsupported`.
Protected-testnet remote serving uses the same signed listener admission through the CLI in both builds.

Use absolute paths for `cert_path` and `key_path`; relative values resolve against the process working directory.
Signed-origin serving requires explicit `cert_path` and `key_path`, enabled remote configuration, and a profile RP matching the signed host.
Signed listeners trust current policy credentials and enforce their counters once per login or decision.
Restart it after policy signing or TLS replacement.
Persistent serve requires `--confirm-remote-exposure`, accepts `--no-open`, and uses no display or browser opener.
One-shot consent needs no exposure flag and prints `<signed-origin>/approvals/<id>` to stderr without a token.
Login continues to that id; completion, cancellation, expiry and interruption close the listener.
An occupied configured socket reports `approval.listener_busy`; use the running inbox.
See `docs/remote-approval.md` in the wallet repository for the full setup guide (the `[remote_approval]` profile block, DNS/hosts-file requirements for `rp_id`, and the login/approve walkthrough).

```bash
stellar-agent approve serve --remote --confirm-remote-exposure --profile default
```

### `approve operator enroll`

Enrolls a WebAuthn passkey credential for the remote-approval surface. Runs entirely locally in both modes below: neither touches the network. Enrollment alone never authorizes the credential; its id must also be added to the profile's `[remote_approval] allowed_credentials` list.

A WebAuthn credential is bound to its `rp.id` at creation time, and a loopback origin can only claim `"localhost"` as an effective domain. That binding decides which mode applies:

- `--interactive`: for a loopback or SSH-tunneled `approve serve --remote` listener. Needs a terminal on stdin and stderr (`approve.operator_enroll_tty_required` otherwise). Starts a one-shot local server and prints (and by default opens) an enrollment page. The printed URL carries a single-use bootstrap token. The first visit exchanges it for an HttpOnly session cookie and an origin-scoped session proof kept in the tab. Serving the page requires the cookie; both POSTs of the ceremony require the session cookie, the session proof, and a CSRF value. The page requests the server's single-use registration challenge (valid 300 seconds), the authenticator creates the credential over it, and the server verifies the `clientDataJSON` and the `none`-attestation `attestationObject` against that challenge, the exact origin, `rp.id` `localhost`, user presence and verification, and the posted id and ES256 key. A refused registration answers `registration_invalid`, an expired challenge `registration_expired`, a label that is empty, longer than 64 bytes, or holds a control character `label_invalid`. The verified credential is staged, not written. The command's prompt names the label with any control or format character shown as a visible escape. The page then shows a 16-hex-digit confirmation code in four groups; the command writes the credential only when the operator types that code before the timeout, and never prints the expected code. A wrong code (`approve.operator_enroll_confirmation_mismatch`), no code (`approve.operator_enroll_confirmation_canceled`), or a late one (`approve.operator_enroll_confirmation_expired`) writes nothing. The session expires after 15 minutes without operator activity or 8 hours after bootstrap. The server binds `127.0.0.1` and `[::1]` on one port before it mints the bootstrap token, serves the same session on both, and does not start when either cannot be held. The browser opens through a private redirect file, so the launcher never receives the bootstrap URL; if it does not open, use the printed URL. Until its first use or until the command ends, the printed URL grants an enrollment session to whoever opens it, so keep it out of shared logs. Ctrl-C before the page posts a credential stops the server, removes the redirect file, and exits `1` with `approve.operator_enroll_interactive_interrupted`. Always produces `rp_id: "localhost"`.
- `--credential-id` / `--public-key` / `--rp-id` / `--label` (all four together): for a domain-configured remote listener. Imports the id and public key from a WebAuthn ceremony run elsewhere, normally the remote listener's own `GET /enroll` page (which has to be served from `https://<rp_id>` for the credential to bind to that domain, and displays a ready-to-run copy of this command).

| Flag | Meaning |
|---|---|
| `--profile <NAME>` | Profile whose operator-credential store to write; a name that is not a safe file name (absolute path, separator, `..`) refuses with `validation.config_invalid` |
| `--interactive` | Start the loopback ceremony (mutually exclusive with the three credential-import flags `--credential-id`/`--public-key`/`--rp-id`; `--label` still applies, as a page pre-fill) |
| `--no-open` | Print the enrollment URL instead of opening a browser (interactive mode only) |
| `--timeout-seconds <SECS>` | Interactive-ceremony timeout covering the browser registration and the terminal confirmation (default: 300) |
| `--credential-id <B64URL>` | Base64url WebAuthn credential id (16-64 raw bytes); import mode, requires the other three below |
| `--public-key <B64URL>` | Base64url-encoded 65-byte uncompressed SEC1 P-256 public key (`0x04 \|\| X \|\| Y`); import mode only |
| `--rp-id <HOSTNAME>` | Relying-party ID the credential was registered against. The command stores it unchecked; set it to the profile's `[remote_approval] rp_id`, because an assertion verifies only under that ID. Import mode only |
| `--label <LABEL>` | Operator-chosen name for the credential (e.g. `"laptop"`); required in import mode, optional page pre-fill in interactive mode |
| `--sign-count <U32>` | Best-effort sign-counter seed read at enrollment time; import mode only (interactive mode extracts it automatically). Advisory only: never affects authorization |

The local enrollment page requires a label before starting the ceremony.
It trims surrounding whitespace and uses the label as the passkey's user name
and display name. `--label` pre-fills the field.

```bash
# Local or SSH-tunneled listener
stellar-agent approve operator enroll --interactive --label laptop

# Domain-configured remote listener: import a credential enrolled via its own /enroll page
stellar-agent approve operator enroll --credential-id <B64URL> \
  --public-key <B64URL> --rp-id wallet.example.internal --label laptop --sign-count <N>
```

Every write to the operator-credential store (enrollment, removal, and the sign-count update after a remote login) holds the store's lock file. A writer that cannot take it writes nothing. Interactive enrollment and `remove` refuse with `approval.writer_locked`. Argument-mode enrollment refuses with `internal.unexpected_state`, whose message names `approve.operator_enroll_failed`. The operator retries these commands. A remote login or testnet decision waits up to two seconds, then answers `503` `store_busy` with `retriable: true` if contention persists. The login page retries with a fresh challenge up to three times.

### `approve operator remove`

Removes an enrolled operator credential from the profile's operator-credential store. Prints `{"removed": true}` when a record was removed and `{"removed": false}` when none had that id; both exit `0`. Never prints the credential id and never edits the profile. Lock contention refuses with `approval.writer_locked`, any other store failure with `approve.operator_remove_failed`.

| Flag | Meaning |
|---|---|
| `--credential-id <B64URL>` | Required. The credential id to remove; values starting with `-` are accepted |
| `--profile <NAME>` | Profile whose operator-credential store to edit; a name that is not a safe file name (absolute path, separator, `..`) refuses with `validation.config_invalid` |

```bash
stellar-agent approve operator remove --credential-id <B64URL> --profile default
```

To revoke a credential, remove its id from `[remote_approval] allowed_credentials` first, then remove the enrollment. Either step alone revokes it: the running listener reads both at every login and decision. Operator credentials approve ordinary remote standard-testnet requests only and do not change the protected approval credentials of the signed policy.

### `approve credential enroll`

Enrolls a WebAuthn approval credential for an owner-signed protected policy and prints its public entry. Add it to `[protections].approval_credentials` or the accepted legacy `[mainnet].approval_credentials` alias. Only subsequent owner signing grants consent trust; enrollment writes no policy or credential store.
The command writes nothing. Add the entry and sign the policy with `profile sign-policy` before using the credential for consent.
See [Approval credentials](profiles-and-keys.md#approval-credentials).
The command needs a terminal on stdin and stderr. Default mode also needs a local browser.
The profile must be a persisted protected profile, enabled or not.
The page at `http://localhost:<port>` creates a passkey with relying-party ID `localhost`, user presence, and user verification.
Type its 16-hex-digit code at the terminal before the deadline.
Default mode keeps the bearer URL out of terminal output.

Operator-open retains the terminal code, timeout, cancellation, and credential export.
Its installed-body guard refuses a signed origin before binding with `approval.origin_signed_remote`.
All operator-open URL lines read `Open this URL in your browser: <url>`.
Stdout remains one JSON envelope. The token is single-use; keep stderr private.

| Flag | Meaning |
|---|---|
| `--open-by-operator` | Prints the local protected enrollment URL once on stderr, with no browser launch or private handoff. |
| `--origin-from <PATH>` | Enrolls at the signed approval origin of an unsigned policy body; conflicts with `--open-by-operator` |
| `--profile <NAME>` | Required. The persisted protected profile |
| `--label <LABEL>` | Pre-fills the required page label; absent from the command output |
| `--timeout-seconds <SECS>` | Deadline for registration and code, 1 to 600 (default 300) |

The wallet's enrollment page trims the label for the passkey's user name and
display name, on loopback and with `--origin-from`.
The remote approval host's enrollment page keeps the user name `operator`.

```bash
stellar-agent approve credential enroll --profile operator --label laptop
```

```json
{"ok":true,"data":{"profile":"operator","rp_id":"localhost","credential_id_b64url":"<id>","public_key_sec1_b64url":"<key>","credential_fingerprint":"sha256:<hex>","policy_entry_toml":"{ credential_id_b64url = \"<id>\", public_key_sec1_b64url = \"<key>\" }"},"request_id":"..."}
```

Signed-origin mode: `--origin-from <PATH>` reads an unsigned bootstrap policy body, installed or not, with `approval_origin` and `approval_cert_spki_sha256` together.
It validates the body as `profile policy-check` does, checks no signature and needs no approval credential.
The origin supplies the page origin, its host the RP ID, and the pin the expected leaf certificate.
The profile needs an enabled `[remote_approval]` table with the signed host as `rp_id` and explicit `cert_path` and `key_path`.
The command loads and pins the TLS pair before it binds and never generates a certificate.
The approving device must trust the certificate through a public CA or an installed private CA.
Stderr shows `Open this URL in your browser: <signed-origin>/enroll` and an eight-digit enrollment code; the URL carries no secret.
The enrollment code opens the page session once, admits five attempts and lives the timeout, at most 600 seconds.
The page's confirmation code still goes to the terminal, and only that match exports the entry with `rp_id` set to the signed host.
This mode needs no display or browser opener; it still needs a terminal.
Enrollment is a provisioning-tier step, like the `[remote_approval]` setup, and never runs as a runtime service.

```bash
stellar-agent approve credential enroll --origin-from bootstrap.toml --profile mainnet
```

Refusals (exit `1`, nothing exported): `approve.credential_enroll_tty_required`, `approve.credential_enroll_profile_required`, `approval.presence_browser_required` (no display, or the browser does not open), `approve.credential_enroll_confirmation_mismatch`, `approve.credential_enroll_expired`, `approve.credential_enroll_canceled`, `approve.credential_enroll_unavailable`. Signed-origin mode adds `approve.credential_enroll_code_exhausted` for the enrollment code attempt limit. It adds `approve.credential_enroll_origin_missing` when the body lacks `approval_origin` and `approval_cert_spki_sha256`. Signed-origin startup keeps `policy.*`, `approval.origin_profile_mismatch`, `approval.listener_busy`, `approval.cert_pin_mismatch`, `approve.remote_tls_unavailable`, and `internal.unexpected_state` with `approve.remote_not_configured`. This is an operator command: an agent never enrolls a credential or approves its own request. To revoke an approval credential, remove its policy entry and sign the policy at a higher sequence.

---

## audit

Verifies the per-profile audit log, an append-only hash-chained JSONL record of transaction submissions, signed authorizations, approvals, and explicit key-management and lifecycle events. It also repairs the log's tip anchor, acknowledges outbox loss, and binds the audit carriers. MCP balance reads and payment simulations produce no automatic invocation row. Under V1, payment simulations can reconcile overdue reservations and deliver owed accounting events. Raw argument values are never logged; only argument key names. Typed value events retain each leg's amount, asset, and redacted destination. The chain links each entry to the SHA-256 of the prior entry's canonical body. Uses the `{ok, data, request_id}` envelope.

The chain and the per-file chain-root signatures verify a prefix, so an older copy of the active log, or a truncated one, passes both. The tip anchor pins the end of the chain: the active file's entry count, last-entry hash, and byte offset, held in the platform keyring per log path.

### `audit verify <LOG_PATH>`

Read-only. Walks the log at `<LOG_PATH>`, following rotation manifests, and verifies the hash chain end to end. With `--profile`, also loads that profile's audit chain-root HMAC key, verifies the chain-root sidecars, and checks the keyed entry tag of every entry from the log's boundary row on; without it, only the hash chain is checked, and `hmac_verified` and `entry_tags_verified` are `false`.

`hmac_verified` covers each walked file's first entry only. `entry_tags_verified` is `true` when entry tags are in force and every entry past the boundary carries a valid tag; `entry_tags_boundary` names the newest `audit_entry_tags_started` or `audit_entry_tags_rekeyed` row with a valid tag as `{file, line, kind}`, or is `null`. A missing or wrong tag exits `1` with `audit.entry_tag_invalid`. Warnings `entry_tags_absorbed`, `entries_quarantined`, and `entry_tags_rekeyed_at_open` report rows the boundary absorbed without a tag check, rows a repair quarantined, and a rekey a keyed open appended.

| Flag / arg | Meaning |
|---|---|
| `<LOG_PATH>` (positional, required) | Path to the audit log file. Default location by OS: Linux `${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/audit/<profile>.jsonl`; macOS `~/Library/Application Support/Soneso.stellar-agent/audit/<profile>.jsonl`; Windows `%LOCALAPPDATA%\Soneso\stellar-agent\data\audit\<profile>.jsonl` |
| `--profile <NAME>` | Profile whose chain-root HMAC key verifies sidecars |
| `--output <FORMAT>` | `json` (default), or `table` for one `name: value` line per field |

The tip anchor is checked only when `--profile` is supplied and `<LOG_PATH>` is the log that profile configures, since the anchor names a path. Every other case reports `anchor.status` as `"not_checked"` with the reason and still verifies the chain in full. The check proves the anchored entry is still at the anchored offset, so a longer internally consistent log that does not contain it refuses rather than passing on length alone. `"verified"` means the anchored entry is intact and the file ends at or past it; entries past the anchor are authenticated only when `entry_tags_verified` is `true`.

When no anchor is stored for the profile's own log, the log must show that it was never anchored. An audit binding recorded for the profile, a chain-root sidecar beside the active file, or an `audit_tip_anchored` row in it shows it was; the command then fails with `audit.tip_anchor_missing`, and the message says `anchor: missing` and names the evidence. A log with none of them reports `anchor.status` as `"not_checked"`.

On Unix, refuses to verify a log whose parent directory is owned by a different user, before any other check, with `internal.invariant_violated` and a message that starts with `audit.path_owner_mismatch:`. Exits `0` when the chain is intact, `1` on any integrity violation (broken chain, rotation gap, HMAC mismatch, missing sidecar, invalid entry tag, unparseable line, tip-anchor mismatch, missing tip anchor), path-contract failure, or I/O error.

A `pruned_prefix` warning reports `first_file`, the oldest file walked, and
`pruned_files`, the count in `<log>.pruned`. The marker seeds that file's first
entry and is authenticated when an audit key is supplied. Verification checks
every retained entry and bridge, and the warning leaves the verdict successful.

`outbox_pending` counts complete queued consent, rejection, revocation, halt, and resume lines. With `--profile` and the profile's log path, verification checks the keyring commitment under the outbox lock after the chain walk. A missing or changed committed prefix, or a complete line past it, fails with `audit.outbox_rows_missing`; a held lock fails with `audit.outbox_busy`. Verification authenticates tagged rows, owner state, and both evidence files under the stored key. An unusable row, or an outbox that is not a regular file or is over the read limit, fails with `audit.outbox_unusable`. Unusable evidence fails with `audit.outbox_evidence_unusable`. The outbox lock is taken through the carrier record, so the check also fails with `audit.carrier_replaced`, `audit.carriers_unbound`, or `audit.carrier_identity_unavailable`. It fails with `audit.outbox_rows_missing` when the retired generation's watched owner state or legacy commitment changed. Under owner state, a dropped tail of queued rows that carry no reference, such as halt and resume rows, passes this check. Without a profile, no commitment is checked. The separate count inspection can report `outbox_torn_tail`, `outbox_unparseable`, or `outbox_unreadable` warnings.

An `outbox_loss_acknowledged` warning names each loss acknowledgement's file, line, `expected_rows`, and `found_rows`. It leaves the chain verdict unchanged.

```bash
stellar-agent audit verify ~/.local/share/stellar-agent/audit/default.jsonl --profile default
```

```json
{"ok":true,"data":{"entries_verified":42,"files_walked":2,"hmac_verified":true,"entry_tags_verified":true,"entry_tags_boundary":{"file":"default.jsonl","line":3,"kind":"audit_entry_tags_started"},"per_file":[],"warnings":[],"audit_writer_degraded":false,"anchor":{"status":"verified","reason":null},"outbox_pending":0},"request_id":"..."}
```

### `audit reanchor --profile <NAME> --acknowledge-rollback`

State-changing (writes the keyring anchor, appends one to three audit rows, then drains the audit outbox; no network). The only way out of an `audit.tip_anchor_mismatch`, `audit.tip_anchor_missing`, or `audit.log_binding_changed` refusal. Operator-only: an agent must never run it on its own initiative, because it accepts a log or a profile change that may have been tampered with.

| Flag / arg | Meaning |
|---|---|
| `--profile <NAME>` (required) | Profile whose configured `audit_log_path` and audit keyring coordinate identify the anchor |
| `--acknowledge-rollback` (required to act on a rolled-back log) | Accept the log's current tip as authoritative |
| `--acknowledge-binding-change` (required to act on a changed binding) | Accept a log path or audit key that differs from the recorded audit binding |
| `--acknowledge-unauthenticated-tail` (required with an unauthenticated tail) | Keep the entries past the last authenticated entry and quarantine them |

| Recorded binding | Current path's anchor | Flags required | Rows appended |
|---|---|---|---|
| Equal or absent | Any | `--acknowledge-rollback` | `rollback_acknowledged` |
| Changed or unreadable | Agrees, or absent without prior anchoring evidence | `--acknowledge-binding-change` | `binding_changed` |
| Changed or unreadable | Disagrees, cannot be parsed, or absent with prior anchoring evidence | Both | `rollback_acknowledged`, then `binding_changed` |

In every row, an active file that ends in entries without a valid entry tag, on a log whose tags are in force, also requires `--acknowledge-unauthenticated-tail`: the command appends `audit_entries_quarantined` directly after those entries, before its other rows, lists `unauthenticated_tail` first in `acknowledged`, and reports `quarantined_rows`. Readers skip quarantined entries. Without such a tail the flag is ignored. A tail ending on a rotation handoff without a valid tag refuses with `internal.unexpected_state`, whose detail begins `audit.reanchor_failed` and names the line to remove.

The first row covers both anchor refusals: an anchor that disagrees with the log (`audit.tip_anchor_mismatch`), and an absent anchor on a log that shows it was anchored before (`audit.tip_anchor_missing`). In the binding-changed rows an absent anchor disagrees when a chain-root sidecar or an `audit_tip_anchored` row shows prior anchoring. Without evidence it agrees.

A flag the matrix does not require is ignored. A missing flag changes nothing and exits `1` with `validation.acknowledgement_required`, naming the flag. With the required flags it replays the whole log, so a broken chain is refused rather than blessed. It writes the current tip, bumps the current path's re-anchor counter once, and appends the rows, each carrying that count. `binding_changed` names the old path's anchor, or none when the record was unreadable. The new binding is stored last. Recovery takes all three audit carriers with immediate try-locks and refuses with `audit.carriers_busy` when any is held. Stop an MCP server that holds that profile's writer before a rollback repair. A binding change needs no stop: a server running the edited profile refuses before it opens the new path, so it holds no lock there. A server still running the old profile refuses after the acknowledgement until it restarts.

Queued consent, rejection, revocation, halt, and resume rows follow the repair rows and are counted in `outbox_drained`. A drain refusal leaves the repair in force and exits `0`. It omits `outbox_drained`, since every queued row stays queued, and lists the refusal under `warnings`: `audit.outbox_unusable`, `audit.outbox_busy`, `audit.outbox_rows_missing`, or the condition an append refused on, such as `audit.io_error`.

```bash
stellar-agent audit reanchor --profile default --acknowledge-rollback
stellar-agent audit reanchor --profile default --acknowledge-binding-change
```

```json
{"ok":true,"data":{"profile":"default","previous_anchor":"42:18104","current_anchor":"39:16820","reanchor_count":1,"acknowledged":["rollback"],"quarantined_rows":0,"recorded_binding":"equal","previous_binding_anchor":null,"outbox_drained":0},"request_id":"..."}
```

### `audit acknowledge-outbox-loss --profile <NAME> --reason <TEXT>`

Operator-only recovery for `audit.outbox_rows_missing`; an agent must not run it on its own initiative.
Stop the process holding the profile's writer and inspect the queued rows first.
`--reason` is required, non-empty, and recorded with the audit string bound.

The command checks the tip anchor, checks that the loss holds and, when the committed prefix is intact, that every committed row parses and is an operator row.
It records `audit_outbox_loss_acknowledged` with the number of approvals and grants it removes next.
It then removes from the approval inbox every unexpired entry that holds an attestation or a recorded passkey assertion and is neither consumed nor rejected, and revokes every toolset grant.
A run that stops before the removal is complete leaves the loss in place: a rerun records it again with what is still present, then completes the removal.
It writes no `revoked` state to a durable mainnet approval record.
A mainnet consent whose queued audit row was lost still cannot authorize: before a signing key loads, the commit requires the row's exact Delivered evidence and refuses with `approval.consent_undelivered`.
It appends the committed prefix when it is intact and nothing otherwise, resets the commitment, and empties the outbox, discarding every other line.
Under owner state, it appends the authenticated prefix, stores the owner item, and publishes the next generation line.
A watch-only loss leaves the active queue unchanged.
Approve affected actions again to record fresh consent.

The result contains `profile`, `expected_rows`, `found_rows`, `drained`, `discarded`, `revoked_approvals`, and `revoked_grants`; `discarded` counts the complete lines dropped without being appended.
A change to the retired generation's watched state is a loss, reported after any loss in the active queue.
For a legacy commitment, `expected_rows` and `found_rows` are its counts at retirement and now.
For an owner-state watch, `expected_rows` is the selected count at retirement and `found_rows` is zero.
Acknowledgement resets the watch to the observed state.
The watch reads stored state, not the retired file; unreserved keyed appends need not change it.
No loss returns `audit.outbox_loss_not_found` without an acknowledgement, and a log rolled back behind its tip anchor returns `audit.tip_anchor_mismatch`. Recovery takes all three audit carriers with immediate try-locks and refuses with `audit.carriers_busy` when any is held.
An intact committed row that does not parse, or that is not an operator row, returns `audit.outbox_unusable` before anything is revoked or written.
A row that cannot append leaves the queue and commitment in place for inspection and retry.

```bash
stellar-agent audit acknowledge-outbox-loss --profile default --reason "Queue inspected; fresh approval required"
```

### `audit bind-carriers`

```bash
stellar-agent audit bind-carriers --profile <NAME>
```

Stop every wallet process before this operator-only command. It takes all
three audit lock files with one try-lock each and refuses with
`audit.carriers_busy` when any is held. It verifies the committed rows and
the tagged rows after them, authenticates the evidence image, and copies the
rows into a new outbox generation. It appends `audit_carriers_bound`,
records all three carrier identities in the keyring, and renames the old outbox
to `<log>.outbox.retired-g<G>`, or to `<log>.outbox.retired-g<G>.<n>` when an
earlier binding already used that name.
The result contains `profile`, `generation`, `carried_rows` and `retired_file`.
`retired_file` is the retired file's name, or `null` when the log had no outbox
file. When a retired file exists, keep it while investigating stale holders.
A log with keyed history refuses keyed use with `audit.carriers_unbound` until
this command runs once; a log without keyed evidence enrolls at its first keyed
open. One run per keyed log is enough. Every later run on a bound log binds
again: it advances `generation`, retires the current outbox under the next
`retired-g<G>` name, and appends another `audit_carriers_bound` row. Replaced
carriers refuse with `audit.carrier_replaced`. A staged
generation refuses with `audit.carrier_binding_incomplete`; rerun this command
to finish it.
A `v0.1.0-alpha.13` build cannot open the log after this command, because it
does not know the `audit_carriers_bound` row. The first keyed open of this
build writes an `audit_entry_tags_started` row, which alpha.13 does not know
either.

### Governance loop

1. The agent surface evaluates an action against the policy engine; an action needing consent records a pending approval and returns its nonce instead of executing.
2. The wallet owner runs `approve --id <NONCE> --profile <name>`, reads the wallet-controlled summary, and consents. The command records an attestation or a toolset grant.
   Pending-approval attestations bind profile, chain, nonce, subject digest, local user, approval kind, creation time, expiry, and approver.
   Mainnet attestations also bind the passkey presence receipt.
3. The agent surface verifies the attestation and executes; the commit writes its transaction audit events to the hash-chained log.
4. The operator periodically runs `audit verify <LOG_PATH> --profile <NAME>` to confirm the chain, the chain-root HMAC sidecars, and the tip anchor are intact.

---

## tx

Reconciles and clears the submission records the value verbs write. The shared submission recorder writes a receipt before sending, so an unconfirmed recorded submission leaves that receipt behind. It also leaves a spending-window reservation when the policy produced window entries for the submission. Unlinked window entries hold the operator's caps through their accounting horizon or, without a time bound, until an operator clears them. Checked recovery can resolve a managed attempt's exposure earlier. For untimed exposure, it cannot prove non-inclusion; the exposure stays counted until checked inclusion or an operator clear with `--acknowledge --acknowledge-unbounded`. Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness. Intents without an authenticated purpose or execution bound never close and count indefinitely. On standard testnet a pending receipt holds the duplicate check. On mainnet and protected testnet every unresolved source and sequence remains excluded until authenticated checked evidence releases that exact envelope identity.

### `tx status [<HASH>] [flags]`

Asks the endpoint what became of `<HASH>`. A `--business-id` whose operation exposes no transaction hash shows the state that the wallet stored, without a request. For an ordinary testnet exposure it records a reported success on the wallet's record of it. This is the way out of `submission.tx_timeout`.

The classic envelopes the wallet builds on standard testnet carry no time bound. A standard-testnet submission whose policy produced window entries therefore keeps a hold without an accounting horizon, open after a reported success. `tx status` then answers `chain_status: SUCCESS` with `record.reservation_open: true`. Close the hold with `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge --acknowledge-unbounded`. A submission that reserved no spending answers `record.reservation_open: false`.

On a mainnet profile no single endpoint answer settles a submission. Before its accounting horizon, a submission with an unknown outcome stays `pending` with its reservation open, even when the primary endpoint reports `SUCCESS`. For an authenticated classic attempt, `chain_status` uses the recovery result. An included decision supplies `SUCCESS` or `FAILED`; proven non-inclusion supplies `NOT_FOUND`. Without validated cached evidence it shows `UNKNOWN`. This path sends no additional transaction lookup. A wallet-owned record without a managed attempt also reports `UNKNOWN` until checked recovery; only an unrecorded hash keeps the primary lookup. Only a checked recovery decision settles the chain outcome, and it needs the same answer from the primary endpoint and the oracle in one pass. A first automatic run waits until six seconds past a finite, representable maxTime expiry. Otherwise it waits until `send_by_ms` and uses hash-pair inclusion checks. Recovery treats zero, `u64::MAX` and an overflowing expiry as untimed. Untimed recovery cannot establish non-inclusion. The decision takes the profile's audit writer.

A testnet target whose retained operation or tombstone opened with `mainnet-equivalent` protections follows the same no-primary rule from its cached results, whatever the profile's current setting. Checked recovery runs while the profile is protected and its enablement verifies. Without a checked decision, an attempt reports `UNKNOWN` and `NeedsEvidence` with its stored reason, and a tombstone without one reports `UNKNOWN` with no `recovery` object. Legacy reconciliation keeps a testnet hold pending without asking the primary when the operation that exposed it opened protected, or when no operation links it while the profile, its stored profile file, the window or a witness anchor shows protection. A status lookup of such an unlinked hold never asks the primary and reports `UNKNOWN` without a checked decision.

The selectors resolve before settlement readiness. A target with protected opening requirements, every mainnet target and a protected testnet target, then reconciles, recovers and releases only after the profile's enablement verifies, with the primary and oracle clients built from the profile whose hosts the signed policy binds. A protected testnet target under a profile whose current requirements are standard runs none of these steps, without the check. When the signed policy has a `[protections]` or `[mainnet]` table and the enablement does not verify, for example because the stored `rpc_url` or `oracle_provider_url` names another host, the verb refuses with `profile.protections_enablement_invalid` before any endpoint is asked. When the owner key or the signed policy does not load and the installation holds an enablement nonce, the verb refuses with that load's code, for example `policy.engine_unavailable` or `policy.owner_signature_invalid`, before any endpoint is asked. A protected profile without an enablement record, because its verified policy has no `[protections]` or `[mainnet]` table or its installation holds no enablement nonce, runs none of these steps: the reservation stays as stored, and the answer uses checked stored evidence, or `UNKNOWN` for a wallet-owned mainnet or protected testnet subject; only an unrecorded hash uses the primary lookup. Without an enablement record the verb runs no recovery stage, so `--retry-recovery` has no effect. Ordinary testnet runs no recovery.

Once the accounting horizon passes, an admitted status lookup or a later dispatch pass commits the accounting expiry and projects it onto the receipt. A `pending` or `ambiguous` receipt becomes `ambiguous`, with `release_code` `submission.accounting_expired` and the decision identifier as `settlement_decision_id`. A missing receipt is restored in that form. The chain outcome stays unknown.

| Flag / arg | Meaning | Default |
|---|---|---|
| `<HASH>` (positional) | Transaction hash, 64 lowercase hex: `error.details.tx_hash` from the timed-out submission. Give `<HASH>`, `--business-id`, or both | none |
| `--business-id <ID>` | Business id of the retained operation to report, on either network; with `<HASH>`, both must name the same operation | none |
| `--retry-recovery` | Starts one new bounded evidence run for a stopped mainnet or protected testnet attempt with current protection and verified enablement; it never sends a transaction | off |
| `--profile <NAME>` | Profile whose records and spending window are reconciled | `STELLAR_AGENT_PROFILE`, else `default` |
| `--output <FORMAT>` | `json` or `table` | `json` |

Neither selector refuses with `validation.usage_error`. On either network the selectors resolve from the authenticated window before settlement readiness and any client: an unknown business id refuses with `operation.unknown`, and a hash of another operation with `validation.usage_error`. A business id alone targets the operation's latest exposed classic hash; an operation without one is reported without the hash keys and reads no network.

Returns `{tx_hash, business_id, chain_status, ledger, record, reservation, recovery, operation}`, omitting absent fields except `operation`. `operation` is `null` for a hash that no retained operation exposed. Otherwise it projects the stored record: `business_id`, `state`, `compacted`, `attempts`, `last_transition`, `hold`, `approval`, and `result`. A managed attempt also returns `recovery`: each attempt's typed `result` (`Included`, `NeverApplicable` or `NeedsEvidence`), `reason`, `class`, `earliest_retry_ms`, `next_action` and spent `reservations`, plus any `refusal` code. A detached wallet-owned mainnet or testnet subject without a reportable exposed attempt reports its typed status under `recovery.subject`. `record` is the wallet's receipt: `envelope_hash`, `status`, `failure_code`, `release_code`, `ledger`, `source_redacted`, `sequence`, `submitted`, `reservation_open`, `settlement_evidence`, `settlement_decision_id`, and `destination`, or `destinations` with one entry per payment operation, when the receipt holds them. Receipt output includes `settlement_evidence: unavailable` and an optional `settlement_decision_id`; these display fields do not authenticate settlement. `reservation` is a hold that remains after reconciliation, `{envelope_hash, operator_required}`; `operator_required: true` marks a reservation whose receipt is missing beyond the endpoint's retention window. A time-bounded one still ends at its accounting horizon. Once its execution bound has passed, `tx receipt clear --acknowledge` clears an eligible receipt, and the bounded spend stays charged through the horizon. An untimed hold clears with `--acknowledge --acknowledge-unbounded`.

A reported failure or missing transaction alone does not release possible spending. Timed exposure's accounting-expiry horizon starts with the later of its recorded execution bound and first local success observation. Add the longer of the admitted and stored windows, then retain any longer recorded accounting horizon. A queried window can lengthen counting only while the exposure remains open. Once every affected stored horizon has passed, accounting expiry removes the exposure from all windows; `total_budget` stays charged.

A reported success time does not backdate accounting. Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. Its window entries remain reserved after every endpoint report, including success, until checked recovery proves inclusion or an operator clears them with `tx receipt clear --acknowledge --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.
An untimed operator clear releases the window capacity of unlinked untimed entries; every operator clear keeps `total_budget` debits charged. Classified bound signed-intent window legs retain their ledger-witness horizon after clear. Intents without an authenticated purpose or execution bound count indefinitely.

Classic envelopes of protected profiles carry a deadline at most 120 seconds after
construction, and a send starts only with more than 30 seconds left. For a canonical record, consent covers the stored intent.
After the confirmation, `pay`, `claim`, `trustline`, and sponsored
`accounts create` rebuild its envelope with a fresh sequence, the fee their
`--fee` choice gives now, and a new deadline. Without `--fee`, all four use the profile's current
`classic_fee_per_op_stroops`, else 100. A rebuilt fee above the
intent's fee bound or the current cap refuses with
`fees.percentile_exceeds_cap` before any signature. The new deadline lies before
the end of the approval's execution window or the policy decision's authority.
Deadline expiry ends future execution. Accounting expiry
uses `submission.accounting_expired` and leaves the chain outcome unknown.
No failure row follows from an endpoint's failure, absence, or time claim.
The authenticated reservation controls the bound and chain; editing a receipt
cannot shorten either. A checked independent witness supplies anchor provenance.

Accounting audit delivery, checked recovery and receipt repair need the audit writer's exclusive lock. While a `stellar-agent-mcp` server holds that writer, the verb still reconciles and reports. An owed event stays owed and the refusal is logged at WARN. No recovery decision runs then: an attempt without a checked decision answers `chain_status: UNKNOWN`, `record.reservation_open: true` and `recovery.refusal.code: audit.chain_key_unavailable`. Stop the server and run the verb again to deliver the event and settle the submission.

### `tx receipt clear <ENVELOPE_HASH> --acknowledge [flags]`

| Flag | Meaning |
|---|---|
| `--acknowledge` | Record the operator's decision and reconcile before clearing. Clearing establishes no chain outcome. |
| `--acknowledge-unbounded` | Accept that this untimed transaction can still apply after its unlinked untimed window entries stop counting against windowed limits. Bound signed-intent legs and total-budget debits stay charged. Required beside `--acknowledge` for untimed holds and untimed exposed attempts in any operation state on every network. For a protected exposure without a window record, also required for a sent `pending`, `ambiguous` or `failed` receipt without a time bound. Required to resume an untimed clear. |

Closes a submission record after reconciling it against the chain. `--acknowledge` records the operator's decision; clearing establishes no chain outcome. A reported failure or missing transaction alone does not release possible spending.

The verb first selects its target from local state on either network: the receipt, the authenticated hold, and a `sent_outcome_unknown` operation whose authenticated exposure names the receipt's envelope; that operation becomes `cancelled` after the receipt mark. A receipt that disagrees with the transaction recorded for its envelope by an open hold, accounting expiry or classic operation attempt refuses with `submission.record_unavailable`. The selected exposure's opening protection decides the rest. A linked operation gives its stored provenance, and any other mainnet exposure is protected. Any other testnet exposure is standard only when nothing shows protection: the profile's current requirements and stored profile file are standard, the window holds no operation record, tombstone or approval with protected provenance, no authorization record without an operation link and no stored recovery subject of the transaction, and the hold carries no witness anchor. Otherwise it is ambiguous and refused with `submission.not_clearable` before the enablement check, any client and any request, whatever acknowledgement flags the call carries. A re-run under `--acknowledge` whose authenticated audit history holds this envelope's clear row finishes that clear.

An authenticated hold without a time bound is cleared with `--acknowledge` and `--acknowledge-unbounded` on every network, whatever its receipt records and whatever the endpoint or the oracle reported before or during the clear. With `--acknowledge` alone it is refused with `submission.unbounded_exposure`. The clear row records `unbounded_exposure: true` before capacity changes, and the clear marks the hold's entries cleared. The output and the row carry `reservation_released: true` only when an unlinked untimed window entry stops counting. A hold of bound signed-intent bookkeeping alone reports `false`: the intent's legs keep their charge. An endpoint or oracle that cannot answer still refuses. A receipt that records `success`, `failed` or `reorged` keeps that record through the reconciliation. When the endpoint now reports `SUCCESS` for a receipt that records another answer, or `NOT_FOUND` below its retention floor, the clear row's `evidence` records that answer: `submission.reported_success` or `submission.retention_expired`.

Outside an interrupted-clear resume, a record recorded as `success`, `reorged` or `cleared_by_operator`, or as `failed` under a held reservation, is refused with `submission.not_clearable`. So is an endpoint answer of `SUCCESS`, an answer of `FAILED` for a held reservation, and an endpoint that cannot answer at all. An endpoint that answers HTTP 401 or 403 refuses with `network.rpc_credential_refused` instead. With `--acknowledge`, a `cleared_by_operator` receipt, or an unheld `success` or `reorged` receipt, linked to a `sent_outcome_unknown` operation whose attempt's time bound is open refuses first with `submission.still_pending`. With `--acknowledge`, an unheld terminal receipt passes any operation preflight before acquiring the audit writer to find an interrupted clear. Acquisition can drain queued rows or return an audit error. Without a matching row a `success` or `reorged` receipt is refused without reconciliation, release or marking. A `failed` receipt without a hold proceeds to the endpoint check. A reservation with a time bound whose receipt is missing is cleared only when the endpoint reports `NOT_FOUND` below its retention floor. A protected exposure, every mainnet one and a protected testnet one, first requires the enablement to verify once the target is selected. Without it, for example when the signed policy has no `[protections]` or `[mainnet]` table or the stored `rpc_url` or `oracle_provider_url` names a host the policy does not bind, the verb refuses with `profile.protections_enablement_invalid` before any endpoint is asked, and nothing is reconciled, released or written. A profile switched to standard cannot pass that check, so its protected exposures stay uncleared. The oracle the enablement binds is then asked as well and refuses the clear the same way. An oracle that cannot be reached, or does not answer by the verb's deadline, refuses with `network.rpc_unreachable`, and the message names the cause. An oracle that reports a network other than the exposure's chain, or an unsupported protocol, refuses with `submission.not_clearable`. For a protected exposure, reconciliation settles no chain answer, so the clear row carries no `evidence`. Before the accounting horizon a `pending` receipt stays `pending`.

Without `--acknowledge` nothing is reconciled or written: the exit code is 1 with `submission.acknowledgement_required`, and the message names the next step. The open hold, latest accounting expiry or exposed classic attempt supplies the time bound, in that order. Each counts as sent even if the receipt lacks the mark. Only when the verified window records none of these does the receipt supply the bound and sent mark. A recorded zero bound requires `--acknowledge-unbounded` beside `--acknowledge` on either network in any operation state. Without a window record, a protected exposure needs both flags for a sent untimed `pending`, `ambiguous` or `failed` receipt. The second flag accepts possible execution after unlinked untimed window entries stop counting. Otherwise, while the bound of a sent `pending`, `ambiguous` or unheld `failed` receipt is open, the next step is to wait or run `tx status`. The same applies to a hold without a receipt. Every other record gets `--acknowledge`. So does an `ambiguous` receipt without a hold that carries the accounting expiry of the verified window: it clears without a wait. With the required flags, the verb runs any operation preflight before taking the audit writer and reconciling, then:

- The reconciled outcome could not be recorded on its receipt: refused with `submission.record_unavailable`, naming the receipt-store error. Run `stellar-agent tx status` again.
- The receipt disagrees with its reconciliation or with the verified accounting decision: refused with `submission.record_unavailable`. Run `stellar-agent tx status` again.
- An authenticated accounting expiry (the verified window state holds the expiry decision, and the receipt carries its projection): the clear row records that disposition. A `release_code` on the receipt alone is display data and no evidence. Neither observations nor accounting expiry establish a failed chain outcome. An audit write failure leaves the record clearable.
- An authenticated hold without a time bound, whatever its receipt records, without `--acknowledge-unbounded`: refused with `submission.unbounded_exposure`. Both flags clear the receipt, mark the hold entry cleared (stopping unlinked untimed window entries while bound signed-intent legs stay charged), and record `unbounded_exposure: true`. An exposed classic attempt that supplies a zero bound also requires the second flag in any operation state. Without a window record, a protected exposure requires it for a sent untimed `pending`, `ambiguous` or `failed` receipt.
- `ambiguous` without evidence (retention window closed), `ambiguous` with a `release_code` the spending window does not bear out, `pending` or unheld `failed` with a passed time bound or none, or `pending` or `failed`, never sent and with no window record, each with the required acknowledgement flags: it clears the receipt. A bounded hold remains charged through its horizon, so the clear reports `reservation_released: false`.
- A sent transaction whose bound remains open on this host's clock, with a `pending` or `ambiguous` receipt or an unheld `failed` receipt: refused with `submission.still_pending`, naming the time bound. If the window records the transaction while the clear runs, the clear refuses with the same code.
- During reconciliation, `SUCCESS` on a bounded hold prevents operator clear, and `FAILED` retains exposure. A passed execution bound does not lift the refusal of an endpoint or oracle `FAILED` for a held reservation. An eligible clear after the bound preserves the accounting horizon.
- For an ordinary testnet exposure, a ledger-time read failed for a sent submission whose hold or receipt carries a time bound, or another reconciliation read of the endpoint failed: refused with `network.rpc_unreachable`, or with `network.rpc_credential_refused` for an HTTP 401 or 403 answer.
- Every oracle read of the verb ends by one deadline, the profile's `submit_timeout_seconds` counted from before the verb's first endpoint request. A timeout no deadline can represent refuses with `validation.config_invalid` before the verb opens the receipt store or sends a request. For a protected exposure the pre-check sends `getTransaction` to the primary endpoint, then `getNetwork` to the oracle, retried until the deadline, then `getTransaction` to the oracle. Reconciliation sends no chain request for a protected exposure, so every oracle failure refuses before the acknowledgement. An identity read that fails or times out, or an oracle `getTransaction` past the deadline, refuses with `network.rpc_unreachable`. An oracle that answers HTTP 401 or 403 refuses with `network.rpc_credential_refused`. An identity the oracle reports but the wallet refuses refuses with `submission.not_clearable`.

Where the profile has an audit writer, the check for an earlier clear row reads the retained audit history. An unreadable history refuses with the verifier's code, such as `audit.chain_broken` for a broken chain, before the clear row is written, and keeps the receipt. The clear row precedes the accounting transition and receipt mark. Any operation cancellation follows the mark. A rerun performs no second accounting release or `submission_receipt_cleared` append. A clear of an untimed hold stopped after its accounting transition leaves no hold: the re-run with both acknowledgement flags finds the latest row with `unbounded_exposure: true`, marks the receipt and reports the `reservation_released` value that row records. It needs no window entry, so it also completes after pruning. A `success`, `failed` or `reorged` receipt resumes before reconciliation. For an exposure with established opening protection (a linked operation, Mainnet, or ordinary Testnet), a `pending` or `ambiguous` receipt re-run first passes endpoint and orphan-retention checks. Protected exposures also require the oracle check; any of these checks can refuse the re-run. A recovered receipt that records `success` resumes its interrupted clear without them.

An unlinked Testnet exposure whose origin is ambiguous follows a separate resume path under `--acknowledge`. After target selection, it finishes a clear whose row the authenticated audit history holds for this envelope, before the enablement check, client construction, or any endpoint or oracle request. The operation preflight and audit-history read precede completion and can refuse it. A recorded unbounded clear also requires `--acknowledge-unbounded`; without a matching clear row, the call refuses with `submission.not_clearable`.

A synthesized profile with no audit writer skips the history lookup and marks the receipt cleared without writing audit rows.

`--acknowledge` records the operator's decision. The receipt remains as `cleared_by_operator`, and any pending value-action row stays owed. Spent approval stays spent, and deferred consumption stays owed. Total-budget debits remain charged. Unlinked untimed window entries stop counting. Bounded entries keep their accounting horizon. Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness. Intents without an authenticated purpose or execution bound never close and count indefinitely. Clearing establishes no chain outcome and does not revoke signed bytes.

On either network, an authenticated lookup can tie the receipt to an operation in `sent_outcome_unknown` whose authenticated exposure names that receipt's envelope. An operation found by the receipt's transaction hash alone whose exposure names another envelope stays untouched. With `--acknowledge`, its cancellation preflight runs before audit writer acquisition, including on interrupted-clear resumes. A refused preflight leaves the audit log, queued rows, receipt and window unchanged. State-transition refusals report `submission.record_unavailable`. Other window failures keep their submission codes.

A successful clear cancels that operation after the receipt mark. The same operation commit records the last exposed attempt's `unknown` native release. Timed exposure uses `CloseTime(max_time * 1000)`; untimed exposure uses `Always`. Timed native release needs an observation at or past that close-time bound before its reserved stroops stop counting. The operation record remains `cancelled` permanently, and its business id grants no retry. Clearing does not prove sequence release; checked recovery of the unknown exposure through `tx status` or `stellar_transaction_status` remains available without changing the `cancelled` state or business history. A clear leaves operations in other states unchanged. A receipt for an older attempt of a currently unknown operation fails cancellation preflight with `submission.record_unavailable`. Cancellation requires the current attempt.

If cancellation fails, rerun with `--acknowledge` and, when untimed, `--acknowledge-unbounded`. A cleared receipt with a retained clear row resumes cancellation without reconciliation and reports `reservation_released: false`. The resume refuses with `submission.still_pending` while the time bound of the operation's attempt is open; an untimed attempt needs `--acknowledge-unbounded`. A failed window generation commit can leave an `operation_transition` row. A retry uses a fresh `CommitId`; the uncommitted row establishes no cancellation or release. State-transition refusals report `submission.record_unavailable`. Other window failures keep their submission codes. Transition audit append failures keep `audit.append_failed`. Cancellation reports `audit.chain_key_unavailable` for a missing or poisoned writer.

---

## toolsets

Install, list, run, and uninstall agent toolsets with cryptographic provenance verification. Uses the standard `{ok, data|error, request_id}` envelope; failures carry a `toolsets.*` (directory/install/uninstall) or `toolset.*` (enforcement, shared with the MCP `stellar_toolset_invoke` tool) wire code. JSON by default. All four accept `--toolsets-dir <PATH>` to override the OS-conventional toolsets root. The binary subcommand is `toolsets` (plural).

### `toolsets install <PKG@VERSION> [flags]`

Installs a toolset from a signed local `.tar.gz`. The publisher key must be in the configured publisher trust set. Toolsets that declare a key-touching capability (e.g. `sign-payment`) additionally require a valid auditor attestation unless `--override-attestation`. The install holds the toolsets directory lock, reads the installation's pin key from the platform keyring (the first install mints it), and writes a pin record authenticated under that key. The trust sets are plain operator-held files, read at install time only.

| Flag / arg | Meaning |
|---|---|
| `<PKG@VERSION>` (positional, required) | `<name>@<version>`, e.g. `my-toolset@1.0.0` |
| `--file <PATH>` (required) | Path to the `.tar.gz` package |
| `--shasum <HEX>` (required) | Expected SHA-256 of the package (64 lowercase hex) |
| `--signature <HEX>` (required) | Publisher ed25519 signature over the canonical preimage (128 hex = 64 bytes) |
| `--publisher <G-STRKEY>` (required) | Publisher ed25519 public key as a Stellar G-strkey |
| `--trust-set <PATH>` | Publisher trust-set file (default `<toolsets_dir>/trust.txt`) |
| `--attestation-file <PATH>` | JSON `ToolsetAttestation` from the auditor tool; required for key-touching toolsets unless overridden |
| `--auditor-trust-set <PATH>` | Auditor trust-set file (default `<toolsets_dir>/auditor-trust.txt`); distinct from the publisher set; an absent/empty set fails closed for key-touching toolsets |
| `--override-attestation` | Bypass the attestation gate for a key-touching toolset (the only sanctioned bypass); installs with the key-touching capability inert; reports `"attestation":"overridden"` |
| `--force` | Reinstall even if already installed; also replaces a directory of the toolset's name that has no pin record |
| `--allow-downgrade` | Allow installing an older version over a newer one, or over a pin record that is malformed or does not verify (only with `--force`) |
| `--toolsets-dir <PATH>` | Override toolsets root |

On success `data` carries `package`, `version`, and `attestation` (`"attested"` / `"overridden"` / `"not-required"`: the actual gate decision, not an inference from flags). Refusals (attestation-required, auditor-untrusted with no partial install, or any other install failure) carry `error.code` `toolsets.install_failed`, with the distinguishing detail in `error.message`; a keyring failure carries its keyring code. `--force` over a record that is malformed or does not verify also needs `--allow-downgrade`, because the recorded version cannot be trusted for the downgrade check; uninstalling first is the plain path. A refused install leaves an installed version as it was. A file or a link of the toolset's name is never replaced: the refusal names its path, and the operator moves it away.

```bash
stellar-agent toolsets install my-toolset@1.0.0 --file ./my-toolset-1.0.0.tar.gz \
  --shasum <sha256hex> --signature <128hex> --publisher GPUB...WXYZ
```

### `toolsets list [--toolsets-dir PATH]`

Read-only. The canonical scriptable enumeration of installed toolsets and their capability-derived action lists (not parsed from `--help`). Reports `data.toolsets`. A toolset whose pin record does not verify under the installation's pin key is skipped with a warning; before the first install the list is empty. A toolsets directory that cannot be examined answers `toolsets.list_failed`.

### `toolsets run <TOOLSET-NAME> <ACTION> [--toolsets-dir PATH]`

Runs the four-part capability enforcement check for an installed toolset action and reports the resolved trusted tool name. It does **not** execute the routed tool. Use the MCP surface tool `stellar_toolset_invoke` for execution.

- `<TOOLSET-NAME>` (positional, required): installed toolset package name.
- `<ACTION>` (positional, required): must be an exact registry tool name the toolset's capabilities grant, e.g. `stellar_balances`.

On success, exit `0` with `data` carrying `toolset`, `action`, `routed_to`, and a `note` clarifying that enforcement passed but the tool was not run. On failure, exit `1` with `error.code`: `toolset.not_installed`, `toolset.pin_unverifiable`, `toolset.content_digest_mismatch`, `toolset.unknown_action`, `toolset.capability_not_declared`, `toolset.tool_not_allowed`, `toolset.io_error`, or `toolset.error`. The toolset gate is additive: the routed tool's operator policy and chain gates still apply at execution time.

```bash
stellar-agent toolsets run balance-reporter stellar_balances
```

### `toolsets uninstall <PACKAGE> [--toolsets-dir PATH]`

Removes the toolset directory and pin record; refuses if not installed (`toolsets.uninstall_failed`). It holds the toolsets directory lock and reads no pin record, so it also removes a toolset whose record does not verify (`toolset.pin_unverifiable`), the first step of reinstalling it. `<PACKAGE>` (positional, required) is the package name (`[a-z0-9-]`). On success `data` carries `package`.

```bash
stellar-agent toolsets uninstall my-toolset
```

## Retained smart-account charges

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

The intent view reports the accounting horizon, retention boundary, operation purpose, and schedule terminal state without changing state.

`accounting_horizon` is `open` for executable or unclassified authority. Otherwise it is the admitted accounting horizon in milliseconds. `retained_until_ms` is the separate inclusive retention boundary.

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.

When an intent is open and the profile stores no `secondary_rpc_url`, the intent view reports that retained intents cannot close and asks for one.

When an intent is open and the stored endpoint configuration cannot load, the intent view reports that only stored endpoints that load close retained intents.

### x402 owner approval

The CLI has no x402 command; x402 payment is MCP-only.
See the x402 section of the [MCP tools reference](mcp-tools.md#x402).
This section describes the MCP tool and the approval that releases it.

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

### Mainnet receipt finality and sequence ownership

For `pay`, `claim`, `trustline` and sponsored `accounts create`, including their direct MCP commits and toolset payment commits, a primary SUCCESS is an observation. CLI exit 0 and MCP `ok:true`, transaction hash and ledger retain their transport meaning. The receipt stays Pending without a final ledger and the operation remains outcome unknown until checked paired evidence establishes the outcome. Preparation alone neither signs nor submits.

A new operation at an unresolved source and sequence refuses before signing with `submission.tx_already_submitted`. `error.details.tx_hash` names the blocking transaction, including an owner whose receipt was never written. The refusal supplies no losing envelope hash, retry hint or execution bound. Inspect that blocking hash with `stellar-agent tx status <HASH>` or `stellar_transaction_status`. Another source or sequence remains eligible under existing authorization and budget checks.

Status reports `UNKNOWN` for every wallet-owned mainnet subject without a checked decision, even without enablement or retained attempts. Recovery still requires verified enablement, its existing due time and matching paired evidence. Missing authenticated history retains the hold and requires recovery of that evidence. Operator clear permanently cancels its business operation; checked recovery of its unknown exposure remains available without permitting retry under that business ID. Neither clear nor accounting expiry proves sequence release. A sequence-only release creates no outcome or refund. Standard-testnet behavior and feature-off mainnet refusal are unchanged.
