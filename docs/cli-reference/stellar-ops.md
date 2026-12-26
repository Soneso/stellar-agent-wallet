# CLI reference: accounts and core Stellar operations

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

`accounts create --generate` with `--output table` refuses first of all, before
the profile loads, with `accounts.create.generate_requires_json`.
For `pay`, `claim`, `accounts create`, and `trustline`, reconciled profile
loading precedes pure structural and build refusals. These precede endpoint
flags, then disk halt and the loaded profile's protections.
Mainnet staged pay/claim modes refuse in both builds. Protected testnet staged pay and claim
modes refuse with `profile.protected_writes_unavailable` before flags or halt. Mainnet Friendbot creation
returns `network.friendbot_mainnet_forbidden` before flags or halt in both builds.
Without `mainnet-write`, the four full sponsored write entries return
`network.mainnet_write_forbidden`: `this mainnet write is structurally refused`.
Network mismatch precedes endpoint-override refusal. Protected testnet and mainnet
refuse RPC overrides with `profile.non_overlayable_field`.
Trustline exposes no endpoint flags. Standard testnet pay build-only and claim
build-only keep their halt exemption.

This page documents the everyday Stellar operations exposed by the `stellar-agent` CLI: creating and funding accounts, deploying a smart-account contract, sending payments, reading balances, managing trustlines, funding via Friendbot, reading fee statistics, and managing the counterparty resolution cache.

The binary is `stellar-agent`. It is also discoverable as a `stellar-cli` plugin, so when `stellar` is installed the same command runs as `stellar agent <command> ...`. The examples here use the direct form.

Conventions shared by every command are defined once in the [CLI reference index](index.md). These are profile resolution, the `--output` format, the JSON envelope and exit codes, the signer-source group, and mainnet write behavior. This page references that index for the shared flags and documents only what is specific to each command.

For the concepts referenced below (profiles, the policy engine, the approval spine, the audit log), see [concepts](../concepts.md). For SEP-29 memo enforcement and the counterparty `stellar.toml` resolution, see [protocols](../protocols.md).

## Mainnet actions

Only full-mode `pay`, `claim`, sponsored `accounts create`, and `trustline`
can sign and submit on mainnet; separate build, sign, and submit modes cannot.
[Mainnet setup and policy requirements](index.md#mainnet-write-behavior) apply to every action.
CLI policy `Allow` signs directly; `RequireApproval` asks the operator to confirm with a passkey.
Runtime signing refuses environment-variable seeds on protected profiles with `validation.protected_secret_env_refused` before keyring or network access.
On a protected profile, `pay`, `claim`, and `accounts create` use the enrolled keyring signer when no signer flag is given.
A Ledger signer requires an enrolled identity.
Enrollment accepts only `--secret-env`, so a Ledger key cannot be enrolled as a protected signer.

On a protected profile these four verbs require `--business-id <ID>`, which
names one value operation. The id has 1 to 64 printable ASCII characters
without a space. A missing id refuses with `validation.business_id_required`
and a malformed one with `validation.business_id_invalid`, after the argument
and endpoint checks and before the envelope is built. The run looks the id up before the confirmation ceremony. An unknown
id builds the envelope and opens the operation record.
Records that store an intent, such as a payment's destination and amount, rebuild the transaction after any required approval.
Records that store only an envelope sign that stored envelope.
See [Approval records](../maintainers/security-internals.md#approval-records) for continuation rules.
A replay prints stored state without confirmation, signing, or sending.
Replay lookup can update expired or resumed records and audit those changes before returning.
The same id with another intent refuses with `operation.business_id_conflict`
and leaves the record unchanged. A claim names its balance id and the account claiming it. A
completed claim replays its stored state even after the balance left the ledger
or its predicate expired, and another balance under the id refuses as a conflict.
Rerunning a waiting claim checks the balance against its stored intent before asking for or reusing approval.
Changed balance facts refuse with `simulation.divergence` and preserve the operation and approval; use a new business id for changed facts.

A replay prints one JSON envelope whose `data` follows the network's
[replay result contract](../../crates/stellar-agent-network/src/operation_entry.rs#L1415).
With `--output table` it prints one line instead.
A sent attempt remains `sent_outcome_unknown` until [status recovery](#stellar-agent-tx-status-hash-flags) verifies its outcome or an eligible receipt clear cancels it.
An endpoint report alone leaves it unknown.
`not_included` means recovery proved the attempt was not included.
A further attempt must wait until that decision is saved to the previous attempt's receipt;
otherwise the run refuses with `recovery.retry_refused` and sends nothing. The run exits `0` for a
succeeded operation and `1` otherwise. Success output from `pay`, `claim`,
sponsored `accounts create`, and `trustline` echoes a supplied id in
`data.business_id` on mainnet and testnet. The field is omitted when no id is
supplied. Standard testnet validates a supplied id without storing a record.

The four full-mode verbs include numeric `total_fee_stroops`, equal to unsigned
`tx.fee`, in policy arguments on both networks. `pay --build-only` and
`claim --build-only` include it too, so `minimum_reserve` counts the fee of the
envelope they return. Mainnet fees use the smaller
signed/profile cap. The resolver independently reevaluates policy, fees, and
witnesses against the bound action.

CLI engine construction preserves `profile.protections_enablement_invalid`,
`policy.window_chain_mismatch` and `policy.window_chain_unverifiable`.
Other build errors use `policy.engine_unavailable`, or
`trustline.policy_engine_unavailable` for trustline. Evaluation failures use
`policy.engine_required`; unknown decisions use `policy.unexpected_decision`.
An accounting error keeps `policy.accounting_invalid` or
`policy.accounting_overflow`.
Policy denials retain `policy.deny.*`. A balance floor denial returns
`account.unread`, `account.stale`, or `account.floor_refused`.

On testnet and mainnet, a matched `balance_floor` makes `pay`, `claim`, `trustline`, and
sponsored `accounts create` check endpoint readiness and read the operating
account before policy evaluation. `accounts create` reads the sponsoring
account. A failed floor read before the gate returns that read's own error code.
The authorization resolver maps a failed readiness or account read to
`network.protected_authorization_refused`.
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

Fee refusals include `fees.percentile_exceeds_cap`,
`validation.fee_total_overflow`, and `validation.classic_fee_cap_required`.
Resolver fee failures use `network.protected_authorization_refused`.
Endpoint probes preserve `network.endpoint_network_mismatch`,
`network.endpoint_identity_unavailable`, `network.unsupported_protocol_version`,
and `network.rpc_credential_refused`. `pay`, `claim`, sponsored `accounts create`,
and `trustline` enforce the shared operational readiness check before operating-account
reads (and again on mainnet after operator consent, immediately before authorization
minting), refusing an endpoint that is not healthy or whose latest ledger closed more
than 60 seconds from the host clock with `network.endpoint_not_ready` (or
`wallet.clock_error` if the host clock cannot be read).

## Shared flags

The CLI `pay` command and MCP payments follow the governing payment policy.
For an installed toolset, the MCP actions `stellar_pay` and
`stellar_pay_commit` also evaluate the exact `stellar_toolset_invoke` rule.
A first-invoke grant limits the destination, asset, amount and expiry. With
that grant and composed Allow, the MCP commit sends without another consent;
RequireApproval still needs `stellar-agent approve --id <nonce> --profile <profile>`.
The two policy checks account for one payment once. A complete M destination,
including ID zero, remains in the signed payment and the approval summary.
`stellar-agent toolsets run` only resolves actions; it does not execute payments.
See [toolset payments and recovery](../toolsets.md) for retained retries,
coordination refusals and the remaining mainnet exclusions.

Several flags recur across the commands on this page with the same meaning. Their full description lives in the [global conventions](index.md#global-conventions) section of the index:

- `--profile <NAME>`: selects the [profile](../concepts.md). Every command on this page that loads a profile resolves it in the order the index documents: the flag, then `STELLAR_AGENT_PROFILE`, then `"default"`. For `accounts create`, `pay`, and `claim` a profile that resolves to no file is synthesized only when no name was given. For these commands, a name you supplied through the flag or the variable is refused if its file does not exist. `accounts deploy-c` resolves its network from the profile and opens its writer only with `--profile`. `fees stats` loads a profile only when the flag or the variable names one. Each command's table states its own default.
- `--network <NETWORK>`: optional assertion of the loaded profile's chain; a mismatch refuses before signing.
- `--rpc-url <URL>`: optional standard-testnet endpoint override; protected profiles refuse its presence. Without it, the profile endpoint applies. Credentials are refused. An overriding URL gets the keyring credential only when it equals the profile's `rpc_url`.
- `--output <FORMAT>`: `json` (default) or `table`.
- `--business-id <ID>`: names one value operation on `pay`, `claim`, `trustline` and `accounts create`. Required on a protected profile. See [Mainnet actions](#mainnet-actions).
- `--timeout-seconds <SECONDS>`: bounds submission. On sponsored `accounts create`, `pay`, `claim`, and `trustline`, it bounds the send and the confirmation poll. Default: the profile's `submit_timeout_seconds` on those four commands, then `60`.

  On those four classic value commands, each CLI endpoint identity check and each readiness check gets its own fixed 30-second pre-send budget, independent of `--timeout-seconds` and `submit_timeout_seconds`. The submit layer starts a separate 30-second budget shared by its endpoint identity probe and signer-set read. Source-account reads that use the readiness deadline share that check's budget. These budgets do not cover every ancillary read before signing. On a protected profile, an earlier signed send-by deadline ends the submit layer's budget first and returns `network.protected_authorization_refused`.

  For those four classic value verbs, `network.pre_send_timeout` means no transaction is sent.
  A send timeout can leave a transaction that succeeds later.
  `--timeout-seconds 1` can return `submission.tx_timeout` even when the transaction succeeds.
  Check recovery with [`stellar-agent tx status <HASH>`](#stellar-agent-tx-status-hash-flags).
  Checked recovery requires evidence from the primary RPC (`rpc_url`) and the settlement oracle (`oracle_provider_url`).
  `secondary_rpc_url` names a separate endpoint role.
  A `NOT_FOUND` answer alone neither allows a retry nor releases the spending reservation.

- Signer source: `--secret-env <VAR>` / `--deployer-secret-env <VAR>` (an env-var name, never the secret) or `--sign-with-ledger`, with `--account-index <INDEX>` for the Ledger derivation path (default `0`).
- `--fee <STROOPS|auto[:pNN]>`: the classic per-operation fee.
  An integer from 100 through 4294967295 sets an explicit stroop value.
  A lower one, or a lower `classic_fee_per_op_stroops` in the profile, refuses with `validation.amount_malformed`.
  `trustline` answers `trustline.fee_resolution_failed` instead.
  `smart-account multicall` does not check this minimum.
  `auto` selects p95 from `getFeeStats` and raises a lower value to 100.
  `auto:pNN` selects `p10` through `p90` in steps of ten,
  `p95`, or `p99`. Without `--fee`, `pay`, `claim`, sponsored `accounts create`, and `trustline` use the profile's `classic_fee_per_op_stroops`, then 100 stroops. Contract deployments and `smart-account multicall` default to 100 stroops. For each `accounts deploy-c` upload or deployment transaction,
  simulation adds a Soroban resource fee to the selected base fee: 100 stroops when `--fee` is absent.

Every command prints one JSON envelope on stdout by default and exits `0` on success, `1` on any error.

## `stellar-agent accounts`

Account-management group. Subcommands: `create`, `deploy-c`.

### `stellar-agent accounts create [NEW_G_STRKEY] [flags]`

Creates a new Stellar account in one of two mutually exclusive modes: a sponsored `CreateAccount` operation, or Friendbot funding.

- Signing: Sponsored mode signs the `CreateAccount` operation with the sponsor's key. Standard testnet takes it from `--secret-env` or `--sign-with-ledger`. A protected profile uses the enrolled keyring seed, or a Ledger with `--sign-with-ledger`. Friendbot mode signs nothing and needs no key.
- Policy (sponsored mode only): After `--starting-balance`, the new account's public key and `--sponsor` are validated and before signing, the sponsored `CreateAccount` is evaluated against `--profile`'s policy engine. This is the same evaluation the `stellar_create_account` MCP tool runs. When no profile was named and no `default.toml` exists, an in-memory `Noop`-engine testnet profile is synthesized. So sponsored mode works without an authored profile file until an operator opts into `policy.engine = "v1"`. A profile named through `--profile` or `STELLAR_AGENT_PROFILE` whose file does not exist is refused (`profile.load_failed`). A profile file whose owner-key coordinate names a different profile is refused (`profile.name_mismatch`). Friendbot mode is not gated: it debits no wallet-held funds.
- Network: Default builds enable the `mainnet-write` feature and admit configured mainnet sponsored creation. Builds with `--no-default-features` refuse it with `network.mainnet_write_forbidden`. Both builds admit configured protected testnet sponsorship. Friendbot mode refuses mainnet with `network.friendbot_mainnet_forbidden` and protected testnet with `profile.protected_writes_unavailable`. Friendbot funding is testnet-only. The Friendbot server pays its starting balance to an existing account below it. An HTTP 400 containing `already funded` or `createAccountAlreadyExist`, ignoring ASCII case, exits `1` with `network.friendbot_account_already_funded`. The latter can follow an earlier creation attempt. Check the account balance before continuing.
- Account identity: Provide the new account's G-strkey as the positional argument, or pass `--generate` to mint a fresh ed25519 keypair in-process. Exactly one is required.
- Secret-key discipline: `--generate` returns the new S-strkey only in JSON output: in `data.secret_key`, or in `error.details.secret_key` when the run fails after its request was sent. It is never logged. `--generate` with `--output table` refuses with `accounts.create.generate_requires_json`, because the table does not show the secret. A run that fails after the send or the Friendbot request can still create the account. Its error then holds the secret in `error.details.secret_key` and the G-strkey in `error.details.account_id`. An earlier failure returns no key. An interrupted run and an output that cannot be written lose the secret. To exclude that loss, create and save the key first and pass its G-strkey. Capture the secret from the JSON output and store it securely. The command output holds the seed, so do not write it to a log or a shared terminal.

Sponsored creation on a protected profile requires an existing destination G-strkey,
because a retry with `--generate` would name another account.
On protected testnet and on mainnet with `mainnet-write`, `--generate` refuses with
`accounts.create.generate_refused_on_protected`, after the signer flags and the
protected write context are checked. A refused signer flag, such as
`--secret-env` (`validation.protected_secret_env_refused`), or a context refusal,
such as `profile.protected_oracle_required`, therefore answers first. On mainnet with the
feature off, the build refusal `network.mainnet_write_forbidden` comes before
all of them.

Argument groups (enforced by the parser):

- Mode (required, exactly one): `--sponsor` xor `--fund-with-friendbot`.
- Account (required, exactly one): positional `<NEW_G_STRKEY>` xor `--generate`.
- Signer (sponsored mode, at most one): `--secret-env` xor `--sign-with-ledger`. Standard testnet needs one. Without either flag, a protected profile signs with the enrolled keyring seed.

| Flag / arg | Meaning | Required | Default |
|---|---|---|---|
| `<NEW_G_STRKEY>` (positional) | G-strkey of the account to create | one of the account group | none |
| `--generate` | Generate a fresh ed25519 keypair in-process; only JSON output returns the S-strkey, so `--output table` is refused | one of the account group | `false` |
| `--profile <NAME>` | Profile supplying the chain and endpoints for either funding mode | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--sponsor <G_STRKEY>` | Sponsor/source account for the `CreateAccount` op | one of the mode group | none |
| `--starting-balance <AMOUNT>` | Starting balance with explicit units, e.g. `"5 XLM"` (bare numbers rejected); at least two base reserves (1 XLM) | sponsored mode | none |
| `--secret-env <VAR>` | Env-var name holding the sponsor S-strkey; refused on protected profiles | signer group (sponsored) | none |
| `--sign-with-ledger` | Sign with a connected Ledger | signer group (sponsored) | `false` |
| `--account-index <INDEX>` | Ledger BIP-44 account index | optional | `0` |
| `--fund-with-friendbot` | Fund the account via Friendbot (standard testnet only) | one of the mode group | `false` |
| `--friendbot-url <URL>` | Friendbot endpoint URL (Friendbot mode); validated against the allow-list (`friendbot.stellar.org`, `friendbot-futurenet.stellar.org`), refusing others with `network.rpc_unreachable` | optional | `https://friendbot.stellar.org` |
| `--network <NETWORK>` | Must match the profile chain | optional | profile chain |
| `--fee <STROOPS\|auto[:pNN]>` | Sponsored per-op fee | optional | profile `classic_fee_per_op_stroops`, else 100 |
| `--business-id <ID>` | Business id naming the operation; echoed on success on mainnet and testnet, including Friendbot mode on standard testnet | protected profiles | none |
| `--timeout-seconds <SECONDS>` | Send and confirmation poll timeout (sponsored mode) | optional | profile `submit_timeout_seconds`, else `60` |
| `--rpc-url <URL>` | Standard-testnet RPC override; protected profiles refuse | optional | profile endpoint |
| `--output <FORMAT>` | `json` or `table` | optional | `json` |

The sponsor's public key must match the signer. A mismatch fails before submission.

An invalid `--sponsor` refuses with `validation.address_invalid` before any request.
A sponsored creation refuses a starting balance below two base reserves (1 XLM), zero and negative amounts included, with `validation.starting_balance_below_reserve` before any request.
After the policy decision, a sponsor that cannot spend the starting balance and the fee above its own reserve refuses with `ledger.insufficient_balance`.
This check precedes the fee cap.
If the signed policy changes between its evaluation and the submission record on standard testnet, the creation refuses with `submission.record_unavailable` before the signer.
On a protected profile the business id lookup precedes the sponsor read and the fee read.
A repeated id resumes an operation that can still go on, such as one waiting for approval. The run then reads the sponsor and an `auto` fee again and can sign and send.
For any other operation it prints the stored state without those reads.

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

Example: generate a new keypair and create it under a sponsor. Run this line on its own, paste the sponsor seed when prompted, and press Enter. [Pass a secret seed](../getting-started.md#pass-a-secret-seed) covers other shells.

```bash
printf 'SPONSOR_SK seed: ' && read -rs SPONSOR_SK && echo && export SPONSOR_SK
```

```bash
stellar-agent accounts create \
  --generate \
  --sponsor GABC...WXYZ \
  --secret-env SPONSOR_SK \
  --starting-balance "5 XLM"
unset SPONSOR_SK
```

### `stellar-agent accounts deploy-c [flags]`

Deploys a new OpenZeppelin smart-account (C-account) contract instance on Soroban via `CreateContractV2`. The genesis signer is installed through the contract's `__constructor`.

- Signing: Signs the transaction's source-account credentials with the deployer key. The exception is `--dry-run`, which derives the resulting C-strkey deterministically with no signing and no RPC traffic.
- Even with `--dry-run`, the command checks halt and profile support before network flags, RPC or key access. Mainnet returns `network.mainnet_write_forbidden` and protected testnet returns `profile.protected_writes_unavailable`. Submission also checks the passphrase.
- Salt: The salt determines the deployed C-strkey. By default a fresh random 32-byte salt is generated. Pass `--salt-hex` to re-derive a known address (for example, recovery or interop verification); the same deployer plus the same salt always recovers the same C-strkey.
- Audit: Pass `--profile` to route deployment entries to that profile's audit-log writer. When omitted, the handler emits no `deploy-c` audit entries.
- Genesis signer source: Exactly one signer is installed at genesis: `__constructor` takes a single-element `Vec<Signer>`. Four mutually exclusive sources cover this: a Delegated (native) G-key, an already-registered WebAuthn passkey by name, a raw External-Ed25519 public key, or a generic External signer against any registered verifier contract. Only the Delegated source is fail-open by default; the other three require an explicit acknowledgement flag because the resulting account has no built-in G-key fallback until a second signer is added post-deploy.

Argument groups (enforced by the parser):

- Deployer (required, exactly one): `--deployer-secret-env` xor `--sign-with-ledger`.
- Salt (at most one): `--salt-hex` xor `--salt-random`; defaults to random when neither is given.
- Genesis signer source (required, exactly one): `--initial-signer` xor `--signer-webauthn` xor `--signer-ed25519` xor `--signer-external` (with `--signer-key-data`).

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--initial-signer <G_STRKEY>` | Delegated (native) genesis signer | one of the genesis-signer group | none |
| `--signer-webauthn <CREDENTIAL_NAME>` | Genesis signer is an already-registered WebAuthn passkey, looked up by name in the local passkeys registry; requires a WebAuthn verifier already deployed for the target network (`smart-account deploy-webauthn-verifier`). Stored metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a 1-to-191-byte credential id (at most 256 bytes combined). Malformed entries refuse as `validation.address_invalid` before the audit writer and signer load | one of the genesis-signer group | none |
| `--signer-ed25519 <HEX_PUBKEY_64>` | Genesis signer is a raw 32-byte ed25519 public key (64 hex chars), verified by the Ed25519 verifier resolved from `--verifier` when supplied, else from the verifier registry | one of the genesis-signer group | none |
| `--verifier <C_STRKEY>` | Ed25519-verifier contract override for `--signer-ed25519`. Omitted, it resolves from the verifier registry (populated by `smart-account deploy-ed25519-verifier`), failing closed if none is registered | with `--signer-ed25519` | registry lookup |
| `--signer-external <C_STRKEY>` | Genesis signer is verified by this verifier contract; requires `--signer-key-data` | one of the genesis-signer group | none |
| `--signer-key-data <HEX>` | Verifier-specific key material for `--signer-external` | required with `--signer-external` | none |
| `--accept-no-delegated-fallback` | Acknowledges that `--signer-webauthn` / `--signer-ed25519` / `--signer-external` leaves the account with NO Delegated (G-key) fallback signer at genesis; refused without this flag (`validation.passkey_only_rule_no_delegated_fallback`) | required with a non-Delegated genesis source | `false` |
| `--deployer-secret-env <VAR>` | Env-var name holding the deployer S-strkey | one of the deployer group | none |
| `--sign-with-ledger` | Use a Ledger as the deployer | one of the deployer group | `false` |
| `--account-index <INDEX>` | Ledger BIP-44 account index | optional | `0` |
| `--salt-hex <HEX64>` | 32-byte salt as 64-char lowercase hex (re-deploy at a known C-strkey) | one of the salt group | none |
| `--salt-random` | Generate a fresh random 32-byte salt | one of the salt group | random when `--salt-hex` absent |
| `--profile <NAME>` | Profile supplying the chain and endpoints; the explicit flag also opens the audit writer | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--network <NETWORK>` | Must match the profile chain | optional | profile chain |
| `--rpc-url <URL>` | Standard-testnet RPC override | optional | profile endpoint |
| `--fee <STROOPS\|auto[:pNN]>` | Classic per-op fee; see [Shared flags](#shared-flags) | optional | 100 stroops |
| `--timeout-seconds <SECONDS>` | Submission timeout | optional | `60` |
| `--output <FORMAT>` | `json` or `table` | optional | `json` |
| `--dry-run` | Derive the C-strkey only; no signing, no RPC | optional | `false` |

The deployer account must be funded; it pays the deployment fee.

A genesis signer that is not Delegated cannot itself authorize any further rule mutation (`smart-account rules`, `smart-account signers`) through this CLI: the CLI signs those writes with a Delegated G-key. A deployment using `--signer-webauthn`, `--signer-ed25519`, or `--signer-external` therefore cannot gain a Delegated administrator through [`smart-account signers add`](smart-account.md#smart-account-signers-add) or [`smart-account rules add-policy`](smart-account.md#smart-account-rules-add-policy). Deploy with `--initial-signer` when the account needs CLI administration.

Example: deploy with a random salt, signing from an env-var secret. Run this line on its own, paste the deployer seed when prompted, and press Enter:

```bash
printf 'DEPLOYER_SK seed: ' && read -rs DEPLOYER_SK && echo && export DEPLOYER_SK
```

```bash
stellar-agent accounts deploy-c \
  --initial-signer GABC...WXYZ \
  --deployer-secret-env DEPLOYER_SK \
  --salt-random
unset DEPLOYER_SK
```

Example: deploy with a registered WebAuthn passkey as the sole genesis signer. Run this line on its own, paste the deployer seed when prompted, and press Enter:

```bash
printf 'DEPLOYER_SK seed: ' && read -rs DEPLOYER_SK && echo && export DEPLOYER_SK
```

```bash
stellar-agent accounts deploy-c \
  --signer-webauthn my-passkey \
  --accept-no-delegated-fallback \
  --deployer-secret-env DEPLOYER_SK \
  --salt-random
unset DEPLOYER_SK
```

## `stellar-agent pay <DESTINATION> <AMOUNT> [ASSET] [flags]`

Sends a payment from a source account to a destination, enforcing SEP-29 memo-required before signing (see [SEP-29](../protocols.md#sep-29-memo-required-accounts)).

A version 2 policy's `memo_binding` criterion can also require an exact memo kind and value for a destination and its muxed addresses. The full pipeline and `--build-only` evaluate the parsed memo flag; `--sign-only` and `--submit-only` evaluate the memo encoded in the envelope. A missing or different memo refuses `policy.deny.memo_binding_mismatch`.

- Contract recipients: A C destination is paid through the asset's contract, in XLM or a classic issued asset. An envelope with any other contract call is refused with `validation.contract_payment_invalid`, a memo with `validation.contract_payment_memo_unsupported`, and a W address with `validation.contract_payment_unavailable`. The refusal comes after the protected mode and mainnet feature refusals and before the keyring and any request. `--sign-only` requires a contract envelope without signatures. `--submit-only` sends the given text unchanged.
- Signing: By default the command builds, signs, and submits in one invocation. Three staged flags split the pipeline: `--build-only` emits the unsigned envelope XDR and exits (no signing); `--sign-only <XDR>` signs a prebuilt envelope and emits signed XDR; `--submit-only <XDR>` submits a pre-signed envelope. The stage flags are mutually exclusive, and every protected profile refuses them. `--submit-only` requires an envelope that is already signed: handing it the unsigned XDR that `--build-only` emitted is refused with `network.envelope_unsigned` before anything is sent.
- Policy: After the envelope is built and before signing (in both the full pipeline and `--build-only`), the amount/asset/destination are evaluated against `--profile`'s policy engine. The rule matches the `stellar_pay` tool name. On standard testnet, when policy supplies value effects, `pay` reloads the signed policy before recording a full or `--submit-only` payment. A changed policy digest stops the payment with `submission.record_unavailable` before reservation or submission. The full command has already signed. Review the current policy before retrying. When no profile was named and no `default.toml` exists, an in-memory `Noop`-engine testnet profile is synthesized. So the command works without an authored profile file until an operator opts into `policy.engine = "v1"`. A profile named through `--profile` or `STELLAR_AGENT_PROFILE` whose file does not exist is refused (`profile.load_failed`). A profile file whose owner-key coordinate names a different profile is refused (`profile.name_mismatch`). The staged `--sign-only` and `--submit-only` flows are gated too. Each decodes the supplied envelope through the same decoder the MCP `stellar_pay_commit` path uses. It evaluates the decoded amount/asset/destination before signing (`--sign-only`) or before broadcasting (`--submit-only`). For `--submit-only`, the envelope arrives pre-signed, but broadcasting still spends funds. An envelope the decoder cannot classify into a sized shape follows the opaque-signing posture: under a matched value rule it denies `policy.deny.unsizable_value_effect` unless the rule sets `allow_opaque_signing = true`. `allow_opaque_signing` never permits an envelope with a contract call on `pay` or `claim`. The staged flows match policy rules under the `stellar_pay_commit` tool name (the same name the MCP commit phase matches). A ruleset that names only `stellar_pay` default-denies them, so author rules for both names, or `tool = "*"`, for uniform behavior. Under `policy.engine = "noop"`, the staged flows are ungated on a standard testnet profile. On a protected testnet profile, all three stages refuse with `profile.protected_writes_unavailable` before the policy. Every stage that reads from the endpoint checks its identity first, on the client that later reads and sends. An `--rpc-url` pointing at a different network than `--network` is therefore refused before the policy gate and before the audit-key pre-flight. See [Endpoint identity before the first read](index.md#endpoint-identity-before-the-first-read).
- Network: Default builds enable the `mainnet-write` feature, and builds
  with `--no-default-features` omit it. Only feature-enabled builds admit configured mainnet writes in
  full mode. Staged modes refuse with `network.mainnet_write_forbidden`.
  Endpoint identity and signature-network checks apply before sending. This
  release supports protocols 29 and 30. Protected profile probes refuse other
  versions with `network.unsupported_protocol_version`. Standard testnet and
  matching custom-passphrase probes log a warning instead.
  See [Submit-layer network binding](index.md#submit-layer-network-binding).
- Submission record: Before the transaction is sent, the command records it as submitted with an unknown outcome: a submission receipt, a spending-window reservation under a policy with a stateful criterion, and a `value_action_pending` audit row. On a protected profile, a primary-only `SUCCESS` answer is an observation: the receipt remains `pending` without a final ledger and the operation remains `sent_outcome_unknown` until checked paired recovery establishes the outcome. A submission that ends without a confirmed outcome exits 1 with `submission.tx_timeout` and keeps that record: the confirmation deadline passed, the endpoint reported an unexpected status, or a transport failure struck during or after the send. The transaction may still apply, and the message says to settle it by its transaction hash and not to resubmit. Resolve it with `stellar-agent tx status <HASH>`, never by rebuilding and re-sending: on standard testnet, a second submission for the same source account and sequence is refused with `submission.tx_already_submitted` while the first stands, and so is a resend of the same signed bytes that the spending window already holds. On mainnet, a new operation at an unresolved source and sequence refuses before signing with `submission.tx_already_submitted`, carrying only the blocking owner's full `error.details.tx_hash` (including an owner without a receipt) and `recovery.retry_time_unavailable: "MissingBound"`, with no losing `envelope_hash` or losing bound. For timeouts, hash mismatches, and exact-signed resends whose signed envelope matches `error.details.tx_hash`, `error.details` carries both the full transaction hash and the envelope hash the operator verbs take. See [`stellar-agent tx`](#stellar-agent-tx).
- Malformed transaction: `submission.tx_malformed` means that the endpoint refused the envelope itself, for example for a fee below the current floor.
  The submission record stays, because the refusal does not prove that nothing applied.
- Balance: After the policy decision, the full pipeline and `--build-only`
  check that the source can spend the amount and the fee above its own reserve.
  A source that cannot refuses with `ledger.insufficient_balance`. A source
  without a trustline for the asset refuses with `ledger.trustline_missing`,
  unless it issued the asset. The fee cap follows. For a C address the order is:
  total cap present, amount and trustline, simulation, total within the cap,
  policy, amount with the total fee.
- Signature places: `--sign-only` refuses an envelope that already holds 20 signatures with `protocol.xdr_codec_failed`, before the keyring, the policy and any request.
- Network minimums: `--sign-only` and `--submit-only` refuse an envelope whose fee or payment amount no ledger accepts.
  The refusal is `validation.amount_malformed`, before the keyring, the policy and any request.
  The fee without the resource fee is at least 100 stroops for each operation, and a fee bump counts as one more operation.
  The fee per operation of a fee bump is also at least that of its inner transaction.
  Each amount of a payment and of a path payment is at least 1 stroop.
- Fee cap: After the policy gate, every stage checks the per-operation fee
  against the effective signed/profile `classic_max_fee_per_op_stroops`. The full pipeline and
  `--build-only` check the fee they selected: auto-selected with `--fee
  auto[:pNN]`, explicit with `--fee <STROOPS>`, otherwise the profile's
  `classic_fee_per_op_stroops` or 100 when unset. `--sign-only` and `--submit-only` check the fee of the envelope they
  decoded. A fee above the cap exits 1 with `fees.percentile_exceeds_cap`, and
  the message names the fee's source and the remedy. A protected profile reaches
  this check only in the full pipeline. Without the required cap it refuses with
  `validation.classic_fee_cap_required`. An envelope the decoder cannot classify
  is not checked. For a C address, `--fee` is the inclusion bid, and the total
  contract transfer cap limits the whole fee. The classic cap does not apply. A
  higher total refuses with `validation.contract_transfer_fee_exceeded`, and a
  protected profile without a signed total cap refuses with
  `validation.contract_transfer_fee_cap_required`.
- Cross-check witness: The full pipeline, `--sign-only`, and `--submit-only`
  obtain a cross-check witness after the fee check and before the audit
  pre-flight, the signer, and the send. The oracle (`oracle_provider_url`)
  re-reads the source account and the source's trustline for an issued send
  asset. For a G or M address it also re-reads the destination, and the SEP-29
  flag when it was read. The witness is valued on the source debit leg:
  the send amount of a payment or strict-send path payment, the send maximum of a strict-receive path payment. A
  disagreement exits 1 with `simulation.divergence`, or `network.rpc_divergence`
  for the SEP-29 flag. An oracle that cannot be built, identified, or read
  refuses with `network.witness_unavailable`. A credential refusal keeps
  `network.rpc_credential_refused`. On standard testnet without an oracle the
  stage continues and reports the skip. The staged stages witness the entries
  they re-read for the decoded envelope; a muxed source or destination is
  witnessed on its G account. `--build-only` obtains no witness. For a C
  address the oracle reads the source account and simulates the same transfer.
  It also reads the source's trustline, except for XLM and for an asset the
  source issues. The simulated footprint must equal the signed one, and the
  resource fee must fit the total cap.
- SEP-29: The full pipeline and `--build-only` read the destination's
  `config.memo_required` entry when no memo flag is given and the destination
  is a G account. A destination that requires a memo refuses with
  `validation.memo_required` before the envelope is built. See
  [SEP-29](../protocols.md#sep-29-memo-required-accounts).
- Staged SEP-29: `--sign-only` and `--submit-only` read the destination's
  SEP-29 flag when the decoded transaction carries no memo and pays a plain G
  account. A destination that requires a memo refuses with
  `validation.memo_required` before signing or sending. A text, id, hash, or
  return memo, and a muxed destination, read nothing.
- Destination read: Only an absent destination account counts as absent. Any
  other failed destination read refuses with the read's own code.
- Muxed destinations: `<DESTINATION>` is a G, M or C address. The payment
  keeps an M address with its key and mux id, including id 0. Account, trustline,
  and identity reads use its G base account. The payment carries the mux id,
  and the recipient interprets it. SEP-29 lookup is skipped for M destinations
  in every stage. An explicit
  memo is sent as given, and a signed `memo_binding` on the G base still applies.
  The mux id is never a transaction memo. A W address is refused.
  Account creation and asset issuers take only a G account. No wallet command builds an M or W address: encode one
  outside the wallet as a SEP-23 strkey of the G account or C contract and a
  64-bit id.
- Output: Success echoes a supplied id in `data.business_id`, including on
  mainnet. The field is omitted when no id is supplied.
  The signing and submitting stages report the witness outcome as
  `data.cross_check`: `status` is `passed`, `skipped`, or `not_required`, with
  `reason`, `provider`, and `ledger` where they apply. `--output table` prints a
  `Cross-check:` line after the result line. `--build-only` reports no
  `cross_check`.
- Result destinations: Every stage decodes the destinations from the
  envelope it outputs, signs, or sends, never from `<DESTINATION>`. When all
  payment operations pay one destination, `data.destination` holds that
  complete G, M or C address. When they differ, `data.destinations` lists
  `{"operation": n, "destination": "..."}` for each payment operation in
  order. An envelope without a payment operation carries neither member and
  still signs and sends. `--output table` prints `Destination: <address>`, or
  one `Destination (operation n): <address>` line per entry.
- Relayer: `--use-oz-relayer` is not implemented in this build. Passing it emits an AGPL-3.0 disclosure to stderr and declines the operation rather than submitting.

Argument groups (enforced by the parser):

- Stage (at most one): `--build-only` / `--sign-only` / `--submit-only`.
- Memo (at most one): `--memo-text` / `--memo-id` / `--memo-hash` / `--memo-return`.
- Signer (at most one): `--secret-env` xor `--sign-with-ledger`.

| Flag / arg | Meaning | Required | Default |
|---|---|---|---|
| `<DESTINATION>` (positional) | Destination G, M or C address | yes | none |
| `<AMOUNT>` (positional) | Use `"10 XLM"` for native or the exact, case-sensitive asset code for issued assets, such as `"10.5 USDC"` with `USDC:<issuer>` (raw stroop strings rejected). | yes | none |
| `[ASSET]` (positional) | `native`, `XLM`, or `CODE:ISSUER_GSTRKEY` | optional | `native` |
| `--profile <NAME>` | Profile to evaluate operator policy against | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--source <G_STRKEY>` | Source account; required in every mode except `--submit-only` | conditional | none |
| `--memo-text <STRING>` | Text memo; see [memo rules](#common-memo-rules) | one of the memo group | none |
| `--memo-id <U64>` | ID memo; see [memo rules](#common-memo-rules) | one of the memo group | none |
| `--memo-hash <64_HEX>` | Hash memo; see [memo rules](#common-memo-rules) | one of the memo group | none |
| `--memo-return <64_HEX>` | Return-hash memo; see [memo rules](#common-memo-rules) | one of the memo group | none |
| `--secret-env <VAR>` | Env-var name holding the source S-strkey; protected profiles refuse this flag and default to the enrolled keyring seed | signer group | none |
| `--sign-with-ledger` | Sign with a connected Ledger | signer group | `false` |
| `--account-index <INDEX>` | Ledger BIP-44 account index | optional | `0` |
| `--build-only` | Emit the unsigned envelope XDR and exit | stage group | `false` |
| `--sign-only <BASE64_XDR>` | Sign the given XDR, emit signed XDR | stage group | none |
| `--submit-only <BASE64_XDR>` | Submit the given signed XDR | stage group | none |
| `--fee <STROOPS\|auto[:pNN]>` | Classic per-op fee; for a C address the inclusion bid | optional | profile `classic_fee_per_op_stroops`, else 100 |
| `--business-id <ID>` | Business id naming the operation; see [Mainnet actions](#mainnet-actions) | protected profiles | none |
| `--network <NETWORK>` | Must match the profile chain | optional | profile chain |
| `--timeout-seconds <SECONDS>` | Send and confirmation poll timeout | optional | profile `submit_timeout_seconds`, else `60` |
| `--rpc-url <URL>` | Standard-testnet RPC override; protected profiles refuse | optional | profile endpoint |
| `--output <FORMAT>` | `json` or `table` | optional | `json` |
| `--use-oz-relayer` | Opt into the OZ Relayer path (not implemented; declines) | optional | `false` |

<a id="common-memo-rules"></a>
Common memo rules: text is UTF-8 with a maximum of 28 bytes, checked before character validation.
CLI rejects overlong text with `validation.memo_invalid_type`; within the byte limit, forbidden characters return `validation.memo_control_character`.
Text excludes control characters, invisible formatting characters such as joiners and text-direction controls, and Unicode line and paragraph separators.
Other non-ASCII text is accepted within the byte limit.
IDs are unsigned 64-bit decimal integers from 0 to 18446744073709551615.
Hash and return-hash values require exactly 64 hexadecimal characters encoding 32 bytes.
Memo parsing treats empty text as no memo; supplying `--memo-text ""` to a C or W destination still returns `validation.contract_payment_memo_unsupported`. CLI memo flags remain mutually exclusive even when `--memo-text` is empty.

Example: send 10 XLM with a text memo. Run this line on its own, paste the source-account seed when prompted, and press Enter:

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent pay GDEST...WXYZ "10 XLM" \
  --source GSRC...WXYZ \
  --secret-env WALLET_SK \
  --memo-text "invoice-42"
unset WALLET_SK
```

## `stellar-agent claim <BALANCE_ID> [flags]`

By default, the command builds, signs and submits a claim in one invocation.
Full mode and `--build-only` fetch the entry and prepare a preview of the asset,
amount, claimants, clawback flag, predicate verdict and claimability window.
After constructing the envelope and evaluating policy, the command checks that
the source is a claimant, its predicate holds and any issued asset has an
authorized trustline with room for the claim after subtracting the current
balance and buying liabilities from the limit.
An issuer that claims its own asset needs no trustline.
The respective refusals are `claim.not_claimant`, `claim.predicate_not_satisfied`, and
`claim.trustline_missing` / `claim.trustline_not_authorized` /
`claim.trustline_limit`.
An id the ledger holds no claimable balance for refuses with
`claim.balance_not_found` in every stage that reads the entry, `--build-only`
included: the balance was already claimed, or the id is wrong.

On standard testnet, full and submit modes compare the signed policy digest
again before recording. A change returns `submission.record_unavailable`
before reservation or submission.

- Balance ID forms: The canonical 72-hex form (eight-`0` V0 prefix plus the
  64-hex hash), the bare 64-hex hash, or the `B...` strkey. Any non-V0
  discriminant is rejected (`claim.invalid_balance_id`).
- Listing is out of scope: Stellar RPC cannot enumerate claimable balances
  by claimant; the ID arrives out-of-band (from the sender, an anchor
  response, or the creating transaction's result).
- Standard testnet also supports `--build-only`, `--sign-only <XDR>` and
  `--submit-only <XDR>`. Protected profiles refuse all three at entry.
  `--submit-only` requires an already-signed envelope: handing it the unsigned
  XDR that `--build-only` emitted is refused with `network.envelope_unsigned`
  before anything is sent.
- Full and build modes evaluate `stellar_claim`. Sign and submit evaluate
  `stellar_claim_commit` using the supplied envelope. In either case,
  `balance_id` and `balance_id_hex72` name the same canonical ID for a decoded claim.
  An envelope with a contract call refuses with
  `validation.contract_payment_invalid` before the policy. Other
  fee bumps, multiple operations and other operation kinds follow opaque policy
  without claim guards, the fee cap or a source witness. The network minimums
  hold for them too.
- Timing: The predicate is evaluated against the local clock; on-chain
  validation uses the apply-ledger close time, so a claim previewed near a
  time-bound boundary can still fail on submit.
- Signature places: `--sign-only` refuses an envelope that already holds 20
  signatures with `protocol.xdr_codec_failed`, before the keyring, the policy
  and any request.
- Network minimums: `--sign-only` and `--submit-only` refuse an envelope below
  the minimums listed for [`pay`](#stellar-agent-pay-destination-amount-asset-flags) with `validation.amount_malformed`.
- Fee cap: After policy, the command checks each recognized claim fee
  against the effective signed/profile `classic_max_fee_per_op_stroops`.
  Full and build modes check the cap after the trustline guard, then check
  whether spendable XLM covers the fee. A retained envelope supplies its own fee.
  It checks the decoded envelope fee in `--sign-only` and `--submit-only`.
  A fee above the cap exits 1 with `fees.percentile_exceeds_cap`.
  A protected action without the required cap refuses with
  `validation.classic_fee_cap_required`.
- Cross-check witness: Full mode and decoded sign and submit stages
  obtain a cross-check witness after the fee check and before
  the signer and the send. Mainnet full claims check audit readiness before
  witnessing and stage canonical consent only after comparison succeeds.
  Other claim stages check audit readiness after witnessing. A claim credits the source,
  so the witness is unvalued. The full pipeline compares the source account,
  the claimable-balance record as a whole, and, for an asset that the source
  does not issue, the source's trustline. Decoded stages compare the source account they
  re-read; a muxed source is witnessed on its G account. The refusal codes
  are those of `pay`. `--build-only` obtains no witness.
- Canonical consent: Balance ID, asset and amount are labeled as ledger-entry
  facts; claimant names the selected source in that entry. A resumed claim
  compares its retained intent with the witnessed record before consent reuse.
  Every rebuild and final signing check repeat the equality check.
  `simulation.divergence` leaves the retained operation and approval unchanged.
  Use a new business ID for changed facts. Standalone `approve --id` and inbox
  consent show stored facts without a witness read; the wallet checks them
  against the second endpoint before signing.
- Record validation: Wrong keys, internal IDs, entry kinds, malformed XDR and
  extra entries refuse with `protocol.xdr_codec_failed`. Asset codes are nonempty
  ASCII alphanumeric with trailing zero padding: 1-4 characters in four bytes or
  5-12 in twelve bytes. Validation precedes trustline lookup and witnessing.
- Output: The command prints one JSON envelope. Success echoes a supplied id
  in `data.business_id`, including on mainnet, and omits it when absent.
  The build stage's typed
  preview is a nested `preview` object: in `data.preview` on success, and in
  `error.details.preview` when a later step fails. Those steps include claim
  guards, fee resolution, the policy gate, the fee cap, the witness, the audit
  pre-flight, signing, and submission.
  `--sign-only` and `--submit-only` build no preview. Submission errors include
  the same recovery details in full and submit modes. `--output table` prints
  a preview line before the result line. The signing and submitting stages
  report any witness outcome as `data.cross_check`, and `--output table`
  prints a `Cross-check:` line after the result line.

| Flag / arg | Meaning | Required | Default |
|---|---|---|---|
| `<BALANCE_ID>` (positional) | Claimable balance ID (72-hex, 64-hex, or `B...` strkey) | yes | none |
| `--profile <NAME>` | Profile to evaluate operator policy against | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--source <G_STRKEY>` | Claiming account; must be a claimant | yes | none |
| `--secret-env <VAR>` | Env-var name holding the source S-strkey; protected profiles refuse this flag and default to the enrolled keyring seed | signer group | none |
| `--sign-with-ledger` | Sign with a connected Ledger | signer group | `false` |
| `--account-index <INDEX>` | Ledger BIP-44 account index | optional | `0` |
| `--build-only` | Emit the unsigned envelope XDR and exit | stage group | `false` |
| `--sign-only <BASE64_XDR>` | Sign the given XDR, emit signed XDR | stage group | none |
| `--submit-only <BASE64_XDR>` | Submit the given signed XDR | stage group | none |
| `--fee <STROOPS\|auto[:pNN]>` | Classic per-op fee | optional | profile `classic_fee_per_op_stroops`, else 100 |
| `--business-id <ID>` | Business id naming the operation; see [Mainnet actions](#mainnet-actions) | protected profiles | none |
| `--network <NETWORK>` | Must match the profile chain | optional | profile chain |
| `--timeout-seconds <SECONDS>` | Send and confirmation poll timeout | optional | profile `submit_timeout_seconds`, else `60` |
| `--rpc-url <URL>` | Standard-testnet RPC override; protected profiles refuse | optional | profile endpoint |
| `--output <FORMAT>` | `json` or `table` | optional | `json` |

Example: claim a balance received from a payment sender. Run this line on its own, paste the claiming account's seed when prompted, and press Enter:

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent claim BAAD...R4TU \
  --source GABC...WXYZ \
  --secret-env WALLET_SK
unset WALLET_SK
```

## `stellar-agent balances [flags]`

Reads the native XLM balance and trustlines for an account via the Stellar RPC `getLedgerEntries`.

- Signing: Read-only; it signs nothing and reads no signing key. With a profile it can read the [key of the endpoint](../profiles.md#provider-credentials).
- Network: No mainnet gate. The command reads the endpoint of the profile that `--profile` or `STELLAR_AGENT_PROFILE` names. When neither names one, it reads `--rpc-url`, else public testnet, without a credential.
- Protected profile: only `--profile` selects one; the variable alone refuses with `profile.protected_requires_explicit_profile`. It refuses every `--rpc-url` with `profile.non_overlayable_field`.
- Account: `--account` is required. When omitted, the command exits `1` with `validation.usage_error`.
- G and M addresses read the G base account; JSON `account_id` retains the full canonical input, including a muxed ID of zero.
- After argument parsing and the profile selection, validation checks the account, raw asset count, and asset grammar before client construction or fetching.
- An invalid account returns `validation.address_invalid` naming `--account`, without echoing the rejected input.
- At most 100 raw `--asset` entries are accepted. Duplicates and case-insensitive `native`/`XLM` aliases count before filtering.
- A longer list returns `validation.config_invalid` naming `--asset`, the supplied count, and the limit.
- Native aliases use the account entry's balance and never request native trustlines. The result contains one native balance. Account reads accept each requested ledger key at most once. Native trustline entries, substituted accounts or assets, and unrequested, duplicate, or conflicting entries return `network.rpc_response_malformed`.
- Trustlines: Pass `--asset CODE:ISSUER` to query specific trustlines; repeat the flag for multiple assets. Assets the account does not trust are silently omitted from the output.
- Output: `balances` lists native XLM first, then each trusted asset in the order of the `--asset` flags. Each entry's `asset.asset_type` is `native`, `credit_alphanum4`, or `credit_alphanum12`. Credit assets carry `asset.code` and `asset.issuer`; native XLM omits both. Codes of 1 to 4 characters use `credit_alphanum4`; codes of 5 to 12 characters use `credit_alphanum12`. `balance`, `buying_liabilities` and `selling_liabilities` are 7-decimal strings, and `limit` is the trustline limit, or `null` for XLM. The table output shows `native` or `CODE:GABC...WXYZ`.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--account <G_OR_M_STRKEY>` | Account to query | yes | none |
| `--asset <CODE:ISSUER>` | Credit asset or native/XLM alias; at most 100 raw entries | optional | none |
| `--profile <NAME>` | Profile whose endpoint is read | optional | `STELLAR_AGENT_PROFILE`, else none |
| `--rpc-url <URL>` | Stellar RPC endpoint; replaces the endpoint of a standard testnet profile | optional | profile endpoint, else `https://soroban-testnet.stellar.org` |
| `--output <FORMAT>` | `json` or `table` | optional | `json` |

Balance table output flushes after writing, sanitizes error messages, and retains the existing error code.
JSON escapes format characters without changing parsed values; failed JSON or table writes and flushes exit `1`.
`--rpc-url` accepts HTTP and rejects embedded URL credentials.
A named profile that cannot be loaded is an error. Without a name the read uses no profile, but the separate CLI startup advisory can consult the default profile.

Example: read XLM plus a USDC trustline:

```bash
stellar-agent balances \
  --account GABC...WXYZ \
  --asset USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5
```

## `stellar-agent trustline [flags]`

Creates or removes a classic trustline (`ChangeTrust`) behind an ordered trust gate. The steps run in this order: the limit check, denomination resolution (USDT hard-refusal, a known-lookalike denylist, and pinned-issuer checks), the endpoint checks, a live issuer-flag fetch that fail-closes on error, and the source-account read. Fee resolution and the unsigned envelope build follow, then operator policy evaluation, the audit pre-flight, and the clawback gate with its typed preview. The witness, signing, and submission come last.

- Signing: Signs with the profile's keyring signer, which must be the `--from` account. Any other key, such as an additional signer of the account, is refused: on standard testnet with `auth.signer_key_mismatch` when the signer loads, and on mainnet earlier with `auth.enrolled_identity_unusable`, before the confirmation. Builds, signs, submits, and waits atomically. There is no staged pipeline.
- Timeout: `--timeout-seconds`, else the profile's `submit_timeout_seconds`, else 60 seconds, bounds the send and the confirmation poll. Each CLI endpoint identity check and readiness check (including mainnet's post-consent pre-mint readiness check) gets its own fixed 30-second budget. The submit layer's identity probe and signer-set read share a separate 30-second budget. On a protected profile, an earlier signed send-by deadline ends that submission budget with `network.protected_authorization_refused`.
- Network: Derived from the loaded profile (`rpc_url`, `network_passphrase`, `chain_id`). The profile file supplies the chain identity. There is no `--network` flag: the network comes from the profile configuration. The command goes through the same submit layer as every other verb, so it gets the same binding. The endpoint is asked which network it serves and that answer is authoritative. The envelope's signatures are verified against it. Default builds enable the `mainnet-write` feature, and builds with `--no-default-features` omit it. These builds admit configured mainnet trustline actions through authorized signing and submission. With the feature off, a mainnet profile refuses with `network.mainnet_write_forbidden` before the keyring store, the signer, and any RPC request. See [Submit-layer network binding](index.md#submit-layer-network-binding) for the wire codes.
- USDT is hard-refused: The denomination resolver rejects USDT; the command cannot create a USDT trustline or change its limit. It can only remove a held one.
- Limit: `--limit-stroops 0` removes the trustline. When absent the Stellar default (`i64::MAX`, unlimited) applies. A negative limit refuses with `trustline.invalid_limit`.
- Removal: `--limit-stroops 0` with `CODE:ISSUER` removes a held line of any asset, including USDT, a known lookalike, and a line whose issuer account is gone. It needs no clawback opt-in. A bare code still resolves through the pin table, and a bare `USDT` is refused.
- Asset grammar: A bare code such as `USDC` resolves through the pin table; `CODE:ISSUER` names an explicit issuer, and its code keeps the case as written, because `yUSDC` and `YUSDC` are different assets. `usdc` with the pinned USDC issuer opens `USDC`. A 56-char `C...` SAC address is deferred and returns a typed error.
- Output: The command prints one JSON envelope. Success echoes a supplied id
  in `data.business_id`, including on mainnet, and omits it when absent.
  The typed preview contains
  the code, issuer, limit, pin status, issuer flags, and gate decision.
  After the gate proceeds, success carries it in `data.preview` beside the result.
  Witness, signing, and submission refusals carry it in `error.details.preview`.
  A testnet fee-cap refusal carries it too. Fee resolution, the envelope build,
  and the mainnet fee cap run before the gate and carry no preview.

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
For any change except a removal, mainnet reads the clawback opt-in again after
the confirmation. When no valid
opt-in is left, the command refuses with
`trustline.clawback_opt_in_required` before it loads the signer.
The JSON result includes `cross_check`; the pending row carries a passed
witness.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--from <G_STRKEY>` | Account that will hold the trustline | yes | none |
| `--asset <ASSET>` | `USDC` (bare, pin table), `CODE:ISSUER`, or a `C...` SAC address (deferred) | yes | none |
| `--limit-stroops <I64>` | Explicit trustline limit; `0` removes the trustline | optional | unlimited (`i64::MAX`) |
| `--profile <NAME>` | Profile to load | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--fee <STROOPS\|auto[:pNN]>` | Classic per-op fee | optional | profile `classic_fee_per_op_stroops`, else 100 |
| `--business-id <ID>` | Business id naming the operation; see [Mainnet actions](#mainnet-actions). A replay prints JSON. | protected profiles | none |
| `--timeout-seconds <SECONDS>` | Send and confirmation poll timeout | optional | profile `submit_timeout_seconds`, else `60` |

Example: establish a USDC trustline:

```bash
stellar-agent trustline \
  --from GABC...WXYZ \
  --asset USDC \
  --profile default
```

## `stellar-agent friendbot [flags]`

Funds a testnet or futurenet account via the Stellar Friendbot HTTP endpoint.

- Signing: No local signing or key access; Friendbot funds the account.
- Network: `mainnet` is refused at dispatch with `network.friendbot_mainnet_forbidden` before any HTTP call.
- Results: Funding success exits `0`; funding errors exit `1` with the error code in a JSON envelope for `--output json` or the [error line](index.md#output-format) for `--output table`. Unless `--friendbot-url-unchecked` is set, the URL must use HTTPS on `friendbot.stellar.org` or `friendbot-futurenet.stellar.org`, without embedded credentials.
  The command follows no redirect: a redirecting endpoint returns `network.rpc_unreachable` with its HTTP status.
  A successful response must contain a 64-digit hexadecimal transaction hash; otherwise the command returns `network.rpc_unreachable`.
  It then polls the account through RPC, returning `network.friendbot_funding_not_confirmed` if the final poll finds no account; other errors propagate unchanged.
  `data.funding_confirmed_after_ms` measures this verification time, excluding the Friendbot request; it does not measure a balance increase or transaction finality.
- Already funded: On `network.friendbot_account_already_funded`, check the account balance before continuing.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--account <G_STRKEY>` | Account to fund | yes | none |
| `--network <NETWORK>` | `testnet`, `futurenet`, or `mainnet` (mainnet refused at dispatch) | optional | `testnet` |
| `--friendbot-url <URL>` | Override the Friendbot endpoint. The account is still verified through `--rpc-url`. | optional | derived from `--network` (`https://friendbot.stellar.org` / `https://friendbot-futurenet.stellar.org`) |
| `--friendbot-url-unchecked` | Bypass the URL allow-list (development/test escape hatch) | optional | `false` |
| `--rpc-url <URL>` | RPC endpoint for account-read verification. Choose an endpoint on the network targeted by the Friendbot URL. | optional | derived from `--network` (`https://soroban-testnet.stellar.org` / `https://rpc-futurenet.stellar.org`) |
| `--output <FORMAT>` | `json` or `table` | optional | `json` |

Example: fund a testnet account:

```bash
stellar-agent friendbot --account GABC...WXYZ --network testnet
```

## `stellar-agent fees`

Fee-statistics group. Subcommand: `stats`.

### `stellar-agent fees stats [flags]`

Fetches Stellar RPC fee statistics, the helper behind classic fee selection.

- Signing: Read-only; no signing key access. With a profile that `--profile` or `STELLAR_AGENT_PROFILE` names, the client loads the profile's RPC provider credential from the keyring when one is configured and the URL it reads equals the profile's `rpc_url`.
- Network: With a named profile, load the profile and apply the [shared endpoint rules](index.md#rpc-endpoints). On standard testnet `--rpc-url` replaces the profile's endpoint; on protected profiles it refuses with `profile.non_overlayable_field`. When neither names one, use `--rpc-url`, else the testnet endpoint, also when a profile `default` exists. Without a profile, `--rpc-url` must be an HTTPS URL without credentials; an `http` URL refuses with `validation.config_invalid`. An HTTP 401 or 403 answer reports `network.rpc_credential_refused`.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile whose RPC URL to use | optional | `STELLAR_AGENT_PROFILE`, else none |
| `--rpc-url <URL>` | Endpoint override. Replaces a standard-testnet profile's endpoint and is refused with a protected profile; without a named profile, an HTTPS URL without credentials | optional | profile endpoint, or testnet without a named profile |
| `--output <FORMAT>` | `json` or `table` | optional | `json` |

Fee table output flushes after writing and sanitizes error messages, preserving the ` - ` error separator.
Failed JSON or table writes and flushes exit `1` without panicking.

Example: print fee stats as a table:

```bash
stellar-agent fees stats --output table
```

## `stellar-agent counterparty`

Manages the per-profile cache of `stellar.toml` bindings used by counterparty policy checks (see [concepts](../concepts.md) and [protocols](../protocols.md)). None of these subcommands sign a Stellar transaction.

Cache files live under the profile's OS-conventional local data directory:

- macOS: `~/Library/Application Support/Soneso.stellar-agent/counterparty/<profile>/`.
- Linux: `~/.local/share/stellar-agent/counterparty/<profile>/`, or `$XDG_DATA_HOME/stellar-agent/counterparty/<profile>/`.
- Windows: `%LOCALAPPDATA%\Soneso\stellar-agent\data\counterparty\<profile>\`.

Cache entries carry an HMAC integrity tag made with the profile's symmetric cache key, stored separately from its policy owner key in the keyring.
See [key selection and rotation](#stellar-agent-counterparty-rotate-hmac-key-flags) and [listing verification](#stellar-agent-counterparty-list-flags).

Subcommands: `list`, `refresh`, `evict`, `warm-up`, `rotate-hmac-key`.

### `stellar-agent counterparty list [flags]`

Lists live cached bindings for a profile: home domain plus fetched and expiry timestamps. Listing reads the local cache and keyring without fetching. An HMAC mismatch logs a warning and skips the file without deleting it. An entry stored under another domain's filename is skipped. A missing cache directory yields an empty listing before the keyring is opened. The reserved places below refuse first, with or without that directory. A keyring that cannot open is refused with its `auth.*` code. Missing keys, errors reading the key, invalid base64, keys that do not decode to 32 bytes, and owner-key read errors yield an empty listing. A `counterparty_cache_key_id` that names a policy pin refuses with `validation.policy_pin_coordinate`. The reserved policy-owner service prefix, or a cache key equal to an owner public key of the profile, refuses with `validation.key_matches_owner_public_key`. The service of the installation refuses with `validation.installation_key_coordinate`. `counterparty refresh` and `counterparty warm-up` refuse the same places before they create the cache directory or open the keyring. Use `counterparty refresh <domain>` to replace an entry after resolving a key problem.

On success, `data` holds `profile`, the listed profile, and `entries`, one object per live binding in no fixed order. Each entry has `home_domain`, `fetched_at` and `expires_at`, both timestamps in RFC 3339 UTC, such as `2026-04-30T12:34:56Z`. An empty listing has an empty `entries` array.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile whose cache to list | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--json` | Emit the canonical JSON envelope (JSON is the only shape; the flag is a no-op for scripting compatibility) | optional | `false` |

```bash
stellar-agent counterparty list --profile default
```

### `stellar-agent counterparty refresh <HOME_DOMAIN> [flags]`

Force-fetches `https://<home-domain>/.well-known/stellar.toml`, HMAC-protects the body, and writes it to the cache atomically. The server has to answer with a content type of `text/*`; any other type refuses with `counterparty.fetch_failed`. A keyring that cannot open is refused with its `auth.*` code before the fetch. After fetch and parse succeed, refresh reads the selected keyring entry and creates a key only if that entry is missing. A later cache-write failure leaves a newly created key stored.

On success, `data` holds `profile`, `home_domain`, the new binding's `fetched_at` and `expires_at` in RFC 3339 UTC, and `cached`, which is always `true`.

The home domain uses lowercase ASCII letters, digits and hyphens (LDH), with dots separating labels: 1 to 255 bytes overall and 1 to 63 bytes per label. Each label starts and ends with a letter or digit. Unicode domain input is rejected.

`counterparty.writer_locked` refuses before fetching if another refresh or a rotation of the cache key holds the lock, or if the lock file is nonempty.
Wait for the other command to finish, then retry; never remove a lock file while a refresh or a rotation is running.
If refusal persists, stop cache writers and investigate the nonempty lock file before repairing it.

| Flag / arg | Meaning | Required | Default |
|---|---|---|---|
| `<HOME_DOMAIN>` (positional) | Domain to refresh: lowercase LDH ASCII, 1 to 255 bytes, each label 1 to 63 bytes | yes | none |
| `--profile <NAME>` | Profile whose cache to update | optional | `STELLAR_AGENT_PROFILE`, else `default` |

```bash
stellar-agent counterparty refresh testanchor.stellar.org --profile default
```

### `stellar-agent counterparty evict <HOME_DOMAIN> [flags]`

Removes the requested domain's mapped cache file locally. Exits `0` when the file is already absent.

| Flag / arg | Meaning | Required | Default |
|---|---|---|---|
| `<HOME_DOMAIN>` (positional) | Domain whose cache file to remove | yes | none |
| `--profile <NAME>` | Profile whose cache to update | optional | `STELLAR_AGENT_PROFILE`, else `default` |

```bash
stellar-agent counterparty evict circle.com --profile alice
```

### `stellar-agent counterparty warm-up [flags]`

Refreshes domain names from policy allowlist entries marked `HOME_DOMAIN` and prints a per-domain summary. Stellar strkeys and values containing `:` are skipped. Other malformed domain values fail refresh. A profile without a policy file has no domains and exits `0`. A policy file or folder that cannot be read refuses with `internal.unexpected_state` and the kind of the failure. A keyring that cannot open is refused with its `auth.*` code before any fetch. If any refresh fails, the command exits `1` and prints `ok:false` with `data`. The `error` then holds the code of the first failed domain and the count of failed domains. Each candidate uses the refresh operation described above.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile whose allowlist to refresh | optional | `STELLAR_AGENT_PROFILE`, else `default` |

```bash
stellar-agent counterparty warm-up --profile default
```

The shipped CLI and MCP resolver use a one-hour TTL; library callers supply
their own TTL. Listing excludes expired entries and fetch times more than
five minutes ahead of the host clock. Policy evaluation uses the cache entries that were unexpired when its snapshot was built; it does not recheck their expiry during that evaluation.

Schedule `counterparty warm-up` more often than hourly for policies relying
on `HOME_DOMAIN` allowlist entries. For domains used only by
`home_domain_resolved`, schedule `stellar-agent counterparty refresh <domain> --profile <name>`
for each domain more often than hourly.

### `stellar-agent counterparty rotate-hmac-key [flags]`

Rotates the key selected by `counterparty_cache_key_id`, the profile's keyring service and account reference for cache authentication.
`stellar-agent profile rotate-counterparty-key <NAME>` writes the same entry (see [profile and governance](profile-and-governance.md)). A different key invalidates existing tags, so listing skips those files. Refresh affected domains with `counterparty refresh <domain>`; `counterparty warm-up` covers the policy candidates described above. The command writes a `keyring_key_written` audit row when the audit key exists and the audit writer is free; otherwise it keeps the new key and logs a warning.

Both commands create the cache directory if it is missing and hold the cache lock while they replace the key. During a refresh they refuse with `counterparty.writer_locked` and keep the key; retry after the refresh. They refuse the reserved places that `counterparty list` refuses, with the same codes.

Key coordinates are configured in [profiles](../profiles.md#migrate-first).

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile whose cache HMAC key to rotate | optional | `STELLAR_AGENT_PROFILE`, else `default` |

```bash
stellar-agent counterparty rotate-hmac-key --profile default
```

## `stellar-agent tx`

Reconciles and clears recorded submissions. The shared submission recorder writes a receipt before sending, so an unconfirmed recorded submission leaves that receipt behind. It also leaves a
spending-window reservation when the policy produced window entries for the
submission. Unlinked window entries hold the operator's caps through their accounting horizon
or, without a time bound, until an operator clears them.
Checked recovery can resolve a managed attempt's exposure earlier. For untimed exposure, it cannot prove non-inclusion; the exposure stays counted until checked inclusion or an operator clear with `--acknowledge --acknowledge-unbounded`.
Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness.
Intents without an authenticated purpose or execution bound never close and count indefinitely.
On standard testnet a pending receipt holds the duplicate check. On mainnet and protected testnet every unresolved source and sequence remains excluded until authenticated checked evidence releases that exact envelope identity.

### `stellar-agent tx status [<HASH>] [flags]`

A receipt records `destination` when all payments share one M address, or for a payment to a C address.
Differing destinations with at least one M address appear in `destinations`, with each payment's zero-based operation index and complete G or M address.
Other receipts omit both fields. Authenticated recovery preserves this display provenance, which authorizes no retry or release.

Asks the endpoint what became of `<HASH>`. A `--business-id` whose operation exposes no
transaction hash shows the state that the wallet stored, without a request. For an ordinary testnet exposure it records a reported
success on the receipt, unless the receipt of an untimed hold already records
another outcome. The remaining reporting-only rules in this paragraph apply to ordinary testnet; mainnet and protected testnet targets follow the recovery rule below. A reported success
writes no submitted row. A reported failure
preserves the existing receipt status. So does a missing transaction while the
endpoint retains the submission's ledger; beyond that retention it marks a
`pending` or `ambiguous` receipt `ambiguous`. No reported answer releases the
reservation. A time-bounded reservation ends at its accounting horizon, which
owes one `submission_accounting_expired` audit event. This is the way out of
`submission.tx_timeout`.

An unlinked reservation without a time bound has no accounting horizon. The classic
envelopes the wallet builds on standard testnet carry no time bound. A standard-testnet
submission whose policy produced window entries therefore keeps its hold open
after a reported success. `tx status` then answers `chain_status: SUCCESS`
with `record.reservation_open: true`. Close the hold with
`stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge --acknowledge-unbounded`.
With a retained receipt, a submission that reserved no spending answers
`record.reservation_open: false`.

| Flag / arg | Meaning | Required | Default |
|---|---|---|---|
| `<HASH>` (positional) | Transaction hash, 64 lowercase hex characters: the `error.details.tx_hash` a timed-out submission reports | one of `<HASH>` and `--business-id` | none |
| `--business-id <ID>` | Business id of the retained operation to report, on either network; with `<HASH>`, both must name the same operation | one of `<HASH>` and `--business-id` | none |
| `--profile <NAME>` | Profile whose submission records and spending window are reconciled | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--output <FORMAT>` | `json`, or `table` for [one line per field](index.md#output-format) | optional | `json` |
| `--retry-recovery` | Start one new bounded evidence run for a stopped mainnet or protected testnet attempt with current protection and verified enablement | optional | off |

Neither selector refuses with `validation.usage_error`, a malformed hash with
`validation.address_invalid`, and a malformed business id with
`validation.business_id_required` or `validation.business_id_invalid`. On
either network the selectors resolve from the authenticated window before
settlement readiness, any client and recovery.
An unknown business id refuses with `operation.unknown`, and a hash of another
operation with `validation.usage_error`. A business id alone targets the
operation's latest exposed classic hash, including after a retry. An operation
with no exposed classic hash, or a compacted one, is reported without the hash
keys (MCP reports them as null) and reads no network.

Every success payload adds `operation`. It is `null` for a hash that no
retained operation exposed. Otherwise it projects the stored
record from one authenticated read after reconciliation: `business_id`,
`state`, `compacted`, `attempts[]` with `index`, `state`, `tx_hash`, `sequence`,
`max_time` and `auth_entry_sha256`, `last_transition` with `kind`, `at_ms`,
`ledger_primary` and `ledger_witness`, `hold.held`, `approval` with the
approval nonce as `id` and its state while awaiting approval, and `result`.
Identity fields are null before exposure and when inapplicable; an x402
attempt has a null `tx_hash`. A compacted record has empty `attempts` and null
`last_transition` and `hold`. The object carries no amounts. It carries no
`next` action and no recovery outcome; the payload's `recovery` field reports
recovery results.

What ordinary testnet reconciliation changes:

- `SUCCESS` reports inclusion. The receipt records the report while conservative accounting continues.
- `FAILED` reports failure and releases no possible spending.
- `NOT_FOUND` reports absence. Sequence and ledger-time observations cannot prove a failed outcome or authorize a refund.

Sequence release, confirmed outcome and budget release require distinct evidence.
Sequence release requires matching verified ledgers with matching close times
strictly beyond the attempt's bound, from the primary endpoint and oracle.
It confirms no outcome, releases no spending budget and admits no successor
under the same business ID.

Confirmed success or failure requires checked agreement from both endpoints.
Checked non-inclusion requires the committed sequence release plus either both
covered lower account sequences or complete paired history coverage.
A successor also requires that checked non-inclusion to reach the receipt.
Bare expiry and `NOT_FOUND`, even from both endpoints, establish none of these releases.

Budget release can follow checked paired non-inclusion before the accounting horizon.
Checked failure releases value and total-budget debits while retaining charged fee.
Accounting expiry leaves the outcome unknown and total-budget debits charged.
Operator clear establishes no chain outcome and grants no retry under the same ID.

On a mainnet profile no single endpoint answer settles a submission. Before
its accounting horizon, a submission with an unknown outcome stays `pending`
with its reservation open, even when the primary endpoint reports `SUCCESS`.
For an authenticated classic attempt, `chain_status` uses the recovery result.
An included decision supplies `SUCCESS` or `FAILED`; proven non-inclusion
supplies `NOT_FOUND`. Without validated cached evidence it shows `UNKNOWN`.
This path sends no additional transaction lookup. A wallet-owned record without a managed attempt also reports `UNKNOWN` until checked recovery; only an unrecorded hash keeps the primary lookup. Only a checked recovery decision settles
the chain outcome. The first automatic evidence run becomes eligible at `(maxTime + 6) * 1000` milliseconds when `maxTime` is neither zero nor `u64::MAX` and the result fits in `u64`.
Otherwise it becomes eligible at `send_by_ms`, the authorization's latest permitted send time.
Status or reconciliation before another command collects the evidence; reaching the eligible time alone does not start a run.
Recovery needs the oracle endpoint recorded by profile enablement.
Inclusion requires matching status, ledger, close time, transaction hash,
envelope and result from both endpoints. Non-inclusion requires each endpoint
to meet the sequence or history coverage bounds. It also takes
the profile's audit writer.

A testnet operation opened with [mainnet-equivalent protections](../profiles.md#provision-a-protected-testnet-profile) uses cached recovery results, even if the profile later switches to standard testnet.
This also applies after compaction replaces the full operation with a smaller retained record.
Checked recovery runs while the profile is protected and its enablement verifies.
Without a checked decision, an attempt reports `UNKNOWN` and `NeedsEvidence`; a compacted record reports `UNKNOWN` without `recovery`.
Stored decisions report `Included` or `NeverApplicable`.
A compacted record opened on standard testnet, or another ordinary testnet hash, keeps the primary lookup.

Ordinary reconciliation leaves a testnet hold pending when stored records, profile settings, or attached oracle evidence indicate protection or cannot rule it out.
A status lookup of a protected or ambiguous unlinked testnet hold never asks the primary and reports `UNKNOWN` without a checked decision.
A dispatch pass still ends a timed hold at its accounting horizon.

The selectors resolve before settlement readiness, so an unknown or
mismatched selector and a selection without an exposed hash refuse or answer
before any enablement check. A target with protected opening requirements,
every mainnet target and a protected testnet target, then reconciles,
recovers and releases only after the profile's enablement verifies, with the
primary and oracle clients built from the profile whose hosts the signed
policy binds. When the signed policy has a
`[protections]` or `[mainnet]` table and the enablement does not verify, for example because the
stored `rpc_url` or `oracle_provider_url` names another host, the verb refuses
with `profile.protections_enablement_invalid` before any endpoint is asked. When
the owner key or the signed policy does not load and the installation holds
an enablement nonce, the verb refuses with that load's code, for example
`policy.engine_unavailable` or `policy.owner_signature_invalid`, before any
endpoint is asked. A profile without an enablement record, because
its verified policy has no `[protections]` or `[mainnet]` table or its installation holds no
enablement nonce, runs none of these steps: the reservation stays as stored,
and the answer uses checked stored evidence, or `UNKNOWN` for a wallet-owned mainnet subject or protected testnet target; any other hash uses the primary lookup. A
protected testnet target under a profile whose current requirements are
standard runs none of these steps either, without the enablement check. Without
an enablement record the verb runs no recovery stage, so `--retry-recovery`
has no effect. Ordinary testnet runs no recovery.

The `recovery` object contains `attempts`, `refusal` and, when present, a
detached `subject`. It is absent only when `attempts` is empty and neither a
subject nor a refusal exists.
Each `attempts` entry identifies an attempt with `operation_id`, `attempt_index`
and `tx_hash`. Its settlement and scheduling fields are `settlement_commit_id`,
`last_reason`, `class`, `earliest_retry_ms`, spent `reservations` and `next_unread`,
with absent optional values serialized as null.
The `result` discriminator and its fields share the entry's level.
`Included` carries `status` and `ledger`. `NeverApplicable` carries `proof`.
`NeedsEvidence` means recovery cannot decide yet: `reason` and `missing` explain the gap, and `next_action` advises how to proceed.
`RetriesExhausted` means automatic runs have stopped; inspect `last_reason`, resolve its cause, then use `--retry-recovery` if eligible.
`refusal` is null or an object containing `code` and `state_unavailable`.

A detached `subject` identifies a wallet-owned mainnet or testnet transaction without a reportable exposed attempt.
It carries `tx_hash`, its flattened result and `sequence_released`.
It can appear even when the operation is retained.
Its optional `settlement_commit_id`, `class` and `earliest_retry_ms` fields are
omitted when absent.

Ordinary status retains an automatic stop until its retry time without
repeating that attempt's evidence requests. Changed configuration can reopen
an explicit stop before exhaustion only when it differs from a saved scan's configuration. See
[recovery scheduling](../maintainers/security-internals.md#operation-records)
for subsequent runs.
`--retry-recovery` starts one new bounded evidence run for an eligible stopped
attempt, including early or after exhaustion. The displayed `next_action` is advice, not the eligibility test.
Stored recovery metadata must be readable, no other evidence run may hold the attempt, and the clock must reach its recorded stop time or, without one, its start time.
A stopped `ClockRegression` state is ineligible.
The requested run uses the first of a fresh allowance of 16 evidence runs, leaving at most 15 automatic runs.
It continues a saved ledger scan only after a request budget, deadline or
interruption stop. It refuses a live lease, unusable metadata or a clock before
the stored stop time (or run start when no stop is stored) with `recovery.retry_refused`.
If the preceding check for releasable reservations lacks evidence, `recovery.needs_evidence` takes precedence over the retry result.
It reads evidence only and never resubmits.

Status for a terminal classic transaction also frees its native hold once both
endpoints report a latest ledger that closed strictly after the envelope's
`maxTime`. This runs on mainnet, and for a protected testnet transaction while
the profile is protected and its enablement verifies. On mainnet, the
reconciliation pass before each value verb does the same for every such transaction and for x402 payments whose signatures expired
on both endpoints, also when no classic recovery work exists. A release never
uses the local clock. An untimed transaction keeps its hold until
`stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge --acknowledge-unbounded`.
A refused release keeps the status answer and reports its code as the
`recovery` `refusal`.

Once the accounting horizon passes, a status lookup admitted to settle, or
otherwise a later dispatch pass, commits the accounting expiry and
projects it onto the receipt. A `pending` or `ambiguous` receipt becomes
`ambiguous`, with `release_code` `submission.accounting_expired` and the
decision identifier as `settlement_decision_id`. A missing receipt is restored
in that form. The chain outcome stays unknown.

Classic envelopes of protected profiles carry a deadline at most 120 seconds after they are
built. The operator's consent covers the stored intent, not one envelope. After
the confirmation the CLI verbs `pay`, `claim`, `trustline` and sponsored
`accounts create` rebuild the envelope from that intent with the account's
current sequence, the fee the verb's `--fee` choice gives now, a new deadline,
and a fresh oracle check, so a slow confirmation does not stale the
transaction. Without `--fee`, all four use the profile's current
`classic_fee_per_op_stroops`, else 100. A rebuilt fee above the intent's fee
bound or the current cap refuses with `fees.percentile_exceeds_cap` before any
signature. Run the command again under the same `--business-id` once the fee
is under the cap, and the consent is reused. The new deadline lies before the
end of the approval's execution window or of the policy decision's authority.
Deadline expiry ends future execution; accounting continues through each
affected spending window. Standard testnet envelopes can carry no bound. A transaction whose deadline passed before signing refuses with
`network.protected_authorization_refused` (`deadline_elapsed`); run the command
again for a fresh envelope. Each protected attempt persists its fixed `send_by_ms`
(`maxTime - 30s`, capped by authority expiry and unchanged across restart). A
send that starts within 30 seconds of the deadline (or at or after `send_by_ms`)
refuses with `network.protected_authorization_refused` (`deadline_within_margin`);
crossing `send_by_ms` before a `TRY_AGAIN_LATER` resend ends the attempt as
`submission.tx_timeout` without another send. A retry in the last 30 seconds of
an approval's execution window gets no usable fresh envelope, so it refuses
`deadline_within_margin` too; once the window ends the business id replays as
`expired`, and the operator requests a new approval by running the command
under a new `--business-id`. A rebuilt transaction that no longer matches the
stored intent, such as a claimable balance whose amount changed, refuses with
`simulation.divergence` before any signature.

A reported failure or missing transaction alone does not release possible spending. See [accounting horizons](../concepts.md#accounting-horizons) for timed exposure's formula and expiry rules.

A reported success time does not backdate accounting. Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. Its window entries remain reserved after every endpoint report, including success, until checked recovery proves inclusion or an operator clears them with `tx receipt clear --acknowledge --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.
An untimed operator clear releases the window capacity of unlinked untimed entries; every operator clear keeps `total_budget` debits charged. Classified bound signed-intent window legs retain their ledger-witness horizon after clear. Intents without an authenticated purpose or execution bound count indefinitely.

Pending spending records retain their authenticated network. A profile whose
network differs cannot reconcile or clear them. A checked independent anchor
records provenance; a bare primary ledger or editable receipt supplies none.

Accounting expiry commits its disposition and audit obligation together. The
`submission_accounting_expired` event records `submission.accounting_expired`,
a decision identifier, and an unknown chain outcome.

Receipt projection follows the commit. A failed receipt write leaves the
committed accounting decision and audit obligation intact. Sequence and time
observations authorize no refund.

A transaction outside endpoint retention remains reserved through its accounting horizon.
Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. Its window entries stay counted until checked recovery proves inclusion or an operator clears them with explicit acknowledgement: `tx receipt clear --acknowledge --acknowledge-unbounded`. After checked inclusion, confirmed debit or fee records age out of their recorded windows.
Classified bound signed-intent window legs retain their ledger-witness horizon after clear.
Intents without an authenticated purpose or execution bound count indefinitely. This rule
also covers immediate send refusals, malformed failure results, and timeouts.

The JSON output carries `tx_hash`, `chain_status`, `ledger`, `record` and
`reservation`. `record` is the wallet's receipt: `envelope_hash`, `status`,
`failure_code`, `release_code`, `ledger`, `source_redacted`, `sequence`,
`submitted`, `reservation_open`, `settlement_evidence`,
`settlement_decision_id`, and `destination`, or `destinations` with one entry
per payment operation, when the receipt holds them. The MCP
`stellar_transaction_status` record carries no destination. `reservation`
names a hold that remains after
reconciliation, `{envelope_hash, operator_required}`. The CLI omits some absent optional fields.
Absent `operation` and optional recovery attempt fields print `null`.
Without a receipt, the CLI omits `record` and MCP returns `record: null`.

Receipt output includes `settlement_evidence: unavailable` and an optional
`settlement_decision_id`. These display fields do not authenticate settlement.

No step of the verb sends the transaction again.

Accounting audit delivery holds the writer's exclusive lock while verifying history, checking the decision identifier, appending and acknowledging. V1 payment simulations can reconcile reservations and deliver owed accounting events.

If the MCP server holds the audit writer, stop it and run status again to deliver owed events and settle the submission.
With settlement enabled, writer contention appears as `recovery.refusal.code: audit.chain_key_unavailable`.
See [status writer acquisition](../maintainers/security-internals.md#what-audit-verify-checks) for when status needs the writer and how unavailable recovery affects its answer.

Exits 0 when the lookup completes, whatever the chain reported; exits 1 when the
profile, the record, or the endpoint could not be reached.

### `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge [flags]`

The output preserves the receipt's `destination` or per-operation `destinations` field.
An orphan restored from an authenticated reservation keeps its payment provenance.
Legacy receipts without provenance omit both fields.

Closes a submission record after reconciling it against the chain. The verb
decides on the chain's latest answer, not on the record as it was left.
`--acknowledge` records the operator's decision; clearing establishes no chain
outcome. A reported failure or missing transaction does not release possible
spending.

The verb first selects its target from local state on either network: the
receipt, the authenticated hold, and an operation in `sent_outcome_unknown`
that an authenticated lookup ties to the receipt because its authenticated
exposure names that receipt's envelope. An operation found by the receipt's
transaction hash alone whose exposure names another envelope stays untouched.
A receipt that disagrees with the transaction recorded for its envelope by
an open hold, accounting expiry or classic operation attempt refuses with
`submission.record_unavailable`.
A window that cannot be read refuses with its submission code. With `--acknowledge`, cancellation preflight runs before
audit writer acquisition, including on interrupted-clear resumes.
A refused preflight leaves the audit log, queued rows, receipt and window unchanged.
State-transition refusals report `submission.record_unavailable`.
Other window failures keep their submission codes.
A `cleared_by_operator` receipt with a retained clear row resumes cancellation
without reconciliation and reports `reservation_released: false`.
The resume refuses with `submission.still_pending` while the time bound of the
operation's attempt is open; an untimed attempt needs `--acknowledge-unbounded`.

The selected exposure's opening protection decides the rest, from the same
selection `tx status` uses. A linked operation gives its stored provenance;
any other mainnet exposure is protected. Any other testnet exposure is
standard only when nothing shows protection: the profile's current
requirements and its stored profile file are standard, the window holds no
operation record, tombstone or approval with protected provenance, no
authorization record without an operation link and no stored recovery subject
of the transaction, and the hold carries no witness anchor. Otherwise the exposure is ambiguous and refused with
`submission.not_clearable` before the enablement check, any client and any
request, whatever acknowledgement flags the call carries; nothing changes. A
re-run under `--acknowledge` whose authenticated audit history holds this
envelope's clear row finishes that clear. The profile's current setting and
the receipt never lower the selected protection.

An authenticated hold without a time bound can apply for as long as its
sequence stays unconsumed, so no endpoint or oracle report settles it. Such a
hold is cleared with `--acknowledge` and `--acknowledge-unbounded` on every
network, whatever its receipt records and whatever the endpoint or the oracle
reported before or during the clear. With `--acknowledge` alone it is refused
with `submission.unbounded_exposure`. The clear row records
`unbounded_exposure: true` before capacity changes, and the clear marks the
hold's entries cleared. The output and the row carry `reservation_released: true`
only when an unlinked untimed window entry stops counting. A hold of bound
signed-intent bookkeeping alone reports `false`: the intent's legs keep their
charge. An endpoint or
oracle that cannot answer still refuses the clear. Outside the resume above, a receipt already
`cleared_by_operator` is refused with `submission.not_clearable`. A receipt
that records `success`, `failed` or `reorged` keeps that record through the
reconciliation. When the endpoint now reports `SUCCESS` for a receipt that
records another outcome, or `NOT_FOUND` below its retention floor, the clear
row's `evidence` records that answer: `submission.reported_success` or
`submission.retention_expired`.

Outside that resume, the record state is evaluated first: a record
recorded as `success`, `reorged` or `cleared_by_operator`, or as `failed`
under a held reservation, is refused with `submission.not_clearable`.
With `--acknowledge`, a `cleared_by_operator` receipt, or an unheld `success` or
`reorged` receipt, linked to a `sent_outcome_unknown` operation whose attempt's
time bound is open refuses first with `submission.still_pending`.
With `--acknowledge`, a terminal receipt
without a hold passes any operation preflight before acquiring the audit writer
to look for an interrupted clear. Acquisition can drain queued rows or return an audit error. Without
a matching row a `success` or `reorged` receipt is refused without
reconciliation, release or marking. A `failed` receipt without a hold proceeds
to the endpoint check. Then the verb asks the endpoint what became of the transaction. A
`SUCCESS` answer, or a `FAILED` answer for a held reservation, is refused with
`submission.not_clearable` and the record is left for `tx status`.
A `FAILED` answer without a held reservation is an unauthenticated report, so
the clear proceeds on the acknowledgement. An endpoint that cannot answer is
refused under the same code: a transaction still in flight is exactly the case
in which an operator's decision can be wrong. An endpoint that answers HTTP 401
or 403 refuses with `network.rpc_credential_refused` instead. For a protected exposure, every
mainnet one and a protected testnet one, the verb first requires the
profile's enablement to verify once the target is selected. Without it, for
example when the signed policy has no `[protections]` or `[mainnet]` table or the stored `rpc_url` or
`oracle_provider_url` names a host the policy does not bind, the verb refuses
with `profile.protections_enablement_invalid` before any endpoint is asked, and
nothing is reconciled, released or written. A profile whose current
requirements are standard cannot pass that check, so a protected exposure
stays uncleared after its profile is switched to standard. The verb then asks the oracle the
enablement binds, first for its network identity and then about the
transaction. An oracle that cannot be reached, or does not answer by the
verb's deadline, refuses with `network.rpc_unreachable`, and the message names
the cause. An oracle that answers HTTP 401 or 403 refuses with
`network.rpc_credential_refused`. An oracle that answers with a network other than the exposure's
chain, or an unsupported protocol, refuses with `submission.not_clearable`. The verb also refuses an
oracle's `SUCCESS`, and its `FAILED` for a held reservation, with
`submission.not_clearable`. A reservation with
a time bound whose receipt is missing is cleared only when the endpoint reports
`NOT_FOUND` and its submission ledger is below the endpoint's retention floor.

State with no authenticated network history requires recovery; editing the
profile or receipt does not migrate it.

Without `--acknowledge` nothing is reconciled or written, and the verb exits 1
with `submission.acknowledgement_required`. The message names the next step,
computed from the record. The clear takes the time bound from the open hold,
then the latest accounting expiry, then the exposed classic attempt.
Each counts as sent regardless of the receipt's submitted mark or the operation's state.
Only when the verified window records none of these does the receipt supply the bound and sent mark.

On either network, a recorded zero bound requires `--acknowledge-unbounded` beside
`--acknowledge`. Without a window record, a protected exposure needs both flags
for a sent `pending`, `ambiguous` or `failed` receipt without a time bound.
This states that the transaction can still apply and its unlinked untimed window entries stop counting.
The clear row records `unbounded_exposure: true`. Otherwise, while the bound of a
sent `pending`, `ambiguous` or unheld `failed` receipt is still open, wait for it to
pass or run `tx status`. The same applies to a hold without a receipt.
Every other record takes `--acknowledge`. So does an `ambiguous` receipt without a
hold that carries the accounting expiry of the verified window: it clears without a wait.

With `--acknowledge`, after any operation preflight, the verb takes the audit writer, restores a missing
receipt from its reservation, reconciles the submission the way `tx status`
does, and decides:

| After reconciliation | Result |
|---|---|
| The reconciled outcome could not be recorded on its receipt | Refused with `submission.record_unavailable`, naming the receipt-store error. Run `stellar-agent tx status` again. |
| The receipt disagrees with its reconciliation or with the verified accounting decision | Refused with `submission.record_unavailable`. Run `stellar-agent tx status` again. |
| For an ordinary testnet exposure, a reconciliation read of the endpoint failed, a ledger-time read failed for a sent submission whose hold or receipt carries a time bound, and the reservation stood | Refused with `network.rpc_unreachable`, or with `network.rpc_credential_refused` for an HTTP 401 or 403 answer. Nothing changes. |
| An authenticated hold without a time bound, whatever its receipt records, without `--acknowledge-unbounded` | Refused with `submission.unbounded_exposure`. Pass both acknowledgement flags to clear and record the exposure. |
| An authenticated hold without a time bound, with both acknowledgement flags | The receipt is cleared and the hold's entries marked cleared, whatever the endpoint or the oracle reported. Unlinked untimed window entries stop counting; bound signed-intent legs stay charged. A receipt that records an outcome keeps it until the clear, and an endpoint answer reconciliation did not record is the row's `evidence`. |
| Authenticated accounting expiry, identified by its decision identifier. | Accounting expiry leaves the chain outcome unknown. Its audit event uses the authenticated decision identifier. The expiry commits the accounting disposition before the clear, and the clear row records the acknowledgement. |
| For a protected exposure, a sent `pending`, `ambiguous` or `failed` receipt without a time bound and with no window record, without `--acknowledge-unbounded` | Refused with `submission.unbounded_exposure`. |
| On either network, an exposed classic attempt supplies a zero bound in any operation state, without `--acknowledge-unbounded` | Refused with `submission.unbounded_exposure`, whatever time bound the receipt records. |
| A sent transaction whose bound remains open on this host's clock, with a `pending` or `ambiguous` receipt or an unheld `failed` receipt | Refused with `submission.still_pending`, naming the time bound. Nothing changes. If the window records the transaction while the clear runs, the clear refuses with the same code. |
| `ambiguous` without evidence (retention window closed), `ambiguous` with a `release_code` the spending window does not bear out, `pending` or unheld `failed` with a passed time bound or none, or `pending` or `failed`, never sent and with no window record, each with the required acknowledgement flags | The receipt is cleared. A bounded hold keeps counting through its accounting horizon, so the output and the row carry `reservation_released: false`. |

Every oracle read of the verb ends by one deadline: the profile's
`submit_timeout_seconds`, counted from before the verb's first endpoint
request. A timeout no deadline can represent refuses with
`validation.config_invalid` naming `submit_timeout_seconds` before the verb
opens the receipt store or sends a request. For a protected exposure the pre-check sends three kinds of request.
It sends `getTransaction` to the primary endpoint, then `getNetwork` to the
oracle, retried until the deadline, then `getTransaction` to the oracle. The
oracle must report the exposure's chain: mainnet, or testnet under the
protected protocol rule. Reconciliation sends no chain request for a protected
exposure, so every oracle failure refuses before the acknowledgement. An
identity read that fails or times out reports `network.rpc_unreachable`, and
so does an oracle `getTransaction` past the deadline. An identity the oracle
reports but the wallet refuses reports `submission.not_clearable`.

For a protected exposure, reconciliation settles no chain answer, so the clear row carries
no `evidence`. Before the accounting horizon a `pending` receipt stays
`pending`. A `failed` receipt keeps its failure when the endpoint now reports
`SUCCESS`.

During reconciliation, `SUCCESS` on a bounded hold prevents operator clear, and
`FAILED` retains exposure. A passed execution bound does not lift the refusal
of an endpoint or oracle `FAILED` for a held reservation. An eligible clear
after the bound preserves the accounting horizon.

Where the profile has an audit writer, the check for an earlier clear row reads
the retained audit history. A history that cannot be read refuses with the
verifier's code, such as `audit.chain_broken` for a broken chain, before the
clear row is written. The receipt stays as it is. A synthesized profile with no
audit writer skips the history lookup and marks the receipt cleared without
writing audit rows.

A clear preserves the receipt as `cleared_by_operator` and leaves any pending
value-action row owed. Spent approval stays spent, and deferred consumption stays
owed. Total-budget debits remain charged.
Unlinked untimed window entries stop counting. Bounded entries retain their accounting horizon.
Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness.
Intents without an authenticated purpose or execution bound never close and count indefinitely.
An untimed clear records acknowledgement that execution remains possible.
Clearing establishes no chain outcome and does not revoke signed bytes.

On either network, a linked `sent_outcome_unknown` operation becomes `cancelled` after
the receipt mark. The same operation commit records the last exposed attempt's
native release of class `unknown`. Cancellation ends that business operation
permanently and grants no retry under its business id. Clearing proves no
sequence release; checked recovery of the unknown exposure through `tx status`
or `stellar_transaction_status` remains available without changing the
`cancelled` state or business history.
A timed exposure uses `CloseTime(max_time * 1000)`; an untimed exposure uses `Always`.
A timed native release needs an observation at or past that close-time bound
before its reserved stroops stop counting.
The operation record remains, and its business id grants no retry.
A clear leaves operations in other states unchanged.
A receipt for an older attempt of a currently unknown operation fails cancellation
preflight with `submission.record_unavailable`. Cancellation requires the current attempt.

The clear row is written before the checked accounting transition and the
receipt mark. Operation cancellation follows the mark.
If cancellation fails, rerun with `--acknowledge` and, when untimed,
`--acknowledge-unbounded` to finish it.
The rerun performs no second accounting release or `submission_receipt_cleared` append.
A failed window generation commit can leave an `operation_transition` row.
A retry uses a fresh `CommitId`; the uncommitted row establishes no cancellation or release.
State-transition refusals report `submission.record_unavailable`.
Other window failures keep their submission codes.
Transition audit append failures keep `audit.append_failed`.
Cancellation reports `audit.chain_key_unavailable` for a missing or poisoned writer.
A clear of an untimed
hold stopped after its accounting transition leaves no hold to reconcile. The
re-run, with both acknowledgement flags, finds the latest clear row with
`unbounded_exposure: true` in the audit history, marks the receipt and reports
the `reservation_released` value that row records. It needs no window entry, so
it also completes after pruning removed the entries the clear marked.
A `success`, `failed` or `reorged` receipt resumes before reconciliation.
For an exposure with established opening protection (a linked operation,
Mainnet, or ordinary Testnet), a `pending` or `ambiguous` receipt re-run first
passes endpoint and orphan-retention checks. Protected exposures also require
the oracle check; any of these checks can refuse the re-run.
A recovered receipt that records `success` resumes its interrupted clear
without them.

An unlinked Testnet exposure whose origin is ambiguous follows a separate
resume path under `--acknowledge`.
After target selection, it finishes a clear whose row the authenticated
audit history holds for this envelope, before the enablement check, client
construction, or any endpoint or oracle request.
The operation preflight and audit-history read precede completion and can
refuse it. A recorded unbounded clear also requires `--acknowledge-unbounded`;
without a matching clear row, the call refuses with `submission.not_clearable`.

| Flag / arg | Meaning | Required | Default |
|---|---|---|---|
| `<ENVELOPE_HASH>` (positional) | Envelope hash of the submission, 64 lowercase hex characters: `tx status` reports it as `record.envelope_hash` | yes | none |
| `--profile <NAME>` | Profile whose record and spending window are cleared | optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--acknowledge` | Record the operator's decision to clear, and reconcile before clearing; clearing establishes no chain outcome | yes | `false` |
| `--acknowledge-unbounded` | Accept that this untimed transaction can still apply after its unlinked untimed window entries stop counting against windowed limits. Bound signed-intent legs and total-budget debits stay charged | For untimed holds and untimed exposed attempts in any operation state on every network. For a protected exposure without a window record, also for a sent `pending`, `ambiguous` or `failed` receipt without a time bound. Also required to resume an untimed clear | `false` |
| `--output <FORMAT>` | `json`, or `table` for [one line per field](index.md#output-format) | optional | `json` |

`--acknowledge` is required because the wallet cannot establish what became of
the transaction: clearing is the operator's judgment, made from a block
explorer or a second endpoint.

The receipt is marked `cleared_by_operator`, not removed, so the envelope keeps
its idempotency anchor: a byte-identical resubmission of those exact bytes is
still identified. That costs nothing in practice, because a follow-up runs a
fresh simulate whose fee moves the bytes. An audit row names the state the clear
replaced and any accounting disposition.

### After a network outage

An outage that interrupts submissions leaves their records standing. Two things
reconcile them:

1. Wait: Every value verb reconciles the oldest open reservations before its
   own policy gate, once they are five minutes old and the chain can answer for
   them. Typically there are none and the verb costs nothing extra.
2. Ask: `tx status <HASH>` reconciles one submission by name, with no waiting
   period.

Unlinked bounded window entries count through their accounting horizon unless checked recovery settles them earlier.
Unlinked untimed exposure has no accounting horizon. Checked recovery cannot prove its non-inclusion. Its entries count until checked recovery proves inclusion or the operator clears the receipt with
`stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge --acknowledge-unbounded`.
After checked inclusion, confirmed debit or fee records age out of their recorded windows.
Classified bound signed-intent window legs retain their ledger-witness horizon after clear.
Intents without an authenticated purpose or execution bound count indefinitely.

While an earlier mainnet or protected testnet owner remains unresolved, or while a standard testnet receipt remains pending, another transaction at the same source and sequence is refused with
`submission.tx_already_submitted`. That refusal is what stops a double payment:
at most one transaction per source account and sequence can ever apply, and the
wallet cannot tell whether the first one did. Rebuilding with a different fee
does not get around it, and is not meant to. Under a policy with a stateful
criterion, a resend of the same signed bytes is refused the same way even
when the receipt is gone, because the spending window still holds them. No
recovery path sends a transaction again.

## Related pages

- [CLI reference index](index.md)
- [Concepts](../concepts.md)
- [Protocols](../protocols.md)

### Mainnet receipt finality and sequence ownership

For `pay`, `claim`, `trustline` and sponsored `accounts create`, including their direct MCP commits and toolset payment commits, a primary SUCCESS is an observation. CLI exit 0 and MCP `ok:true`, transaction hash and ledger retain their transport meaning. The receipt stays Pending without a final ledger and the operation remains outcome unknown until checked paired evidence establishes the outcome. Preparation alone neither signs nor submits.

A new operation at an unresolved source and sequence refuses before signing with `submission.tx_already_submitted`. `error.details.tx_hash` names the blocking transaction, including an owner whose receipt was never written. The refusal supplies no losing envelope hash, retry hint or execution bound. Inspect that blocking hash with `stellar-agent tx status <HASH>` or `stellar_transaction_status`. Another source or sequence remains eligible under existing authorization and budget checks.

Status reports `UNKNOWN` for every wallet-owned mainnet subject without a checked decision, even without enablement or retained attempts. Recovery still requires verified enablement, its existing due time and matching paired evidence. Missing authenticated history retains the hold and requires recovery of that evidence. Operator clear permanently cancels its business operation; checked recovery of its unknown exposure remains available without permitting retry under that business ID. Neither clear nor accounting expiry proves sequence release. A sequence-only release creates no outcome or refund. Standard-testnet behavior and feature-off mainnet refusal are unchanged.
