# CLI reference: DeFi and the channel pool

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This page documents the `stellar-agent` commands for DeFi venues (`vault` for DeFindex, `trade` for Soroswap) and the channel-account pool subcommands `pool init`, `pool list`, and `pool status`.

The binary is `stellar-agent`. Under the `stellar-cli` external-binary plugin convention it is also reachable as `stellar agent ...`. See [the CLI reference index](index.md) for installation, the JSON envelope shape, and the global flags referenced below.

Every command emits a JSON envelope on stdout by default and returns exit code `0` on success, `1` on any error.

## Shared behavior across the DeFi commands

`vault deposit`, `vault withdraw`, and `trade` are all signing commands. Each one, before it signs anything:

1. Loads the named profile (`--profile`, else `STELLAR_AGENT_PROFILE`, else `default`) and resolves the CAIP-2 chain id, RPC endpoint, and network passphrase from it. A halted profile refuses after this load, and a protected testnet profile refuses with `profile.protected_writes_unavailable`.
2. Refuses a mainnet profile with `network.mainnet_write_forbidden`, before the keyring, the signer, and any RPC call.
3. Pins the target contract by WASM hash so the address you name actually runs the code the wallet expects. `--secondary-rpc-url` or the profile's `secondary_rpc_url` supplies the secondary endpoint. `vault` requires it. Before policy evaluation it verifies the vault WASM hash on both endpoints and compares what both report about the vault. `trade` verifies the router WASM hash inside the adapter, after policy evaluation and the signer load, and requires both endpoints for the cross-check.
4. Evaluates the operator policy engine for the corresponding tool descriptor. A `Deny` decision refuses with `policy.deny.<code>`. A `RequireApproval` decision refuses with `policy.approval_required`. Neither the CLI nor the MCP server has an approval path for these verbs: the MCP tools refuse the same decision with `policy.approval_required_unsupported`. A policy engine that is configured but cannot be built refuses with its own code, such as `policy.engine_selection_unsigned`, or with `policy.engine_unavailable`. The value-moving operation never runs permissively. After the policy gate and before the signer load, each command acquires the audit writer.
5. Loads the signing key from the OS keyring entry named by the profile, then signs and submits through the venue adapter. Signing requires a secondary endpoint on the same network and on a host other than the primary's; absence refuses with `smart_account.ledger_witness_unavailable`. Endpoint disagreement beyond two ledgers refuses with `simulation.divergence.ledger_skew`. The simulated ledger height must lie between the lower observation minus two and the higher observation plus two, inclusive. A height below this range permits one unsigned re-simulation against the same pair. A height above it, or a replacement outside it, refuses with `simulation.divergence.ledger_skew`. Recovery runs within the same pre-submit deadline.

These commands do not accept `--output`; they always emit JSON. The `pool` subcommands accept `--output` (`json` or `table`).

### Network constraint

The default network is testnet (`stellar:testnet`). `vault deposit`, `vault withdraw`, `trade`, and `pool init` refuse a mainnet profile with `network.mainnet_write_forbidden` before signer access and any RPC call. Of the `pool` commands, only `pool init` signs. It also refuses protected testnet before taking the lock. Per-network contract pins constrain the DeFi commands as well. Soroswap pins a different router per network, and `trade` signs against the testnet router. The DeFindex vault WASM hash is identical on testnet and mainnet. Friendbot funding remains testnet-only. For the contract-pinning and venue model, see [Protocols and venues](../protocols.md).

## `stellar-agent vault deposit`

Deposit assets into a DeFindex vault through the wallet smart-account. Venue: DeFindex.

Before any request, the command refuses an amount, a source address, a chain id or a secondary endpoint that cannot work. No amount may be negative, and at least one `--amounts-desired` entry must be positive. A zero beside a positive amount goes to the vault, and the simulation decides. A secondary endpoint on a mainnet host refuses with `network.mainnet_write_forbidden`. The wallet knows a mainnet host by its URL pattern only.

The ordered trust gate is: (1) verify the vault WASM hash; (2) read the upgradable flag, the four role addresses and the assets with their strategies in one request to each endpoint, refuse an answer that does not name the pinned WASM hash as step 1 does, compare both answers (else `vault.rpc_divergence`), compute the self-managed or delegated management mode, and validate the amount lengths against the asset count (else `vault.asset_count_mismatch`); (3) detect Blend-backed strategies; (4) evaluate the operator policy; (5) evaluate the upgradable flag in light of the management mode. The wallet reads the vault again from both endpoints before it signs, because its manager can change it in between. It refuses when the assets or their order differ from those of the first inspection, and the refusal names the assets that the second read reports. After this refusal of changed assets, do not repeat the command with the same amounts, because each amount belongs to the asset at its position. Check the assets of the vault with a source other than these two endpoints. Then get new amounts and a new consent for them.

Each answer must itself name the pinned WASM hash, because the vault can be upgraded after step 1. Other code is refused without a retry. Both endpoints must report the same flag, the same four role addresses, and the same assets and strategies in the same order. After a disagreement the wallet waits one ledger, about 5 seconds, and asks both once more. If they still differ, it refuses with `vault.rpc_divergence` and names what differs. The first inspection and the second read apply the same rule and the same code. The comparison has three limits:

- Two endpoints under one control can lie together. Use endpoints of two independent operators. `--secondary-rpc-url` and the `secondary_rpc_url` of the MCP tools replace the second endpoint of the profile for one call, so the comparison does not help against a caller who also controls the first endpoint.
- Agreement does not freeze the vault. Its roles, strategies or code can change after the last read.
- Two honest endpoints at different ledgers can refuse a call that works a moment later.

The profile's `submit_timeout_seconds` (60 seconds when unset) bounds each phase separately: the inspection, the second read, the steps before the send, and the send together with the confirmation poll. The wallet caps it at 500 seconds: the signed authorization lasts 100 ledgers of about 5 seconds. Faster ledgers end the authorization earlier. The send and the poll share one deadline, so a slow send leaves less time for the poll.

By default a vault whose upgradable flag is `true` is refused with `vault.upgradable_refused`. Pass `--override-upgradable` to proceed; the submission then logs one `vault.upgradable_override` warning on stderr. The override adds no audit-log row of its own.

A self-managed vault, one where the depositor holds every fund-affecting role (Manager, with no separate third-party emergency or rebalance manager), is exempt from the upgradable refusal. The refusal guards against a third-party manager swapping the vault implementation under the depositor; when the depositor holds those roles, an upgrade requires their own key, so the guard does not apply. For a self-managed vault the refusal never fires and `--override-upgradable` is ignored. All other management modes are subject to the refusal and its override.

`--amounts-min` is required. Omitting it is a structural pre-sign refusal. There is no implicit "no minimum". A value of `0` per asset means no slippage protection on that asset, which you opt into explicitly.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile to load | Optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--vault <C-strkey>` | DeFindex vault contract address | Required | none |
| `--from <C-strkey>` | Wallet smart-account address submitting the deposit | Required | none |
| `--amounts-desired <i128>...` | Desired deposit amount per asset, in declaration order (no negative value, at least one positive) | Required | none |
| `--amounts-min <i128>...` | Minimum accepted amount per asset (same length as `--amounts-desired`); `0` disables slippage protection on that asset | Required | none |
| `--invest` | Auto-invest immediately after deposit | Optional | `false` |
| `--override-upgradable` | Proceed on an `upgradable:true` vault that is not self-managed; logs a `vault.upgradable_override` warning | Optional | `false` |
| `--secondary-rpc-url <URL>` | Second RPC endpoint for the comparison of the vault (WASM hash, flag, roles, assets, strategies) and the ledger observation of signing | Required, here or in the profile | profile `secondary_rpc_url`, else the command refuses before any request |

Example:

```bash
stellar-agent vault deposit \
  --vault CVLT...WXYZ \
  --from CABC...WXYZ \
  --amounts-desired 1000000000 \
  --amounts-min 900000000 \
  --profile default
```

## `stellar-agent vault withdraw`

Withdraw assets from a DeFindex vault by redeeming shares. Same venue, signing posture, early refusals, time bounds, and five-step trust gate as `vault deposit`.

`--min-amounts-out` is required. Omitting it is a structural pre-sign refusal.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile to load | Optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--vault <C-strkey>` | DeFindex vault contract address | Required | none |
| `--from <C-strkey>` | Wallet smart-account address submitting the withdrawal | Required | none |
| `--shares <i128>` | Number of vault shares to redeem (raw on-chain value) | Required | none |
| `--min-amounts-out <i128>...` | Minimum amount to receive per asset (one or more values) | Required | none |
| `--override-upgradable` | Proceed on an `upgradable:true` vault that is not self-managed | Optional | `false` |
| `--secondary-rpc-url <URL>` | Second RPC endpoint for the comparison of the vault (WASM hash, flag, roles, assets, strategies) and the ledger observation of signing | Required, here or in the profile | profile `secondary_rpc_url`, else the command refuses before any request |

Example:

```bash
stellar-agent vault withdraw \
  --vault CVLT...WXYZ \
  --from CABC...WXYZ \
  --shares 5000000 \
  --min-amounts-out 4500000 \
  --profile default
```

## `stellar-agent trade`

Swap tokens via the Soroswap router (`swap_exact_tokens_for_tokens`) through the wallet smart-account. Venue: Soroswap.

The router address and WASM hash are the testnet pins, because a mainnet profile is refused before any RPC call. The adapter's trust gate runs the venue allowlist check, the two-RPC router WASM-hash pin, and an on-chain `router_get_amounts_out` slippage re-check immediately before signing.

Swaps require standard testnet. Before the policy or any request, the wallet checks the source, amounts, path, any supplied deadline and both RPC targets. After settling open reservations, the wallet sets an omitted deadline 300 seconds ahead, before checking the router pin. The router pin, fresh quote and authorization count share one `submit_timeout_seconds` budget. The wallet bounds that budget and the submission timeout by 500 seconds and the remaining time to the swap deadline. The send and confirmation poll share a fresh budget of that same capped duration. Near the swap deadline, a sent swap can return `submission.tx_timeout` before the full profile timeout elapses. Check the transaction hash before retrying.

`--amount-out-min` is an absolute minimum-output floor in base units, not a slippage percentage. You supply the concrete floor; the command does not derive one for you.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile to load | Optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--from <C-strkey>` | Wallet smart-account address submitting the swap | Required | none |
| `--amount-in <i128>` | Exact input token amount in base units | Required | none |
| `--amount-out-min <i128>` | Minimum output amount, as an absolute floor (not a percent) | Required | none |
| `--path <ASSET>` | One swap-path element; repeat the flag to build the path. First element is the input token, last is the output token. The path is validated to have at least two and at most five elements before signing. Each value is a C-strkey, `native`, or `CODE:ISSUER` | Required | none |
| `--deadline <UNIX_SECS>` | Swap deadline as a Unix timestamp in seconds; refused when at or before the current time or more than 3600 seconds (1 hour) in the future | Optional | `now + 300s` |
| `--secondary-rpc-url <URL>` | Second RPC endpoint for the two-RPC router WASM-hash cross-check and the ledger observation of signing | Required, here or in the profile | profile `secondary_rpc_url`, else the command refuses before any request |

Example:

```bash
stellar-agent trade \
  --from CABC...WXYZ \
  --amount-in 10000000 \
  --amount-out-min 9800000 \
  --path native \
  --path CTKN...WXYZ \
  --profile default
```

There is no separate `quote` subcommand in this alpha; price discovery happens inside `trade` via the on-chain `router_get_amounts_out` re-check at signing time.

## `stellar-agent pool`

The channel pool is a set of channel accounts derived from a single pool master seed, used to submit transactions concurrently. It is not a DeFi venue. Channel accounts derive deterministically at `m/44'/148'/<index>'`. The pool master seed lives only in the OS keyring; channel private keys are never persisted and are re-derived on demand.

### `stellar-agent pool init`

Create `N` channel accounts through a single CAP-33 sponsored-reserve
transaction. The funder sponsors their reserves and pays the fee: the profile's
`classic_fee_per_op_stroops` (default 100) once per operation, three operations
per channel, so each channel costs 300 stroops at the default. A per-operation
fee whose total does not fit the transaction's fee field refuses with
`validation.fee_total_overflow` before anything is built, signed, or sent.
Each account starts with zero balance, so initialization has no transferred-balance
legs or spending-cap entries. A receipt and a pending audit row record the
transaction before transmission. Confirmation records the receipt and writes
the `channel_pool_initialised` event.

The funder signer comes from the keyring. The profile must have its audit chain key, which `profile init` creates; the command acquires the audit writer before generating the pool seed or submitting the transaction. It persists the seed in the keyring and a public `[pool_initialization]` checkpoint in the profile before any send. The profile stores channel identities and submission hashes, never seed bytes. Persistence patches only the pool keys (`pool_master_key_id`, `[pool_initialization]`, `[pool_config]`); other stored values are preserved and environment overrides remain transient.

`pool init --resume` loads the saved seed and verifies that it derives the recorded channels. When all channel accounts exist, it completes config and audit persistence without another send. An attempt the durable send barrier proves unsent is retired, with one `submission.not_transmitted` row when its `pool init` pending row is still open, and retried with the same keys and a distinct attempt memo. An endpoint failure report, an unknown outcome, or a partial account observation remains pending and leaves the checkpoint unchanged. `pool status` names the transaction hash and completion command. A repeated resume of a completed pool returns its channel summary and the `note` of the success result.

A sent creation the endpoint reports as failed, or whose outcome is unknown, holds resume there: that is the state where a second envelope could create the channels twice. An endpoint failure report is unauthenticated, so it releases nothing. Releasing it takes the operator's decision, recorded by `tx receipt clear <ENVELOPE_HASH> --acknowledge`; clearing establishes no chain outcome. `pool status` names that command in the pending checkpoint's `clear_with` field. The clear reconciles first and writes its clear row before it marks the receipt. The creation envelope carries no time bound, so the clear does not wait on one. Resume retries, with the same channel keys and the next attempt memo, only when the verified audit history holds that clear row; a receipt status alone authorizes no send. `--force` is not an escape from this state: it replaces the seed.

`--size` must be in `1..=19`; the funder plus the channels must fit the 20-signature cap. Size and existing-pool refusals use `internal.unexpected_state`, with the pool reason in the message. Recovery-checkpoint failures use `submission.record_unavailable`. A pool state that cannot be saved to the profile file reports `io.profile_save`; the message names the kind of the I/O error. A checkpoint that the profile file refuses keeps the code of that refusal: `profile.busy` while another command changes the file, `profile.deletion_pending`, or the load code of the file. Keyring and network failures retain their typed codes when available.

After checking size, `pool init` checks the profile before creating or taking the advisory lock at `profiles/<name>.pool-init.lock`. This applies to fresh runs, `--resume` and `--force`. Mainnet returns `network.mainnet_write_forbidden` and protected testnet returns `profile.protected_writes_unavailable`.

The command reloads and checks the profile under the lock in case it changed. The lock file stays on disk. A second run that passes the profile checks while the lock is held refuses with `submission.record_unavailable` and `another pool initialization is running`.

An existing pool seed requires `--force` for replacement. Replacing a completed pool's seed makes its channels, and any XLM they hold, unreachable through that seed. While initialization is pending, `--force` refuses: use `--resume` to complete it. An ambiguous keyring existence probe also refuses replacement.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--size <N>` | Number of channel accounts to create (`1..=19`) | Required for a new initialization | none |
| `--timeout-seconds <N>` | Deadline for the endpoint identity check and, separately, for confirming the creation transaction | Optional | `120` |
| `--resume` | Complete pending initialization using the saved seed; excludes `--size` and `--force` | Optional | `false` |
| `--profile <NAME>` | Profile for the funder key and RPC endpoint | Optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--force` | Replace a completed pool seed; refuses while pending | Optional | `false` |
| `--output <FORMAT>` | Output format: `json` or `table` | Optional | `json` |

Example:

```bash
stellar-agent pool init --size 5 --profile default
```

The success result reports the channel count, the channel records (BIP-44 index plus public G-strkey), a redacted transaction hash when a submission was recorded, the confirmation or account-observation ledger, a redacted funder address, and the keyring service and account where the master seed is stored. Its `note` says that a channel starts without XLM and cannot pay a transaction fee until someone sends XLM to it. No seed bytes appear in the output.

The profile's per-operation fee is capped before a sending path obtains its
unvalued witness. The total fee is that fee times three operations per channel.
On a fresh run, the cap and `validation.fee_total_overflow` checks precede the
funder identity load and any `[pool_initialization]` checkpoint.

The fresh identity load verifies the enrolled funder before RPC. Seed recovery
and receipt settlement on resume precede the fee check. The funder read and
witness precede the signer load that sends, including on retries.
The witness compares the funder and every channel observed absent on the primary.
A disagreement refuses `simulation.divergence`; an unavailable required oracle
refuses `network.witness_unavailable`. Credential refusals retain their own code.

A fresh witness refusal leaves a resumable checkpoint. Every refusal that leaves
a checkpoint carries `error.details.resume_with` with the resume command.
Resume rechecks the fee, funder, and witness.
An over-cap retry consumes no attempt. A witness refusal after retry admission
leaves the incremented attempt persisted, with its prior submission cleared.
The next resume uses that attempt.

A sending result includes `cross_check`, and both submission rows carry a passed
witness. A resume that finishes without signing obtains no witness and checks
no cap. The result has no `cross_check` field.

### `stellar-agent pool list`

List every pool channel with its BIP-44 index, public G-strkey, and live on-chain sequence number (fetched per channel). Read-only. Requires an initialized pool; otherwise it refuses with `error.code` `internal.unexpected_state` and the message `pool.not_initialised:`. A channel whose sequence fetch fails omits the `sequence_number` field for that channel (no value emitted) rather than failing the whole command.

The output includes a note that the sequence numbers were read from the network.

With `--output table`, the command prints a header and one line per channel, then the pool size and the note. A sequence number that could not be read prints as `-`.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile to load | Optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--output <FORMAT>` | Output format: `json` or `table` | Optional | `json` |

Example:

```bash
stellar-agent pool list --profile default
```

### `stellar-agent pool status`

Report pool utilization: `initialised`, `pool_size`, `free`, and `in_flight`. Read-only and makes no network call; it reads the persisted pool config and initialization checkpoint. While initialization is pending, `initialised` is false and `pending` carries the channel count, seed readiness, transaction hash when recorded, and `resume_with` command. A pending checkpoint whose receipt is ambiguous or failed also carries `clear_with`, the acknowledgement command resume requires before it will retry. In a fresh CLI invocation `free == pool_size` and `in_flight == 0`. The result carries a note that `free` and `in_flight` reflect the persisted config of a stateless process, not a live allocator; do not read `in_flight: 0` as "safe to flood".

With `--output table`, the command prints one `name: value` line per field. The fields of `pending` print as `pending.<key>`, and a null value prints as `-`.

| Flag | Meaning | Required | Default |
|---|---|---|---|
| `--profile <NAME>` | Profile to load | Optional | `STELLAR_AGENT_PROFILE`, else `default` |
| `--output <FORMAT>` | Output format: `json` or `table` | Optional | `json` |

Example:

```bash
stellar-agent pool status --profile default
```

## Related pages

- [CLI reference index](index.md): installation, the JSON envelope, and global flags.
- [Protocols and venues](../protocols.md): the contract-pinning model and supported DeFi venues.
