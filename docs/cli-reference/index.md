# CLI reference

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

`stellar-agent` is a self-custodial Stellar wallet for AI agents. It builds, signs, and submits transactions on testnet under a policy engine, an operator-approval spine, and a tamper-evident hash-chained audit log. On mainnet it admits `pay`, `claim`, sponsored `accounts create`, and `trustline` after setup.

This page covers the conventions shared by every command: how the profile and network are resolved, the signer-source flags, the JSON output envelope and exit codes, and [mainnet write behavior](#mainnet-write-behavior). Each command group is documented on its own page, linked from the [command index](#command-index) below.

For the concepts referenced here (profiles, the policy engine, the approval spine, the audit log, context rules), see [concepts](../concepts.md). For which commands need only a classic keyring key versus a deployed smart-account contract, see [the two account models](../concepts.md#two-account-models).

## Invocation

The binary is installed as `stellar-agent` on your `PATH`. It is also discoverable as a `stellar-cli` plugin, so when `stellar` is installed it can be invoked as:

```bash
stellar agent <command> ...
```

Both forms run the same binary. The examples in this reference use the direct `stellar-agent` form.

Run `stellar-agent --help` for the live subcommand list, or `stellar-agent <command> --help` for a group's flags.

### Availability

The wallet is a public alpha; prebuilt binaries are published on the GitHub releases page for each tagged release, and 36 of its 37 workspace crates are published on crates.io. The unpublished one, `stellar-agent-smart-account-acceptance`, holds live acceptance tests only. While only prerelease versions are published, the version must be spelled out: a bare crate name matches stable versions only. The ways to install are:

- `cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.2`: downloads the prebuilt GitHub release archive, resolved through crates.io. The archive is `stellar-agent-<version>-<target>.tar.xz`, or `.zip` on Windows. It holds one executable under two names, `stellar-agent` and `stellar-agent-mcp`; binstall installs `stellar-agent`. With the strategy flag, binstall fails on a host for which no release archive exists; see [Prebuilt binaries](../getting-started.md#prebuilt-binaries-cargo-binstall) for the release targets.
- `cargo install --locked stellar-agent-cli@0.2.0-alpha.2`: builds from the published sources with the `Cargo.lock` published in the crate and installs the binary `stellar-agent`.
- Building from a clone of the release tag with `cargo build --release --locked`, which writes `target/release/stellar-agent`.

The same executable runs the MCP server as `stellar-agent mcp serve`, and under the file name `stellar-agent-mcp`. MCP client stanzas that start `stellar-agent-mcp` need a copy of the executable under that name; [Prebuilt binaries](../getting-started.md#prebuilt-binaries-cargo-binstall) shows the copy command.

## Global conventions

The top-level command accepts `-h`/`--help` and `-V`/`--version`. A build with the `mainnet-write` feature, the default, admits the mainnet operations below. The second line of `--version` and `-V` output, `STELLAR_AGENT_BUILD_MAINNET_WRITE=off` or `=on`, reports the compiled feature state. Network selection, the profile, RPC URLs, and the signer source are declared per subcommand. The recurring flags below have the same meaning everywhere they appear; the per-group pages reference this section rather than restating them.

### Profile

`--profile <NAME>` selects the [profile](../concepts.md). A profile is the per-environment TOML config that binds a CAIP-2 chain, an RPC endpoint, keyring entry references, thresholds, and the active policy engine. A profile names keyring entries instead of holding keys. An endpoint URL can still embed a credential.

The effective profile name is resolved in this order:

1. An explicit `--profile <NAME>` flag.
2. The `STELLAR_AGENT_PROFILE` environment variable.
3. The literal `"default"`.

A mainnet profile or a protected testnet profile loads only through `--profile <name>`. `STELLAR_AGENT_PROFILE` never selects one, and a protected `default.toml` needs `--profile default`. Keep the filename: its identity is bound to its keyring entries.

Some commands take the profile as a positional argument instead of a flag (the `profile` group itself); those cases are noted on their page.

The selected name must also be the name the profile file carries. Every command that loads a profile compares the selected name against the one derived from the file's `policy_owner_key_id.service`, and refuses with `profile.name_mismatch` when the two disagree, as they do for a `<name>.toml` copied or renamed from another profile. The refusal names the offending field without its value or either profile name; recover with `stellar-agent profile init --profile <name>`, or by correcting that field to `stellar-agent-owner-<name>`. `stellar-agent profile show <name>` is the one command that still displays a mismatched profile, so the field can be read. The separate ownership reader for `profile delete` refuses a mismatch with `profile.ownership_undetermined`.

### Network

Transaction commands read the chain from the resolved profile. An unnamed, missing profile uses the zero-config testnet profile.
`--network <NETWORK>` optionally asserts `testnet` or `mainnet`, case-insensitive. A mismatch returns `profile.network_flag_mismatch` if the command reaches this check. Smart-account writes and `accounts deploy-c` check halt and profile support before network and RPC flags. For `pay`, `claim` and `accounts create`, mode and build refusals precede network and endpoint flags, which precede the write halt check. Mainnet Friendbot refusal also precedes these flags. `trustline` checks the build before halt and has no endpoint flags.

`balances` and `fees stats` read the network of the profile that `--profile` or `STELLAR_AGENT_PROFILE` names, and have no `--network` flag. Standalone `friendbot` keeps its testnet-class network selector, and `profile init --network` selects the chain for a new file.
`trustline` reads its chain from the profile.

### RPC endpoints

`--rpc-url <URL>` and `--secondary-rpc-url <URL>` are optional on commands that expose them; `pay` exposes only `--rpc-url`. Without a flag, each endpoint comes from the profile.
On standard testnet, a flag replaces its profile field. On protected profiles, either flag refuses with `profile.non_overlayable_field`, including an equal value. The same code refuses environment and programmatic overlays outside their classes; see [Loader source order](../profiles.md#loader-source-order).
RPC URL flags refuse credentials. Configure credentialed endpoints in the profile.
An overriding URL gets the keyring credential only when it equals the profile's `rpc_url`.
Store a provider key with `profile enroll-rpc-credential` (see [Provider credentials](../profiles.md#provider-credentials)).

Smart-account writes require a secondary endpoint on the same network and on a host other than the primary's; see [Pre-submission checks](smart-account.md#pre-submission-checks).
Read-only smart-account commands use the primary when no secondary is configured.
A configured protected-profile secondary requires `providers.secondary`, a host distinct from the primary, and a `[providers.primary]` record; the fallback provides no independent provider.
Standalone `friendbot` derives its endpoint from its network selector.
`balances` and `fees stats` apply the endpoint rules above to the profile that `--profile` or `STELLAR_AGENT_PROFILE` names. When neither names one, they read `--rpc-url`, else the testnet endpoint, and send no credential. For `fees stats`, that `--rpc-url` must be an HTTPS URL; another scheme refuses with `validation.config_invalid`. `balances` accepts HTTP.

### Timeout

`--timeout-seconds <SECONDS>` bounds submission and simulation. On `pay`, `claim`, sponsored `accounts create`, and `trustline`, it bounds the send and the confirmation poll; without the flag the profile's `submit_timeout_seconds` applies, then `60`. On `pool init` the flag also bounds the endpoint identity check, which gets a budget of its own, and the default is `120`.

On those four classic value commands, each CLI endpoint identity check and each readiness check gets its own 30-second budget. The submit layer starts a separate 30-second budget shared by its endpoint identity probe and signer-set read. Source-account reads that use the readiness deadline share that check's budget. These budgets do not cover every read before signing. On a protected profile, an earlier signed send-by deadline ends the submit layer's budget first and returns `network.protected_authorization_refused`.

For those four classic value verbs, `network.pre_send_timeout` means no transaction is sent.
A send timeout can leave a transaction that succeeds later.
`--timeout-seconds 1` can return `submission.tx_timeout` even when the transaction succeeds.
Check recovery with [`stellar-agent tx status <HASH>`](stellar-ops.md#stellar-agent-tx-status-hash-flags).
Checked recovery requires evidence from the primary RPC (`rpc_url`) and the settlement oracle (`oracle_provider_url`).
`secondary_rpc_url` names a separate endpoint role.
A `NOT_FOUND` answer alone neither allows a retry nor releases the spending reservation.
[Sequence release, confirmed outcome and budget release](stellar-ops.md#stellar-agent-tx-status-hash-flags)
require distinct checked evidence. Sequence release alone grants no retry or budget release.

### Output format

`--output <FORMAT>` accepts `json` (the default) or `table`. Some commands print JSON for both values, and some do not accept `--output`; their pages say so.

With `table`, a refusal prints as one line, `Error: <code> — <message>`. These refusals stay JSON in both formats:

- every refusal of `profile init` and the `smart-account` commands other than `execute`;
- a `smart-account execute` submission whose outcome is unknown;
- a usage error of the option parser.

`audit verify`, `pool init`, `tx status` and `tx receipt clear` print a result as one `name: value` line per field of `data`. A dot joins nested names, list elements count from 0 as in `per_file.0.path`, and null or an empty list prints as `-`. Control characters in a value print as visible escapes.

### Signer source

Signing commands take a mutually exclusive signer-source group. Exactly one source is selected:

- The secret-env flag: the name of an environment variable holding the source account S-strkey. Set the variable as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows; pass the variable name, never the secret itself. Its spelling is `--secret-env` on `pay`, `claim`, and `accounts create`, `--deployer-secret-env` on `accounts deploy-c` and `smart-account deploy-*`, `--signer-secret-env` on the `smart-account` commands, and `--rule-signer-ed25519-secret-env` on `smart-account execute`; the per-group pages give the exact spelling. Protected profiles (mainnet and protected testnet) refuse runtime environment seeds with `validation.protected_secret_env_refused` before identity preflight, keyring reads, or requests. On a protected profile, `pay`, `claim`, and `accounts create` sign with the enrolled seed in the keyring when no signer flag is given.
- `--sign-with-ledger`: sign with a connected Ledger hardware device.
- `--account-index <INDEX>`: the BIP-44 account index for the Ledger derivation path. Default `0`.

Run this line on its own, paste the source-account seed when prompted, and press Enter:

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent pay GDEST...WXYZ "10 XLM" --source GSRC...WXYZ --secret-env WALLET_SK
unset WALLET_SK
```

A signing command refuses before any signature or send when its signer source fails:

- no signer-source flag is passed: `validation.signer_source_required`, which names the flags the command accepts, or `validation.usage_error` on a command that requires a signer-source flag, such as `accounts deploy-c` and `smart-account multicall`;
- the named environment variable is not set: `validation.secret_env_not_set`, which names the variable and never its value;
- the named variable holds no valid S-strkey: `validation.secret_env_invalid`, which names the variable and never its value;
- the key's public key is not the account or key the command expects: `auth.signer_key_mismatch`, which reports the derived public key beside the expected value.

`profile.key_scope_conflict` reports shared, self-colliding, or out-of-scope
keyring entries, a non-default owner account, a protected profile's window-state
entry other than its default, or an unreadable comparison input.
It refuses reconciliation on protected profiles (mainnet and protected testnet)
and warns on standard testnet. An unreadable sibling
only warns. See [profile key scoping](../profiles.md#file-location-and-selection)
for the two recovery paths. `profile show` remains available for diagnosis.

## Output envelope and exit codes

By default every command prints one JSON envelope on stdout. Exit code `0` means success, and exit code `1` means an error. `profile policy-check`, `profile apply-fragment`, and `profile enable-mainnet --state` use more exit codes; see [profile-and-governance](profile-and-governance.md). `mcp serve` exits `2` on a usage refusal and `3` on a second shutdown event; see [MCP server](../mcp.md). Scripts can branch on the exit code and parse the JSON for details.

An argument the parser refuses, such as an unknown flag or a missing required one, also prints one envelope: `validation.usage_error`, exit code `1`, and nothing on stderr. The message names the error class and the schema-defined argument, never the rejected text. `--help` and `--version` print their text and exit `0`.

The message is built from the error class and the argument names the command schema defines. The parser's own diagnostic and the rejected value never enter it. The lookup checks reported arguments against the top-level command schema and every subcommand schema. An unknown flag is named if another command defines it. Only when no reported argument matches any schema does the message use the fixed text `command-line arguments are not valid; run the command with --help for the accepted arguments`, which names no argument. Every refusal the argument parser reports ends with `run the command with --help for the accepted arguments`.

Before it parses the arguments, the CLI on Linux marks its process non-dumpable. When it cannot, it prints one `wallet.process_hardening_failed` envelope, exits `1` and runs no command. `stellar-agent mcp serve` prints the refusal as one line on stderr instead, because stdout carries the MCP protocol, and the server does not start. A CLI that cannot start its async runtime prints `wallet.runtime_unavailable` the same way.

```bash
if stellar-agent balances --account GABC...WXYZ > out.json; then
  jq '.' out.json
else
  echo "command failed" >&2
fi
```

## Mainnet write behavior

Default builds enable the `mainnet-write` feature. These builds admit full-mode `pay`, `claim`, sponsored
`accounts create`, and `trustline` after installation setup. CLI `Allow` signs
without a passkey ceremony; `RequireApproval` runs one. Build-only, sign-only, submit-only,
Friendbot creation, generated-account creation, and relayer paths remain excluded.

Select an explicit nondefault mainnet profile with matching stored configuration.
Enroll signer and owner identities, enable the installation, and sign a v2 policy.
Valid pin and audit state, required witnesses, and per-action authorization remain
necessary. [The policy guide](../profiles.md#mainnet-policy-body) lists the fields.

Mainnet consent requires a fresh WebAuthn assertion, with user presence and
user verification, from an approval credential listed in the owner-signed
policy ([approval credentials](../profiles.md#approval-credentials)). Terminal input, a
pseudo-terminal, `--yes`, and the local process identity supply no mainnet
consent.

Without a signed approval origin, mainnet and protected Stellar Testnet profiles use the localhost passkey page for local consent.
Both builds support this consent without granting transaction-signing authority.
Protected-testnet remote selection uses the verified current policy's signed origin and the shared protected remote admission checks.
Mainnet signed-origin consent retains its HTTPS listener.
Headless consent on a local protected profile requires operator-open mode. Local protected consent refuses `--yes` and `--no-open`. Protected remote consent requires a signed approval origin.
Without a display, local protected consent needs `--open-by-operator`, which prints the localhost URL once without invoking a browser opener.
For a protected profile with a signed approval origin, the HTTPS listener serves consent using an owner-pinned credential.
The CLI prints the signed approval link without opening a browser or requiring a display.
Ledger signing also requires this passkey ceremony when the CLI policy requires approval.
After the ceremony the CLI verifies the consent against its durable record and exits 1 before signing on any refusal.
An unreadable receipt store refuses with `submission.record_unavailable`, and a submission receipt that names the nonce or a record of another operation with `approval.consumed`.
A receipt whose attempt is a checked non-inclusion of the admitted canonical operation does not refuse.
The record check refuses with `approval.not_found`, `approval.revoked`, `approval.expired`, `approval.presence_required`, `approval.presence_invalid`, `approval.presence_policy_unavailable`, `approval.attestation_invalid`, `approval.wrong_kind`, or `approval.binding_mismatch`.
An unreadable wall clock refuses with `approval.clock_error`; window store, keyring, and audit evidence failures keep their own codes.

Local protected listeners verify the current profile, policy, enablement and credential scope before binding.
A signed-origin policy refuses local serving before either socket opens.
The page displays the actual chain and redacted endpoint.
A localhost ceremony binds `127.0.0.1` and `[::1]` on one port before it
creates any token, serves the same session on both, and closes both together.
When either family cannot be held, the ceremony does not start.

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
[Mainnet refusal order](../getting-started.md#mainnet-refusal-order) lists what
has been signed or sent when a mainnet check refuses.

Read-only inspection remains available. `tx` signs nothing. Smart-account writes,
DeFi, and pool submission remain excluded. `smart-account rules verify-pins`,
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
Both submission paths then decode the envelope locally, so a malformed or
legacy V0 envelope refuses with `protocol.xdr_codec_failed` without a round trip.
Authorized signing and submission independently check sealed authorization.

## Halted-profile refusal

`stellar-agent profile halt <name>` stops the agent actions on a profile that sign or submit until `stellar-agent profile resume <name>` runs. After applicable structural, build, and endpoint refusals, every halted verb that signs or submits refuses with `profile.halted` and exits `1`. The refusal comes after the reconciled profile load and before the verb reads a signer or sends a request. The message names the halt time, the operator's reason, and the resume command. A halt marker that exists but cannot be read refuses the same verbs with `profile.halt_unreadable`.

Read-only commands, `pay --build-only` and `claim --build-only` on standard testnet, `smart-account migrate-verifier --dry-run`, the operator ceremonies (`profile sign-policy`, `profile enroll-*`, `profile rotate-*`), `approve`, and the verbs that only record or reconcile local state (`mpp receipt record`, `mpp settlement reconcile`, `mpp state prune`, `tx status`) keep working. [`profile halt`](profile-and-governance.md#profile-halt-name---reason-reason) lists every refused verb. Staged `pay` and `claim` refuse **before the halt check** on either protected profile. Mainnet returns `network.mainnet_write_forbidden` and protected testnet returns `profile.protected_writes_unavailable`.

## Endpoint identity before the first read

`pay`, `claim`, sponsored `accounts create`, `trustline`, and `pool init` read the values they sign or gate on through one client per run. That client asks the endpoint which network it serves before its first such request. The requests it precedes include the fee statistics, the account sequence, the claim entry, the policy views, and the reservation reconcile. Every later read and the send use the same client, and the submit layer checks it again before the send. The refusals carry the codes of [Submit-layer network binding](#submit-layer-network-binding).

- The full pipeline and `--submit-only` check before the reservation reconcile. The full payment pipeline validates the asset and amount before endpoint identity and reservation reconciliation. A sponsored creation also validates both accounts there; on standard testnet it reads the sponsor before the reconcile. Fee validation follows reconciliation.
- `--build-only` checks before the fee and sequence reads.
- `--sign-only` checks before the account reads of an envelope it decodes. It makes no request for an envelope it cannot decode. An envelope with a contract call that is not the verified payment refuses before any request.
- `pool init --resume` makes no request when the profile already holds the pool or the checkpoint records its completion. Every other resume checks before its first read, whether or not it sends.

Checks that need no request come first: argument, keyring, and profile validation, the structural mainnet refusal, and the relayer refusal. `pool init` also runs its audit pre-flight before the check. An endpoint refusal precedes every refusal that follows a read. These include a missing account or claim entry, a policy denial, the audit pre-flight of the other commands, and the fee checks of the full pipelines. It also precedes the reservation reconcile and its settlement. A `claim` or `trustline` refused at this early check carries no preview.

Each check gets a budget of its own: the 30-second pre-send budget on `pay`, `claim`, `accounts create`, and `trustline`, and `--timeout-seconds` on `pool init`. A readiness check that outlasts its budget refuses with `network.endpoint_not_ready`. The submit layer's check starts a fresh budget.

## Submit-layer network binding

The submit layer does not take the declared network on trust. Before sending, it asks the endpoint which network it serves and which protocol it runs (`getNetwork`), on the same client instance that will send. It treats that answer, not the declaration, as authoritative:

- the ordinary submit path sees mainnet: `network.mainnet_write_forbidden`;
- the endpoint reports a different network than the one declared: `network.endpoint_network_mismatch`;
- the endpoint's identity cannot be established: `network.endpoint_identity_unavailable`;
- the identity probe or the signer-set read does not answer within the 30-second pre-send budget: `network.pre_send_timeout`, whose message names the read. A signed simulation may already have reached the endpoint;
- the endpoint answers the identity request with HTTP 401 or 403: `network.rpc_credential_refused`, which is not retried;
- a protected profile probe reports a protocol version outside the supported range: `network.unsupported_protocol_version`.

The probe is retried with bounded exponential backoff inside the pre-send budget and is fail-closed: it never falls back to the declared network. An answer with broken JSON or wrong fields, for example one without `protocolVersion`, is not retried and reports `network.endpoint_identity_unavailable`. A body that starts with neither `{` nor `[`, such as HTML or an empty body, is retried like a transport failure and then reports the same code. The endpoint check uses an RPC round trip. Authorized paths verify mainnet identity against their bound context. [Retries, deadlines, and failover](../maintainers/security-internals.md#retries-deadlines-and-failover) gives the retry numbers and the deadlines.

After the identity check, `pay`, `claim`, sponsored `accounts create`, and `trustline` check that the endpoint reports a healthy status and that its latest ledger closed within 60 seconds of the host clock. An endpoint that fails the check is refused with `network.endpoint_not_ready`, and the message names the reason. The check runs before the first account read. Mainnet `pay`, `claim`, and sponsored `accounts create` repeat it with a fresh deadline after reservation reconciliation, policy reload, and operation start. The source account read shares that fresh deadline. On testnet and mainnet, a matched floor on these four verbs adds a readiness check and observed source read under a separate readiness deadline. The mainnet summary of a canonical record renders the stored intent and has no ledger line. The summary of an envelope record names the ledger of the last check before the build.

Supported protocol versions are 29 and 30. Profile-aware probes enforce this range on protected Testnet and Mainnet, returning `network.unsupported_protocol_version` outside it. Standard Testnet profile probes warn instead. Compatibility probes also warn for matching Testnet or custom passphrases; they have no profile protection input. Ordinary submission refuses Mainnet before this rule. Without `mainnet-write`, public Mainnet write probes refuse before a request, even with an expired deadline.

The layer then verifies the envelope's signatures against that network. It fetches the ed25519 signer sets of the transaction source account and of every distinct operation-level source account in one `getLedgerEntries` call (for a fee-bump, the fee source answers for the outer signatures and the inner transaction's sources for the inner ones); an account absent from the ledger is refused with `network.account_not_found` before anything is sent, unless the transaction itself creates it, in which case its own master key is the signer it will have at apply time and no ledger entry is needed. Every decorated signature must then verify: the SEP-23 signing payload is rebuilt under the network id the endpoint reported and checked against the gathered signers whose key hint matches.

- verifies under the endpoint's network id: accepted;
- fails under the endpoint network but verifies under mainnet: `network.envelope_signed_for_mainnet`;
- verifies under neither: `network.envelope_signature_unverifiable`;
- the envelope carries no signature, or on a fee-bump the outer or the inner transaction carries none: `network.envelope_unsigned`.

Every signature must pass, and each signature set must have at least one: on a fee-bump the outer and the inner transaction are checked separately, so an outer signature cannot stand in for a missing inner one. Hash-x and pre-auth-tx signers contribute no ed25519 key, so a signature only such a signer could account for is refused. Two consequences follow. An envelope signed for one network cannot be submitted under another network's passphrase at any submit entry point, including from a library consumer of the published crate with no CLI involved. Before an admitted envelope is sent, the submit layer probes endpoint identity and fetches signer sets.

## Audit-key pre-flight refusal

`pay`, `claim`, sponsored `accounts create`, `trustline`, `trade`, `vault`, and
`pool init` require the active profile's audit chain-root key before accessing signing keys
or submitting transactions. `profile init` creates the key. On a profile without
one, these verbs refuse with `audit.chain_key_unavailable` until
`profile rotate-audit-key <name>` creates it.
Build-only and simulate stages never reach this pre-flight because they neither
sign nor submit.

On `pay --submit-only` and `claim --submit-only`, the endpoint identity check
runs before the policy gate and audit pre-flight, on the client that later
reconciles, reads the gate's account views, and sends.
An `--rpc-url` pointing at a different network than `--network` is refused before
either check runs. The check also reads the endpoint's protocol version and
applies the protocol rule of
[Submit-layer network binding](#submit-layer-network-binding). It runs under
its own pre-send budget, and the submission that follows starts a fresh one.

This pre-flight fails closed for persisted `<name>.toml` profiles. `pay`,
`claim`, and `accounts create` synthesize an in-memory testnet profile when no
profile is named and no `default.toml` exists. That profile attempts keyed
audit acquisition and tolerates an unavailable key or writer. A changed audit
binding still refuses with `audit.log_binding_changed` before signing or submission.
See [Key-rotation subcommands](profile-and-governance.md#key-rotation-subcommands)
and [Concepts: fail-closed on an unminted audit key](../concepts.md#fail-closed-on-an-unminted-audit-key).

The same pre-flight proves the audit log still contains the chain tip its keyring-held anchor names, refusing with `audit.tip_anchor_mismatch` when the log was restored from an older copy, truncated, or substituted. A log that moved forward past its anchor is absorbed, not refused. A log with no anchor is adopted on first use with no operator action when nothing shows it was anchored before; a recorded audit binding, a chain-root sidecar, or an `audit_tip_anchored` row in the file shows it was, and the pre-flight refuses with `audit.tip_anchor_missing`. A log with keyed history first needs `stellar-agent audit bind-carriers --profile <NAME>` with every wallet process stopped. A profile whose `audit_log_path` or audit key differs from the binding recorded in the keyring refuses with `audit.log_binding_changed`. Recovery from any of them is [`audit reanchor`](profile-and-governance.md#audit-reanchor---profile-name---acknowledge-rollback).

## Startup advisory

Before dispatching any command except `profile delete`, `profile init`, `profile enable-mainnet`,
and the `profile policy` verbs, the CLI scans the profile's audit log for
context rules that reference revoked or retired verifier WASM hashes. The scan
reads without a writer and issues no network calls. These profile commands skip
it. No startup advisory precedes the spending preview or deletion confirmation.

A finding prints a stderr advisory and opens a writer to append a
`sa_verifier_allowlist_advisory` row with the profile's audit key. The writer
opens unkeyed only for a persisted profile whose audit key does not load and
whose log shows no keying. A keyed finding append checks the profile binding
and handles the tip anchor like every keyed append. Later findings reuse the
writer, which closes before command dispatch. An incomplete pin record prints its recovery without an
allowlist lookup or audit row.

A start without findings writes nothing and logs nothing. A scan failure logs a
warning and the command proceeds. A writer acquisition or append failure logs
a warning and leaves the stderr advisory intact.

The advisory uses the parsed subcommand's profile selection and resolution
order. It reads and appends to the same profile's configured log as the command.

Signing under a rule pinned to a revoked or retired verifier refuses with `sa.verifier_wasm_revoked` or `sa.verifier_wasm_retired`. No flag overrides this status.

## Command index

| Command group | Purpose | Page |
|---|---|---|
| `smart-account` (alias `sa`) | Smart-account administration: context rules, signers, threshold, multicall, verifier and timelock infrastructure. | [smart-account](smart-account.md) |
| `accounts` | Create a Stellar account (sponsored `CreateAccount` or Friendbot) and deploy an OpenZeppelin smart-account contract. | [stellar-ops](stellar-ops.md) |
| `pay` | Send a classic payment with SEP-29 memo enforcement; supports staged build/sign/submit. | [stellar-ops](stellar-ops.md) |
| `claim` | Claim a claimable balance by ID behind claimant, predicate, and trustline pre-flight guards; supports staged build/sign/submit. | [stellar-ops](stellar-ops.md) |
| `tx` | Reconcile a submitted transaction with `status`, or clear its submission record with `receipt clear`. | [stellar-ops](stellar-ops.md) |
| `balances` | Read native XLM and trustline balances for an account (read-only). | [stellar-ops](stellar-ops.md) |
| `trustline` | Create or remove a classic trustline (`ChangeTrust`) behind the ordered trust gate. | [stellar-ops](stellar-ops.md) |
| `friendbot` | Fund a testnet or futurenet account via the Friendbot endpoint (unsigned faucet funding; mainnet refused). | [stellar-ops](stellar-ops.md) |
| `fees` | Fetch Stellar RPC fee statistics for classic fee selection (read-only). | [stellar-ops](stellar-ops.md) |
| `counterparty` | Manage the cached `stellar.toml` bindings that back the counterparty allowlist policy. | [stellar-ops](stellar-ops.md) |
| `vault` | Deposit into or withdraw from a DeFindex vault via the smart-account (signing). | [defi-and-pool](defi-and-pool.md) |
| `trade` | Swap tokens via the Soroswap router-direct path via the smart-account (signing). | [defi-and-pool](defi-and-pool.md) |
| `pool` | Initialize and inspect a channel-account pool for parallel transaction submission. | [defi-and-pool](defi-and-pool.md) |
| `profile` | Create, list, show, migrate, and delete profiles; enroll and rotate their keys; sign and check policies; enable mainnet; reset window and MPP state; halt and resume agent actions. | [profile-and-governance](profile-and-governance.md) |
| `credentials` | Register, list, show, and delete WebAuthn passkeys in the per-profile registry. | [profile-and-governance](profile-and-governance.md) |
| `approve` | Approve a pending request by terminal prompt on standard testnet or by passkey ceremony on a protected profile. Subcommands list, inspect, revoke, serve, and collect approvals and manage approval credentials. | [profile-and-governance](profile-and-governance.md) |
| `audit` | Verify a hash-chained audit log, repair its tip anchor, acknowledge outbox loss, and bind the audit carriers. | [profile-and-governance](profile-and-governance.md) |
| `toolsets` | Install, list, run, and uninstall agent toolsets with cryptographic provenance verification. | [toolsets](../toolsets.md) |
| `mcp` | Run the MCP stdio server with `stellar-agent mcp serve`. | [MCP server](../mcp.md) |
| `mpp` | Authorize a sponsored testnet MPP charge, inspect durable state, record a host receipt, reconcile settlement, and prune old terminal replay markers. | [agent payments](../agent-payments.md) |

## Related pages

- [Smart-account commands](smart-account.md)
- [Core Stellar operations](stellar-ops.md)
- [DeFi and channel-account pool commands](defi-and-pool.md)
- [Profiles, credentials, approval, and audit](profile-and-governance.md)
- [Toolsets](../toolsets.md)
- [MPP agent payments](../agent-payments.md)
- [Concepts](../concepts.md)
