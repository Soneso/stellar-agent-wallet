# Profile configuration reference

Protected Testnet acceptance requires a real platform keyring, an owner-signed
installation, current audit and endpoint readiness and signed-origin browser
consent delivery with a virtual authenticator in both builds. See
[platform setup](maintainers/building.md#protected-platform-provisioning) and
[browser-origin setup](maintainers/building.md#protected-browser-origin-acceptance)
for required inputs, isolated attempts and cleanup. Enablement state, unsigned
bootstrap enrollment, browser TLS trust and queued CLI persistence
(`audit.outbox_queued`) are each distinct from verified delivered consent.

See [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

A **profile** is a per-environment TOML config file that binds a CAIP-2 chain,
a protection level, an RPC endpoint, keyring entry references, behavioral
thresholds, and the active policy engine. Standard testnet and mainnet profiles
use schema `version = 2`; protected testnet profiles use `version = 3`. It is
the single source of truth that the `stellar-agent` CLI, the `stellar-agent-mcp`
server, and the policy engine all read.

A profile holds **no keys**. Every key it references lives in the platform
keyring; the profile only names those entries. An endpoint URL can still
embed a credential. See [Secret discipline](#secret-discipline) below.

For the surrounding security model and terminology, see
[concepts.md](concepts.md). For the CLI commands that create, inspect, migrate,
and rotate profiles, see
[cli-reference/profile-and-governance.md](cli-reference/profile-and-governance.md).
For a first-run walkthrough, see [getting-started.md](getting-started.md).

## Provision a protected testnet profile

Both builds apply mainnet checks to full payments, claims, sponsored account
creation and trustline changes on protected testnet. MCP also supports toolset
payments and x402. Transaction status requires fresh evidence for
protected settlement.
Mainnet and protected testnet profiles cannot open SEP-24 sessions: no policy
can enable `stellar_sep24_interactive_url` for them.
Operator enrollment, binding and policy signatures remain permitted.
These ceremonies do not establish live provider or browser acceptance evidence.

Use a dedicated nondefault name and select it explicitly for every ceremony.
The installation command is `profile enable-protections`; `enable-mainnet` is
its visible compatibility alias. Both names share enable, rotate, check and state.
A profile named `default` cannot be enabled.

### Unsupported writes on protected testnet

The following actions return `profile.protected_writes_unavailable` in both builds.

- **Funding and staged transactions.** Friendbot funding refuses on both surfaces.
  CLI `pay` and `claim` refuse `--build-only`, `--sign-only` and `--submit-only`.
- **Contracts and markets.** CLI `accounts deploy-c`, `pool init`, all smart-account
  writes, DEX trades and vault deposits and withdrawals refuse. MCP also refuses
  DEX trades, vault deposits and withdrawals, rule creation and its commit.
- **Signing and toolsets.** MCP refuses SEP-43 signing and submission, SEP-53
  message signing and toolset calls to claim, create a rule or commit a rule.
- **MPP.** CLI charge authorization and MCP charge preparation, charge commit,
  receipt recording and reconciliation refuse. CLI `mpp receipt record`,
  `mpp settlement reconcile` and `mpp state prune` remain available.

Sponsored account creation requires the new account's public key.
The protected workflow rejects `--generate` with `accounts.create.generate_refused_on_protected`.

### Local bootstrap

```bash
stellar-agent profile init --profile guarded --network testnet --protections mainnet-equivalent --unlisted-budget no --secret-env AGENT_SEED
stellar-agent profile enroll-owner-key --profile guarded --secret-env OWNER_SEED
stellar-agent profile bind-signer --profile guarded --owner-secret-env OWNER_SEED
```

Supply environment-variable names, never seed values, on the command line.
Init creates the audit, nonce, and attestation keys and enrolls the signer. Configure the persisted primary
and oracle endpoints and their provider records before enabling protections.
Use independent operators and different hosts for primary and oracle.
Enablement checks local configuration; it makes no health request.

Init writes an unsigned version 2 draft with `[protections]` and
`chain = "stellar:testnet"`. It stores the planned classic cap of 10000 stroops.
Classic spending summaries label an unsigned cap `planned`, retaining an authored
integer or planning 10000 when absent. A verified integer cap is `signed`;
unavailable authority or a non-integer verified value reports `unavailable`
with no cap.
Default and explicit USDC use the repository's testnet issuer; XLM requires
`--tolerated-loss` and `--typical-payment`. Review the draft's caps and rules.
The draft contains no fabricated approval credential or installation authority.

```bash
stellar-agent approve credential enroll --profile guarded --open-by-operator
stellar-agent profile sign-policy --profile guarded --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded
stellar-agent profile sign-policy --profile guarded --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded --check
stellar-agent profile enable-protections --profile guarded --state
stellar-agent approve serve --profile guarded --open-by-operator
```

After enrollment, add the confirmed public entry to `[protections].approval_credentials`
before the first signature. Author `classic_max_fee_per_op_stroops = 10000`
in that table (or your reviewed cap), and retain the root contract fee cap.
Only a verified owner signature makes these protected caps effective.
The legacy `[mainnet]` table is also accepted;
the two tables are exclusive. Enrollment writes neither policy nor credential store.
Only the owner's signature makes the credential trusted for consent.
Enablement rewrites the installation binding and adds a missing cross-check threshold for each asset the rules allow, so sign the rebound body again.
Check is compare-only and cannot establish or advance a pin. A normal verified
policy load, such as consent-listener startup, advances a valid newer policy pin;
repeat check afterward when its usage row reports a stale epoch.
State reports nonce presence only. Neither inspection mode grants runtime authority.

### Signed-origin bootstrap

Run the first three commands of the [local bootstrap](#local-bootstrap) for a
separate nondefault profile such as `guarded-remote`: `profile init`, then the
owner key and the signer binding. Before the credential enrollment below, add
`approval_origin` and `approval_cert_spki_sha256` together to its unsigned
protection table.
Configure enabled `[remote_approval]` with matching `rp_id`, a validated backend
bind address, and explicit certificate and private-key paths. Provision trusted TLS
separately; the signed listener never generates a fallback certificate.

```bash
stellar-agent approve credential enroll --profile guarded-remote --origin-from bootstrap.toml
stellar-agent profile sign-policy --profile guarded-remote --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded-remote
stellar-agent profile sign-policy --profile guarded-remote --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded-remote --check
stellar-agent approve serve --profile guarded-remote --remote --confirm-remote-exposure
```

The bootstrap body must name the actual chain but needs no signature, credential,
installation binding or enablement. An absent version 2 sequence is normalized
only for validation. Copy the confirmed entry and the reviewed classic cap into
the policy before signing, as in the local sequence.
The public signed origin remains independent of the validated backend port.
Enrollment needs a terminal for both codes; signed serving needs no display.
One-shot `approve --id` selects this transport from the verified current policy.
Local operator-open refuses a declared signed origin. `--yes` never substitutes
for protected passkey consent. See [remote approval](remote-approval.md) for TLS,
revocation and listener lifecycle details.

## File location and selection

Profile files live one-per-name in the OS-conventional data directory:

| Platform | Profile file |
|----------|--------------|
| Linux    | `${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/profiles/<name>.toml` |
| macOS    | `~/Library/Application Support/Soneso.stellar-agent/profiles/<name>.toml` |
| Windows  | `%LOCALAPPDATA%\Soneso\stellar-agent\data\profiles\<name>.toml` |

A profile is selected by name (the file stem). The CLI and the MCP server resolve the name
the same way: an explicit `--profile <NAME>`, then the `STELLAR_AGENT_PROFILE`
environment variable, then `default`. When no name was given and no
`default.toml` exists yet, both fall back to an in-memory testnet
configuration. A `default.toml` that exists but cannot be read is refused, and so
is a link without a target at `default.toml` or at the `profiles` directory. The fallback lets the MCP server serve read-only requests and
the CLI run `pay`, `claim`, and `accounts create` before any profile is
authored. This fallback is never written to disk. A profile that was named but
has no file is refused by the CLI and the MCP server rather than replaced by that fallback:
the fallback is a testnet, no-policy-engine configuration, so substituting it
for a profile you named would answer on the wrong network under a governance
setting you did not choose.

A profile file is bound to its name by its keyring coordinates: renaming or
copying `<a>.toml` to `<b>.toml` does not make it profile `b`. The CLI and the
MCP server refuse it under the new name. The MCP server refuses it at startup, and the CLI
refuses it at every command that loads a profile, with the wire code
`profile.name_mismatch`. The
refusal names the offending `policy_owner_key_id.service` field without its
value or either profile name. Recover by creating the second profile with
`profile init --profile <name>`, or by correcting that field to
`stellar-agent-owner-<name>`.

`profile show <name>` is the one command that still displays a mismatched
profile: it is what you read to find the offending field.

After name reconciliation, the CLI and the MCP server compare keyring entries with sibling
profile files in the same profiles directory. Protected profile conflicts (mainnet and
protected testnet) refuse with `profile.key_scope_conflict`; standard testnet conflicts
warn and keep the verb's behavior.
The check includes wallet keys, provider credentials and derived entries.
Provider credentials may share with other provider credentials, but cannot share
with wallet or derived entries. Two fields in one profile cannot name one entry,
and the owner account must be `default`. Explicit wallet references must be set
in the file; an out-of-scope overlay is a conflict.
A protected profile's `policy_window_state_key_id` must name its default entry,
`stellar-agent-policy-window-<name>` with account `default`, even when the file
sets it explicitly. The policy pin and enablement continuity entries sit beside
that entry, so another entry would start from an empty pin and nonce.
A key reference that names the installation's key refuses with
[`validation.installation_key_coordinate`](toolsets.md), one that names a policy
pin with `validation.policy_pin_coordinate`, and one that names an owner key with
`validation.key_matches_owner_public_key`. The message names the field. The check
ignores case and covers a store that joins account and service with a dot.

A copied profile file, including a backup in that directory, counts as a sibling.
If this profile names a sibling's entry, give this profile its own entry.
If the sibling claims this profile's canonical entry, correct the sibling file.
Moving an enrolled reference orphans its stored key; enroll or rotate at the new
entry before use. An unreadable sibling warns and is skipped on both chains, except for message
signing, which refuses it with `profile.key_scope_conflict` on every chain.
An unreadable selected document or profiles directory refuses on protected profiles and
warns on standard testnet. `profile show` still displays the document for diagnosis.

Message signing refuses signer-scope conflicts on every chain with
`profile.key_scope_conflict`. This includes the signer's enrolled identity entry
and a signer account matching a sibling profile with mainnet protections (`mainnet_signer_identity`).
An unreadable sibling (including one with an invalid `protections` setting), selected document,
or profiles directory also refuses message signing. Both message tools reject an `mcp_signer_default` overlay with
`profile.non_overlayable_field`, even on testnet. Other tools on a standard
testnet profile retain the overlay behavior. The comparison covers the selected data root; the keyring
entry remains the custody boundary for keys accessible outside that root.

The policy spend window does not travel with a copied file either. Rolling
caps (`per_period_cap`, `rate_limit`, and their bundle forms) accumulate in a
per-profile store keyed on the profile's `policy_window_state_key_id`. A copy
that keeps that field shares the original's anti-rollback counter while
pointing at a store file that does not exist, so every value-moving command
can refuse on its generation check. Protected-profile key-scope reconciliation already
refuses the shared entry. A copy without the field starts a fresh, empty window;
the original's spend does not count against it. Neither is a way to inherit or reset a spend window on
purpose. Use `profile init` for a new profile and `profile reset-window-state`
for a deliberate reset. The same store holds unlisted-budget and total-budget
usage. A reset clears rolling usage and keeps total-budget usage; only a policy
with a new signed digest starts a new total allocation. Amount caps size outbound value, so a vault withdrawal,
which returns underlying assets and burns the wallet's shares, reserves no
amount against them.

`profile list` lists all profile names and takes no profile selector.
`profile delete <NAME>` requires its positional name and accepts no `--profile`. Every other `profile` subcommand accepts `--profile <NAME>`.
[The `profile` command group](cli-reference/profile-and-governance.md#profile)
states which subcommands also accept a positional `<NAME>`.

Create a new profile file with `stellar-agent profile init`; see
[cli-reference/profile-and-governance.md](cli-reference/profile-and-governance.md#profile-init)
for flags and defaults.

Save profile edits as UTF-8; a UTF-8 BOM is accepted. In PowerShell, use
`Set-Content -Encoding utf8`. Windows PowerShell 5.1's `Out-File` and `>` default
to UTF-16LE, which the loader refuses. The surfaced code depends on the command:
`profile show` reports `validation.config_invalid`; `pay` reports `profile.load_failed`.

## Profile names

A profile name becomes a path component of the profile file itself and of the
per-profile audit log and policy-window state files derived from it, so both
binaries validate it before building any path. A name must be:

- 1 to 64 printable ASCII characters (`0x20`-`0x7E`), no control characters;
- free of `/`, `\`, `:`, and `..`, and not `.` or `..` itself;
- not beginning with `-`;
- not a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
  `COM1`-`COM9`, `LPT1`-`LPT9`) in any letter case. Windows reduces a name to
  the device it names by cutting it at the first `.` and then dropping trailing
  spaces, so `NUL.toml`, `nul `, and `nul .toml` all name the NUL device and are
  all refused. `COM0`, `COM10`, and `LPT0` are not reserved and stay valid names.
- not exactly `CONIN$` or `CONOUT$`, in any letter case. Windows resolves these
  two console devices on the whole name only, so `conin$.toml` and `myconin$`
  stay valid names.

Two valid names can share state files. In the names of the audit log, the
spending-window file, and the profile lock, each character other than a letter,
a digit, `_`, or `-` becomes `_`. The profiles `a.b` and `a_b` therefore share
`audit/a_b.jsonl` and `policy/a_b.window`. `profile init` refuses a new name whose
state files another profile uses, with `validation.profile_state_name_taken`.
Choose another name. While an interrupted deletion still holds those files, it
refuses with `profile.deletion_pending`; finish that deletion first. For a pair
that exists already, see
[Retire a profile](#retire-a-profile).

The last three rules in the list refuse names that work on one host and not on another.
`<profile_dir>/NUL.toml` opens the NUL device on Windows rather than a file, so
a write to that path is discarded and a read returns nothing, while the path
itself still reports as present. A name beginning with `-` is read as the next
flag by every argument parser that has to take it, so `--profile -x` selects no
profile at all.

An unusable name is refused before the profile path is built.
The CLI exits `1` with a typed refusal naming the violated rule.
The diagnostic omits the rejected name.
`stellar-agent-mcp` exits `2` before serving anything.

A profile file with such a name (possible on Unix, where both classes are legal
file names) refuses selection. Recover with `stellar-agent profile init
--profile <new-name>` followed by the enrollment steps that command prints.
The signer binding, keyring coordinates, and signed policy scope name the
profile they serve. Renaming or copying the file does not transfer them to
the new profile.

## Loader source order

The profile file is the record the operator audits, and a profile's trust
roots come from that file only. An environment or programmatic overlay may set
a fixed allowlist of operational fields, in three classes:

| Class | Keys |
| --- | --- |
| Every chain | `submit_timeout_seconds` |
| Standard testnet only | See the standard testnet overlay keys below. |
| Tighten only, every chain | `mcp_disabled`, and only to `true` |

Standard testnet overlay keys are `rpc_url`, `secondary_rpc_url`, `oracle_provider_url`,
`mcp_signer_default`, `cross_check_threshold_stroops` (alias `usd_threshold`),
`cross_check_thresholds`, `classic_fee_per_op_stroops`, `classic_max_fee_per_op_stroops`,
`smart_account_max_context_rule_scan_id`, and `session_rule_max_horizon_ledgers`.
Mainnet profiles and protected testnet profiles (`protections = "mainnet-equivalent"`)
refuse every key in this class.

Every other profile key is never overlayable, on any chain: `chain_id`,
`protections`, `version`, every `*_key_id` coordinate and `mcp_nonce_key_alias`,
`audit_log_path`, `policy`, `wallet`, `providers`, `remote_approval`, `served_pages`,
`pool_master_key_id`, `pool_config`, and `pool_initialization`. An overlay
naming one is refused with `profile.non_overlayable_field`, even when its value
equals the file; an equal overlay can hide a later edit to the audited record.
An overlay that sets `mcp_disabled` to anything but `true` is refused with the
same code. The loader checks `chain_id` first, then `protections`, and then each
key in a fixed order, so the refused key it names is the same on every run. A nested key is
checked by its top-level name, so `wallet.mlock_required` is `wallet`. A
`STELLAR_AGENT_*` variable that names no profile key, such as
`STELLAR_AGENT_HOME`, `STELLAR_AGENT_PROFILE`, `STELLAR_AGENT_KEYRING_BACKEND`,
`STELLAR_AGENT_HEADLESS_KEYRING_KEY`, or `STELLAR_AGENT_LOG`, is not an overlay
and is ignored.

The permitted fields merge in increasing priority:

1. The TOML file `<profile_dir>/<name>.toml`.
2. The environment overlay: variables prefixed `STELLAR_AGENT_`.
3. The programmatic overlay: key/value pairs supplied by a command.

A mainnet profile or a protected testnet profile loads only through `--profile <name>`. `STELLAR_AGENT_PROFILE` never selects one, and a protected `default.toml` needs `--profile default`. Keep the filename: its identity is bound to its keyring entries.

To recover from the refusal, unset the `STELLAR_AGENT_*` variable for the key the message names, set the value in the profile file if it is needed, and remove the key from programmatic overlays too. On mainnet and protected testnet profiles that includes `STELLAR_AGENT_RPC_URL`, `STELLAR_AGENT_SECONDARY_RPC_URL`, `STELLAR_AGENT_ORACLE_PROVIDER_URL`, and `STELLAR_AGENT_MCP_SIGNER_DEFAULT`; on every chain it includes `STELLAR_AGENT_CHAIN_ID`, `STELLAR_AGENT_PROTECTIONS`, and `STELLAR_AGENT_AUDIT_LOG_PATH`. Then run `stellar-agent profile show --profile <name>` to confirm the file's chain, protections, and endpoint. Correct the profile file if any value differs from the intended configuration.

After merging, the loader resolves derived fields and validates:

- `network_passphrase` is always derived from `chain_id`; it is never read from
  the TOML or any overlay.
- `rpc_url` defaults to the testnet endpoint when a testnet file omits it.
  Mainnet has no default endpoint, because no provider is implied: a mainnet
  file without `rpc_url` fails the load with
  `validation.mainnet_rpc_url_required`.
- `rpc_url`, `secondary_rpc_url`, and `oracle_provider_url` follow one
  endpoint rule. Each must be an `http` or `https` URL. On protected profiles, each must
  be an `https` URL with no username or password; there is no plaintext
  exception for a loopback address. A value that breaks the rule fails the
  load with `validation.config_invalid`, and the message names the field, not
  the URL. A local development endpoint over plain HTTP belongs on a standard testnet
  profile. A provider key in the URL path or query passes this rule and stays
  in the file; a `credential` in the role's provider record keeps it in the
  keyring (see [Provider credentials](#provider-credentials)).

  RPC, secondary, and oracle requests connect directly and ignore
  `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and `NO_PROXY`. Friendbot, SEP-10,
  SEP-45, anchor, and `stellar.toml` requests honor these variables. SOCKS
  proxies are not supported. The `stellar.toml`, SEP-10, and anchor requests
  first resolve the server's name locally, also when a proxy sends the request.
  A name that has a private or reserved address, or that the local resolver does
  not know or does not answer within 10 seconds, refuses. The name of the proxy
  itself may have a private address.

- Provider records must match their role's URL and satisfy the profile's protection
  independence rules in [Provider attestations](#provider-attestations) and
  the credential rules in [Provider credentials](#provider-credentials).
- `audit_log_path` defaults to the OS-conventional per-profile location
  (`<data root>/audit/<name>.jsonl`) when omitted; profiles never share an
  audit file unless one is configured explicitly. The first keyed audit write
  records the path's digest and the audit-key coordinate in the keyring as the
  profile's audit binding. A later edit to either refuses with
  `audit.log_binding_changed` until the operator runs `stellar-agent audit
  reanchor --profile <name> --acknowledge-binding-change`. The default derives
  from the OS data directory, which follows `$HOME` and `$XDG_DATA_HOME`. Two
  profile files of one name in two data roots that share one keyring therefore
  bind different digests and refuse each other. Set an explicit
  `audit_log_path` in such a deployment.
- A `version` 2 or `version` 3 profile must carry an explicit `[policy]`
  section; a file with no `[policy]` block is refused rather than silently
  inheriting a default engine.

Overlays are load-time-only. Commands that update an existing profile
(`profile enroll-signer`, `profile enroll-rpc-credential`,
`profile apply-fragment`, `pool init`) change only the keys they own in the
on-disk document. Every other line stays as it is, with its comments, its order,
and its line endings. The changed file must load without environment overrides;
otherwise the command refuses and writes nothing. The merged view is never written back,
so a transient override cannot become persistent configuration and derived
defaults are not materialized into the stored file.

One command at a time changes a profile file. A command that finds the lock of the
file held tries again for a moment, then exits `1` with `profile.busy` and does not
write its change. Run it again. After `pool init` has stored a checkpoint, run the
`--resume` command that the message names.

Enabled writes require an explicit nondefault mainnet profile whose stored
chain, normalized endpoint host, and oracle host match its installation
binding. A mainnet
`default` profile can serve reads but cannot be enabled for writes.

## Schema version handling

Every profile carries a top-level `version` field. The loader dispatches on
`version`, `chain_id`, and `protections` before reading any overlay:

- `version = 2`: standard testnet profiles (`protections` omitted or
  `"standard"`) and mainnet profiles (`protections` omitted or
  `"mainnet-equivalent"`). A mainnet file with `protections = "standard"`
  refuses to load.
- `version = 3`: protected testnet profiles (`chain_id = "stellar:testnet"` with
  `protections = "mainnet-equivalent"`). A wallet binary that knows only
  version 2 refuses a version 3 file rather than reading it as a standard
  profile.
- `version = 1`: **not** loaded directly. The loader fails fast and the file
  must first be migrated with
  `stellar-agent profile migrate <name>` (see
  [Migration and key rotation](#migration-and-key-rotation)).
- Any other `version` (for example `version > 3`), or a mismatch between
  `version` and the stored protection level: refused. A protected testnet
  profile requires `version = 3`; every other valid profile requires
  `version = 2`.

## Field reference

Fields are written at the top level of the TOML unless a `[section]` header is
shown. Keyring entry reference fields (`KeyringEntryRef`) are TOML tables with a
`service` and an `account` key; they name a keyring entry and never hold a
secret.

### Network and identity

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `version` | integer | yes | none | Schema version. Must be `3` for a protected testnet profile (`protections = "mainnet-equivalent"`) and `2` for every other valid profile. |
| `chain_id` | string (CAIP-2) | yes | none | `stellar:testnet` or `stellar:mainnet`. Drives passphrase resolution and the mainnet-write gate. |
| `protections` | string | no | `"standard"` on testnet; `"mainnet-equivalent"` on mainnet | Protection level: `"standard"` or `"mainnet-equivalent"`. Mainnet refuses `"standard"`. Testnet with `"mainnet-equivalent"` requires `version = 3`, refuses standard-testnet overlays, loads only with `--profile`, and requires mainnet checks for supported writes. Not overlayable. |
| `rpc_url` | string (URL) | on mainnet | testnet endpoint | Profile endpoint used by transaction commands. Omitted testnet values use `https://soroban-testnet.stellar.org`. Mainnet has no default endpoint, so a mainnet profile must set this field. Follows the endpoint rule in [Loader source order](#loader-source-order): `http` or `https`, and on protected profiles `https` with no username or password. Mainnet and protected testnet profiles refuse endpoint flags and overlays. `[providers.primary]` names its operator and host and can name a keyring credential for this endpoint. |
| `network_passphrase` | string | resolved | from `chain_id` | The Stellar network passphrase. Resolved from `chain_id`; **not overridable** from the TOML or overlays. Surfaced for callers. |

### Signer and nonce references

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `[mcp_signer_default]` | keyring ref | yes | none | Keyring entry for the default MCP signer seed. On protected profiles, `account` fixes the enrolled signer's G-strkey: the identity record, requested source and address derived from the seed must all match it. On standard testnet, the seed's derived address must match the requested source. Populate the entry with [`profile enroll-signer`](cli-reference/profile-and-governance.md#profile-enroll-signer). |
| `[mcp_nonce_key_alias]` | keyring ref | yes | none | Keyring entry for the HMAC nonce key. Here `account` is only a coordinate label. |

The identity beside the seed names its profile and actual chain. Both protected
chains require an independently established owner and that owner's signature
over the binding and seed coordinate before signer access, in either build.
Message signing on every chain refuses a binding to another profile or chain.
Binding or rebinding an enrolled signer on a profile with mainnet protections
requires the owner's seed to sign its identity binding.
The owner key must differ from the signer key.

### Thresholds and fees

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `cross_check_threshold_stroops` | integer | no | `0` | Native threshold; see below. |
| `[cross_check_thresholds]` | table | no | empty | Asset thresholds; standard-testnet-only overlay. |
| `classic_fee_per_op_stroops` | integer | no | unset (`100`) | Per-operation fee, in stroops, when no fee is passed. MCP `stellar_pay`, `stellar_create_account`, `stellar_trustline`, and `stellar_claim` use it without a `fee` argument. CLI `pay`, `claim`, sponsored `accounts create`, and `trustline` use it without `--fee`. `pool init` also uses it. The fallback is 100 stroops. Contract deployments and `smart-account multicall` always default to 100. |
| `classic_max_fee_per_op_stroops` | integer | protected profiles, at action time | unset (no cap) | Per-operation fee cap, in stroops; see below. |
| `submit_timeout_seconds` | integer | no | `60` | How long the wallet waits for classic send and confirmation polling, and for x402 signed re-simulation. CLI `pay`, `claim`, sponsored `accounts create`, and `trustline` use it without `--timeout-seconds`. Vault and swap commands and their MCP tools apply it per phase, capped at 500 seconds. Swaps also cap the read and submission budgets at the time left to the swap deadline. Endpoint identity, readiness, and x402 preparation checks use the fixed 30-second pre-send budget instead. The submit layer's identity probe and signer-set read share a separate 30-second budget. On a protected profile, an earlier signed send-by deadline ends submission or x402 re-simulation first with `network.protected_authorization_refused`. |

CLI `pay` and `claim` check the cap in the full pipeline, `--build-only`,
`--sign-only`, and `--submit-only`. On protected profiles, both check it only
in the full pipeline. MCP pay, create-account, trustline, and
claim check it in both prepare and commit. CLI sponsored `accounts create`,
`trustline`, and every sending `pool init` path also check the cap.
The total contract transfer cap replaces this cap for a payment to a C address.
Opaque, fee-bump, and multi-operation staged envelopes are outside this coverage.
The two SEP-43 transaction tools check a fee the wallet account pays, rounded
up per operation, against the cap.

The cap applies to the resolved auto-selected, explicit, profile, or
built-in default fee, or the decoded envelope fee. A fee equal to the cap
passes. A fee above it refuses with `fees.percentile_exceeds_cap`, naming the fee's source.
Protected profiles require a signed classic fee cap for write and commit checks even when the profile sets one.
When both exist, the smaller value governs, and a higher profile value warns.
On protected profiles, MCP preparation requires a verified policy before building an envelope. On standard testnet, the stored cap applies if present.
The enabled-policy minimum requires the signed cap, and the resolver checks it independently when authorizing the action.
A missing required cap reports `validation.classic_fee_cap_required`.
A total-fee overflow reports `validation.fee_total_overflow`. Resolver fee
failures become `network.protected_authorization_refused`.
`profile init --network mainnet` writes `10000`. The cap never lowers the bid.

Full-mode CLI `pay`, `claim`, sponsored `accounts create`, and `trustline`
include `total_fee_stroops` in policy arguments on both networks. It is a JSON
number equal to the unsigned envelope's `tx.fee`. `pay --build-only` and
`claim --build-only` include it too.
Mainnet excludes staged modes and pool submission.

#### Witness thresholds

The native threshold is `max(cross_check_threshold_stroops, 10_000_000_000)`
stroops. The floor is 1000 XLM, so zero also means 1000 XLM.
On protected profiles, a value above the signed native threshold, or above 1000 XLM
without one, does not apply; see the composition below.
Payment and account-creation stages require a witness at or above their threshold.
They use the source debit or starting balance. A payment without a memo to a G
account requires one whenever an oracle is configured, including below
threshold on standard testnet; a payment with a memo, or to an M address, requires one
only at or above its threshold.
Trustline changes, claims, and pool initialization are unvalued: they require a
witness whenever an oracle is configured. Without an oracle, standard testnet reports
`skipped`; protected profiles refuse with `network.witness_unavailable`.
A protected profile without an oracle refuses before that rule, with
`profile.protected_oracle_required`.
Caller checks do not replace the resolver's bound witness checks.
A resolver-detected witness gap reports `network.protected_authorization_refused`.

On a protected profile, `minimum_reserve` and `balance_floor` use the witness too.
The primary reads the source account again after the comparison.
The limits then use the lower balance and the higher reserve of both reads.
A trustline counts as existing only when both reads show it.
Below the witness threshold, a balance limit rests on the primary endpoint alone.
The same holds for the x402 payment tools, whose witness does not cover the payer's account.

The classic witness covers CLI `pay`, `claim`, sponsored `accounts create`,
`trustline`, and every sending `pool init` path. It also covers MCP
`stellar_pay_commit`, `stellar_create_account_commit`, `stellar_trustline_commit`,
and `stellar_claim_commit`. The x402 payment tools `stellar_x402_create_payment`
and `stellar_x402_authenticated_payment` are covered by a second simulation on
the oracle: before the payer signs, the oracle simulates the same unsigned
transfer, and the answers are compared. For admitted mainnet x402 payments,
the signed threshold determines the required witness, and a profile threshold
can only lower it. The oracle compares
the unsigned transfer before the payer signs. Opaque staged envelopes and the
SEP-43 signing tools remain uncovered.

On an enabled profile, signed and profile thresholds combine per asset using
the smaller value. A profile threshold above a signed one warns. On protected profiles, a
threshold never exceeds the value that applies without a profile value: the
signed threshold, else 1000 XLM for XLM and its SAC, else none. An unsigned
profile value therefore only lowers a threshold. Without a signed native
threshold, XLM uses at most 1000 XLM whatever `cross_check_threshold_stroops`
says. Every other asset without a signed threshold has none and refuses, whatever
the profile sets. Such a profile value above 1000 XLM, or for such an asset, is not
applied, and no warning is logged. On standard testnet, one available value suffices.
Another asset's threshold never covers a missing one. A signed threshold is a
positive TOML integer or a positive decimal string within the i128 range.
Signed threshold keys are pinned asset identities. Classic assets and their SAC
representations share network-specific identity. Duplicate equivalents and
native-SAC aliases refuse.

The legacy key `usd_threshold` also sets the native threshold. Setting both
names across the file, environment, or CLI sources refuses as a duplicate field.

`[cross_check_thresholds]` sets per-asset thresholds in base units. On protected profiles,
it only lowers a threshold that the signed policy sets for the asset; a protected
token threshold needs that signed entry. Keys are case-sensitive `CODE:ISSUER` identities or canonical contract
addresses (`C...`).
Native aliases, including `native` and `xlm` in any case, are refused.
CLI `pay`, `claim`, and `accounts create` report the refusal as `profile.load_failed`, and `profile show` as `validation.config_invalid`.
Use `cross_check_threshold_stroops` for native XLM and its SAC.
A classic key also covers its Stellar Asset Contract on the profile's network, and a contract key also covers the classic asset.
Naming both identities for one asset refuses the load.
Values are non-negative integers or ASCII digit strings within the `i128` range.
The string form supports values above TOML's integer range.

On protected profiles, a token without a signed threshold refuses with
`network.witness_unavailable`, including a memo-less payment. On standard testnet, a
payment with a memo and no asset threshold skips the comparison with reason
`no_threshold_for_asset`.
The rule above for a payment without a memo to a G account takes precedence on
standard testnet.
A skipped or not-required outcome supplies no full oracle witness comparison.
On protected profiles, bound Soroban checks still verify the oracle identity and
compare its latest ledger with the primary ledger and signature expiration before
returning `not_required` below threshold.

This example sets thresholds for two different tokens: the classic EURC asset
and the USDC Stellar Asset Contract. On protected profiles, these values only lower the
thresholds that the signed policy sets for the same assets.

```toml
[cross_check_thresholds]
"EURC:GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2" = 5000000000
"CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75" = "1000000000000000000000"
```

### Security-substrate key references

These five `KeyringEntryRef` fields name the keyring entries holding the
security substrate's keys. A migrated profile populates them with
default-derived names but mints no key material; the rotation commands mint the
actual keys (see [Migration and key rotation](#migration-and-key-rotation)).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `[audit_log_hash_chain_key_id]` | keyring ref | yes | HMAC key signing the audit log's chain root. |
| `[policy_owner_key_id]` | keyring ref | yes | ed25519 owner public key whose signature every V1 policy file must carry (enrolled with `profile enroll-owner-key`). |
| `[attestation_key_id]` | keyring ref | yes | HMAC key minting approval attestations at `approve` time. |
| `[counterparty_cache_key_id]` | keyring ref | yes | HMAC key protecting the local `stellar.toml` cache integrity. |
| `[policy_window_state_key_id]` | keyring ref | no (name-derived default) | HMAC key protecting the persisted policy-window-state store (`per_period_cap`, `rate_limit`, their bundle forms, unlisted budgets, and `total_budget` usage). Absent from profiles predating this field; the loader derives `stellar-agent-policy-window-<profile>` when omitted, so existing profile TOMLs keep loading unchanged. |

### Cross-check, MCP, and scan bounds

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `oracle_provider_url` | URL | for enablement and protected writes | unset | Oracle witness endpoint, with its `providers.oracle` record. Mainnet reads run without it; see below. |
| `mcp_disabled` | bool | no | `false` | When `true`, the `stellar-agent-mcp` server refuses to start with error `mcp.disabled_per_profile`. |
| `audit_log_path` | string (path) | no | OS-conventional | Path to the per-profile audit log. |
| `secondary_rpc_url` | string (URL) | no | unset | Secondary endpoint for cross-RPC checks. Every signing `smart-account` verb on testnet, `rules create`, `rules delete`, `rules set-name`, and `multicall` included, requires an effective secondary on a host other than the primary's. It comes from this field or `--secondary-rpc-url`; without one the verb refuses with `smart_account.ledger_witness_unavailable` before the signer loads. `profile init` writes none. Follows the endpoint rule in [Loader source order](#loader-source-order). Mainnet and protected testnet profiles refuse overlays of this field; protected profiles read it from the file only and require `providers.secondary`, its independence assertion, a host distinct from the primary, and a `[providers.primary]` record. Debug output is redacted. `providers.secondary` can name a keyring credential; the smart-account and DeFi commands that read this endpoint send none. |
| `smart_account_max_context_rule_scan_id` | integer | no | engine default | Override for the maximum rule-id scan bound. Rejected at load when above `10000`. |
| `session_rule_max_horizon_ledgers` | integer | no | engine default | Override for the maximum session-rule lookahead window, in ledgers. Rejected at load when above `10000`. |

#### Oracle witness endpoint

`oracle_provider_url` supplies the oracle for MCP payment and account-creation
commits. Before signing, the oracle re-reads the ledger entries the decision used.
Enablement and writes on a protected profile require the oracle; reads run
without it. A protected profile that sets `oracle_provider_url` without its
`providers.oracle` record does not load in either build. Commands report the
loader's `validation.provider_attestation_invalid`. `profile enable-mainnet`
reports `profile.enable_protections_precondition` with
the loader's message. A
protected profile that loads without `oracle_provider_url` is refused with
`profile.protected_oracle_required`: `profile enable-mainnet` refuses before it
reads a keyring entry and writes no enablement state, and every protected
write, in the CLI and in the MCP server, refuses before any signature. An
enabled profile whose oracle is removed refuses every protected CLI write until
the oracle is set again. For a target that opened protected,
`tx status` and `tx receipt clear` refuse with
`profile.protections_enablement_invalid: on_disk_oracle_host` before any endpoint
is asked. A running MCP
server keeps the profile it loaded at startup, and its per-call freshness
check verifies the enablement against the stored profile again, so a removed
or moved oracle refuses its value tools, its gate pass
and every status target that has a transaction hash with
`network.protected_write_refused`. Its next start refuses the enablement with
`profile.protections_enablement_invalid: on_disk_oracle_host`. On standard testnet the oracle is
optional, and a required witness without one warns.

On mainnet the owner-signed policy binds the oracle host. `profile
enable-mainnet` stages the host of `oracle_provider_url` as `oracle_host` in the
`[protections]` or legacy `[mainnet]` table, and enablement refuses a stored or
merged `oracle_provider_url` on another host. A mainnet signature accepts a
witness only from the signed `oracle_host`, never from the host the profile
names alone. Of the witness inputs, the owner signs the oracle host and the
`[protections.cross_check_thresholds]`. For an asset the signed table names, a
profile threshold can only lower the amount that requires a witness. For an
asset the signed table does not name, XLM and its SAC use at most 1000 XLM, and
every other asset has no threshold and refuses. The scheme, path, and credentials of
`oracle_provider_url` and the `providers.oracle` record are unsigned profile
fields.
For the x402 payment tools, the oracle simulates the same unsigned transfer the
primary simulated, and the answers are compared before the payer signs.
Both admitted mainnet x402 tools obtain the required witness before the payer signs.
See the [x402 oracle ledger requirement](protocols.md#x402-v2-exact-stellar-payer-side) for payments below the witness threshold.
Missing required evidence refuses the payment.
A protected profile with this URL requires `providers.oracle`, a host distinct from `rpc_url`,
and a `[providers.primary]` record.
Library witness producers enforce these protected URL and provider rules before reading credentials, building clients, or sending requests.
Endpoint validation and URL redaction apply.
`providers.oracle` can name a keyring credential for the endpoint.

Checked recovery runs only while the profile is protected and requires
matching evidence from the primary RPC and settlement oracle for mainnet
attempts and testnet attempts opened under protection.
The legacy reservation reconciliation pass sends no chain
request on mainnet and keeps unexpired reservations pending. For a wallet-owned
mainnet record without a checked decision, transaction status returns `UNKNOWN`
without querying the primary; only an unrecorded hash queries the primary.
Reconciliation of an ordinary testnet reservation reads the primary
alone; a testnet hold whose exposure is protected or ambiguous stays pending
without a request. Mainnet reconciliation and recovery run
only after the enablement verifies the profile's primary and oracle hosts against the signed policy.
When `rpc_url` was moved to another host, or `oracle_provider_url` was moved or removed,
`tx status` and `tx receipt clear` refuse a target that opened protected with
`profile.protections_enablement_invalid`. The value verbs refuse with the same
code, or with `profile.protected_oracle_required` when the oracle was removed.
The protected reservation stays until the URL is restored or its accounting
horizon ends. A mainnet profile whose
signed policy has no `[protections]` or `[mainnet]` table runs no reconciliation either; `tx
status` uses checked stored evidence, or `UNKNOWN` for a wallet-owned mainnet subject; only an unrecorded hash uses the primary lookup.
For each reservation the legacy pass examines, accounting expiry runs before any primary lookup.
See [accounting horizons](concepts.md#accounting-horizons) for exposure expiry,
untimed entries and signed-intent counting.
Clear eligible untimed entries with `stellar-agent tx receipt clear --acknowledge --acknowledge-unbounded`.
An eligible clear cancels a linked unknown
operation but leaves its total-budget debit and any pending value-action row.
Its receipt and operation record remain, and approval is not restored.

### Provider attestations

Edit the profile file to configure the optional URLs and provider records.
No CLI flag sets them.
`profile enroll-rpc-credential` adds `credential` and `placement` to an existing record and changes nothing else.
A file with mixed line endings is written with LF endings.
On protected profiles, each configured secondary or oracle URL requires its matching record,
a true independence assertion, and a host distinct from the primary.
On protected profiles, a configured secondary or oracle URL also requires a `[providers.primary]` record.
On every chain, a record asserting `independent_of_primary = true` needs a host distinct from the primary.
Secondary and oracle may share a host and operator; each role keeps its own record.

```toml
# Merge these root keys into an existing profile before any table header.
rpc_url = "https://primary.example/rpc"
secondary_rpc_url = "https://independent.example/secondary"
oracle_provider_url = "https://independent.example/oracle"

[providers.primary]
operator = "Primary RPC Organization"
host = "primary.example"

[providers.secondary]
operator = "Independent RPC Organization"
host = "independent.example"
independent_of_primary = true

[providers.oracle]
operator = "Independent RPC Organization"
host = "independent.example"
independent_of_primary = true
```

Set `operator` to the organization administering the endpoint and `host` to its host.
The loader normalizes both hosts for comparison and preserves the record as written.
Normalization uses the URL crate's host, IDNA, canonical IP text, and one removed trailing dot.
HTTP and HTTPS hosts are lowercase; IPv6 keeps brackets.
A record host cannot include a scheme, port, userinfo, path, or whitespace.
The check compares hosts only: scheme, port, userinfo, path, query, and fragment are ignored, and a different subdomain counts as a different host.
One provider often serves several hostnames, so a different host does not show a different provider.
The host predicate is a naming convention, not a proof; the operator attestation carries the responsibility.

On standard testnet, records may be absent or assert false; present records still need an operator and matching host.
Environment and programmatic URL overlays are checked against a present file record.
Changing such an overlay to another host requires updating the file record.
CLI endpoint flags are available only on standard testnet profiles. Allowed CLI flags and the `stellar_fee_stats` `rpc_url` input override after loading, are not checked against these records, and get the primary credential only when the value equals the profile's `rpc_url`.
The `--secondary-rpc-url` flag and the MCP secondary input send no credential.
Remove a role's record when removing its URL; URLs absent together with their records remain allowed.
Provider records are file-only on every chain and appear in `profile show` and `Debug` because operator and host are not secrets.
Do not put credentials in these metadata fields.
`[providers.primary]` names the operator and host of `rpc_url` and may carry a credential; it takes no `independent_of_primary`.
On protected profiles, a secondary or oracle record naming the primary's operator, compared after trimming and case folding, refuses.
Provider refusals use `validation.provider_attestation_invalid`; the message identifies the field and its repair.
On standard testnet, an oracle sharing the primary host emits the degraded-verification warning.
This also applies when its path or query differs, or its record names the primary's operator.


Acceptance preflight has a stronger configuration contract: it requires primary,
secondary and oracle providers with pairwise-distinct hosts and operators, plus
an explicit attestation of independent administration. Ordinary profiles still
permit secondary and oracle to share a host/operator, and unused optional roles
may be absent. Provider responses establish Testnet identity and supported
protocol versions; they cannot establish independent administration.

### Provider credentials

A provider record can name the keyring entry that holds the provider's key for its endpoint, and where requests carry the key.
The key itself lives only in the keyring; the reference and the placement are public metadata and print in `profile show`.

```toml
[providers.primary]
operator = "Example RPC Ltd"
host = "rpc.example.com"
credential = { service = "stellar-agent-rpc-prod", account = "primary" }
placement = { kind = "header", name = "X-API-Key" }
# placement = { kind = "query", name = "apikey" }
# placement = { kind = "path" }
```

The loader checks a record that names a credential:

- `credential` and `placement` come together.
- `credential` holds exactly `service` and `account`, each printable ASCII without leading or trailing spaces.
- `credential` names no entry another wallet key of the profile uses, and no service in the `stellar-agent-` namespace except under `stellar-agent-rpc-`.
- A header placement sends the stored value as the header value, a scheme such as `Bearer ` included. The name follows the HTTP token rule; `Host`, `Content-Type`, `Content-Length`, `Accept`, `Connection`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, and `Keep-Alive` refuse, and `Authorization` is allowed.
- A query placement appends `name=value`, form-urlencoded. The name uses ASCII letters, digits, `-`, `.`, `_`, and `~`, and repeats no parameter of the endpoint URL.
- A path placement appends the value as one percent-encoded path segment. A path ending in `/`, a bare host included, keeps the trailing slash: `https://h/` becomes `https://h/KEY/`, and `https://h/v2` becomes `https://h/v2/KEY`.
- The role's URL carries no username or password and uses `https`. Standard testnet permits HTTP on loopback hosts (`localhost`, `127.0.0.0/8`, or `[::1]`).

Look up the header or parameter name in your provider's documentation.
Store the key with `stellar-agent profile enroll-rpc-credential --profile <name> --role <role>`; see [the command reference](cli-reference/profile-and-governance.md#profile-enroll-rpc-credential).
The stored value is at most 1024 bytes and holds no control character.

A client reads the key from the keyring when it is built for the role's URL from the profile.
A URL that differs by any byte, such as a CLI flag or the `stellar_fee_stats` `rpc_url` input, gets no credential, and no keyring entry is opened.
A standard testnet environment overlay of the role's URL keeps the credential, because the loader checked the record against the merged URL.

These commands send the primary credential: `pay`, `claim`, `accounts create --sponsor`, `trustline`, `pool init`, `pool list`, `mpp charge authorize`, `mpp settlement reconcile`, `tx status`, `tx receipt clear`, and `balances` and `fees stats` when `--profile` or `STELLAR_AGENT_PROFILE` names a profile.
The MCP classic tools send it too: `stellar_pay`, `stellar_create_account`, `stellar_trustline`, `stellar_claim` and their commits, `stellar_balances`, `stellar_transaction_status`, `stellar_fee_stats`, and the x402 tools.
`stellar_sep47_discover`, `stellar_sep48_preview_invocation`, `stellar_mpp_charge_prepare`, `stellar_mpp_charge_commit`, and `stellar_mpp_reconcile_transaction` send it on every read.
The SEP-43 transaction and auth-entry tools send the primary credential on their endpoint probe, signer-set reads, and account reads, and `stellar_sep43_sign_and_submit_transaction` sends it with its submission.
The cross-check witness sends the oracle credential.
`balances` and `fees stats` without a profile name send none.
The Friendbot path of `accounts create`, `stellar_friendbot`, and the smart-account and DeFi commands and tools send none either.

A missing entry reports `auth.keyring_not_found`.
A stored value that is empty, longer than 1024 bytes, or holds a control character reports `network.rpc_credential_refused`.
So does a value of `.` or `..` for a path placement, because a URL path drops it.
An HTTP 401 or 403 on a read or a simulation reports the same code without retrying.
The send reports `submission.tx_timeout` instead, which names the transaction hash, and the confirmation poll asks again until the submit timeout.
The readiness check instead reports `network.endpoint_not_ready` for HTTP 401 or 403, also without retrying.
The network layer reports a JSON-RPC error object from the primary endpoint as `network.rpc_unreachable` on a read before a submission is recorded.
A command or tool that wraps such a read reports its own code instead, for example `trustline.source_account_fetch_failed` for the source account read of CLI `trustline`.
On the endpoint identity check the network layer reports `network.endpoint_identity_unavailable`, and from the oracle `network.witness_unavailable`.
On the shared readiness check before classic prepares, classic commits, CLI value writes, and both x402 payment tools, the network layer reports `network.endpoint_not_ready` when the endpoint is not healthy or its latest ledger closed more than 60 seconds from the host clock, and `wallet.clock_error` when the host clock is unavailable.
The network layer reports a send whose outcome it cannot determine as `submission.tx_timeout`.
The confirmation poll retries a JSON-RPC error until the submit timeout, which reports the same code.
The network layer reports a server hash that differs from the local one as `submission.hash_mismatch`.
The client removes the stored value and the form it sends from every error text it returns, before it shortens URLs to host and port.
A key the endpoint re-encodes, truncates, or splits is not caught.

### Channel-pool state

`pool init` writes these three fields and changes no other key. The rest of the
file keeps its comments and its order.
They hold public data; the pool master seed stays in the keyring.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `[pool_master_key_id]` | keyring ref | no | unset | Keyring entry holding the pool master seed. Channel keys derive from it at `m/44'/148'/<index>'`. |
| `[pool_config]` | table | no | unset | The initialized pool: `pool_size` and one `channels` record per channel, each a BIP-44 index and public G-strkey. `pool list` and `pool status` read it. |
| `[pool_initialization]` | table | no | unset | Recovery checkpoint for `pool init`: funder, network passphrase, channel records, seed readiness, attempt memo, submission hashes, and the completion ledger. `pool init --resume` continues from it. |

### `[wallet]` block

These controls apply to every CLI seed read from a `--*-secret-env` variable on standard testnet profiles, including `pay`, `claim`, and `accounts create`. Runtime signing on protected profiles (mainnet and protected testnet) refuses environment seeds. On these profiles, `pay`, `claim`, and `accounts create` sign with the enrolled seed in the keyring when no signer flag is passed. Keyring signers, the Ledger, and the MCP server never enter the unlock window. The zero-config testnet profile uses the `"warn"` posture and a 30-second TTL.

Controls the [unlock window](concepts.md): the period in which the unlocked
wallet hands out its 32-byte signing seed. The seed stays in its zeroize-on-drop
home, locked when the lock succeeds, for as long as the wallet or the signer
built from it holds it. A testnet environment signer keeps it for its command.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `mlock_required` | bool, or the string `"true"`, `"false"`, or `"warn"` | no | platform-dependent | `mlock(2)` failure posture. `true` (default on Linux/macOS): fail closed if the seed cannot be pinned in RAM. `"warn"` (default on Windows): proceed with unprotected memory and emit a warning. `false`: do not attempt memory locking. The posture is set in this file and is not overlayable. |
| `unlock_ttl_seconds` | integer | no | `30` | Unlock-window TTL in seconds, for the CLI `--secret-env` signing path. Must be in the range 1 to 600 (10 minutes); a value of 0 or above 600 is refused when the window is constructed, never clamped. |

### `[policy]` block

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

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `engine` | string | yes (in v2 and v3) | none | `"noop"` or `"v1"`. `noop`: a standard testnet profile allows every tool except `smart-account multicall`, which refuses with `policy.engine_required`. A protected profile, on mainnet or testnet, allows non-destructive tools and refuses destructive ones with the same code. `v1`: signature-verified typed-criteria engine, first-match default-deny. Newly minted profiles default to `v1`; a profile migrated from v1 is set to `noop` explicitly. |

### `[remote_approval]` block

Optional; absent by default. Enables `approve serve --remote`; see
[Remote approval](remote-approval.md) for the full setup walkthrough.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | bool | no | `false` | Must be `true`, together with the CLI's `--confirm-remote-exposure` flag, for `--remote` to take effect. The profile block alone does not start remote mode. |
| `bind` | string | yes (if block present) | none | Socket address to bind, e.g. `"0.0.0.0:8443"`. Must parse as a valid address; validated fail-closed before any TLS provisioning or bind attempt. |
| `rp_id` | string | yes (if block present) | none | The WebAuthn Relying Party ID, a lowercase DNS hostname that resolves to this host from the approving device. Its last label must not be a number. Must not be an IP literal (WebAuthn Level 2 §5.1.2 forbids IP-literal Relying Party IDs); rejected fail-closed if it is one. |
| `cert_path` | string (path) | protected profiles | none | PEM certificate chain for the HTTPS listener, with the served leaf first. Use an absolute path; a relative one resolves against the process working directory. Standard testnet generates a self-signed pair when both paths are absent. An incomplete pair refuses on every network. |
| `key_path` | string (path) | protected profiles | none | PEM private key for `cert_path`. On Unix the file must grant no group or other access. |
| `allowed_credentials` | array of strings | no | `[]` | Base64url WebAuthn credential IDs authorized to approve or reject. A credential enrolled via `approve operator enroll` but absent from this list is refused identically to an unknown credential. A running listener reads this list at every login and decision, so removing an id revokes that credential at once. This list authorizes standard-testnet requests only. Signed-origin protected consent in the library uses the [approval credentials](#approval-credentials) of the signed policy, which this list does not revoke. To revoke a credential, remove its id here first, then remove its enrollment with `approve operator remove`. |

### `[served_pages]` block

Optional; absent by default. Names this deployment on the operator-facing web
pages the wallet serves: the approval inbox and detail pages, the local and
remote approval surfaces, the passkey ceremony pages, and the
operator-enrollment page.

**Absent means neutral, not "the project's identity".** A deployment that
writes no `[served_pages]` block serves pages with a plain title, no name, and
no mark. The wallet is a self-hosted runtime that third parties deploy, so a
default identity would put this project's name and mark inside somebody else's
deployment.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `display_name` | string | no | unset (no name) | The name the served pages announce, in the page title and above each page's heading. At most 64 characters; a longer value is refused at load. An empty or whitespace-only value means no name. HTML-escaped wherever it renders. |
| `show_project_mark` | bool | no | `false` | Renders the project mark on the served pages. Set by the project's own demo and documentation captures; a third-party deployment has no reason to. |

The page design (layout, palette, typography, and the decision page's
hierarchy) is not configurable, and neither is anything the approval page says
about a transaction. The approval page is a consent surface: its purpose is the
faithful display of what is about to be signed, so the amount, the destination,
the facts grid, the approve and reject controls, and the caution line are
rendered from the approval entry. Pending pages show the approval deadline.
Only protected consent pages that render a pending intent show the execution window,
the shorter of its lifetime and the 15-minute execution maximum. Configured CSS,
markup, or asset URLs would let anything able to write this file make the page
misstate the transaction without touching a signing key.

## Secret discipline

No profile field holds a key. An endpoint URL can still embed a
credential, as the list below describes. The signer seed, nonce key, and every HMAC and
ed25519 key live in the platform keyring (macOS Keychain, Linux Secret Service,
Windows Credential Manager). Each `*_key_id` field, the signer reference, and the
nonce reference are `KeyringEntryRef` values that only name a keyring entry.

Consequences:

- The profile TOML holds no secret when no endpoint URL embeds a key; it is
  then safe to back up and to copy between hosts. Keep provider keys in the
  keyring through `providers.<role>.credential` (see
  [Provider credentials](#provider-credentials)). The keyring backend is the
  actual defense for secret material.
- `rpc_url`, `secondary_rpc_url`, and `oracle_provider_url` are redacted in
  debug output because URLs may embed credentials. `profile show` prints them
  as scheme, host, and port. Protected profiles on testnet and mainnet require
  HTTPS endpoints without a username or password, with or without `mainnet-write`.
  Remove userinfo from the file. Standard testnet permits userinfo when the
  endpoint has no provider credential. The TOML retains the full URL, so avoid
  embedding credentials if the file is shared.
- `stellar-agent profile show <name>` prints the resolved configuration as a JSON
  envelope; keyring references appear as opaque `{service, account}` objects,
  never the secret.

For standard testnet headless deployment, see [profile setup](getting-started.md#set-up-a-profile)
and [key generation](getting-started.md#generate-a-headless-keyring-key).
Enabling protections with `profile enable-protections` or `profile enable-mainnet`,
and protected write readiness, require the platform keyring; the
[readiness contract](maintainers/security-internals.md#mainnet) explains
`network.protected_keyring_backend_unsupported`.

## Halt marker

`stellar-agent profile halt <name> [--reason <text>]` writes
`profiles/<name>.halt` beside the profile file. It is a TOML file with two keys:

```toml
halted_at = "2026-10-31T12:00:00Z"
reason = "agent sent unexpected payments"
```

`halted_at` is an RFC 3339 UTC timestamp in whole seconds, naming a date that
exists, from 1970 to 2099. `reason` is optional; when present, it must contain
non-whitespace text, be at most 128 characters, and hold no control characters.
`profile halt` replaces a secret key in it with `[REDACTED]`.
No other key is accepted, and the file is at most 4096 bytes.

After applicable structural, build, and endpoint refusals, every action that signs or submits refuses with
`profile.halted`, and so does every MCP tool that is not read-only. A marker
that cannot be read refuses the same actions with `profile.halt_unreadable`.
Protected testnet uses the mainnet checks on supported routes.
Unsupported actions return `profile.protected_writes_unavailable`.
Deleting or downgrading the stored profile cannot relax the loaded requirements.
For `pay` and `claim`, protected profiles refuse `--build-only`, `--sign-only` and `--submit-only`
before the endpoint and halt checks: mainnet with `network.mainnet_write_forbidden`,
protected testnet with `profile.protected_writes_unavailable`. Standard testnet
`pay --build-only` and `claim --build-only` keep their halt exemption,
but both endpoint override fields remain forbidden on protected profiles.
`profile show` reports `halted`, `halted_at`, `halt_reason`, and the effective
`protections` level. See
[`profile resume`](cli-reference/profile-and-governance.md#profile-resume-name)
for the resume steps and its audit row.

Prefer the two commands over editing the file: they validate the profile and
the reason, and they record `profile_halted` and `profile_resumed` audit rows.
The file carries no signature, so anyone who can write the data directory can
remove it. See
[`profile halt`](cli-reference/profile-and-governance.md#profile-halt-name---reason-reason)
for the refused verbs and tools.

## Retire a profile

`stellar-agent profile delete <NAME>` removes the profile's keyring entries and
owned files. [Deleting a profile](#deleting-a-profile) describes what stays in
place, and [profile delete](cli-reference/profile-and-governance.md#profile-delete-name---protected)
the preview, resume rules, and error codes. Before you run it:

- Secure what the deletion destroys. Move the funds you keep out of the
  signer account, and keep a copy of the signer seed if the account stays in
  use. Copy the audit log and every file whose name begins with it out of
  the data directory if you need its records.
- Stop every process that uses the profile, such as its `stellar-agent-mcp`
  server and `stellar-agent approve serve`.

The keyring holds the only copy of the pool master seed
(`stellar-agent-pool-<name>` / `master`). The channel accounts start with a
zero balance, and the signer account sponsors their reserves. No `pool`
command recovers those reserves. Deleting the seed gives up the channel
accounts and the reserves the signer account sponsors for them.

With `STELLAR_AGENT_KEYRING_BACKEND` set, the keys of every profile live in one
file, `headless-keyring/store.keyring` in the data directory. Never delete that
file by hand. Run `profile delete` with the same keyring variables as the
profile's other commands. Without them it looks in the platform keyring and
leaves the keys in the file. If the profile owns an enrolled signer, the preview
then says that the platform keyring does not hold the signer key and, unless
the deletion is resumed, names the file. Cancel there and set the variables.
After a confirmed deletion that signer stands under `not_found` in the result,
and its key is still in the file.

The files live in the data directory, the directory that holds `profiles/` in
[File location and selection](#file-location-and-selection). In the audit and
window file names, each character of the profile name other than a letter, a
digit, `_`, or `-` becomes `_`.

| File | Content |
|------|---------|
| `profiles/<name>.toml` | Profile |
| `profiles/<name>.halt` | Halt marker |
| `policies/<name>.toml` | Policy |
| `policy/<name>.window` | Spending-window state |
| `audit/<name>.jsonl`, or the configured `audit_log_path`, and every file whose name begins with it | Audit log, its sidecars, its outbox, and its rotated archives |
| `receipts/<name>.json` | Submission receipts |
| `approvals/<name>.toml` | Approvals |
| `approvals/<name>.toolset_grants.toml` | Toolset grants |
| `passkeys/<name>.toml` | Passkey credentials |
| `operator-approval-credentials/<name>.toml` | Operator approval credentials |
| `counterparty/<name>/` | Counterparty cache |
| `remote-approval-tls/<name>-cert.pem` and `remote-approval-tls/<name>-key.pem` | Remote approval TLS certificate and key |
| `mpp/<digest>.state` | MPP state, where `<digest>` is the lowercase hex SHA-256 of the profile name |

Lock files whose names begin with `<name>.` sit in the same directories, such as
`receipts/<name>.json.lock` and `profiles/<name>.pool-init.lock`. The lock of the
profile file is `profiles/<name>.profile.lock`, with the character rule of the
audit and window file names. A `policy/policy-state-<digest>.lock` file takes its
name from the window key, not from the profile.

Profiles whose names differ only in replaced characters, such as `a.b` and `a_b`,
share one window file and one default audit log. Their limits never mix, because
each window starts with a tag under the window key of its own profile. Only the
profile that wrote the window can use it. The other one refuses: with
`policy.window_state_unverifiable` when it is protected, and with the
authentication error of the window when it is standard, which payments report as
`policy.engine_unavailable`. The audit log is keyed per profile in the same way.
To end the sharing, create a profile under another name and retire one of the
pair.

The keyring entries under their default coordinates:

| Service | Accounts |
|---------|----------|
| `stellar-agent-signer-<name>` | The signer's G address, and `enrolled-identity` |
| `stellar-agent-nonce-<name>` | `default` |
| `stellar-agent-audit-<name>` | `default`, and every account that begins with `default-tip-` |
| `stellar-agent-auditbinding-<name>` | `default` |
| `stellar-agent-owner-<name>` | `default` |
| `stellar-agent-attestation-<name>` | `default` and `default-rule-approvals-spent` |
| `stellar-agent-counterparty-<name>` | `default` |
| `stellar-agent-policy-window-<name>` | `default`, `default-generation`, `default-policy-pin`, and `default-mainnet-enablement` |
| `stellar-agent-mpp-state-<name>` | `default`, `default-generation`, and `default-generation-intent` |
| `stellar-agent-pool-<name>` | `master` |
| `stellar-agent-rpc-<name>` | `primary`, `secondary`, and `oracle`, one for each provider credential |

A configured reference names its own service and account. The entries derived
from it keep that service, and their accounts begin with the reference's
account. For example, the pin of a window key reference is that account with
`-policy-pin` appended. The signer identity is always the `enrolled-identity`
account of the signer reference's service. The `stellar-agent-owner-<name>`,
`stellar-agent-auditbinding-<name>`, `stellar-agent-mpp-state-<name>`, and
`stellar-agent-policy-window-<name>` entries belong to the profile whatever its file sets.

## Migration and key rotation

A profile migrated from schema v1 stays on the `noop` engine until the operator
completes key rotation and opts in to `v1`. Migration populates the five
security-key reference names but mints no key material; the rotation commands
below mint the actual keys. Note that the engine choice governs the policy
layer only. Admitted mainnet writes also require installation binding and
sealed authorization at signing and submission.
On mainnet, `mpp charge authorize` and the four MPP write tools refuse with `network.mainnet_write_forbidden`. The MPP library function `commit_with_audit` refuses with the same code. Other `mpp` commands, the status tool and the other MPP library functions return `mpp.network_forbidden`.

### Migrate first

```bash
stellar-agent profile migrate my-profile
```

This rewrites the file in place (atomically), sets the five `*_key_id` reference
names, and sets `[policy] engine = "noop"`. Running it again on a version 2 or
version 3 profile is a no-op.
The atomic rewrite relies on a rename, which is atomic on single-host POSIX
filesystems; NFS, SMB, and FUSE mounts may rename with weaker guarantees.

The counterparty cache reads and mints its HMAC key at
`counterparty_cache_key_id`, the entry `profile rotate-counterparty-key` writes.
The reference selects the keyring service and account; changing the reference preserves cache validity only if it selects the same key bytes.
Rotation generates different bytes.
See [cache key rotation and recovery](cli-reference/stellar-ops.md#stellar-agent-counterparty-rotate-hmac-key-flags) for refreshing affected entries.

### Rotate the policy owner

For an enabled mainnet profile, prepare the new policy with both owner seeds.
Use this order whenever a policy pin exists, including on testnet:

```bash
stellar-agent profile sign-policy --profile operator --secret-env NEW_OWNER_SEED --previous-owner-secret-env PREVIOUS_OWNER_SEED
stellar-agent profile enroll-owner-key --profile operator --secret-env NEW_OWNER_SEED --force
```

Signing advances the pin to the new owner. The next verified load, at MCP
startup or a mainnet write, refuses with `auth.enrolled_identity_unusable`
(`owner_mismatch`) until the signer is bound to that owner. Then run
`stellar-agent profile bind-signer --profile operator --owner-secret-env NEW_OWNER_SEED`
and restart the MCP server.

Supply each variable through the secret-entry procedure and unset both afterward.
If signing uses `--file`, install that file at `policies/operator.toml` before
running enrollment. The previous seed must match the pinned owner, or the
enrolled owner when no pin exists.
If signing refuses with `sign_policy.policy_file_write_failed` after the pin
advanced, every load refuses the earlier file. Once the file can be written,
run the same `sign-policy` command again with both seeds: the pin then names
the new owner, so the previous seed must match the enrolled owner. Then
continue with enrollment.
Enrollment checks the installed policy whenever an enablement nonce or a
policy pin exists at the profile's window-state entry, or an enablement nonce
exists at its default entry, whatever chain the profile file names. A pin
alone at the default entry of a testnet profile that names another entry
does not block enrollment; the next load there refuses a new owner without a
statement.
The `[owner_rotation]` table names `previous_owner` and `new_owner` as G-strkeys
and carries a hex `sig` from the previous owner.
It binds the scope, sequence, and every rule; the new owner's signature covers
that table too. Signing advances an existing pin to the new owner; without a
pin, the next verified load records it.
A later load of the same policy succeeds without another rotation.

Enrolling the pinned owner's own key needs no statement, so
`enroll-owner-key --force` with that seed restores a lost or overwritten owner
entry. The pinned owner's seed is the only authority for an owner change: if it
is lost on a profile with a policy pin, on mainnet or testnet, no wallet command
rotates the owner. Keep that seed until the new owner's policy has loaded.

### Rotate each key

Each command generates fresh key material from the OS CSPRNG and stores it in the
named keyring entry. The CLI prints a JSON envelope and exits `0` on success, `1`
on error.

| Command | Mints into | Notes |
|---------|------------|-------|
| `stellar-agent profile enroll-owner-key` | `policy_owner_key_id` | Enrolls the owner ed25519 public key from an operator seed, stored as its G-strkey, which no 32-byte symmetric-key loader accepts. Owner readers refuse older base64 entries; enroll the owner public key again after upgrading. Sign policy files with `profile sign-policy`; re-enrolling a different key invalidates policy files signed by the previous one. |
| `stellar-agent profile rotate-attestation-key <name>` | `attestation_key_id` | Fresh 32-byte HMAC key. Attestations minted under the old key fail verification. Unattested pending requests can still be approved under the new key. |
| `stellar-agent profile rotate-audit-key <name>` | `audit_log_hash_chain_key_id` | Fresh 32-byte HMAC key. Rotation re-signs every existing per-file chain-root sidecar with the new key, so the whole log verifies under it; the old key stops verifying. |
| `stellar-agent profile rotate-counterparty-key <name>` | `counterparty_cache_key_id` | Fresh 32-byte HMAC key. See [cache key rotation and recovery](cli-reference/stellar-ops.md#stellar-agent-counterparty-rotate-hmac-key-flags). |
| `stellar-agent profile rotate-nonce-key <name>` | `mcp_nonce_key_alias` | Fresh 32-byte HMAC key. Outstanding nonces minted with the old key are invalidated. |
| `stellar-agent profile rotate-policy-state-key <name>` | `policy_window_state_key_id` | Fresh 32-byte HMAC key. Unlike the other rotations, the accumulated window-state store is re-signed under the new key, so `per_period_cap` / `rate_limit` history and unlisted and total-budget usage are preserved. A failed rotation names the stored key. |
| `stellar-agent profile reset-window-state <name> --reason <reason>` | `policy_window_state_key_id` (mints if absent) | Clears verified rolling-window history while preserving total-budget usage and unreleased obligations. See the [reset command contract](cli-reference/profile-and-governance.md#profile-reset-window-state-name---reason-reason) for owner authorization, audit requirements and refusal conditions. |

### Enroll the MCP signer

The signer seed is imported, not minted: it is the operator's own account key.
`profile init` enrolls it at its prompt or with `--secret-env`. Enroll it here
for a profile without a signer.
Import the `S...` secret from a named environment variable, set as shown in
[Pass a secret seed](getting-started.md#pass-a-secret-seed). Run this line on
its own, paste the seed when prompted, and press Enter:

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

Enroll the seed, then remove it from the shell:

```bash
stellar-agent profile enroll-signer --profile <name> --secret-env WALLET_SK
unset WALLET_SK
```

Enrollment derives the public address and stores the seed from one zeroizing
environment snapshot, with a v2 identity naming the actual profile and chain.
On protected profiles (mainnet and protected testnet), run
`profile bind-signer --profile <name> --owner-secret-env <VAR>` with the
established owner's seed to add the owner's signature; on mainnet run it before
`enable-mainnet`. Version 1 identities need this owner ceremony on protected
profiles; standard testnet warns until enrollment writes a profile binding.
Binding is an operator ceremony in both builds and grants no runtime write
authority. What happens to `[mcp_signer_default] account` depends on its current
value: a profile without an enrolled signer holds the
placeholder `"default"`, which enrollment overwrites in place with the derived
address; a profile whose `account` already pins a G-strkey (from a prior
enrollment, or set by hand) is left untouched, and enrollment refuses if the
seed does not derive to that exact address (printing the address to set
`account` to). Without an enrollment, the MCP tools and the
keyring-signing CLI verbs (`trustline`, `trade`, `vault`, `pool init`) fail. The
enrolled-signer loader reports `auth.enrolled_identity_unusable` (`missing`)
when the identity record is absent. After the record passes validation, a
missing seed reports `auth.keyring_not_found`. See
[cli-reference/profile-and-governance.md](cli-reference/profile-and-governance.md#profile-enroll-signer)
for flags and the envelope shape.

### Opt in to V1

Complete these steps for a persistent profile, using its name in place of `<name>`:

1. [Enroll the MCP signer](#enroll-the-mcp-signer) if `profile init` did not.
2. `profile enroll-owner-key`: enroll the policy owner.
3. [Create the V1 policy file](#create-the-v1-policy-file), then run
   `profile sign-policy`.

A profile from `profile init` already carries `engine = "v1"` and holds the
audit, nonce, and attestation keys. A profile migrated from schema v1 stays on
`noop` and can lack these keys. Create each missing key before the steps above,
in this order:

1. `stellar-agent profile rotate-audit-key <name>`, first so that the audit log
   records the other keys.
2. `stellar-agent profile rotate-nonce-key <name>`. Without this key, payment
   simulation fails with `nonce.mint_failed`.
3. `stellar-agent profile rotate-attestation-key <name>`, which approvals need.

After the steps above, set the engine in its profile TOML:

```toml
[policy]
engine = "v1"
```

After owner enrollment, a mismatched engine selection refuses through CLI and MCP.
Complete the signed engine ceremony above before using the profile.
Noop refuses destructive operations on every protected profile with `policy.engine_required`.
Default builds enable the `mainnet-write` feature. Mainnet writes also need enablement and a signed v2 body.
CLI value operations follow the governing decision: `allow` grants policy
authority without a ceremony; `require_approval` requires passkey consent.
An MCP mainnet write signs under Allow and needs a verified approval under
RequireApproval. For the governance flow that V1
enforces, see
[cli-reference/profile-and-governance.md](cli-reference/profile-and-governance.md).

### Create the V1 policy file

Before `profile sign-policy`, create `policies/<name>.toml` in the wallet's
state directory.
[Create the V1 policy file](getting-started.md#create-the-v1-policy-file)
gives the default paths, the directory commands, and a starter policy.

The signature covers every key the policy schema accepts outside the
`[signature]` table, including a rule's `reason`, `ttl_secs`, and
`allow_opaque_signing`. Any change to a key or a value outside that table
therefore needs a new signature. Comments, whitespace, quoting style, and number
notation are outside the signed form; the order of keys inside a `match` table
or a criterion is part of it.
The loader refuses unknown keys, while `profile sign-policy` refuses them
in the policy body and replaces the `[signature]` table whole, dropping any
extra key in that table.
A policy without a `[signature]` table fails to load with a message naming `stellar-agent profile sign-policy --profile <name>` for the selected profile.
CLI `pay` and the other value verbs report a policy that fails its initial load, an unknown key included, as `policy.engine_unavailable`.
The message carries the loader's detail.
On that load, `trustline` reports `trustline.policy_engine_unavailable`, and `mpp charge` reports `mpp.state_unavailable`.
The MCP server does not start and logs the loader's detail.
CLI `pay`, `claim`, sponsored `accounts create`, `vault`, `trade`, and `trustline` load the policy again to record the submission before the send.
`trustline` reports a failure of that reload as `trustline.submit_failed`, and the others as `submission.record_unavailable`.

Then run `stellar-agent profile sign-policy --profile default --secret-env WALLET_OWNER_SK`
with the enrolled owner's seed in `WALLET_OWNER_SK`.
[Pass a secret seed](getting-started.md#pass-a-secret-seed) covers setting and
clearing that variable. The command adds the signature table. It refuses a
missing file with `sign_policy.policy_file_unreadable`, a key outside the policy
schema with `sign_policy.canonicalization_failed`, and a body the engine would
refuse with `sign_policy.policy_body_invalid`. That code also refuses a policy
with `sep10_session_active` or `sep45_session_active`; remove the criterion, then
sign again. A policy that is already signed with one still loads.

### Mainnet policy body

The first enablement requires a signed v2 policy and pins its sequence, digest,
and owner before storing the nonce. A v1 or unsigned policy is refused and
nothing is written. Prepare this policy without `[protections]` or `[mainnet]`,
sign it, run `bind-signer` with the owner's seed, run `enable-mainnet`, then complete and
sign the bound policy. The completed policy
lists at least one [approval credential](#approval-credentials).
An installation with a stored enablement nonce refuses an absent pin with
`policy.pin_absent`. Nonce rotation and window-state reset preserve an
existing pin. See
[`profile enable-mainnet`](cli-reference/profile-and-governance.md#profile-enable-mainnet)
for the recovery.
A new owner at a higher sequence requires a valid previous-owner statement.
An absent statement refuses with `policy.owner_rotation_required`; an invalid
one refuses with `policy.owner_rotation_invalid`.

Engine `v1`, policy-body version 2, and profile-schema versions 2 and 3 are separate.
The protected-policy minimum applies in both builds to protected profiles with a
signed v2 body containing `[protections]` or `[mainnet]`. `profile enable-mainnet --check`
evaluates the restrictions in either build. The `approval_credentials`
requirement holds in either build for every policy with a `[protections]` or
`[mainnet]` table.

Version 2 policies accept this signed table under the name `[protections]` or
under the name `[mainnet]`. Both names select the same signed table and produce
identical canonical bytes, so one owner signature verifies either spelling of
the same content. A file containing both tables refuses. A refusal names a
known key of this table without the table, and for an unknown key it lists the
accepted ones. `profile enable-mainnet` adds the table as `[mainnet]` when the
file has neither. The policy file's
`[protections]` table is distinct from the profile file's top-level
`protections` key.

The profile file and policy file are separate documents. This policy example
contains complete payment rules for CLI and MCP. Replace the destination with
the intended account. The zero nonce digest and example hosts are placeholders.
Use the profile, endpoint host, oracle host, and nonce digest written by
[the enablement ceremony](cli-reference/profile-and-governance.md#profile-enable-mainnet).
These installation bindings cannot be reused from another installation.

```toml
version = 2
scope = "profile:operator"
sequence = 1

[protections]
endpoint_host = "rpc.example.invalid"
oracle_host = "oracle.example.invalid"
profile = "operator"
installation_nonce_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
classic_max_fee_per_op_stroops = 500
authorization_ttl_seconds = 60
approval_credentials = [
    { credential_id_b64url = "WlpaWlpaWlpaWlpaWlpaWg", public_key_sec1_b64url = "BEYtuhrk_BqWi02s8gzdbb4frjSqlxUUpj00BcPRz9ODtYu7CMEzg0KMWFPHHEyFHhNLBWgh5Gj-Cpd6v0MT3eE" },
]
[protections.cross_check_thresholds]
native = "10000000000"
"USD:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF" = "100"

[[rules]]
match = { tool = "stellar_pay", chain = "stellar:mainnet" }
criteria = [
    { kind = "asset_allowlist", assets = ["native"] },
    { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"] },
    { kind = "per_tx_cap", asset = "native", max_stroops = "10000000" },
    { kind = "per_period_cap", window = "1d", asset = "native", max_stroops = "20000000" },
    { kind = "rate_limit", window = "1d", max_calls = 10 },
]
decision = "require_approval"
allow_opaque_signing = false
ttl_secs = 600
reason = "review"

[[rules]]
match = { tool = "stellar_pay_commit", chain = "stellar:mainnet" }
criteria = [
    { kind = "asset_allowlist", assets = ["native"] },
    { kind = "counterparty_allowlist", kinds = ["G_ACCOUNT"], allowlist = ["GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"] },
    { kind = "per_tx_cap", asset = "native", max_stroops = "10000000" },
    { kind = "per_period_cap", window = "1d", asset = "native", max_stroops = "20000000" },
    { kind = "rate_limit", window = "1d", max_calls = 10 },
]
decision = "require_approval"
allow_opaque_signing = false
ttl_secs = 600
reason = "review"
```

| Policy-body element | Meaning |
|---|---|
| `version`, `scope`, `sequence`, `[[rules]]` | `version = 2`, profile-specific scope, a positive sequence, and explicit rules. This policy is separate from the profile document. |
| Root `contract_transfer_max_fee_stroops` | Optional signed total transaction fee cap in policy versions 1 and 2, from 0 through 4294967295. Zero permits no positive fee. It limits the total fee of a payment to a C address. It is not required for G/M payments. The SEP-43 transaction tools apply it to the full fee of a transaction with a resource fee. Standard testnet uses 1,000,000 stroops when it is absent. Protected profiles require owner-verified signed consent. |
| Sequence allocation | Signing assigns `max(pin, body) + 1` and advances an existing pin to the signed body under the policy-state lock. Without a pin, the first CLI value verb or MCP server start on the body establishes it; `profile enable-mainnet --check` does not. |
| Pin comparison | A pin refuses v1 or a lower sequence. Equal sequence with another digest or owner is a fork. |
| `[protections].chain` | Optional on mainnet, where an absent key or `"stellar:mainnet"` passes and any other value refuses with `policy.protections_chain_mismatch`. Protected testnet refuses an absent protections table or an absent `chain` key. A supplied `chain` must match the actual profile chain. Mainnet permits an absent table chain. Part of the signed canonical bytes when present. |
| `[protections].profile` | Dedicated profile name. |
| `[protections].endpoint_host` | Ceremony-normalized endpoint host. This policy field remains named `endpoint_host`. |
| `[protections].oracle_host` | Required. Ceremony-normalized host of `oracle_provider_url`: lowercase, with a nondefault port. The only host whose cross-check witness a mainnet signature accepts. |
| `[protections].installation_nonce_sha256` | Installation nonce digest as 64 lowercase hexadecimal characters. |
| `[protections].classic_max_fee_per_op_stroops` | Required signed `u32` classic per-operation cap. |
| `[protections].authorization_ttl_seconds` | Optional lifetime from 1 through 120 seconds, distinct from approval lifetime. |
| `[protections].approval_credentials`, or legacy `[mainnet].approval_credentials` | Required. 1 to 16 inline tables with exactly `credential_id_b64url` and `public_key_sec1_b64url`, placed in that table before any of its subtables. Both values are canonical unpadded base64url: an ID of 16 to 64 bytes and a 65-byte uncompressed SEC1 P-256 point. IDs are unique. The example entry is a placeholder; use the entry `approve credential enroll` prints. |
| `[protections].approval_origin` | Optional canonical `https://<host>[:<port>]` origin. The RP ID is the entire host, excluding the port. |
| `[protections].approval_cert_spki_sha256` | Optional SHA-256 of the served leaf certificate SPKI DER, encoded as 64 lowercase hexadecimal characters. |
| `[protections.cross_check_thresholds]` | Signed thresholds, which `profile enable-protections` adds as `"1"` for each allowed asset without one except XLM. Each is a positive TOML integer or a positive decimal string within the i128 range, such as `native = "10000000000"`. On mainnet an asset other than XLM and its SAC without an entry here has no threshold and refuses, and XLM without one uses at most 1000 XLM; profile thresholds only lower these values. |
| Signature coverage | V2 signs sequence and the `[protections]` or `[mainnet]` table, canonicalized under `[mainnet]` with `chain` first when present. Match and criterion keys are sorted canonically. Approval credentials are signed sorted by raw credential ID, so reordering entries or their keys keeps the signed bytes. |

#### Generated policy body

Every preset writes `contract_transfer_max_fee_stroops = 1000000` (0.1 XLM).
Mainnet enablement and rotation insert that value when absent and preserve
explicit values, including zero. Sign the rewritten body before it supplies
verified consent. Omission leaves older policies' canonical bytes unchanged.

The `contract_transfer_fee_cap` report separates `configured_stroops` from
`effective_stroops` and labels its `status`. Unsigned `profile policy-check`
input never establishes verified consent. See [contract fee bounds](maintainers/contract-payment-fees.md)
for the lookup API, statuses, and default rationale.

`profile init --network mainnet --engine v1` writes the unsigned body of a
spending preset to `policies/<name>.toml`, with `version = 2`,
`scope = "profile:<name>"`, `sequence = 1`, and no `[mainnet]` table. The
[command reference](cli-reference/profile-and-governance.md#mainnet-spending-presets)
covers its flags, prompts, and preview. Every rule matches `stellar:mainnet`,
decides `allow`, and sets `allow_opaque_signing = false`.

- `stellar_pay`, `stellar_pay_commit`, `stellar_x402_create_payment`, and
  `stellar_x402_authenticated_payment` carry the asset allowlist, the
  per-payment cap, the 1d and 1w caps, and the 1m and 1h rate limits.
- Shop and business presets add `approval_above` at `A` only when `A` is below
  the per-payment cap `P`, so a payment above `A` requests approval. When `A`
  equals `P`, the criterion is omitted because no payment within `P` can
  exceed `A`.
- A chosen total budget adds `total_budget` at `L`. The allocation belongs
  to the digest of the signed canonical bytes. `profile sign-policy` gives
  the version 2 body the next sequence, so each signing starts a new allocation;
  `profile reset-window-state` keeps total-budget usage.
- `stellar_pay` and `stellar_pay_commit` add `balance_floor` at `M`. The
  floor needs an observed account read with its reservation sum. Mainnet
  `stellar-agent pay` supplies both. With usable observed facts and covered
  reservations, a breach refuses `account.floor_refused`. Mainnet MCP `stellar_pay` reads both as
  well. These floor reads also apply to matching testnet rules, including
  MCP pay commits. On standard testnet they include the CLI build-only,
  sign-only, and submit-only pay routes.
  The generated preset's rules match the profile's actual chain.
  A matched floor refuses `account.unread` before comparing the balance
  while the window store lacks the native coverage marker. A complete payment
  sets the marker at that refusal and can be repeated after 300 seconds; it can
  still refuse for [another reason](concepts.md#balance-floor-coverage).
- Each payment rule's `counterparty_allowlist` selects `G_ACCOUNT` and
  `C_ACCOUNT` with `allowlist = []`. G, M, C, and W recipients share that one
  list, and no listed recipient is paid until one is added. A G address
  covers its M addresses, and a C address covers its W addresses; an M or W
  entry covers only its own mux ID.
  `profile policy add-counterparty` adds a G, M, C, or W recipient and the
  kind a list needs. An entry admits the address under the policy; it does
  not change which destination forms a payment command accepts. A C entry
  never admits a `pay` or `stellar_pay` payment, because both refuse a
  contract destination. A W entry
  takes effect when the wallet pays W destinations.
- A chosen unlisted budget writes the same `unlisted` table on every payment
  rule. Equal tables share one counter per asset, so one budget of `U` per
  rolling day, at most `P/2` per payment, bounds unattended use across the
  four payment tools. Under protected requirements, a payment beyond either bound requests
  per-payment approval and counts in full when approved. Caps, rate limits,
  and the total allocation still apply. Standard requirements deny the excess.

- The trustline tools of a USDC body allow USDC alone; the claim tools carry
  no asset allowlist. Both take 2 calls per 1m and 6 per 1h. An XLM body has
  no trustline rule.
- The read-only tools carry no criterion. Native account funding has no rule
  and is denied.

The presets, in USDC (`M` and `R` in XLM):

| Preset | L | T (days) | p | Per payment | 1d | 1w | A | U | P/2 | M | R |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `api-day` | 2 | 1 | 0.01 | 0.2 | 2 | 2 | off | 0.5 | 0.1 | 1.7 | 2 |
| `api-week` | 20 | 7 | 0.01 | 0.5 | 5 | 20 | off | 1.25 | 0.25 | 2 | 6 |
| `api-2weeks` | 50 | 14 | 0.01 | 0.7 | 7 | 25 | off | 1.75 | 0.35 | 2.2 | 12 |
| `compute-day` | 20 | 1 | 0.01 | 5 | 20 | 20 | off | off | off | 3.5 | 6 |
| `compute-week` | 120 | 7 | 0.01 | 7.5 | 30 | 120 | off | off | off | 4.5 | 26 |
| `compute-2weeks` | 300 | 14 | 0.01 | 10 | 40 | 150 | off | off | off | 5.5 | 62 |
| `shop-day` | 50 | 1 | 25 | 50 | 50 | 50 | 25 | off | off | 1.6 | 2 |
| `shop-week` | 500 | 7 | 25 | 140 | 140 | 500 | 70 | off | off | 1.6 | 2 |
| `shop-2weeks` | 1000 | 14 | 25 | 140 | 140 | 500 | 70 | off | off | 1.6 | 2 |
| `business-day` | 400 | 1 | 100 | 200 | 400 | 400 | 100 | off | off | 1.6 | 2 |
| `business-week` | 2000 | 7 | 100 | 280 | 560 | 2000 | 140 | off | off | 1.6 | 2 |
| `business-2weeks` | 5000 | 14 | 100 | 350 | 700 | 2500 | 175 | off | off | 1.6 | 2 |

`L` is the tolerated loss over `T` unattended days, and `p` the typical
payment. `A` is the approval threshold, and `U` with `P/2` the unlisted
budget an api preset offers. `api-day` is the default. With `--asset XLM`,
`--tolerated-loss` and `--typical-payment` supply `L` and `p` in XLM, and the
caps derive by the same rules, rounded down to one stroop.

`M` is the XLM floor: the pay tools refuse a payment that would leave less
native balance after reservations, debit, and fee. `account.unread` means that
a usable observed balance or complete native-exposure facts could not be
established, including unproved retained history. `R` is the recommended XLM balance of the operating account,
covering the floor and the fees of `T` days. Fund the operating account with
the operating balance of the plan in the asset, and `R` in XLM.

#### Approval origin configuration

The signed origin and certificate pin admit mainnet and protected Stellar Testnet consent through the HTTPS listener.
Stored scope, profile identity, enabled RP configuration, current policy and actual TLS bytes are checked before binding, including after preparation.
Standalone one-shot presence retains its admitted configuration through TLS preparation and startup.
The requested backend may differ from stored `bind`; both are validated and neither changes the signed public origin.
Signed listeners use the canonical profile counter store. Ordinary authorization refuses after protection is enabled on disk.
Protected-testnet remote CLI provisioning and serving use signed admission in both builds. A payment still requires its own write checks.
The origin's host is the relying-party ID; the profile's `rp_id` must match it.
Configure `enabled = true`, `cert_path` and `key_path` in `[remote_approval]`.
Use absolute paths for both TLS files.
Relative `cert_path` and `key_path` values resolve against the process working directory.
The pin hashes the leaf certificate's SPKI DER, not the complete certificate.
Login and decisions trust only credentials in the current verified policy.
The operator store supplies counters; enrollment and the profile allowlist grant no protected trust.
Counters advance once per verified login or decision, except that zero may follow zero.
Receipt verification and commit do not update counters.
Restart the listener after policy signing or certificate replacement; running listeners never reload TLS.
The local inbox refuses with `approval.origin_signed_remote`.
Both signed fields absent preserve the local-only default.

An origin contains exactly `https://<host>[:<port>]`.
The host uses lowercase ASCII DNS labels of 1 through 63 characters,
with at most 253 bytes across the complete host.
Labels contain letters, digits, and internal hyphens.
Empty labels, edge hyphens, IP literals, and non-ASCII characters refuse.
A final label containing only decimal digits refuses.
A final label of `0x` followed only by hexadecimal digits also refuses.

Ports use ASCII decimal digits from 1 through 65535, without signs or
leading zeros. Explicit `:443` refuses; omit the default HTTPS port.
Paths, trailing slashes, userinfo, queries, fragments, whitespace, and
other schemes refuse.
The RP ID includes every host label; there is no separate signed RP key
or parent-domain mapping.

The pin names the leaf certificate's SPKI DER hash.
A certificate path, certificate name, or whole-certificate fingerprint
supplies no substitute. Syntax validation cannot identify which bytes an
operator hashes; certificate extraction and comparison belong to consumers.
Malformed fields refuse with `policy.policy_file_parse_failed` and fixed,
input-free details in every build.

#### Approval credentials

Mainnet consent requires a fresh WebAuthn assertion, with user presence and
user verification, from a credential this list names. The owner admits a
credential by signing the policy that lists it; enrollment alone grants
nothing.

1. Run `stellar-agent approve credential enroll --profile <name>` on the wallet
   host, create the passkey in the local browser, and type the code the page
   shows. The command prints the credential and its `policy_entry_toml`; see
   [`approve credential enroll`](cli-reference/profile-and-governance.md#approve-credential-enroll).
   For a signed approval origin, run it with `--origin-from <unsigned body>` instead.
   The unsigned bootstrap body supplies the origin, the RP and the certificate pin.
   The command serves the page over TLS from the explicit `[remote_approval]` paths, and the approving device must trust the certificate.
   It prints an enrollment code for the page and still asks for the page's confirmation code at the terminal.
   The operator runs it in the provisioning tier.
2. Review the credential and add the entry to `approval_credentials` in the
   `[protections]` or `[mainnet]` table.
3. Sign the policy with `profile sign-policy`, which assigns a higher sequence,
   then restart the MCP server and every `approve serve` inbox of the profile.

A missing or empty list refuses with `policy.protected_minimum_unmet` and
`requirement=approval_credentials`. A malformed list, an unknown key, a
duplicate ID, or an invalid ID or key refuses with
`policy.policy_file_parse_failed` and a fixed detail that names the problem.
`sign-policy` refuses both and writes nothing. An existing protected policy
whose `[protections]` or `[mainnet]` table lacks the list needs it and a new
signature before the MCP server or `approve serve` starts on that profile,
read-only use included. A mainnet policy without that table, such as one for a profile
that was never enabled, carries no such requirement, and the MCP server starts
on it without the list. Mainnet writes and `approve serve` still need
`profile enable-mainnet`.

To revoke a credential, remove its entry and sign the policy at a higher
sequence. An approval recorded under an earlier policy needs fresh consent,
also when its credential stays listed. The `[remote_approval]` allowlist and
`approve operator remove` do not change the approval credentials.

Without a signed approval origin, mainnet consent uses the localhost passkey page.
Without a display, it needs `--open-by-operator`.
With a signed approval origin, the HTTPS listener serves consent.
See [Mainnet write behavior](cli-reference/index.md#mainnet-write-behavior)
for the refusals, Ledger signing, and the loopback binding rule.

#### Enabled-policy minimum

| Requirement | Restriction |
|---|---|
| `body_version` | Body v2 with sequence from 1 through `i64::MAX`. |
| `mainnet_table` | A `[protections]` or `[mainnet]` table exists. |
| `rules_empty` | At least one rule exists. |
| `scope` | Scope names this profile, optionally followed by project scope. Wildcard profile scope refuses. |
| `chain` | Every rule names exactly the actual profile chain, `stellar:mainnet` or `stellar:testnet`. |
| `tool` | Every rule names an admitted policy tool or an explicitly listed read/local tool. A rule does not itself admit a binary operation. |
| `opaque` | `allow_opaque_signing` is absent or false. |
| `rule_ttl` | Every RequireApproval rule supplies `ttl_secs` from 1 through 86400. |
| `asset_allowlist` | Non-deny value-out and trustline rules contain exactly one nonempty pinned asset allowlist. Claim rules contain none. |
| `destination` | Non-deny value-out rules require `G_ACCOUNT` or `C_ACCOUNT`. `KNOWN_ISSUER` may accompany them. No other kind may appear in that restriction. |
| `home_domain` | Rules contain neither `HOME_DOMAIN` nor `home_domain_resolved`. |
| `per_tx_cap` | Non-deny value-out rules cap every allowlisted asset per transaction. |
| `per_period_cap` | Non-deny value-out rules cap every allowlisted asset per period. |
| `rate_limit` | Non-deny value-out, trustline, and claim rules contain a rate limit. |
| `fee_cap` | The signed mainnet table contains the classic per-operation cap. |
| `thresholds` | Signed thresholds use pinned identities and positive i128 values. The native threshold meets the floor. |
| `ttl` | Authorization TTL is absent or from 1 through 120 seconds. |
| `approval_credentials` | The `[protections]` or `[mainnet]` table lists 1 to 16 approval credentials. Required in either build. |
| `approval.cert_pin_without_origin` | A certificate pin requires an approval origin. |
| `approval.origin_without_cert_pin` | An approval origin requires a certificate pin. |

[`policy-v2-extended-minimum.toml`](../crates/stellar-agent-core/tests/fixtures/policy-v2-extended-minimum.toml)
is a complete body that meets this minimum, and a core test loads it. Its
payment rule needs approval with `ttl_secs = 86400`, the longest accepted.
Its claim and trustline rules, commit phases included, each carry a rate
limit; trustlines pin one asset and claims carry no asset allowlist. Three
clocks stay separate: `ttl_secs` bounds the approval, an Allow grants
600 seconds of policy authority, and an authorization lasts at most the
`authorization_ttl_seconds` above. An unlisted approval escalation uses the
default one-day lifetime.

Address kinds are alternatives: G_ACCOUNT admits G and M forms, and C_ACCOUNT
admits C and W. A listed destination needs both its kind and its exact string or base
G or C in the allowlist. Entries compare byte for byte; an exact M or W entry covers only
that mux id. Issuer and verified-domain checks also apply before the unlisted
mode. Missing destinations, unverified bindings, reserved kinds, and gated
inflow failures refuse in every mode. Other strkey forms and malformed strings
return evaluation errors. Raw arguments keep their denials in every mode.
Opaque signing and exempted generic bundle inners refuse because third-party
transactions have no evaluated effects, recipient class, or amount for a budget
or approval threshold to bind.

The two pairing requirements follow the existing table requirements.
A singleton refuses with `policy.protected_minimum_unmet`, its requirement
name, and no rule index. Both rows pass when neither field is present.
Both rows fail with the missing-table detail when neither `[protections]` nor `[mainnet]` is present.
Pairing applies when the enabled-policy minimum is required.

The minimum has no memo criterion. SEP-29 still refuses a missing memo when
the destination's `config.memo_required` entry is `1`. The operator supplies
required deposit memos for destinations without that entry.

#### Policy-tool names

| CLI full-mode operation | CLI and MCP prepare name | MCP commit name |
|---|---|---|
| `pay` | `stellar_pay` | `stellar_pay_commit` |
| Sponsored `accounts create` | `stellar_create_account` | `stellar_create_account_commit` |
| `trustline` | `stellar_trustline` | `stellar_trustline_commit` |
| `claim` | `stellar_claim` | `stellar_claim_commit` |

Both MCP names need matching rules. Missing matches deny with
`policy.deny.no_matching_rule`. A matching rule grants no admission to an
excluded operation.

Signing assigns `max(pin, body) + 1` and advances an existing pin to the signed
body. A verified load establishes an absent pin. A pin refuses v1 or a lower sequence with
`policy.sequence_rollback`. Equal sequence with another digest or owner
refuses with `policy.sequence_fork`. The maximum sequence is `i64::MAX`;
signing at that maximum refuses with `sign_policy.sequence_exhausted`.
V2 signatures cover sequence and mainnet fields, with match and criterion keys
sorted canonically. After signing or enablement, restart the MCP server.

### Policy and setup diagnostics

These are policy-library and setup codes. CLI engine construction preserves
enablement errors, `policy.engine_selection_unsigned`,
`policy.window_chain_mismatch`, and `policy.window_chain_unverifiable`.
Enrolled Noop owner discovery preserves keyring codes.
Other build failures use `policy.engine_unavailable` or `trustline.policy_engine_unavailable`.

| Code | Meaning or remedy |
|---|---|
| `policy.engine_required` | Noop refuses a destructive tool on a protected profile, on mainnet or testnet. Surface entry checks can refuse earlier. |
| `policy.engine_unavailable` | The policy engine cannot be built. Both builds refuse `test_owner_key` before pin advancement when a protected v2 policy carries either protections table. |
| `policy.protections_table_on_standard` | The policy contains `[protections]` or `[mainnet]` on a standard testnet profile. |
| `policy.protections_chain_mismatch` | Protected testnet refuses an absent protections table or an absent `chain` key. A supplied `chain` must match the actual profile chain. Mainnet permits an absent table chain. |
| `policy.sequence_rollback` | The policy is older than the installation pin, or uses v1 after a pin exists. |
| `policy.sequence_fork` | The pinned sequence has a different digest or owner. |
| `policy.state_lock_busy` | The state lock remains held through the bounded acquisition attempts. |
| `policy.state_lock_io` | The lock cannot be opened. The detail identifies the I/O failure. |
| `policy.protected_minimum_unmet` | A protected version 2 policy with a protections table fails a named minimum requirement, in either build. |
| `policy.pin_unusable` | The installation pin cannot be read or is malformed. |
| `profile.protections_enablement_invalid` | The message names the failed binding: `mainnet_table`, `profile`, `source`, `default`, `on_disk`, `chain_id`, `on_disk_host`, `merged_host`, `on_disk_oracle_host`, `merged_oracle_host`, `oracle_provider`, `endpoint_host`, `oracle_host`, `nonce`, or `nonce_digest`. If a standard session finds that the stored profile now has mainnet protections, restart the command or server. |
| `profile.enable_protections_profile_flag_required` | Supply an explicit `--profile`. |
| `profile.enable_protections_default_refused` | Select a dedicated profile whose name is not `default`. |
| `profile.enable_protections_not_protected` | Select a protected profile with an explicit nondefault name. |
| `profile.enable_protections_precondition` | A ceremony prerequisite or effect failed. The message names the failed check with its accepted form or cause, or carries the underlying error text. |
| `profile.enable_protections_nonce_exists` | Use `--rotate` to replace the installation nonce. |
| `sign_policy.sequence_exhausted` | The maximum of body and pinned sequence is `i64::MAX`. |
| `profile.enroll_signer_identity_incomplete` | Follow the reported repair or enrollment remedy. |
| `enroll_signer.repair_unpinned` | Identity repair requires the stored public-key pin. |
| `enroll_signer.identity_conflict` | The stored identity conflicts with the enrolled signer. |
| `auth.enrolled_identity_unusable` | The enrolled identity cannot establish the signer proof. Ledger enrollment is unavailable. |
| `profile.reset_window_state_owner_required` | A pin or enrolled owner requires `--owner-secret-env VAR`, including without an enablement nonce. Use the pinned owner's seed, or the enrolled owner's seed when no pin exists. |
| `profile.reset_window_state_owner_mismatch` | The supplied seed must derive to the selected owner. The pin takes precedence over the enrolled key. |
| `policy.engine_selection_unsigned` | Sign the V2 engine selector with the owner seed, set the matching profile selector, and restart MCP. Both switch directions require authorization. |
| `profile.reset_window_state_signature_invalid` | The owner's signature must verify over this reset's statement. |
| `sign_policy.owner_key_older_form` | Enroll the owner public key again with `profile enroll-owner-key --force`. |
| `profile.reset_window_state_newer_version` | This build cannot reset an unsupported newer state format. |
| `policy.window_state_unverifiable` | Protected profile state (mainnet or protected testnet) cannot be verified in either build. No verb recovers such state; create a profile under a new name. |
| `policy.window_chain_mismatch` | The profile network disagrees with authenticated spending state. Restore the profile's network, or create a profile under a new name. |
| `policy.window_chain_unverifiable` | Spending state lacks complete authenticated network provenance. No verb recovers such state; create a profile under a new name. |
| `profile.reset_window_state_open_authorizations` | Effective open or claimed authorizations prevent reset on any network in either build, including after disabling protections. |
| `reset.operations_open` | Nonterminal operations prevent reset until each ends. |
| `reset.approvals_pending` | Pending approvals prevent reset until each ends. |
| `approval.consent_undelivered` | Exact Delivered evidence is missing for this approval's queued row. Preserve the grant and evidence; repair delivery, then retry the existing grant within its lifetime. |
| `approval.evidence_capacity` | All 4,096 evidence slots are occupied. Retry after an existing approval ends; capacity refusal evicts no live grant. |
| `audit.outbox_evidence_unusable` | The authenticated evidence image cannot be selected or used. Preserve both images and keyring state; repair the named condition, then retry the existing grant. |
| `audit.outbox_queued` | Consent succeeded and its audit row is queued. Exit status is zero; consumers establish delivery before use when the kind enforces it. |
| `approval.presence_required` | Protected consent requires a verified assertion from an approval credential in the owner-signed policy. On protected testnet, `approve --yes` refuses before store access in either build. An ordinary approval also refuses with it when the stored profile was protected after the prompt or page was opened. |
| `approval.presence_policy_unavailable` | The current owner-signed protected policy cannot be verified, lists no approval credential, or changed since the consent was recorded. |
| `approval.presence_policy_busy` | The policy-state lock, the passkey records or the approval store stay in use by another request through the retries. Retry the operation. With a busy policy-state lock, freshness cannot be checked. A writer causes it, and so does a reader when the load must advance the pin. The signature and body checks may already have passed. The approval listener returns HTTP 503 `store_busy`. No busy answer grants a session, a consent, or a pin change. |
| `approval.listener_policy_stale` | The approval listener serves an earlier owner-signed protected policy; restart it under the current policy. |
| `approval.origin_signed_remote` | The owner-signed policy serves protected consent at its approval origin; approve there. |
| `approval.presence_remote_unsupported` | Protected remote approval requires a signed approval origin. |
| `approve.remote_tls_unavailable` | Configure both TLS paths and a readable, matching PEM pair; the message names the field. |
| `approval.cert_pin_mismatch` | The served leaf key differs from the policy's SPKI pin. |
| `approval.origin_profile_mismatch` | The profile RP differs from the signed origin's host. |
| `approval.listener_busy` | The configured socket of a one-shot consent or enrollment listener is occupied; use the running inbox. Persistent serve reports the bind failure as `internal.unexpected_state`. |
| `approve.yes_refused_on_mainnet` | On mainnet, `--yes` refuses before store access in either build. |
| `accounts.create.generate_requires_json` | `accounts create --generate` with `--output table` refuses before any effect, because only JSON output holds the new secret key. Omit `--output table`. |
| `accounts.create.generate_refused_on_protected` | Creation on a profile with mainnet protections requires a destination public key. Generated keys are for standard testnet. |

Policy denials retain their `policy.deny.*` codes, and balance floor denials
retain their `account.*` codes. The installed skill
[lists the denial vocabulary](../skills/stellar-agent-wallet/references/troubleshooting.md#policy-denial-codes).

## Example profile

A minimal testnet profile on the V1 engine:

```toml
version = 2
chain_id = "stellar:testnet"
rpc_url = "https://soroban-testnet.stellar.org"
cross_check_threshold_stroops = 50000000000
mcp_disabled = false

[mcp_signer_default]
service = "stellar-agent-signer-my-profile"
# Placeholder until an enrollment writes the signer's G-strkey here.
account = "default"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce-my-profile"
account = "default"

[audit_log_hash_chain_key_id]
service = "stellar-agent-audit-my-profile"
account = "default"

[policy_owner_key_id]
service = "stellar-agent-owner-my-profile"
account = "default"

[attestation_key_id]
service = "stellar-agent-attestation-my-profile"
account = "default"

[counterparty_cache_key_id]
service = "stellar-agent-counterparty-my-profile"
account = "default"

[wallet]
mlock_required = true
unlock_ttl_seconds = 30

[policy]
engine = "v1"
```

## Retained smart-account charges

Only the endpoints stored in the profile authorize charge closure. Endpoint overrides can bound signatures but cannot close charges.

Environment variables and programmatic overlays do not change which endpoints authorize charge closure.

See [Retained smart-account charges](concepts.md#retained-smart-account-charges) for charge closure and the reset rules.

## Deleting a profile

Use `stellar-agent profile delete <NAME>` to remove a profile's owned keys and files.
Add `--protected` for mainnet or protected testnet, then type the profile name at the terminal prompt.
The command accepts no `--profile` and resolves no default profile.
Stop every MCP server and command using the profile first; deletion cannot stop a running server.
Keep a signer backup if you need the seed again.
Deletion searches only the active keyring backend, which the preview and the result name; copies in another store stay.

Shared resources, installation state, external files, and unlocatable temporary files stay in place.
An empty audit path, a `.` or `..` segment, or a custom audit path inside the data root refuses deletion.
Relative audit paths delete only when they resolve to the default path.
Custom external audit paths refuse if their location is unresolved or they use a Windows verbatim, device, or drive-relative prefix.
Custom audit paths equal to or inside either root spelling refuse, even through outward links; external paths resolving into the canonical root also refuse.
Document paths drop repeated and trailing separators before resolution; dangling links still refuse with a trailing separator.
On Windows, document paths refuse rooted paths without a drive or share, reserved `?` or `.` UNC servers, and components ending in a period or space or containing a colon.
Explicit TLS paths stay; references to locations deletion removes, writes, locks, or creates refuse, including absent targets and headless keyring files.
Empty TLS paths, dot segments, unsupported Windows prefixes, dangling links, loops, and undetermined locations or identities refuse before confirmation, after confirmation, and on resume.
Absent external audit and TLS paths below absent directories stay named. Recorded TLS paths are absolute before canonicalization and resolve again on resume.
An interrupted deletion leaves `profiles/<NAME>.delete.json`, blocking loads, synthesis, and saves until you resume deletion.
A process that already loaded the profile and holds no lock can still write during deletion.
Final verification removes what reappears once; later writes remain possible.
See [profile delete](cli-reference/profile-and-governance.md#profile-delete-name---protected) for the preview, resume rules, and error codes.
