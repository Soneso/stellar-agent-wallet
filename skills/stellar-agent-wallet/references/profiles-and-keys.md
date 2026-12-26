# Profiles and keys

Protected Testnet acceptance requires a real platform keyring, an owner-signed
installation, current audit and endpoint readiness and signed-origin browser
consent delivery with a virtual authenticator in both builds. See
[platform setup](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/maintainers/building.md#protected-platform-provisioning)
and
[browser-origin setup](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/maintainers/building.md#protected-browser-origin-acceptance)
for required inputs, isolated attempts and cleanup. Enablement state, unsigned
bootstrap enrollment, browser TLS trust and queued CLI persistence
(`audit.outbox_queued`) are each distinct from verified delivered consent.

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

A profile is a per-environment TOML config file that binds a CAIP-2 chain, a
protection level, an RPC endpoint, keyring entry references, behavioral
thresholds, and the active policy engine. Standard testnet and mainnet profiles
use schema `version = 2`; protected testnet profiles use `version = 3`. It is
the single source of truth read by the `stellar-agent` CLI, the
`stellar-agent-mcp` server, and the policy engine.

A profile holds no keys. Every key it references lives in the platform
keyring; the profile only names those entries. An endpoint URL can embed a
credential in its path or query on any network. Protected profiles refuse a username
or password in the URL. See [Secret discipline](#secret-discipline).

## Protected testnet provisioning

Use a dedicated nondefault profile, selected explicitly. These ceremonies work
in both builds.
`enable-mainnet` is the visible alias of `enable-protections`.

```bash
stellar-agent profile init --profile guarded --network testnet --protections mainnet-equivalent --unlisted-budget no --secret-env AGENT_SEED
stellar-agent profile enroll-owner-key --profile guarded --secret-env OWNER_SEED
stellar-agent profile bind-signer --profile guarded --owner-secret-env OWNER_SEED
stellar-agent approve credential enroll --profile guarded --open-by-operator
```

Configure persisted primary/oracle endpoints and independent provider records.
Review the draft, add the confirmed public credential to `[protections].approval_credentials`,
and author its classic cap, normally 10000 stroops, before signing. Keep the
root contract cap. Enrollment writes neither policy nor credential store.

```bash
stellar-agent profile sign-policy --profile guarded --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded
stellar-agent profile sign-policy --profile guarded --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded --check
stellar-agent approve serve --profile guarded --open-by-operator
```

For signed-origin enrollment, use the same key setup on a separate profile.
Author matching-chain `approval_origin` and `approval_cert_spki_sha256` together
in the unsigned bootstrap body. Configure enabled remote approval, matching RP,
validated backend bind and separately provisioned TLS paths, then run:

```bash
stellar-agent approve credential enroll --profile guarded-remote --origin-from bootstrap.toml
stellar-agent profile sign-policy --profile guarded-remote --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded-remote
stellar-agent profile sign-policy --profile guarded-remote --secret-env OWNER_SEED
stellar-agent profile enable-protections --profile guarded-remote --check
stellar-agent approve serve --profile guarded-remote --remote --confirm-remote-exposure
```

Add the exported credential and reviewed classic cap before that first signature.
Enrollment precedes trust: only the owner's signature authorizes the credential.
Enablement rewrites installation bindings and therefore requires re-signing.
Compare-only check cannot advance a pin; a normal verified policy load such as
listener startup can advance it before repeating check. The signed public origin
is independent of the backend port. These offline ceremonies establish no live
provider or browser acceptance evidence and grant no public runtime write permission.

## File location and selection

Profile files live one-per-name in the OS-conventional data directory:

| Platform | Profile file |
|----------|--------------|
| Linux    | `${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/profiles/<name>.toml` |
| macOS    | `~/Library/Application Support/Soneso.stellar-agent/profiles/<name>.toml` |
| Windows  | `%LOCALAPPDATA%\Soneso\stellar-agent\data\profiles\<name>.toml` |

A profile is selected by name (the file stem): an explicit `--profile <NAME>`,
then the `STELLAR_AGENT_PROFILE` environment variable, then `default`. The MCP
server and most CLI commands resolve it that way. The environment variable and
the `default` name select standard testnet profiles only; a mainnet profile or a
protected testnet profile loads only through `--profile <NAME>`. `profile show`, `profile
migrate`, `profile halt`, `profile resume`, the `profile rotate-*` commands,
`profile reset-window-state`, and `profile reset-mpp-state` require an explicit
positional `<NAME>` or `--profile <NAME>`. `profile policy-check`,
`profile apply-fragment`, `profile bind-signer`, `profile policy add-counterparty`,
and `profile enable-mainnet` require an explicit `--profile <NAME>`. `fees stats` loads a profile only when
`--profile` or `STELLAR_AGENT_PROFILE` names one, and otherwise queries
`--rpc-url` or the testnet RPC endpoint. When no name
was given and no `default.toml` exists yet, both fall back to an in-memory
testnet configuration: the MCP server so it can still serve read-only
requests, the CLI so `pay`, `claim`, and `accounts create` work before any
profile is authored. A `default.toml` that exists but cannot be read, or a link
without a target in its place, is refused and never replaced by the fallback.
This fallback is never written to disk, and a profile that
was named but has no file is refused by the CLI and the MCP server rather than replaced by
it.

A profile name becomes a path component, so the CLI and the MCP server validate it before the
path is built: 1 to 64 printable ASCII characters; no `/`, `\`, `:`, or `..`; no
leading `-`; and not a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
`COM1`-`COM9`, `LPT1`-`LPT9`, in any letter case). Windows cuts a name at the
first `.` and then drops trailing spaces before resolving it, so `NUL.toml`,
`nul `, and `nul .toml` all name the device and are all refused; `COM0`, `COM10`,
and `LPT0` are not reserved. The names `CONIN$` and `CONOUT$` are refused as
whole names only: Windows resolves those two console devices on an exact match,
so `conin$.toml` and `myconin$` stay valid. The last rules refuse names usable on
one host and not on another: a write to `NUL.toml` on Windows goes to the null
device, so the file never has content, and a name beginning with `-` is read as
the next flag by every argument parser that has to take it. The CLI exits `1`
with a typed refusal; `stellar-agent-mcp` exits `2` before serving. A profile
file carrying such a name cannot be selected. Recover with
`stellar-agent profile init --profile <new-name>` followed by the enrollment
steps that command prints. The signer binding, keyring coordinates, and signed
policy scope name the profile they serve. Renaming or copying the file does not
transfer them to the new profile.

Two valid names can share state files. In the names of the audit log, the
spending-window file, and the profile lock, each character other than a letter,
a digit, `_`, or `-` becomes `_`, so `a.b` and `a_b` share them. `profile init`
refuses a new name whose state files another profile uses, with
`validation.profile_state_name_taken`, or with `profile.deletion_pending` while an
interrupted deletion still holds those files. In a pair that exists already, only the
profile that wrote the spending window can use it.

One command at a time changes a profile file. A command that finds the lock of the
file held tries again for a moment, then exits `1` with `profile.busy` and does
not write its change. The changes keep the comments and the order of the file.

A profile file is bound to its name by its keyring coordinates. Renaming or
copying `<a>.toml` to `<b>.toml` does not create profile `b`; the CLI and the
MCP server refuse it under the new name with `profile.name_mismatch`: the MCP server at
startup, the CLI at every command that loads a profile. Use `profile init` for
a second profile, or correct the file's `policy_owner_key_id.service` to
`stellar-agent-owner-<name>`. `profile show <name>` still displays a
mismatched profile, so the offending field can be read.

Create a new profile file with `stellar-agent profile init` (name resolves
`--profile` -> `STELLAR_AGENT_PROFILE` -> `default`; testnet,
`engine = "v1"`). Protected testnet initialization uses
`--protections mainnet-equivalent` and authors schema version 3.
Protected testnet V1 initialization authors an actual-chain unsigned draft.
Classic spending summaries mark draft caps as `planned`, retaining an authored
integer or planning 10000 when absent. Only a verified integer cap is `signed`;
unavailable authority or a non-integer verified value reports `unavailable`
with no cap.
Enrollment and installation enablement work in both builds. Mainnet requires an explicit `https://`
`--rpc-url` and refuses `--protections standard`.
On a protected V1 profile, `init` also writes the unsigned v2 policy
body of a spending preset (`--preset`, default `api-day`) to
`policies/<name>.toml`, after it previews the bounds on stderr. Review that
body, add recipients to its payment rules with
`profile policy add-counterparty --profile <name> --recipient <ADDRESS>`,
and sign it with `profile sign-policy`. See [cli-reference.md](cli-reference.md) for flags.

`init` creates the audit, nonce, and attestation keys and keeps each one that
exists. At a terminal it asks for the signer's secret key without echo; an empty
answer leaves the signer to `profile enroll-signer`. `--secret-env <VAR>` names
a variable that holds it instead. An agent never supplies this secret: the
operator does.
Every value-moving signing command requires the audit key on either engine,
refusing `audit.chain_key_unavailable` without it. See
[Approvals and audit](approvals-and-audit.md#fail-closed-on-an-unminted-audit-key).

After name reconciliation, the CLI and the MCP server compare keyring entries with sibling
profile files in the same profiles directory. Protected-profile conflicts (mainnet and
protected testnet) refuse with `profile.key_scope_conflict`; standard testnet conflicts
warn and keep the verb's behavior.
The check includes wallet keys, provider credentials and derived entries.
Provider credentials may share with other provider credentials, but cannot share
with wallet or derived entries. Two fields in one profile cannot name one entry,
and the owner account must be `default`. Explicit wallet references must be set
in the file; an out-of-scope overlay is a conflict.
A protected profile's `policy_window_state_key_id` must name its default entry,
`stellar-agent-policy-window-<name>` with account `default`, even when the file
sets it explicitly. The policy pin and enablement nonce sit beside
that entry, so another entry would start from an empty pin and nonce.

A copied profile file, including a backup in that directory, counts as a sibling.
If this profile names a sibling's entry, give this profile its own entry.
If the sibling claims this profile's canonical entry, correct the sibling file.
Moving an enrolled reference orphans its stored key; enroll or rotate at the new
entry before use. An unreadable sibling warns and is skipped on every chain,
except for message signing, which refuses it with `profile.key_scope_conflict`
on every chain.
An unreadable selected document or profiles directory refuses on protected
profiles and warns on standard testnet. `profile show` still displays the
document for diagnosis.

Message signing refuses signer-scope conflicts on every chain with
`profile.key_scope_conflict`. This includes the signer's enrolled identity entry
and a signer account matching a sibling with mainnet protections
(`mainnet_signer_identity`). An unreadable sibling, a sibling with an invalid
`protections` value, or an unreadable selected document or profiles directory
also refuses message signing. Both message tools reject an `mcp_signer_default`
overlay with `profile.non_overlayable_field`, even on testnet. Other tools on a
standard testnet profile retain the overlay behavior.

## Loader source order

A profile is assembled from three layered sources. Higher-priority sources
override lower ones field-by-field:

1. TOML file: `<profile_dir>/<name>.toml` (lowest priority).
2. Environment overlay: variables prefixed `STELLAR_AGENT_`. For example, on a
   standard testnet profile `STELLAR_AGENT_RPC_URL=https://...` overrides the
   `rpc_url` field.
3. CLI overlay: programmatic key/value pairs supplied by a command at resolve
   time (highest priority).

The two overlays may set only these fields; a profile's trust roots come from
the file only:

| Class | Keys |
|---|---|
| Every chain | `submit_timeout_seconds` |
| Standard testnet only | See the standard testnet overlay keys below. |
| Tighten only, every chain | `mcp_disabled`, and only to `true` |

Standard testnet overlay keys are `rpc_url`, `secondary_rpc_url`, `oracle_provider_url`,
`mcp_signer_default`, `cross_check_threshold_stroops` (alias `usd_threshold`),
`cross_check_thresholds`, `classic_fee_per_op_stroops`, `classic_max_fee_per_op_stroops`,
`smart_account_max_context_rule_scan_id`, and `session_rule_max_horizon_ledgers`.
Mainnet profiles and protected testnet profiles (`protections = "mainnet-equivalent"`)
refuse every key in this class.

Every other key (`chain_id`, `protections`, `version`, every `*_key_id` coordinate,
`mcp_nonce_key_alias`, `audit_log_path`, `policy`, `wallet`, `providers`, `remote_approval`,
`served_pages`, and the pool fields) is refused on every chain with
`profile.non_overlayable_field`, even when the value equals the file. A
`STELLAR_AGENT_*` variable that names no profile key, such as
`STELLAR_AGENT_HOME` or `STELLAR_AGENT_KEYRING_BACKEND`, is ignored.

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
- Provider records must match their role's URL and satisfy the profile's protection
  independence rules in [Provider attestations](#provider-attestations) and
  the credential rules in [Provider credentials](#provider-credentials).
- `audit_log_path` defaults to the OS-conventional per-profile location
  (`<data root>/audit/<name>.jsonl`) when omitted; profiles never share an
  audit file unless one is configured explicitly. The first keyed audit write
  records the path's digest and the audit-key coordinate in the keyring as the
  profile's audit binding. A later edit to either refuses with
  `audit.log_binding_changed` until the operator acknowledges it. Two profile
  files of one name in two data roots that share one keyring refuse each
  other; set an explicit `audit_log_path` there.
- A `version` 2 or `version` 3 profile must carry an explicit `[policy]`
  section; a file with no `[policy]` block is refused rather than silently
  inheriting a default engine.

Mainnet and protected testnet selection require `--profile <NAME>`. Mainnet writes require a dedicated
nondefault profile with matching stored chain, endpoint host, and oracle
host. Protected profiles refuse runtime environment seeds with
`validation.protected_secret_env_refused`. On protected profiles, `pay`, `claim`, and `accounts create`
sign with the enrolled seed in the keyring when no signer flag is given; a Ledger
signer must match the enrolled identity. `profile enroll-signer` accepts `--secret-env`
only, so it cannot enroll a Ledger key.
Identity repair uses `--repair-identity`, requires the stored public-key pin,
and checks the existing seed. It does not replace the seed or pin.

## Schema version handling

Every profile carries a top-level `version` field. The loader dispatches on
`version`, `chain_id`, and `protections` before reading any overlay:

- `version = 2`: standard testnet profiles (`protections` omitted or
  `"standard"`) and mainnet profiles (`protections` omitted or
  `"mainnet-equivalent"`). A mainnet file with `protections = "standard"`
  refuses to load.
- `version = 3`: protected testnet profiles (`chain_id = "stellar:testnet"` with
  `protections = "mainnet-equivalent"`). A binary that knows only version 2
  refuses a version 3 file rather than reading it as a standard profile.
- `version = 1`: not loaded directly. The loader fails fast and the file must
  first be migrated with `stellar-agent profile migrate <name>` (see
  [Migrate first](#migrate-first)).
- Any other `version` (for example `version > 3`), or a mismatch between
  `version` and the stored protection level: refused.

`chain_id`, `protections`, and every other key outside the overlay classes above are read from the file on every chain. Mainnet and protected testnet profiles also read `rpc_url`, `secondary_rpc_url`, `oracle_provider_url`, `mcp_signer_default`, and the other standard-testnet-only keys from the file only.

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
| `network_passphrase` | string | resolved | from `chain_id` | The Stellar network passphrase. Resolved from `chain_id`; not overridable from the TOML or overlays. Surfaced for callers. |

### Signer and nonce references

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `[mcp_signer_default]` | keyring ref | yes | none | Keyring entry for the default MCP signer seed. |
| `[mcp_nonce_key_alias]` | keyring ref | yes | none | Keyring entry for the HMAC nonce key. |

### Thresholds and fees

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `cross_check_threshold_stroops` | integer | no | `0` | Native threshold; see below. |
| `[cross_check_thresholds]` | table | no | empty | Asset thresholds; standard-testnet-only overlay. |
| `classic_fee_per_op_stroops` | integer | no | unset (`100`) | Per-operation fee, in stroops, when no fee is passed. MCP `stellar_pay`, `stellar_create_account`, `stellar_trustline`, and `stellar_claim` use it without a `fee` argument. CLI `pay`, `claim`, sponsored `accounts create`, and `trustline` use it without `--fee`. `pool init` also uses it. The fallback is 100 stroops. Contract deployments and `smart-account multicall` always default to 100. |
| `classic_max_fee_per_op_stroops` | integer | protected profiles, at action time | unset (no cap) | Per-operation fee cap, in stroops; see below. |
| `submit_timeout_seconds` | integer | no | `60` | How long the wallet waits for the send and the confirmation poll. CLI `pay`, `claim`, sponsored `accounts create`, and `trustline` use it without `--timeout-seconds`. Vault and swap commands and their MCP tools apply it per phase, capped at 500 seconds. Swaps also cap the read and submission budgets at the time left to the swap deadline. Each CLI endpoint identity check and readiness check gets its own 30-second budget. The submit layer's identity probe and signer-set read share a separate 30-second budget. On a protected profile, an earlier signed send-by deadline ends that submission budget with `network.protected_authorization_refused`. |

CLI `pay` and `claim` check the cap in the full pipeline, `--build-only`,
`--sign-only`, and `--submit-only`. On protected profiles, both check it only
in the full pipeline. MCP pay, create-account, trustline, and
claim check it in both prepare and commit. CLI sponsored `accounts create`,
`trustline`, and every sending `pool init` path also check the cap.
The total contract transfer cap replaces this cap for a payment to a C address.
Opaque, fee-bump, and multi-operation staged envelopes are outside this
coverage. The two SEP-43 transaction tools check the fee the wallet account
pays, rounded up per operation, against the classic cap.

The cap applies to the resolved auto-selected, explicit, profile, or
built-in default fee, or the decoded envelope fee. A fee equal to the cap
passes. A fee above it refuses with `fees.percentile_exceeds_cap`, naming the fee's source.
Protected profiles require a signed classic fee cap for write and commit checks even when the profile sets one.
When both exist, the smaller value governs, and a higher profile cap warns.
On protected profiles, MCP preparation requires a verified policy before building an envelope. On standard testnet, the stored cap applies if present.
The enabled-policy minimum requires the signed cap, and the resolver checks it independently.
A missing required cap uses `validation.classic_fee_cap_required`; resolver fee failures use
`network.protected_authorization_refused`. `profile init --network mainnet`
writes `10000`. The cap never lowers the bid.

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
The resolver independently checks the bound action and its witnesses.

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

Signed and profile thresholds combine per asset using the smaller value.
A profile threshold above a signed one warns. On protected profiles, a threshold never
exceeds the value that applies without a profile value: the signed threshold,
else 1000 XLM for XLM and its SAC, else none. An unsigned profile value only
lowers a threshold, and any other asset without a signed threshold refuses on
protected profiles. Such a profile value above 1000 XLM, or for such an asset, is not applied, and
no warning is logged. On standard testnet, one available value suffices. Signed
thresholds require positive i128 values. A missing asset threshold refuses
protected value actions even below another asset's threshold. Classic/SAC
equivalence is network-specific; duplicate equivalent keys and native-SAC
aliases refuse.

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

These five `KeyringEntryRef` fields name the keyring entries holding the security
substrate's keys. A migrated profile populates them with default-derived names
but mints no key material; the rotation commands mint the actual keys (see
[Rotate each key](#rotate-each-key)).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `[audit_log_hash_chain_key_id]` | keyring ref | yes | HMAC key signing the audit log's chain root. |
| `[policy_owner_key_id]` | keyring ref | yes | ed25519 key whose signature every V1 policy file must carry. |
| `[attestation_key_id]` | keyring ref | yes | HMAC key minting approval attestations at `approve` time. |
| `[counterparty_cache_key_id]` | keyring ref | yes | HMAC key protecting the local `stellar.toml` cache integrity. |
| `[policy_window_state_key_id]` | keyring ref | no (name-derived default) | HMAC key authenticating the persisted policy-window-state store behind `per_period_cap`, `rate_limit`, `bundle_per_period_cap`, `bundle_rate_limit`, unlisted budgets, and `total_budget`. When omitted, the loader derives `stellar-agent-policy-window-<profile>`. The key mints on the first store write. |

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
`profile.protections_enablement_invalid: on_disk_oracle_host`. On mainnet,
reconciliation, recovery and release run only after the enablement verifies,
with the primary and oracle the signed policy binds; a profile without an
enablement record runs none of them. On standard testnet the oracle is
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
every other asset has no threshold and refuses. The scheme, path, and
credentials of `oracle_provider_url` and the `providers.oracle` record are
unsigned profile fields.
For the x402 payment tools, the oracle simulates the same unsigned transfer the
primary simulated, and the answers are compared before the payer signs.
Both admitted mainnet x402 tools obtain the required witness before the payer signs.
On protected profiles, bound Soroban checks also verify the oracle ledger bound below threshold.
Missing required evidence refuses the payment.
A protected profile with this URL requires `providers.oracle`, a host distinct from `rpc_url`,
and a `[providers.primary]` record.
Library witness producers enforce these protected URL and provider rules before reading credentials, building clients, or sending requests.
Endpoint validation and URL redaction apply.
`providers.oracle` can name a keyring credential for the endpoint.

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
Store the key with `stellar-agent profile enroll-rpc-credential --profile <name> --role <role>`; see [the CLI reference](cli-reference.md).
The stored value is at most 1024 bytes and holds no control character.

A client reads the key from the keyring when it is built for the role's URL from the profile.
A URL that differs by any byte, such as a CLI flag or the `stellar_fee_stats` `rpc_url` input, gets no credential, and no keyring entry is opened.
A standard testnet environment overlay of the role's URL keeps the credential, because the loader checked the record against the merged URL.

These commands send the primary credential: `pay`, `claim`, `accounts create --sponsor`, `trustline`, `pool init`, `pool list`, `mpp charge authorize`, `mpp settlement reconcile`, `tx status`, `tx receipt clear`, and `balances` and `fees stats` when `--profile` or `STELLAR_AGENT_PROFILE` names a profile.
The MCP classic tools send it too: `stellar_pay`, `stellar_create_account`, `stellar_trustline`, `stellar_claim` and their commits, `stellar_balances`, `stellar_transaction_status`, `stellar_fee_stats`, and the x402 tools.
`stellar_sep47_discover`, `stellar_sep48_preview_invocation`, `stellar_mpp_charge_prepare`, `stellar_mpp_charge_commit`, and `stellar_mpp_reconcile_transaction` send it on every read.
The cross-check witness sends the oracle credential.
`balances` and `fees stats` without a profile name send none.
The Friendbot path of `accounts create`, `stellar_friendbot`, and the smart-account and DeFi commands and tools send none either.
The SEP-43 transaction and auth-entry tools send the primary credential on their endpoint probe, signer-set reads, and account reads, and `stellar_sep43_sign_and_submit_transaction` sends it with its submission.

A missing entry reports `auth.keyring_not_found`.
A stored value that is empty, longer than 1024 bytes, or holds a control character reports `network.rpc_credential_refused`.
So does a value of `.` or `..` for a path placement, because a URL path drops it.
An HTTP 401 or 403 on a read or a simulation reports the same code without retrying.
The send reports `submission.tx_timeout` instead, which names the transaction hash, and the confirmation poll asks again until the submit timeout.
The readiness check instead reports `network.endpoint_not_ready` for HTTP 401 or 403, also without retrying.
The network layer reports a JSON-RPC error object from the primary endpoint as `network.rpc_unreachable` on a read before a submission is recorded.
A command or tool that wraps such a read reports its own code instead, for example `trustline.source_account_fetch_failed` for the source account read of CLI `trustline`.
On the endpoint identity check the network layer reports `network.endpoint_identity_unavailable`, and from the oracle `network.witness_unavailable`.
The readiness check before a classic write also reports `network.endpoint_not_ready` when the endpoint is unhealthy or its latest ledger closed more than 60 seconds from the host clock.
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
| `[pool_initialization]` | table | no | unset | Recovery checkpoint for `pool init`. `pool init --resume` continues from it. |

### `[remote_approval]` block

Optional; absent by default, which keeps `approve serve` on loopback. The block
is necessary but not sufficient for `approve serve --remote`, which also needs
the `--confirm-remote-exposure` flag at start time.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `enabled` | bool | no | `false` | Must be `true`, together with `--confirm-remote-exposure`, for `--remote` to take effect. |
| `bind` | string | yes (if block present) | none | Socket address to bind, validated before any TLS provisioning or bind attempt. |
| `rp_id` | string | yes (if block present) | none | WebAuthn Relying Party ID, a lowercase DNS hostname; an IP literal and a numeric last label are refused. |
| `cert_path` | string (path) | protected profiles | unset | PEM certificate chain, with the served leaf first. Use an absolute path; a relative value resolves against the process working directory. Standard testnet provisions its default pair when both fields are absent. |
| `key_path` | string (path) | protected profiles | unset | PEM private key for `cert_path`, with private file permissions. Use an absolute path; a relative value resolves against the process working directory. |
| `allowed_credentials` | array of strings | no | `[]` | Base64url WebAuthn credential IDs authorized to approve or reject. The running listener reads it at every login and decision; removing an id revokes that credential at once. This list authorizes standard-testnet requests only. Signed-origin protected consent in the library uses the [approval credentials](#approval-credentials) of the signed policy, which this list does not revoke. Remove the id here first, then the enrollment with `approve operator remove`. |

### `[served_pages]` block

Optional; absent by default, which serves the operator-facing pages with a plain
title, no name, and no mark. It never changes what a page says about a
transaction.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `display_name` | string | no | unset (no name) | Name shown in the page title and above each heading. At most 64 characters; HTML-escaped. |
| `show_project_mark` | bool | no | `false` | Renders the project mark on the served pages. |

### `[wallet]` block

These controls apply to every CLI seed read from a `--*-secret-env` variable, including standard-testnet `pay`, `claim`, and `accounts create`. Protected profiles refuse runtime environment seeds. On these profiles, `pay`, `claim`, and `accounts create` sign with the enrolled seed in the keyring when no signer flag is given. Keyring signers, the Ledger, and the MCP server never enter the unlock window. The zero-config testnet profile uses the `"warn"` posture and a 30-second TTL.

Controls the unlock window: the period in which the unlocked wallet hands out
its 32-byte signing seed. The seed stays in its zeroize-on-drop home, locked when
the lock succeeds, for as long as the wallet or the signer built from it holds
it. A testnet environment signer keeps it for its command.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `mlock_required` | bool, or the string `"true"`, `"false"`, or `"warn"` | no | platform-dependent | `mlock(2)` failure posture. `true` (default on Linux/macOS): fail closed if the seed cannot be pinned in RAM. `"warn"` (default on Windows): proceed with unprotected memory and emit a warning. `false`: do not attempt memory locking. The posture is set in this file and is not overlayable. |
| `unlock_ttl_seconds` | integer | no | `30` | Unlock-window TTL in seconds. Hard cap `600` (10 minutes); zero or a value above the cap is refused when the window is constructed. Operators may shorten the window. |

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

Window reset requires `--owner-secret-env` with the owner's seed whenever a
policy pin, an enablement nonce, or an enrolled owner exists, on testnet and
mainnet. The pin selects the owner first; absent pins use the verified enrolled
owner. An enablement nonce without a pin refuses.
Only genuine ownerless state permits unsigned reset. Unreadable authority refuses.
Stop MCP and load that owner's seed into `WALLET_OWNER_SK`, then run:

```bash
stellar-agent profile reset-window-state <NAME> --reason "clear ordinary accrual" --owner-secret-env WALLET_OWNER_SK
unset WALLET_OWNER_SK
```

Restart MCP after the reset. Missing consent reports
`profile.reset_window_state_owner_required`. The audit row records the verified
signature before mutation. One latest consent record survives pruning and
refuses a request id matching that record.
Reset preserves stored total-budget entries exactly and creates no epoch.
Wiped-accrual reporting excludes preserved totals. Open authorizations,
nonterminal operations, and pending approvals still refuse; terminal history
and unreleased reservations survive.

| Field | Type | Required | Default | Description |
|-------|------|----------|---------|-------------|
| `engine` | string | yes (in v2 and v3) | none | `"noop"` or `"v1"`. `noop`: a standard testnet profile allows every tool except `smart-account multicall`, which refuses with `policy.engine_required`. A protected profile, on mainnet or testnet, allows non-destructive tools and refuses destructive ones with the same code. `v1`: signature-verified typed-criteria engine, first-match default-deny. Newly minted profiles default to `v1`; a profile migrated from v1 is set to `noop` explicitly. |

## Conventions for amounts, assets, and result envelopes

These conventions apply throughout the wallet and matter when reading or writing
profile-driven values.

- Human-scale amounts are decimal strings with a unit, e.g. `"10 XLM"`. Never
  JSON numbers.
- Every value-denominated field on the MCP tool wire (`amount_in_stroops`,
  `amount_stroops`, `starting_balance_stroops`, `limit_stroops`, fee fields,
  fee-stats percentiles) is a bare decimal string in stroops/base units, with no
  unit suffix, e.g. `"100000000"`. A raw JSON number is rejected on inputs: a
  JSON number backed by `f64` cannot represent a stroop amount exactly once
  it exceeds `2^53`. The SEP-6 anchor passthrough fields
  (`sep6_deposit_info` fee/min/max amounts) are the one documented exception:
  they relay a third-party anchor's own SEP-6 payload verbatim.
- Stroop-denominated profile fields (`cross_check_threshold_stroops`, fee
  fields) are TOML integers in stroops; 1 XLM = 10^7 stroops. This is a
  separate convention from the MCP wire fields above: profile.toml is an
  operator-authored config file, not a JSON wire message.
- An asset is `native`/`XLM`, or `CODE:GISSUER` (code, colon, issuer G-address).
- `chain_id` is the CAIP-2 id (`stellar:testnet` or `stellar:mainnet`) and is
  required by most MCP tools.
- The MCP result envelope is `{ok, data|error, request_id}`: `ok` is a boolean,
  `data` carries the result on success, `error` carries `{code, message}` on
  failure, and `request_id` correlates the call with the audit log. Five tools
  return a bare success payload, and some refusals use the JSON-RPC error
  channel; see [the result envelope](mcp-tools.md#the-result-envelope).

## Secret discipline

No profile field holds a key, though an endpoint URL can embed a credential. The signer seed, nonce key, and every HMAC and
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

## Retire a profile

`stellar-agent profile delete <NAME>` removes the profile's keyring entries and
owned files. [Deleting a profile](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/profiles.md#deleting-a-profile)
describes what stays in place, and
[profile delete](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/cli-reference/profile-and-governance.md#profile-delete-name---protected)
the preview, resume rules, and error codes. Before the operator runs it:

- Secure what the deletion destroys. Move the funds the operator keeps out of
  the signer account, and keep a copy of the signer seed if the account stays
  in use. Copy the audit log and every file whose name begins with it out of
  the data directory if its records are needed.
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

## Halt marker

`stellar-agent profile halt <name> [--reason <text>]` writes
`profiles/<name>.halt` beside the profile file. It is a TOML file with two keys:

```toml
halted_at = "2026-10-31T12:00:00Z"
reason = "agent sent unexpected payments"
```

`halted_at` is an RFC 3339 UTC timestamp in whole seconds, naming a date that
exists, from 1970 to 2099. `reason` is
optional, at most 128 characters, with no control characters. `profile halt`
replaces a secret key in it with `[REDACTED]`. No other key is accepted, and the
file is at most 4096 bytes.

After applicable structural, build, and endpoint refusals, every action that signs or submits refuses with
`profile.halted`, in the MCP server and in the CLI, and so does every MCP tool
that is not read-only. The CLI verbs that only record or reconcile local state
(`mpp receipt record`, `mpp settlement reconcile`, `mpp state prune`,
`tx status`) stay usable for the operator. A file that exists but cannot be
read, parsed, or validated refuses the same actions with
`profile.halt_unreadable`, and so does `stellar-agent profile resume <name>`:
repair the file or remove a directory by hand. `stellar-agent profile halt <name>`
replaces a link, a special file, or a damaged file, and `profile resume` then
lifts the halt.

Every CLI command that signs or submits, except the staged pay and claim modes, checks the loaded protections after disk halt.
Removing or downgrading the profile file cannot weaken the loaded protections.
Standard testnet pay and claim build-only skip the halt check.
A protected profile refuses every staged pay and claim mode before the endpoint and halt checks.
`profile halt` writes the marker through a temporary file and a rename,
`profile resume` removes it, and neither holds it open, so a reader on any
platform sees the old marker, the new one, or none. `profile show`
reports `halted`, `halted_at`, `halt_reason`, and the effective `protections`
level.

`profile resume` on a halted profile writes its `profile_resumed` audit row
first and removes the marker only after the row is written to the log or
queued in the audit outbox. A row queued in the outbox is reported as
`queued`, and a dropped tail of queued rows that carry no reference, such as
halt and resume, is not detected before delivery. A `profile_resumed` row records that the
command ran; the marker file decides the state. Exit code `1` means that the
resume was refused, which leaves an existing marker in place, or that its
output could not be written. In the second case stderr holds `writing the
command output failed`, which does not say whether the marker was removed;
`profile show` reports `halted`. Running `profile resume` again is safe: it
removes a marker that is still there, and without one it only records another
row. Two failures leave a `profile_resumed` row on a profile that
stays halted: a marker that cannot be removed after the row, and an append that
reports an error after its row landed. Run `profile resume` again once the
cause is fixed.

Prefer the two commands over editing the file: they validate the profile and
the reason, and they record `profile_halted` and `profile_resumed` audit rows.
The file carries no signature, so anyone who can write the data directory can
remove it. See
[cli-reference.md](cli-reference.md#profile-halt-and-resume) for the
refused verbs and [mcp-tools.md](mcp-tools.md#transport-and-identity) for the
refused tools.

### Headless deployments: the opt-in file-backed keyring store

The platform keyring is unreachable in some deployment shapes, most notably
Windows Credential Manager, which requires an interactive logon session:
running under a Windows service, an SSH session, or a "run whether user is
logged on or not" scheduled task fails closed with
`auth.keyring_interactive_session_required`. For exactly those shapes the
wallet ships an opt-in, file-backed store. Set on the process environment
before any `stellar-agent` / `stellar-agent-mcp` command:

- `STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi`: Windows only; entries are
  protected with DPAPI (CurrentUser scope).
- `STELLAR_AGENT_KEYRING_BACKEND=headless-env`: any platform; entries are
  encrypted with XChaCha20-Poly1305. Supply 32 random bytes, encoded as URL-safe
  base64 without padding, in `STELLAR_AGENT_HEADLESS_KEYRING_KEY`.
  See the [POSIX shell and PowerShell generation commands](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#generate-a-headless-keyring-key).

The platform keyring remains the default when the variable is unset; there is
no silent fallback in either direction: a misconfigured backend fails closed
with `auth.keyring_config_invalid` rather than switching stores. In `headless-env` mode the operator-held
environment key is the custody boundary: whoever can read the process
environment can decrypt the store, so scope it to the service user.

The headless backends serve standard testnet.
Running `profile enable-mainnet` in any mode and signing transactions, payment authorizations, or SEP-10 challenges on a protected profile require the platform keyring.
Protected write readiness and `profile
enable-mainnet` refuse them with `network.protected_keyring_backend_unsupported`:
the store keeps the audit log's tip anchor in one file with no freshness
witness, so a restored older copy of it agrees with a truncated log.

A profile migrated from schema v1 stays on the `noop` engine until the operator
completes key rotation and opts in to `v1`. Migration populates the five
security-key reference names but mints no key material; the rotation commands
below mint the actual keys. The engine choice governs the policy layer only:
mainnet signing and submission independently require sealed authorization
for an admitted operation.
That layer binds each submission to the network the RPC endpoint reports it
serves, not to the profile's declared `network_passphrase`. A profile whose
`rpc_url` and network do not name the same chain is refused before anything is
sent (`network.endpoint_network_mismatch`) on paths that reach the endpoint.
In builds without `mainnet-write`, the four classic MCP prepares refuse a mainnet
profile at entry with `network.mainnet_write_forbidden`, before any endpoint request.
After entry admission, classic payment, sponsored account creation, trustline,
claim, and pool paths check endpoint identity before their first read.
The same answer carries the endpoint's protocol version, checked
against the supported range as
[cli-reference.md](cli-reference.md#submit-layer-network-binding) describes.
On mainnet, `mpp charge authorize` and the four MPP write tools refuse with `network.mainnet_write_forbidden`. The MPP library function `commit_with_audit` refuses with the same code. Other `mpp` commands, the status tool and the other MPP library functions return `mpp.network_forbidden`.

### Migrate first

```bash
stellar-agent profile migrate my-profile
```

This rewrites the file in place (atomically), sets the five `*_key_id` reference
names, and sets `[policy] engine = "noop"`. Running it again on an already-current
profile is a no-op.

The counterparty cache reads and mints its HMAC key at
`counterparty_cache_key_id`, the entry `profile rotate-counterparty-key` writes.
With an explicit reference, cached entries read as absent until a refresh
rewrites them. `counterparty refresh <domain>` rewrites the entry
for that domain. `counterparty warm-up` refreshes only the `HOME_DOMAIN`
entries of the policy allowlist.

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

The policy-file owner key is not rotated here. It is an ed25519 key whose public
half is enrolled with `stellar-agent profile enroll-owner-key` (from an operator
`S...` seed; only the public key is stored, as its G-strkey) and whose seed signs
policy files via `stellar-agent profile sign-policy`. Re-enrolling a different
owner key invalidates policy files signed by the previous one. Every symmetric
key loader refuses a coordinate that names an owner key and a key equal to the
owner public key, with `validation.key_matches_owner_public_key`. It refuses a
coordinate that names a policy pin with `validation.policy_pin_coordinate`, and
the installation's key with `validation.installation_key_coordinate`. Owner readers
accept only the G-strkey. A base64 owner entry refuses until the owner public
key is enrolled again. Symmetric-key loaders compare both forms.

| Command | Mints into | Notes |
|---------|------------|-------|
| `stellar-agent profile rotate-attestation-key <name>` | `attestation_key_id` | Fresh 32-byte HMAC key. Attestations minted under the old key fail verification. Unattested pending requests can still be approved under the new key. |
| `stellar-agent profile rotate-audit-key <name>` | `audit_log_hash_chain_key_id` | Fresh 32-byte HMAC key. Re-signs every existing per-file chain-root sidecar with the new key, so `audit verify <LOG_PATH> --profile <name>` stays green across the rotation and the old key stops verifying; the response carries `sidecars_resigned`. |
| `stellar-agent profile rotate-counterparty-key <name>` | `counterparty_cache_key_id` | Fresh 32-byte HMAC key. Cached `stellar.toml` entries read as absent until a refresh rewrites them. `counterparty refresh <domain>` rewrites the entry for that domain. `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the policy allowlist. A rotation during a refresh refuses with `counterparty.writer_locked` and keeps the key. |
| `stellar-agent profile rotate-nonce-key <name>` | `mcp_nonce_key_alias` | Fresh 32-byte HMAC key. Outstanding nonces minted with the old key are invalidated. |
| `stellar-agent profile rotate-policy-state-key <name>` | `policy_window_state_key_id` | Fresh 32-byte HMAC key. The window-state store is verified under the old key and re-signed under the new one, so `per_period_cap` / `rate_limit` history and unlisted and total-budget usage are preserved. A store that does not verify refuses the rotation. A failed rotation names the stored key. A rotation changes no policy digest, so it starts no new total allocation; `profile reset-window-state` clears rolling usage and keeps total usage. |

### Enroll the MCP signer

The signer seed is imported, not minted. `stellar-agent profile enroll-signer`
reads the operator's `S...` ed25519 secret from a named environment variable and
stores it verbatim at the profile's `mcp_signer_default` keyring coordinate, the
signer every MCP fund-movement tool and every keyring-signing CLI verb
(`trustline`, `trade`, `vault`) resolves. On a clean install those paths fail.
The enrolled-signer loader reports `auth.enrolled_identity_unusable` (`missing`)
when the identity record is absent. After the record passes validation, a
missing seed reports `auth.keyring_not_found`.

The operator sets `WALLET_SK` as [Pass a secret seed](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#pass-a-secret-seed) shows. In the operator's terminal, run this line on its own, paste the signer seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent profile enroll-signer --profile default --secret-env WALLET_SK
unset WALLET_SK
```

Flags: `--secret-env <VAR>` (required unless `--repair-identity` is given; the
variable name, never the secret), `--profile <NAME>` (resolves `--profile` ->
`STELLAR_AGENT_PROFILE` -> `default`; a mainnet profile or a protected testnet
profile requires `--profile <NAME>`), `--expected-address <G_STRKEY>` (refuse unless the seed
derives to it), `--force` (replace an already-enrolled entry), and
`--repair-identity` (write only the signer identity record of an existing
enrollment; excludes `--secret-env` and `--force`).
Enrollment derives the public address and stores the seed from one zeroizing
environment snapshot. Local expected-address and raw-pin refusals precede keyring
initialization. Repair classifies its single stored identity snapshot before
reading any seed. A profile without an enrolled signer holds the placeholder `"default"` in
`mcp_signer_default.account`; enrollment replaces it with the derived address
before it writes the keyring entry. That write changes only `account`; comments
and order of the file stay. While another command changes the file, it refuses
with `profile.busy`; run the command again. A refused keyring write leaves `account` set to the new
address; once the keyring is reachable, a re-run with the same seed completes
the enrollment. A profile whose `account` already pins a G-strkey, from a
prior enrollment or set by hand, is left untouched, and enrollment refuses if
the seed does not derive to that exact address, printing the address to set
`account` to.

### Opt in to V1

Complete these steps for a persistent profile, using its name in place of `<name>`:

1. [Enroll the MCP signer](#enroll-the-mcp-signer) if `profile init` did not.
2. `profile enroll-owner-key`: enroll the policy owner.
3. [Create the V1 policy file](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/profiles.md#create-the-v1-policy-file), then run `profile sign-policy`. A missing file refuses with `sign_policy.policy_file_unreadable`.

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
Default builds from this repository carry `mainnet-write`. Mainnet writes also require enablement and a signed v2 policy.
CLI value operations follow the governing decision: `allow` grants policy
authority without a ceremony; `require_approval` requires passkey consent.
An MCP mainnet write signs without an approval under `allow`. Under
`require_approval` it needs a verified approval.

### Mainnet policy body

Policy versions 1 and 2 accept optional root `contract_transfer_max_fee_stroops`
as an integer from 0 through 4294967295. Zero permits no positive transaction fee.
Presets and enablement insert 1,000,000 stroops when absent; rotation preserves
explicit values. The rewritten policy requires renewed owner signing.
The cap covers inclusion, resources, and restoration as one total.
It limits the total fee of a payment to a contract address. Protected profiles
require it in the signed policy. On a standard profile, the profile file also
decides whether a second endpoint is compared. G/M payments do not need it.
It also bounds the full fee of SEP-43 transactions that carry a resource fee.

Spending summaries and unsigned `profile policy-check` return
`contract_transfer_fee_cap` with `configured_stroops`, `effective_stroops`, and
`status`. An absent configured value is `null`. Status is `verified`,
`requires_signature`, `testnet_default`, `required`, or `unavailable`.
Only a verified policy supplies contract fee consent on protected profiles on either chain.
Unprotected testnet lookup defaults to 1,000,000 when verified metadata omits the field.
An uncapped body reports `required` with no effective cap on protected profiles.
A profile classic cap cannot
supply contract fee consent. The resource-fee criterion remains unknown.

The first enablement requires a signed v2 policy and pins its sequence, digest,
and owner before storing the nonce. A v1 or unsigned policy is refused and
nothing is written. Prepare this policy without `[protections]` or `[mainnet]`,
sign it, run `bind-signer` with the owner's seed, run `enable-mainnet`, then complete and
sign the bound policy. The completed policy
lists at least one [approval credential](#approval-credentials).
An installation with a stored enablement nonce refuses an absent pin with
`policy.pin_absent`: every mainnet write and both forms of `enable-mainnet`
refuse, and no wallet command establishes that pin. Nonce rotation and
window-state reset preserve an existing pin. To recover, remove the keyring
entry with service `stellar-agent-policy-window-<name>` and account
`default-mainnet-enablement` with the platform keyring tool, run
`profile enable-mainnet --profile <name>`, which pins the installed signed
policy and stores a new nonce, and sign the rebound policy at a higher
sequence. That enablement trusts the installed signed policy and its owner,
as the first enablement of a new installation does.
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
[the enablement ceremony](cli-reference.md#profile-enable-mainnet).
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

#### Approval origin configuration

The signed origin and certificate pin admit mainnet and protected Stellar Testnet consent through the HTTPS library listener.
Preparation validates stored scope, profile identity, enabled RP configuration and current policy before TLS provisioning.
Prepared remote serving repeats admission and checks the actual TLS bytes before binding; standalone one-shot presence retains its admitted configuration through preparation and startup.
Validated backend overrides do not change the signed public origin. Signed counters use the canonical profile store.
Running listeners refuse scope, RP, origin or pin drift. Protected-testnet remote CLI provisioning and serving use signed admission in both builds.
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
   [`approve credential enroll`](cli-reference.md#approve-credential-enroll).
   For a signed approval origin, run it with `--origin-from <unsigned body>` instead.
   The unsigned bootstrap body supplies the origin, the RP and the certificate pin.
   The command serves the page over TLS from the explicit `[remote_approval]` paths, and the approving device must trust the certificate.
   It prints an enrollment code for the page and still asks for the page's confirmation code at the terminal.
   The operator runs it in the provisioning tier, the setup step of a
   [dedicated-user deployment](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/dedicated-user.md#provisioning-orders),
   never as a runtime service.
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
Without a display, mainnet consent refuses unless `--open-by-operator` prints the URL.
`--yes`, `--no-open` on the local inbox, and remote mainnet approval then refuse.
With a signed approval origin, the HTTPS listener serves consent using an owner-pinned credential.
The CLI prints the signed approval link without opening a browser or requiring a display.
Ledger signing requires this passkey ceremony when the CLI policy requires approval.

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

The core fixture `crates/stellar-agent-core/tests/fixtures/policy-v2-extended-minimum.toml`
is a complete body that meets this minimum. Its payment rule needs approval
with `ttl_secs = 86400`; its claim and trustline rules, commit phases
included, each carry a rate limit. `ttl_secs` bounds the approval, an Allow
grants 600 seconds of policy authority, and an authorization lasts at most
`authorization_ttl_seconds`.

Address kinds are alternatives: G_ACCOUNT admits G and M forms, and C_ACCOUNT
admits C and W. A listed destination needs both its kind and its exact string or base
G or C in the allowlist. Entries compare byte for byte; an exact M or W entry covers only
that mux id. Issuer and verified-domain checks also apply before the unlisted
mode. Missing destinations, unverified bindings, reserved kinds, and gated
inflow failures refuse in every mode. An unlisted approval keeps evaluating
its rule, so a later failing criterion still denies; a later rule cannot
rescue a refusal. Equal `unlisted` tables share one counter per asset and
window. Classic and SAC spellings share that counter, including stored rows
of either spelling. Re-signing and restart preserve its rolling usage.
Other strkey forms and malformed strings
return evaluation errors. Raw arguments keep their denials in every mode.
Opaque signing and exempted generic bundle inners refuse because third-party
transactions have no evaluated effects, recipient class, or amount for a budget
or approval threshold to bind.

The two pairing requirements apply together with the `[protections]` or `[mainnet]` table requirements.
A singleton refuses with `policy.protected_minimum_unmet`, its requirement
name, and no rule index. Both rows pass when neither field is present.
Both rows fail with the missing-table detail when neither `[protections]` nor `[mainnet]` is present.
Pairing applies when the enabled-policy minimum is required.

The minimum has no memo criterion. SEP-29 still refuses a missing memo when
the destination's `config.memo_required` entry is `1`. The operator supplies
required deposit memos for destinations without that entry, or binds them in
a `memo_binding` criterion (see [approvals-and-audit.md](approvals-and-audit.md#version-2-additions)).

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

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.

When an intent is open and the profile stores no `secondary_rpc_url`, the intent view reports that retained intents cannot close and asks for one.

When an intent is open and the stored endpoint configuration cannot load, the intent view reports that only stored endpoints that load close retained intents.
