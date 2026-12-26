# CLI reference: profiles, credentials, approvals, and audit

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This page documents four `stellar-agent` command groups: `profile`, `credentials`, `approve`, and `audit`. Together they configure a profile, manage its WebAuthn passkeys, and operate the operator-side governance loop: recording out-of-band approvals, verifying the tamper-evident audit log, and repairing its tip anchor.

For the conventions shared by every command (profile and network resolution, the signer-source flags, the JSON output envelope, exit codes, and mainnet write behavior), see the [CLI reference index](index.md). For the underlying concepts (the policy engine, the approval spine, attestations, the audit log, and toolset gating), see [concepts](../concepts.md). For profile file structure, see [profiles](../profiles.md), and for toolset gating see [toolsets](../toolsets.md).

All four groups operate on local state (TOML files and platform-keyring entries). None of them submits a Stellar transaction. Profile selection and enablement enforce their protection-specific prerequisites. Only `profile init` takes `--network`, `--protections`, and `--rpc-url`, which set the chain, protection level, and endpoint of the new profile. By default each command prints the standard `{ok, data, request_id}` JSON envelope on stdout and exits `0` on success or `1` on an error. `profile policy-check`, `profile apply-fragment`, and `profile enable-mainnet --state` use more exit codes, which their sections state. `--output table` on `profile halt`, `profile resume`, `approve list`, and `approve revoke` prints text rows instead. `approve serve` prints its inbox URL and runs until interrupted. The `credentials add-passkey` warning and the `credentials delete` prompt also print on stdout.

## Profile selection and refused overlays

A mainnet profile or a protected testnet profile loads only through `--profile <name>`. `STELLAR_AGENT_PROFILE` never selects one, and a protected `default.toml` needs `--profile default`. Keep the filename: its identity is bound to its keyring entries.

`profile show` displays the named document without applying the selection predicate.
The loader still applies the overlay classes on that read.

| Wire code | Meaning |
|---|---|
| `profile.non_overlayable_field` | An overlay named a key outside its class, or set `mcp_disabled` to anything but `true`, including an equal value. Overlays may set `submit_timeout_seconds` on every chain, the standard-testnet-only endpoint, signer, fee, threshold, and scan-bound keys on standard testnet profiles, and `mcp_disabled = true`; every other key (`protections` included) comes from the file. Remove that environment value, overlay, or flag, and set the value in the profile file. |
| `profile.network_flag_mismatch` | `--network` differs from the loaded chain. Remove the flag or select a profile on that chain. |
| `auth.enrolled_signer_unpinned` | A protected profile's enrolled pin is a placeholder or malformed. Correct a malformed `mcp_signer_default.account`, then run `stellar-agent profile enroll-signer --profile <name>`. |
| `auth.enrolled_signer_mismatch` | The derived key differs from the enrolled identity. Use the enrolled seed, Ledger account, or keyring entry. |
| `auth.enrolled_identity_unusable` | The identity is missing, malformed, inconsistent with the pin or stored profile, or fails its binding. `missing` means no record beside the seed, as an interrupted enrollment leaves it; `bound_elsewhere` means another profile or chain; `unbound` means no owner binding for a protected profile; `owner_required` means the protected check ran without an established owner; `owner_mismatch` means another owner; `binding_signature_invalid` means the owner signature does not verify. `public_key_mismatch` means the source is not the enrolled signer; `fee_source_mismatch` means a fee bump's fee source is not. The message names the remedy for its reason. For `public_key_mismatch` and `fee_source_mismatch` it names the enrolled signer address: pass that address as the source. On the CLI it also names the verb's source flag: `--source` on `pay` and `claim`, `--from` on `trustline`, and `--sponsor` on `accounts create`. For `missing`, `malformed`, `unsupported_version`, `malformed_key`, and `unsupported_role` it names `stellar-agent profile enroll-signer --profile <NAME> --repair-identity`. For `unbound`, `owner_mismatch`, and `binding_signature_invalid` it names `stellar-agent profile bind-signer --profile <NAME> --owner-secret-env <VAR>`; run it with the established owner. The other reasons name no command. Use the original profile for a foreign binding. |
| `profile.protected_requires_explicit_profile` | A mainnet profile or a protected testnet profile was selected by the environment or the default source. Supply `--profile <name>`. |
| `profile.protected_writes_unavailable` | This action is unsupported on protected testnet. |
| `profile.protections_enablement_invalid` | Check the binding named in the message. If the stored profile gained mainnet protections, restart the command or server. |

To recover from `profile.non_overlayable_field`, remove the variable or overlay key the refusal names, then run `stellar-agent profile show --profile <name>` to confirm the file. [Loader source order](../profiles.md#loader-source-order) lists the refused keys on each chain.

## `profile`

The `profile` group creates, lists, shows, migrates, and deletes profiles. It also enrolls and rotates the keyring-backed keys a profile names, signs and checks policies, enables protections, resets window and MPP state, and halts and resumes a profile's agent actions. A profile is a per-environment TOML config (schema version 2 for standard testnet and mainnet, or version 3 for protected testnet) binding a CAIP-2 chain id, a protection level, an RPC endpoint, keyring entry references, thresholds, and the active policy engine. Wallet secrets are stored in the keyring, and profiles reference their entries. An endpoint URL can still embed a credential.

The ten key-writing commands (`init`, `enroll-signer`, `enroll-owner-key`, `enroll-rpc-credential`, the five key-rotation subcommands, and `counterparty rotate-hmac-key`) each write a `keyring_key_written` audit row recording the key purpose and, where applicable, the redacted public address, when the profile's audit key exists. Without the audit key the command keeps the key it wrote, logs a warning, and writes no row. `enroll-signer` also writes a `signer_identity_enrolled` row, with the record's keyring coordinate, the redacted public address, and the role, after it writes the signer identity record; `enroll-signer --repair-identity` writes that row alone. `bind-signer` writes it with tool `profile_bind_signer` when the owner signs a binding. `reset-window-state` writes the `keyring_key_written` row when the reset mints the window-state key on first use. `init` writes one `keyring_key_written` row for each key it creates: the audit, commit-nonce, and attestation keys. When it enrolls the signer, it writes the two rows of `enroll-signer`. All its rows carry the tool name `profile_init`.

`profile list` lists all profile names and takes no profile selector. `profile delete <NAME>` requires its positional name and accepts no `--profile`. Every other `profile` subcommand accepts `--profile <NAME>`. `enable-protections` (visible alias `enable-mainnet`) requires an explicit nondefault protected profile. `bind-signer`, `policy-check`, `policy add-counterparty`, and `apply-fragment` require `--profile <NAME>`. For `init`, `enroll-signer`, `enroll-owner-key`, `enroll-rpc-credential`, and `sign-policy` it is the only form and resolves in the order the index documents: the flag, then `STELLAR_AGENT_PROFILE`, then `"default"`. For `show`, `migrate`, the `rotate-*` subcommands, `reset-window-state`, `reset-mpp-state`, `halt`, and `resume`, supply exactly one positional `<NAME>` or `--profile <NAME>`. These commands require an explicit selection. `reset-mpp-state` requires `--acknowledge`; `profile delete` requires typed-name confirmation and `--protected` for protected profiles.

The name itself becomes a path component and is validated before any path is built: charset, length, no leading `-`, and no Windows reserved device name. The rules and the recovery path for a file that already carries a refused name are in [Profile names](../profiles.md#profile-names).

Every subcommand except `init`, `list`, `migrate`, `show`, and `delete` also reconciles the selected name against the one the loaded file carries, refusing with `profile.name_mismatch` when the two disagree (see the [index](index.md#profile)). The key-writing commands that load a profile are not exempt: `sign-policy` writes `<policy_dir>/<derived>.toml` and `enroll-owner-key` writes the `stellar-agent-owner-<derived>` keyring entry, so running either against a copied profile file would replace a different profile's root of trust. Neither is needed to repair a mismatch: the refusal names the recovery path, and `profile show <name>` still displays the file so the offending field can be read. `init` and `list` load no profile at all. `migrate` builds the v2 profile from the v1 file and the requested name, deriving the security-substrate key references from the name, not from the file's contents. `delete` refuses mismatched ownership with `profile.ownership_undetermined`.

### `profile delete <NAME> [--protected]`

Remove a profile's keys and owned files after confirming its name at a terminal.
This command requires a positional name, resolves no default, and accepts no `--profile` or environment overlays.
It has no MCP tool and writes no audit entry.
Its ownership reader accepts schema 2 and 3 without operational-readiness checks, so a broken RPC URL or policy does not prevent deletion.

Mainnet and protected testnet require `--protected`; standard testnet refuses that unused flag.
Both stdin and stderr must be terminals.
The preview and prompt appear on stderr; stdout contains the JSON envelope.
Type the exact profile name to confirm.
A different answer, end of input, read failure, or interrupt leaves state unchanged.

Stop every MCP server and command using the profile first.
The command cannot stop a running MCP server.
Deletion removes the signer seed; hold a backup if you need it again.
Deletion searches only the active keyring backend; copies in another store stay.
The preview shows the network, protections, signer address or `unenrolled` label, halt state, active keyring backend, resources to delete, shared resources and their users, external files, and unlocatable files.
An unreadable halt marker is displayed and can be deleted.
When the profile owns an enrolled signer and the active backend does not hold its key, the preview says so before the prompt.
With the platform keyring active and the deletion not resumed, it also names an existing `headless-keyring/store.keyring` file in the data root.
If the profile's keys are in that file, cancel and set the profile's usual keyring variables.
With a headless backend active and the keys in the platform keyring, cancel and unset `STELLAR_AGENT_KEYRING_BACKEND`.
Confirming deletes the profile and leaves those keys behind; no later `profile delete` finds them without the profile document.

Deletion preserves sibling references, both first-run default profiles, and installation state.
It compares case-folded keyring aliases and outbox families, resolved parent directories, and existing file identities.
The preview shows configured paths. Deletion records store absolute removal locations under the resolved data root and absolute explicit TLS references.
Deletion refuses links below the data root in the profile's files or directories, including dangling links and Windows junctions.
Deletion removes only code-built paths under the canonical data root, including the default audit path and its sidecars.
An empty audit path or any raw `.` or `..` segment refuses with `profile.ownership_undetermined`, including external audit paths.
A relative audit path is deleted only when it resolves to the default path from the current directory.
Custom audit paths equal to or inside the configured or canonical data root refuse, even when a link points outside.
External paths resolving into the canonical root also refuse.
Other custom audit paths stay external, including absent files below absent directories; the output names them.
Dangling links, loops, unresolved locations, and Windows verbatim, device, or drive-relative prefixes refuse.
Document paths drop repeated and trailing separators before resolution; dangling links still refuse with a trailing separator.
On Windows, document paths refuse rooted paths without a drive or share, reserved `?` or `.` UNC servers, and components ending in a period or space or containing a colon.
Explicit TLS paths stay in place, including elsewhere inside the data root.
TLS paths refuse empty paths, dot segments, unsupported Windows prefixes, dangling links, loops, and undetermined locations or identities.
A TLS reference to any location deletion removes, writes, locks, or creates refuses, even before that item exists.
This includes the profile document, deletion record, state, cache, audit files, directories, halt marker, and headless keyring files, including its lock and temporary file.
Absent TLS paths outside those targets stay external and named. Equal certificate and key paths appear once.
TLS references become absolute before canonicalization; confirmation and resume resolve these recorded paths again without consulting the current directory.
The data root itself may be a link. Sibling links still protect shared files.
The check repeats after confirmation and on resume; a link keeps the deletion record until you remove the link.
Unavailable file identities keep possible shared resources as undetermined.
An unreadable sibling audit binding keeps possible shared entries as undetermined; only the sibling's current paths protect files.
External audit logs and explicit TLS certificate and key paths stay in place.
A prior audit binding names only a path digest; its old files cannot be located.
Anonymous temporary files in shared store directories also stay; the output names those directories.
Unattributable audit names and unreadable directory inventories stay and are reported as undetermined or unlocatable.

After confirmation, deletion checks sharing again, tries each existing lock once, and takes the lock of the profile file.
Under that lock it verifies the document digest.
Deletion creates the lock of the profile file when it is absent and tries it again for a moment.
That file is `profiles/<NAME>.profile.lock`, with the replaced characters of [Profile names](../profiles.md#profile-names): `a.b` uses `a_b.profile.lock`.
A held lock refuses without changing state.
A profile lock that another profile shares stays on disk.
It atomically records the deletion in `profiles/<NAME>.delete.json`, removes the profile document, then removes entries, files, locks, and empty directories.
Dependent entries precede their root keys; audit bindings go last.
The record contains ownership metadata and the document digest, never the document or credential-bearing URLs.

While the record exists, loading, synthesizing, initializing, and saving that profile refuse with `profile.deletion_pending`.
Run the same `profile delete <NAME>` command to resume, using the recorded backend, storage directory, and protection flag.
A matching document may remain after interruption; a different document refuses.
Resume checks current sharing and requires typed confirmation again.
Resume refuses another backend, so changing the keyring variables helps only before the first confirmation.
When the recorded backend does not hold the signer key, the resumed preview says that the interrupted run may have removed it or that it is in another store.
The record disappears only after verification finds no remaining owned resources.
A referenced profile document keeps the deletion record until that reference is removed.

A command or MCP server that loaded the profile before its document was removed and holds no lock can still write during deletion.
The final verification deletes resources that reappear once, including writes observed until that verification.
Later writes remain possible; stop every user of the profile first.

The JSON data contains `profile`, `backend`, `removed`, `not_found`, `kept_as_shared`, `left_external`, `unlocatable`, and `still_present`.
`backend` labels the searched keyring backend: `platform`, `headless-env`, or `headless-dpapi`.
A refused run reports `unrecognized` when `STELLAR_AGENT_KEYRING_BACKEND` names no known backend.
`removed` lists a keyring entry only when that backend held it and deletion removed it, and a file, lock, or directory only when it was there and deletion removed it. That includes a profile lock that the deletion itself created.
`not_found` lists the enrolled signer's entry when the profile owns it and that backend did not hold it.
A resumed run also lists a signer there that the interrupted run removed.
Other absent entries are not reported.
Shared items include their user.
Errors keep this data and exit `1`; successful deletion exits `0`.

| Code | Recovery |
|---|---|
| `profile.deletion_pending` | Resume with `profile delete`; the message names the record. |
| `profile.busy` | Another command is changing the profile file. Commands that write the file report this code; deletion reports `profile.delete_locked`. Run the command again, or the `pool init --resume` command that the message names. |
| `profile.ownership_undetermined` | Repair unreadable ownership metadata, sibling documents, audit bindings, or carrier records before retrying. |
| `profile.delete_requires_protected` | Add `--protected` for mainnet or protected testnet. |
| `profile.delete_unused_protected` | Remove `--protected` for standard testnet. |
| `profile.delete_interactive_required` | Use terminals for stdin and stderr. |
| `profile.delete_canceled` | Nothing changed; run again when ready to confirm. |
| `profile.delete_changed` | Inspect the changed profile document before starting another deletion. |
| `profile.delete_record_invalid` | Repair or recover the deletion record; deletion cannot infer its missing ownership. |
| `profile.delete_backend_mismatch` | Restore the recorded backend selection and headless storage scope. |
| `profile.delete_locked` | Stop the process holding the lock, then retry. |
| `profile.delete_io` | Correct file access and retry; resume when a deletion record exists. |
| `profile.delete_incomplete` | Stop writers and resume; the output lists resources still present. |

Missing profiles use `validation.profile_not_found`; invalid names use `validation.config_invalid`.
Keyring construction, read, and deletion failures retain their classified `auth.*` codes.

### `profile init`

```bash
stellar-agent profile init --profile default --network testnet
```

State-changing (writes the profile file and the keyring; no network). Creates a new profile TOML with per-profile-derived keyring entry references. It then creates the audit, commit-nonce, and attestation keys, enrolls the signer when it gets a secret key, and reports the steps that are left. Each key write records a `keyring_key_written` audit row under the tool name `profile_init`.

- `--profile <NAME>`: profile name to create (default: `STELLAR_AGENT_PROFILE`, else `default`). Loading a mainnet profile or a protected testnet profile requires an explicit `--profile <NAME>`.
- `--network <testnet|mainnet>`: target network (default `testnet`).
- `--protections <standard|mainnet-equivalent>`: protection level for the new profile. On testnet, `mainnet-equivalent` writes a schema version 3 profile with `protections = "mainnet-equivalent"`. On mainnet, `standard` refuses with `validation.config_invalid`, and `mainnet-equivalent` writes the same version 2 profile as omitting the flag.
- `--rpc-url <URL>`: optional on testnet, where an omitted value takes the testnet endpoint; required with `--network mainnet`, which has no default endpoint. The URL must use `http` or `https`, and `https` on protected profiles. The flag parser refuses credentials.
- `--secret-env <VAR>`: name of the environment variable that holds the `S...` secret key of the account that signs payments, as in [`profile enroll-signer`](#profile-enroll-signer). Without it, `init` asks at a terminal; see [Keys and signer](#keys-and-signer).
- `--engine <v1|noop>`: policy engine (default `v1`). See the `[policy]` block in [profiles.md](../profiles.md). On a V1 profile, the MCP server starts once the owner key is enrolled and the owner-signed policy loads; the rest of the [V1 setup](../profiles.md#opt-in-to-v1) gates approvals and signing. For V1, `next_steps` adds `profile enroll-owner-key`, a step to [create the policy file](../profiles.md#create-the-v1-policy-file) `policies/<name>.toml`, then `profile sign-policy`. On mainnet `init` has already written that file, so the step asks to review the generated `version = 2` body instead. Protected testnet V1 initialization authors an unsigned version 2 policy with its actual chain. Explicit `--engine noop` writes no policy. Protected guidance orders binding, provider setup, credential enrollment, initial signing, enablement, re-signing, verification and consent. A testnet `noop` profile supports server startup, read access, and payment simulation immediately. It signs once its signer is enrolled.
- `--preset <NAME>`: spending preset of the generated policy body (default `api-day`). Each `-week` preset fits an agent left unattended for a week. The presets are listed in [Mainnet policy body](../profiles.md#mainnet-policy-body).
- `--asset <USDC|XLM>`: asset of the caps (default `USDC`).
- `--tolerated-loss <AMOUNT>` and `--typical-payment <AMOUNT>`: the XLM amounts the caps derive from. USDC presets carry their own amounts and refuse these flags.
- `--unlisted-budget <yes|no>`: whether the payment tools pay recipients outside the list from one shared unattended budget. Api presets only; they ask when the flag is absent. Beyond either bound, mainnet requests per-payment approval. Approved spending counts in full, and hard limits still apply.
- `--total-budget <yes|no>`: whether a total budget bounds spending under the signed policy's digest (default `yes`). `total_budget` requires policy version 2. A different digest starts another allocation. Every `sign-policy` run gives a version 2 body a new `sequence`, so signing the same body again yields a new digest and a new allocation.
- `--output <FORMAT>`: format of the stderr preview, `json` (default) or `table`. The stdout envelope stays JSON.

The seven preset flags apply to protected profiles with `--engine v1`. Elsewhere, any of them refuses with `validation.usage_error` and the message `<flags>: these flags apply only to protected profiles with --engine v1`, naming the given flags but never their values. Nothing is written.

#### Mainnet spending presets

On a protected V1 profile, `init` also writes the unsigned `version = 2` policy body of a spending preset to `policies/<name>.toml` in the wallet's state directory. Its payment rules list G, M, C, and W recipients in one empty list, so no listed recipient is paid until one is added. Add recipients to the draft with [`profile policy add-counterparty`](#profile-policy-add-counterparty), then sign it with `profile sign-policy`. The body and the twelve presets are described in [Mainnet policy body](../profiles.md#mainnet-policy-body).

At a terminal, where stdin and stderr are both terminals, `init` asks for each missing input:

- `Tolerated loss in XLM: ` and `Typical payment in XLM: ` for an XLM preset without the amount flags.
- `Allow payments to unlisted recipients up to <U> <asset> per rolling day, shared by all payment tools, at most <P/2> <asset> per payment? [yes/no]: ` for an api preset without `--unlisted-budget`. Only `yes` or `no` is accepted, in any case.
- `Limit total spending to <L> <asset> for this policy? Version 1 policies refuse total_budget; every signing of a version 2 body gives it a new sequence, a new digest, and a new allocation. [Y/n]: ` without `--total-budget`. An empty answer, `y`, or `yes` means yes; `n` or `no` means no.

Without a terminal, the total budget is chosen, and a missing XLM amount or a missing api answer refuses with `profile.preset_input_required`. The message names the flag that supplies the answer.

The unlisted prompt's amounts bound unattended payments. The spending summary
reports `unlisted_exhaustion = "approval"` under effective protected requirements
and `"deny"` under standard requirements. Its unattended bounds keep the allowance;
its approved maximum remains subject to hard caps. Preset initialization supports both protected chains.

Before any write, `init` writes the spending preview to stderr. It holds `phase = "before_write"`, the `spending_summary` of the body with `authority_status = "draft"`, and the funding `plan`. With `--output json` it is one JSON line; with `--output table` it is one `path: value` line per value. Its `bounds` count only payments the policy allows without approval; a payment that requests approval never counts. The policy file follows, then the profile, the keys, and the signer, then the envelope, whose `data` adds `spending_summary` and `plan`.

The policy file is written without replacing a file. An existing policy file with equal bytes is kept, so a rerun after a failed profile write continues. Other content refuses with `profile.policy_already_exists`, and the profile is not written. Every refusal after the preview carries the preview at `error.details.preview`.

Mainnet and protected testnet V1 profiles store `classic_max_fee_per_op_stroops = 10000`.
Standard testnet retains its existing defaults.

See [Thresholds and fees](../profiles.md#thresholds-and-fees) for the commands the fee cap and the classic witness cover.

#### Keys and signer

After the profile file is written, `init` creates the audit key, the commit-nonce key, and the attestation key, in this order and on both engines. Every value-moving signing verb requires the audit key, MCP payment simulation requires the commit-nonce key, and an approval requires the attestation key. A key that exists stays. A key that exists and cannot be used refuses, and `init` leaves it in place.

At a terminal, where stdin and stderr are both terminals, `init` asks after the preset questions and without echo:

``Secret key of the account that signs payments (S..., not shown). Press Enter to enroll it later: ``

An empty answer or the end of input skips the enrollment. Without a terminal and without `--secret-env`, nothing is asked. The secret is checked before the first write and enrolled after the keys, as `profile enroll-signer` does. `init` never replaces an enrolled key. After an enrollment `data` carries `signer_address`.

The signer and nonce keyring coordinates are named `stellar-agent-signer-<name>` / `stellar-agent-nonce-<name>`, each seeded with the placeholder account `"default"`. The enrollment pins the signer's G-strkey in place of the placeholder. The five security-substrate references (`audit_log_hash_chain_key_id`, `policy_owner_key_id`, `attestation_key_id`, `counterparty_cache_key_id`, `policy_window_state_key_id`) are derived from the profile name the same way `profile migrate` derives them.

On both engines, `next_steps` starts with `enroll-signer` when no signer was enrolled. On a protected profile, explicit and default V1 initialization produce an unsigned actual-chain draft. Noop writes no policy. Operator provisioning signatures remain permitted.

An existing `<name>.toml` is kept when its bytes equal the file that this run would write, and the run continues with the keys that are missing. The same command therefore finishes an interrupted setup. A file with other content refuses and stays as it is. A profile with an enrolled signer always differs, because the enrollment pins its address. The write never replaces a file: one that appears concurrently gets the same comparison.

```json
{"ok":true,"data":{"profile":"default","path":"/home/user/.local/share/stellar-agent/profiles/default.toml","chain_id":"stellar:testnet","protections":"standard","rpc_url":"https://soroban-testnet.stellar.org","engine":"v1","next_steps":["Run `stellar-agent profile enroll-signer --profile default --secret-env <VAR>` to register the MCP signer seed.","Run `stellar-agent profile enroll-owner-key --profile default --secret-env <VAR>` to enroll the policy-file owner key.","Create the V1 policy file `policies/default.toml` in the wallet's state directory, with `version = 1` and `scope = \"profile:default\"` (see \"Create the V1 policy file\" in the getting-started guide).","Run `stellar-agent profile sign-policy --profile default --secret-env <VAR>` to sign `policies/default.toml`."]},"request_id":"..."}
```

The flag parser refuses a malformed `--rpc-url`, or one that carries credentials, before the command runs: exit `1` with a `validation.usage_error` envelope whose message never repeats the rejected value. After the arguments parse, the refusals apply in this order:

1. `validation.config_invalid` if `--profile` is not a safe path component (see [Profile names](../profiles.md#profile-names)).
2. `profile.deletion_pending` if a deletion record exists; resume with `profile delete`.
3. `validation.config_invalid` if `--network mainnet` is combined with `--protections standard`.
4. `validation.mainnet_rpc_url_required` if `--network mainnet` is selected without `--rpc-url`.
5. `validation.key_matches_owner_public_key` if a later part of the name starts with `stellar-agent-owner-`, as in `a.stellar-agent-owner-b`. The keys of such a profile would sit at the place of an owner key; choose another name.
6. `validation.profile_already_exists` if the profile file exists with other content or is not a regular file, or if the place of the file cannot be read.
7. `validation.profile_state_name_taken` if the name is new and another profile uses the state files of the name, as `a.b` and `a_b` do (see [Profile names](../profiles.md#profile-names)). `profile.deletion_pending` if an interrupted deletion still holds those files; finish it with `profile delete` and the name in the message. `validation.config_invalid` if the `profiles` directory cannot be read.
8. `validation.config_invalid` if the resolved `rpc_url` breaks the endpoint rule: it must use `http` or `https`, and on protected profiles `https` with no username or password (see [Loader source order](../profiles.md#loader-source-order)).
9. `validation.usage_error` if a preset flag or `--output` is given outside protected V1 initialization.
10. `validation.secret_env_not_set` or `validation.secret_env_invalid` for the variable of `--secret-env`.
11. `profile.preset_invalid` for an unknown preset, a malformed amount, or an amount flag on a USDC preset. It also covers `--unlisted-budget yes` on a preset other than api, a derived limit of zero, and an answer outside the accepted set.
12. `profile.preset_input_required` for a missing XLM amount or api answer that no terminal can supply.
13. `internal.unexpected_state` if the generated policy body does not load.
14. `profile.signer_prompt_unreadable` if the terminal cannot be written or read, and `profile.signer_secret_invalid` for an answer that is not a secret key.
15. `profile.spending_preview_unwritable` if the preview cannot be written to stderr.
16. `profile.policy_already_exists` if the policy file holds other content, and `profile.preset_write_failed` if it cannot be written.

Each exits `1`. Refusals 1 to 15 write nothing, and refusal 16 writes no profile. Before these checks, `init` refuses with `io.profile_save` when no profile directory can be determined. A failed profile write (I/O error, unwritable directory) exits `1` with `io.profile_save`, after the policy file is written. The message names the kind of the I/O error. The profile file can already be in place; the same command continues from there. `profile.busy` at that point means that another command holds the lock of the profile file; run the command again.

A key write or an enrollment that fails afterwards keeps the codes of `rotate-audit-key`, `rotate-nonce-key`, `rotate-attestation-key`, and `enroll-signer`. An existing nonce or attestation key that cannot be used refuses with a `nonce.*` or `approval.*` code. The message says what exists and what to run next, unless the refusal names its own remedy or the same command would meet it again.

For protected V1 profiles, `init` lists a review step for the generated policy file in place of the create step. It reads:

``Review the generated policy file `policies/<name>.toml` in the wallet's state directory, with `version = 2` and `scope = "profile:<name>"` (see "Set up mainnet writes" in the getting-started guide).``

### `profile list`

```bash
stellar-agent profile list
```

Read-only. Reads the OS-conventional profile directory and returns the known profile names, sorted, as a JSON array. Takes no profile selector. A directory that cannot be read exits `1` with `validation.config_invalid`; no partial list is printed.

```json
{"ok":true,"data":["default","mainnet-ops"],"request_id":"..."}
```

### `profile show <NAME>`

```bash
stellar-agent profile show default
```

Read-only. Loads the named profile (applying any environment-variable overlays) and prints its resolved configuration as a JSON envelope. Keyring entry references appear as opaque `{service, account}` objects; the secret material they name is never read or printed. Provider records print in full, including `credential` references and `placement`; the credential value is never read.

URL fields (`rpc_url`, `secondary_rpc_url`, `oracle_provider_url`) are printed as scheme, host, and port only.

- `<NAME>` (positional) or `--profile <NAME>`: the profile to display. Supply exactly one; supplying both, or neither, is a usage error.

The result also carries the profile's halt state: `halted`, `halted_at`, and `halt_reason` from the halt marker (see [`profile halt`](#profile-halt-name---reason-reason)). A marker that exists but cannot be read shows `halted: true`, null `halted_at` and `halt_reason`, and a `halt_marker_error` that says why.

Exits `1` with `validation.profile_not_found` when the profile does not exist. A mainnet file without `rpc_url` exits with `validation.mainnet_rpc_url_required`. An invalid provider attestation exits with `validation.provider_attestation_invalid`; correct the named field in the profile file. An endpoint URL that breaks the endpoint rule (see [Loader source order](../profiles.md#loader-source-order)), an unsupported schema version, or another unreadable file exits with `validation.config_invalid`.

### `profile migrate <NAME>`

```bash
stellar-agent profile migrate default
```

State-changing (local file). Reads the named profile, applies any pending schema migrations, and writes the result atomically (temp-file plus rename). If the profile is already at schema version 2 or version 3, the command is a no-op and the file is left untouched.

- `<NAME>` (positional) or `--profile <NAME>`: the profile to migrate. Supply exactly one; supplying both, or neither, is a usage error.

On a no-op it reports `status` `no_op` and the current version; on a migration it reports `status` `migrated` with `from_version`, `to_version`, and the file path:

```json
{"ok":true,"data":{"status":"no_op","version":2},"request_id":"..."}
```

```json
{"ok":true,"data":{"status":"migrated","from_version":1,"to_version":2,"path":"..."},"request_id":"..."}
```

Profile migration updates the TOML schema. It does not migrate authenticated
spending state or establish a network for its history. State with no authenticated
network history refuses; editing the profile or receipt does not migrate it.
No verb recovers such state; create a profile under a new name.

A refused migration exits `1`. Every refusal except `io.profile_save` writes nothing and leaves the v1 file unchanged:

- `validation.profile_not_found` if the profile file does not exist.
- `validation.mainnet_rpc_url_required` for a v1 mainnet file without `rpc_url`, because mainnet has no default endpoint. Add `rpc_url` to the v1 file and run the command again.
- `validation.config_invalid` for an endpoint URL that breaks the endpoint rule (see [Loader source order](../profiles.md#loader-source-order)), or for a file that cannot be read.
- `validation.config_invalid` for a schema version other than 1, 2, or 3, and for a v1 file with a key that version 1 does not have. The message names the table and the number of unknown keys, then the keys version 1 has there. It never shows an unknown key. Correct or remove the key and run the command again.
- `io.profile_save` if the new file cannot be saved or no profile directory can be determined. The message names the kind of the I/O error. The new file can already be in place; run the command again after the cause is fixed.
- `profile.busy` while another command changes the profile file. Run the command again.

### `profile enroll-signer`

Run this line on its own, paste the signer seed when prompted, and press Enter. [Pass a secret seed](../getting-started.md#pass-a-secret-seed) covers other shells.

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

```bash
stellar-agent profile enroll-signer --profile default --secret-env WALLET_SK
unset WALLET_SK
```

Imports an operator-held ed25519 seed into the profile's `mcp_signer_default`
keyring entry. MCP fund-movement tools and keyring-signing CLI verbs
(`trustline`, `trade`, `vault`, `pool init`) resolve this signer. On a clean install those
paths fail. The enrolled-signer loader reports `auth.enrolled_identity_unusable`
(`missing`) when the identity record is absent. After the record passes
validation, a missing seed reports `auth.keyring_not_found`.
This command populates the entry and updates the profile TOML on first signer
enrollment, without network access. It derives the address from a named environment
variable once into a zeroizing snapshot. The shared ceremony derives the address
from that snapshot; enrollment stores those same bytes. The seed and signing key
occupy one memory-locked page when the lock succeeds. The input snapshot itself
is zeroizing but not locked. The [memory protection limits](../concepts.md#key-custody-and-the-unlock-window)
apply to the ceremony.
The seed is never printed, logged, or returned. Locally decidable identity refusals
(including expected address, raw pin, reserved coordinate, and canonical protected-profile
signer service) precede keyring initialization. Enrollment remains an operator ceremony in
both builds and grants no runtime write authority.

- `--secret-env <VAR>` (required unless `--repair-identity`): name of the environment variable holding the signer's `S...` strkey. The flag takes the variable name, never the secret.
- `--profile <NAME>`: profile whose `mcp_signer_default` entry is written (default: `STELLAR_AGENT_PROFILE`, else `default`). Loading a mainnet profile or a protected testnet profile requires an explicit `--profile <NAME>`.
- `--expected-address <G_STRKEY>`: refuse unless the seed derives to this address.
- `--force`: replace an already-enrolled entry (refused without it when one exists).
- `--repair-identity`: write only the signer identity record of an existing enrollment; see below. Excludes `--secret-env` and `--force`.

The coordinate's `account` field is the signer identity: `signer_from_keyring` verifies the loaded seed derives to it, so `account` must equal the seed's public address. Enrollment classifies the field from its raw on-disk value (environment overlays never influence what gets persisted) and resolves three cases. A profile without an enrolled signer holds the literal placeholder `"default"`. Enrollment pins the derived address into `account` before it writes the keyring entry. The pin changes only that value; comments, order, and line endings of the file stay. If another command pinned a different address in the meantime, enrollment refuses with `profile.signer_already_pinned`. While another command changes the file, it refuses with `profile.busy`. A file that cannot be saved refuses with `io.profile_save`; the pin can already be in place, and a re-run with the same seed continues. Once `account` holds a G-strkey, enrollment refuses on a mismatch and prints the address to set `account` to. The profile TOML is left untouched. Any other value (a mistyped or truncated pin) is refused with `enroll_signer.account_malformed` rather than replaced. Every other refusal before the keyring write, including an unset secret variable, leaves the file unmodified. A refused keyring write after the pin leaves `[mcp_signer_default].account` set to the new address and no seed stored. Once the keyring is reachable, run the command again with the same seed to complete the enrollment; another seed refuses on the mismatch. On success the data object reports the derived `public_address`, the `keyring_service`/`keyring_account` written, `replaced` (with `previous_address` when an entry was replaced), and `account_populated` (`true` when the placeholder was just pinned):

```json
{"ok":true,"data":{"profile":"default","enrolled":true,"public_address":"G...","keyring_service":"stellar-agent-signer-default","keyring_account":"G...","replaced":false,"account_populated":true,"identity_keyring_account":"enrolled-identity"},"request_id":"..."}
```

After the seed, enrollment writes the signer identity record `{"v":2,"public_key":"G...","role":"agent","profile":"<name>","chain":"<CAIP-2>"}` at the same keyring service, account `enrolled-identity`. Protected authorization reads the enrolled key from this record, never from the seed. Success is reported only after the record is written. When that write fails, the seed and the pin stay as written and the command exits `1` with `profile.enroll_signer_identity_incomplete`, naming the repair below. Before any write, enrollment refuses a record bound to another profile or chain with `enroll_signer.identity_bound_elsewhere`, including with `--force`. Protected profiles also require the canonical signer service, otherwise `enroll_signer.coordinate_not_canonical`. On protected profiles, successful enrollment includes `profile bind-signer` in `next_steps`. An admitted `--force` replacement removes the identity record before it writes the seed. If the removal succeeds and the seed write fails, the command exits `1` with the same code and leaves the seed coordinate unchanged. A previous seed kept there can be repaired with the repair below when it derives to the pinned address, or replaced by a re-run with `--force`. With no previous seed, a plain re-run enrolls. When the removal finds no record, a failed seed write reports its keyring error code.

`--repair-identity` writes the record for an existing enrollment. It checks the canonical protected signer service, raw pin, and any expected address before keyring initialization, then classifies one stored identity snapshot before reading the seed. An absent record or matching v2 record permits the seed check; the seed must derive to the pin. It writes only an absent record; the seed and the profile file are never written. A v2 record that names this profile, chain and pinned key is left as it is, and the command reports `written: false`. A stored record that names another key, another role, or contains malformed data refuses with `enroll_signer.identity_conflict` and is left as it is; the repair writes nothing. Remove that entry, then run the repair again. A version 1 record refuses with `enroll_signer.identity_conflict`, because a seed cannot prove its owner. On standard testnet it needs a new enrollment with `--force`; on protected profiles it needs `profile bind-signer`. Protected-testnet enrollment and binding remain operator ceremonies in both builds. A keyring read failure retains its keyring error code.

```bash
stellar-agent profile enroll-signer --profile default --repair-identity
```

```json
{"ok":true,"data":{"profile":"default","public_address":"G...","keyring_service":"stellar-agent-signer-default","keyring_account":"enrolled-identity","written":true},"request_id":"..."}
```

Exits `1` on refusal:

- `validation.profile_not_found`: the profile does not exist.
- `enroll_signer.account_identity_mismatch`: the seed does not match a pinned signer account.
- `enroll_signer.account_malformed`: the stored account is neither the placeholder nor a valid G-strkey.
- `enroll_signer.expected_address_mismatch`: `--expected-address` does not match.
- `enroll_signer.entry_exists`: an entry exists without `--force`.
- `profile.enroll_signer_identity_incomplete`: the run ended without an identity record. Either the seed was enrolled and the record write failed, or a `--force` replacement removed the record and the seed write failed.
- `enroll_signer.repair_unpinned`: `--repair-identity` on a profile that pins no signer address.
- `enroll_signer.identity_conflict`: `--repair-identity` found a different identity record.
- `auth.signer_key_mismatch`: `--repair-identity` found a seed that does not derive to the pinned address.
- A keyring error: the platform keyring is unavailable, or `--repair-identity` found no stored seed.

Both protected chains require enrolled identity at runtime signer resolution.
Protected profiles refuse runtime environment seeds with `validation.protected_secret_env_refused`
before identity preflight, keyring reads, or requests. On protected profiles, `pay`,
`claim`, and `accounts create` sign with the enrolled seed in the keyring when no signer flag
is given. `profile enroll-signer`
accepts `--secret-env` only. It derives the public address and stores the seed from
one zeroizing environment snapshot; unset the variable afterward. A Ledger key cannot
be enrolled as a protected signer.
`auth.enrolled_identity_unusable` identifies an unusable enrolled proof.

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

### `profile enroll-rpc-credential`

```bash
stellar-agent profile enroll-rpc-credential --profile default --role primary --header X-API-Key
```

Stores an RPC provider key in the keyring for one provider role and names it in the role's provider record. Without `--stdin`, the command prompts for the key on the terminal without echo and writes the prompt to standard error. With `--stdin`, it reads the key from standard input and removes one trailing line end. The key is never printed, logged, or written to the audit row.

- `--role <primary|secondary|oracle>` (required): the provider role.
- `--header <NAME>`, `--query <NAME>`, or `--path`: where requests carry the key; see [Provider credentials](../profiles.md#provider-credentials). Required when the record names no placement; when it names one, a flag must equal it.
- `--stdin`: read the key from standard input.
- `--force`: replace a key already stored at the entry.
- `--profile <NAME>`: the profile (default: `STELLAR_AGENT_PROFILE`, else `default`). Loading a mainnet profile or a protected testnet profile requires an explicit `--profile <NAME>`.

The role's endpoint URL and its provider record must already be in the profile file. The entry is the record's `credential`, or the default `stellar-agent-rpc-<profile>` / `<role>` when the record names none. Before anything is written, the command runs the loader's credential checks on the record it would write, against the role's endpoint URL. It then refuses an existing entry without `--force`, before reading the key. The key is at most 1024 bytes and holds no control character. A record without a reference gains `credential` and `placement` before the keyring write, and nothing else in the file changes. A file with mixed line endings is written with LF endings. A keyring write that fails after that leaves the record patched; a re-run retries the write.

```json
{"ok":true,"data":{"profile":"default","role":"primary","keyring_service":"stellar-agent-rpc-default","keyring_account":"primary","placement":{"kind":"header","name":"X-API-Key"},"replaced":false,"record_patched":true},"request_id":"..."}
```

Exits `1` on refusal. Every refusal before the keyring write leaves the keyring unchanged, and every one except `io.profile_save` leaves the file unchanged:

- `enroll_rpc_credential.record_missing`: the role has no endpoint URL or no provider record.
- `enroll_rpc_credential.placement_required`: neither the record nor a flag names a placement.
- `enroll_rpc_credential.placement_mismatch`: the flag differs from the record's placement.
- `validation.provider_attestation_invalid`: the record would break a loader rule; the message names the field.
- `enroll_rpc_credential.entry_exists`: a key is stored at the entry and `--force` is absent.
- `enroll_rpc_credential.terminal_required`: standard input is not a terminal and `--stdin` is absent.
- `enroll_rpc_credential.input_unreadable`: the input could not be read, or the standard input is not UTF-8 text.
- `profile.busy`: another command is changing the profile file. Run the command again.
- `validation.config_invalid`: the record was removed, or gained a credential or a placement, while the command ran. The message names the record.
- `io.profile_save`: the profile file cannot be saved. The message names the kind of the I/O error. The record can already hold the reference; a re-run continues.
- `network.rpc_credential_refused`: the key is empty, longer than 1024 bytes, or holds a control character.
  A path placement also refuses `.` and `..`, which a URL path drops.
- A keyring error: the platform keyring is unavailable or refused the write.

### `profile enroll-owner-key`

Run this line on its own, paste the owner seed when prompted, and press Enter:

```bash
printf 'WALLET_OWNER_SK seed: ' && read -rs WALLET_OWNER_SK && echo && export WALLET_OWNER_SK
```

```bash
stellar-agent profile enroll-owner-key --profile default --secret-env WALLET_OWNER_SK
unset WALLET_OWNER_SK
```

Enrolls the policy-file owner public key into the profile's `policy_owner_key_id` keyring entry, the key the V1 policy engine verifies every policy file against. The owner key is the root of trust for policy: whoever can sign a policy file can authorize any action the policy permits. `enroll-owner-key` and `sign-policy` read the owner seed from the environment of the shell that runs them. Supply it with the read line only for those commands, as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) describes, and unset it afterward. Of the policy owner key, the MCP server holds only the enrolled public key. It reads no seed from its environment. State-changing (keyring), no network. The command reads the named environment variable through the shared software-signer ceremony: it zeroizes the acquired seed buffers and unlocks a wallet under the profile's memory-lock setting before deriving the public key. It stores only the derived public key and never prints, logs, or returns the seed.

- `--secret-env <VAR>` (required): name of the environment variable holding the owner `S...` strkey. The flag takes the variable name, never the secret.
- `--profile <NAME>`: profile whose owner coordinate is written (default: `STELLAR_AGENT_PROFILE`, else `default`). Loading a mainnet profile or a protected testnet profile requires an explicit `--profile <NAME>`.
- `--expected-address <G_STRKEY>`: refuse unless the seed derives to this address.
- `--force`: replace an enrolled owner key. When an enablement nonce or a policy pin exists at the profile's window-state entry, or an enablement nonce exists at its default entry (`stellar-agent-policy-window-<NAME>` / `default`), whatever chain the profile file names, a key other than the pinned owner requires an installed policy signed by that key with a valid statement from the pinned owner. Enrolling the pinned owner's key needs no statement and restores a lost owner entry.

The owner coordinate's `account` is the literal `"default"` (the value the engine reads); the stored value is the public key's G-strkey. A G-strkey decodes as URL-safe base64 to 42 bytes, so no 32-byte symmetric-key loader accepts it. Owner readers accept only the G-strkey form. Older base64 entries stay unchanged and refuse until the owner public key is enrolled again. Under `headless-dpapi`, an owner entry in base64 form refuses until `enroll-owner-key --force` stores the G-strkey form. On success the data object reports the derived `owner_address`, the `keyring_service`/`keyring_account` written, and `replaced`. The prior key's stored value is never decoded or reported. A prior entry at this coordinate may have held an owner seed in the older encoding, so rendering it could print a private key. `replaced: true` conveys that a prior entry existed.

```json
{"ok":true,"data":{"profile":"default","enrolled":true,"owner_address":"G...","keyring_service":"stellar-agent-owner-default","keyring_account":"default","replaced":false},"request_id":"..."}
```

Exits `1` on refusal:

- `validation.profile_not_found`: the profile does not exist.
- `enroll_owner_key.expected_address_mismatch`: `--expected-address` does not match.
- `enroll_owner_key.entry_exists`: an owner key exists without `--force`.
- `enroll_owner_key.rotation_statement_required`: the installed policy lacks a valid previous-owner statement or a signature from the key being enrolled. The message names the cause (`policy.owner_rotation_required`, `policy.owner_rotation_invalid`, or `policy.owner_signature_invalid`).
- `policy.pin_absent`: the installation holds an enablement nonce or a policy pin, but its policy-state lock file or its pin is missing. The message names which one. Directory and lock restoration depend on successful earlier checks; see [Policy-state restoration](#policy-state-restoration) for the conditions and pin advancement. A pin under another window key needs that key configured again. For a missing pin, follow the recovery under [`profile enable-mainnet`](#profile-enable-mainnet).
- `profile.protections_enablement_invalid`: the enablement nonce cannot be read.
- `policy.state_lock_busy`, `policy.state_lock_io`, `policy.pin_unusable`, and the verified-load codes such as `policy.sequence_rollback` or `policy.policy_file_load_failed` keep their own codes.
- A keyring error: the platform keyring is unavailable.

Each refusal writes no owner entry.

### `profile sign-policy`

Signs a v1 or v2 policy file with the enrolled owner key.

The authoring guard serializes writers from the policy read through atomic replacement.
Its persistent lock file is `<policy_path>.authoring.lock`, beside the policy selected by `--file` or the default path.
On Unix, a new lock file has mode 0600.
Contention refuses with `sign_policy.authoring_lock_busy`; other lock I/O refuses with `sign_policy.authoring_lock_io`.
A missing directory keeps `sign_policy.policy_file_unreadable`.
The guard binds no earlier preview to this signing run.
Signing proceeds directly from preparation to the owner signature.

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

Run this line on its own, paste the owner seed when prompted, and press Enter:

```bash
printf 'WALLET_OWNER_SK seed: ' && read -rs WALLET_OWNER_SK && echo && export WALLET_OWNER_SK
```

```bash
stellar-agent profile sign-policy --profile default --secret-env WALLET_OWNER_SK
unset WALLET_OWNER_SK
```

The engine loads `<state_dir>/policies/<profile>.toml` and recomputes the
canonical form, excluding `[signature]`. It verifies the signature against
the enrolled owner public key.
This command computes the same canonical BLAKE3 digest and signs it with
the owner seed. It writes `owner_id`, the owner G-strkey, and `sig`, the
hex signature, into `[signature]`.
It writes the policy file and, when a pin exists, the keyring pin entry,
which it advances first. It makes no network calls.
The owner seed comes from a named environment variable and stays in
zeroizing memory. It is never printed, logged, or written to disk.

- `--secret-env <VAR>` (required): name of the environment variable holding the owner `S...` strkey.
- `--previous-owner-secret-env <VAR>`: authorize rotation with the previous seed through the shared owner-seed ceremony, which keeps the seed and its signing key in one memory-locked page when the lock succeeds. `--secret-env` supplies the new owner seed. The previous seed must match the pinned owner, or the enrolled owner when no pin exists. When the pin already names the new owner, as after a rotation whose file replacement failed, the previous seed must match the enrolled owner, so the same command completes the rotation.
- `--profile <NAME>`: profile whose policy file is signed (default: `STELLAR_AGENT_PROFILE`, else `default`). Loading a mainnet profile or a protected testnet profile requires an explicit `--profile <NAME>`.
- `--file <PATH>`: sign a policy file at a non-default path (default `<state_dir>/policies/<profile>.toml`, the only location the engine loads). Signing it still advances an existing pin.

Without the rotation flag, the derived public key must match the enrolled
owner key. A mismatch refuses with `sign_policy.owner_key_mismatch` before
writing the file.
Before signing, the command checks the unsigned body and its profile scope.
Provisioning permits the binding omission described below. A refusal leaves
the file unchanged.
Mismatch errors identify stored owner bytes by a domain-separated SHA-256
fingerprint. They show the derived address and fingerprint; a previous owner
from a verified pin keeps its address.
Signing does not require a valid previous signature. It replaces a stale or
malformed `[signature]` table, drops extra keys, and reports `replaced: true`
with the previous `owner_id`.
On success, the data object reports `owner_address`, `policy_path`, `digest`
(hex), and `signature` (hex):

```json
{"ok":true,"data":{"profile":"default","signed":true,"owner_address":"G...","policy_path":".../policies/default.toml","digest":"<hex>","signature":"<hex>","replaced":false},"request_id":"..."}
```

Exits `1` on refusal:

- `validation.profile_not_found`: the profile does not exist.
- `sign_policy.owner_key_older_form`: enroll the owner public key again with `profile enroll-owner-key --force`.
- `sign_policy.owner_key_unavailable`: no owner key is enrolled; run `enroll-owner-key` first.
- `sign_policy.owner_key_mismatch`: the seed does not match the enrolled owner key, or the previous seed does not match the pinned owner (the enrolled owner when no pin exists).
- `sign_policy.policy_file_unreadable`: the policy file is missing.
- `sign_policy.canonicalization_failed`: the policy file is malformed, or its
  body holds a key outside the policy schema. The message names the key's
  location and the keys accepted there, never the key itself.
- `sign_policy.policy_body_invalid`: the engine would refuse the policy body,
  for example an unsupported `version`, a `scope` for another profile, an
  unknown criterion kind or decision, or a `ttl_secs` out of range. The message
  carries the engine's detail. The code also covers a policy with
  `sep10_session_active` or `sep45_session_active`, which no call can meet.
  Remove the criterion the message names, then sign again. A policy that is
  already signed with one still loads.
- A keyring error: the platform keyring is unavailable.

The signature covers each rule's `reason`, `ttl_secs`, and
`allow_opaque_signing` when the rule carries them. When the signature does not
verify over the policy and rules carry these keys, the message names those
rules and asks you to review the policy and re-sign it with this command.
A `sig` value that is not 64 bytes of hex is refused without rule indexes.

For v2, signing assigns `sequence = max(pin, body) + 1` and returns
`sequence` and `previous_sequence`. An unsigned body may omit its sequence;
signing treats it as zero. Under the exclusive state lock, signing advances
an existing pin to the signed sequence and digest, then replaces the file. A
restored earlier file then refuses with `policy.sequence_rollback`. Every
authorization minted under the earlier sequence refuses at its signing claim
and its consumption with `policy_pin_mismatch`. A file signed with `--file`
also advances the pin, so the installed policy refuses until that file
replaces it. The pin is a keyring entry, and that entry decides whether a pin
exists. When it exists, the pin read before the seed recreates a missing
window-state directory and lock file, also for a signing that then refuses.
The publication recreates them again if they were moved away after that read,
so a moved directory cannot hide the pin. Without it, signing creates
no window-state directory and can create the lock file in an existing one; it
writes no pin, and loading a verified v2 policy establishes it. A
replacement that fails after the advance refuses with
`sign_policy.policy_file_write_failed` and leaves a pin that refuses the
earlier file. Run the same command again with the same seeds once the file can
be written; a rotation takes the previous owner's seed again.

A `[protections]` or `[mainnet]` table may omit `profile`, `endpoint_host`, `oracle_host`, and
`installation_nonce_sha256` together only while the installation nonce is absent.
Signing probes nonce presence before reading either owner seed, regardless of
whether a policy pin exists. A partial binding refuses with the strict
missing-field error. An unreadable nonce refuses with
`profile.protections_enablement_invalid: nonce` and leaves the file unchanged.
Bodies without `[protections]` or `[mainnet]` do not probe the nonce.
A policy body for a protected testnet profile must carry `[protections]` or
`[mainnet]` with `chain = "stellar:testnet"`. A mainnet profile accepts an
absent `chain` or `chain = "stellar:mainnet"`. Signing checks this rule before
reading the owner seed.
The fee cap, credentials, TTL, thresholds, origin, certificate pin, and applicable
minimum restrictions retain their checks. This signing admission grants no
runtime authority. Enablement supplies the bindings; sign again before `--check`.

A v1 policy on mainnet produces a warning that writes require v2 with
`[mainnet]`. If a pin exists, signing v1 refuses with
`policy.sequence_rollback` before the seed is read and writes neither the
file nor the pin. Its pin read can still create the window-state directory
and lock file, as described above. A v1
body carries no sequence, so its signature could not advance the pin, and a
restored earlier signed file would still load.

To change the owner of a profile with a policy pin, follow
[Rotate the policy owner](../profiles.md#rotate-the-policy-owner).
An owner change advances the pin only with a policy that carries the
previous owner's statement, at signing or at a verified load.

Additional refusals:

- `sign_policy.sequence_exhausted`: the previous maximum is `i64::MAX`.
- `policy.protections_table_on_standard`: a standard testnet profile carries `[protections]` or `[mainnet]`.
- `policy.protections_chain_mismatch`: Protected testnet refuses an absent protections table or an absent `chain` key. A supplied `chain` must match the actual profile chain. Mainnet permits an absent table chain.
- `policy.protected_minimum_unmet`: a protected version 2 policy with a protections table omits a restriction, in either build.
  A `[protections]` or `[mainnet]` table without `approval_credentials` refuses with
  `requirement=approval_credentials` in either build.
- `sign_policy.canonicalization_failed` also reports an empty or malformed
  `approval_credentials` list with a fixed detail, such as
  `approval_credentials contains an invalid P-256 public key`.
- `policy.state_lock_busy`: the policy-state lock stays held through three
  attempts. The pin read before the seed waits for a writer. The publication
  takes the lock exclusively, so a reader, such as a running load, also holds
  it off. A refusal at the publication writes no file.
- `policy.state_lock_io`: the lock file cannot be opened; the detail gives the I/O kind.
- `policy.pin_unusable`: the installation's policy pin cannot be read or is
  malformed, or the advanced pin cannot be written. A pin that cannot be
  written refuses before the file is replaced, so no file is written.
- `policy.sequence_rollback` or `policy.sequence_fork` at the publication:
  the pin moved after the command read it to assign the sequence. Another
  signer or load advanced it past the assigned sequence, or to that sequence
  with another body. The message names the policy file and states that no
  file was written; sign again to take the next sequence.
- `profile.protections_enablement_invalid`: the nonce cannot be read; the detail is `nonce`.
- `policy.policy_file_parse_failed`: binding fields are partial, or missing while a nonce exists.

With a pin present, signing applies the pin rules before it writes and
refuses with `policy.owner_rotation_required` when a higher sequence changes
the pinned owner without a rotation statement, and with
`policy.owner_rotation_invalid` when the statement names other keys or its
signature does not verify for this body. The verified load that follows
refuses a signed policy with `policy.pin_absent` when the installation holds
an enablement nonce but no pin, and applies the same owner rules.

After signing an enabled policy, restart the MCP server. A stale
startup binding refuses with `network.protected_write_refused` and
`enablement or policy changed, restart the server`. Missing startup authority
names its missing prerequisite instead. A mainnet approval recorded under the
previous policy needs fresh consent.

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

The `contract_transfer_fee_cap` object carries `configured_stroops`,
`effective_stroops`, and `status`. A declared cap is `requires_signature`, even
when input carries a signature table. An absent cap is `testnet_default` on
unprotected testnet and `required` with no effective cap on protected profiles on either chain.
This status does not reject G/M-only policies.
See [contract fee bounds](../maintainers/contract-payment-fees.md) for all statuses.

### `profile policy add-counterparty`

Syntax, with placeholders in angle brackets and optional repeated parts in square brackets:

```text
stellar-agent profile policy add-counterparty --profile <NAME> --recipient <ADDRESS> [--tool <TOOL>]...
```

Adds one payment recipient to `<state_dir>/policies/<profile>.toml`. It makes no network calls.

- `--profile <NAME>` (required): profile whose policy gains the recipient. No environment variable or default selects it.
- `--recipient <ADDRESS>` (required): a G, M, C, or W address.
- `--tool <TOOL>`: a payment tool whose rule gains the recipient, repeatable. The accepted values are `stellar_pay`, `stellar_pay_commit`, `stellar_create_account`, `stellar_create_account_commit`, `stellar_x402_create_payment`, and `stellar_x402_authenticated_payment`. Without it, every payment tool is selected. Another value refuses with `validation.usage_error`, which names the flag and never the value.

The recipient is classified before any profile, keyring, or file read. Another form refuses with `profile.policy_recipient_invalid`, and the message never repeats the input.

A policy file that is not valid TOML refuses with `profile.policy_body_invalid` and the message `the policy body does not parse at byte <n>`, before any keyring read, and the file is unchanged.

A body without a root `signature` key is a draft. Any present `signature` value selects the signed path, whatever its type, and a malformed signature is never stripped to obtain a draft.

**Targeting.** Each selected tool targets its first rule that matches the tool and the profile's network. A tool whose first match is `deny`, or that has no match, is reported in `denied_tools`. With `--tool`, such a tool refuses with `profile.policy_recipient_list_missing`. An address list is a `counterparty_allowlist` that selects `G_ACCOUNT` or `C_ACCOUNT`. A target rule without one is reported in `ungated_tools`, and no target with a list refuses with `profile.policy_recipient_list_missing`. Every address list of every target rule gains the recipient. An entry admits the address under the policy; it does not change which destination forms a payment command accepts.

**Kinds, domains, and issuers.** A list that lacks the recipient's kind gains it, and `kinds_added` names its rule. A list that holds other entries of that kind refuses with `profile.policy_recipient_kind_conflict`, since those entries would leave their unlisted budget or approval path. A list that also selects `HOME_DOMAIN` splits: its address kinds move to a new list holding the recipient, and `split_rules` names the rule. Such a list with an `unlisted` table refuses with `profile.policy_recipient_list_unsupported`. A G recipient that a `KNOWN_ISSUER` list does not already hold refuses with the same code, because its issued assets would become payable to every recipient. A list that selects a reserved kind refuses with that code too. An unrecognized network passphrase refuses with `profile.policy_network_unknown` before any rule is matched.

**Scope.** With `--tool`, a target rule that also governs another tool refuses with `profile.policy_counterparty_ambiguous`. Target lists that hold different entries refuse with the same code. The message adds one hint sentence. With `--tool` it reads `Add the other payment tools the rule governs with --tool, or run without --tool to edit with the scope the preview states.` Without it, it reads `Select one payment tool with --tool to edit only the lists of its rule.`

**Listed recipients.** When every target list selects the recipient's kind and holds the recipient or its base, nothing changes. A G entry covers its M addresses, and a C entry covers its W addresses. The command exits `0` with `changed = false`, `covered_by`, and the summary of the current body. It signs, prompts, locks, and writes nothing, and it reads no pin.

**W recipients.** A W address is listed under `C_ACCOUNT`. The wallet does not pay W destinations yet, so stderr carries `Note: the wallet does not pay W destinations yet; this entry takes effect when it does.` The envelope repeats the text in `destination_note`.

**Preview.** Before the guard, the prompt, and any write, the command writes one JSON line to stderr. It holds `phase = "before_write"`, the `spending_summary` of the body it signs or writes, and `edit_scope`. `edit_scope` lists each target rule as `{"rule", "tools", "wildcard"}` with every tool the rule governs, payment or not. A target rule without an address list is listed too, although it gains nothing; the selected tools that target it appear in `ungated_tools`. A preview that cannot be written refuses with `profile.spending_preview_unwritable`, and nothing is written. Every later refusal carries the preview at `error.details.preview`.

**Signed path.** The body must verify against the enrolled owner key; a failure keeps its `policy.*` code. A signature that does not verify means the enrolled owner's signature does not cover this body. Re-signing would adopt the difference unseen, so the message names a review followed by `profile sign-policy`. After the edit, the checks run in this order:

1. A pinned owner other than the enrolled owner refuses with `profile.policy_owner_rotation_pending`. Only the previous owner can sign the rotation statement over the new body, so the message names `profile sign-policy --previous-owner-secret-env <VAR>`.
2. A body without `version = 2` refuses with `profile.policy_version_required`. A version 1 body carries no sequence, so an older version 1 signature could be restored after the change.
3. A body sequence below the pin refuses with `policy.sequence_rollback`, and an equal sequence with another digest with `policy.sequence_fork`. Re-signing a restored older body would revive limits or recipients the owner replaced.
4. Every check of `profile sign-policy` runs with its codes, and the body gets the next sequence.
5. Without a terminal on stdin and stderr, the command refuses with `profile.policy_owner_prompt_required`. `profile sign-policy` with `--secret-env` covers unattended signing.

Then the preview is written and the authoring guard is taken. A held guard refuses with `sign_policy.authoring_lock_busy`. Under the guard the command reads the file, the profile, the pin, and the prepared body again. A read or load error keeps its own code. Bytes that differ refuse with `profile.policy_changed_during_edit` and `policy_file: changed during edit`. A profile whose stored fields differ refuses with that code and `profile: changed during edit`. A pin or prepared body that differs refuses with that code and `policy_state: changed during edit`. These refusals precede the prompt, so no seed is read.

The command writes `Policy owner seed (hidden): ` to stderr and reads the seed from the terminal without echo. It does not read the owner seed from an environment variable. A prompt that cannot be written, or a seed that cannot be read, refuses with `profile.policy_owner_prompt_required`. Ctrl-C at the prompt can leave terminal echo off; `stty sane` restores it. Text that is not an S-strkey refuses with `sign_policy.invalid_owner_seed`, and a seed of another owner with `sign_policy.owner_key_mismatch`. The mismatch message names the derived address and the enrolled fingerprint. When memory locking is required, a failed lock refuses with `sign_policy.owner_seed_unlock_failed`.

The prompt can wait for minutes, and a hand edit, a profile save, or a pin advance takes no authoring guard. After the prompt and before signing, the command repeats the checks of the file, the profile, the pin, and the prepared body. The signed body must equal the previewed body, and the rendered text must verify against the enrolled owner. Either failure refuses with `sign_policy.policy_body_invalid`. The command then reloads the profile once more and takes the policy-state lock, which every pin writer takes. Under that lock it compares the pin, reads the file again, advances an existing pin to the signed body, and replaces the file atomically. The lock order is the authoring lock, then the policy-state lock. The lock of the profile file, which this command does not take, comes last. A difference refuses with `profile.policy_changed_during_edit`; a write failure refuses with `sign_policy.policy_file_write_failed`.

**Draft path.** An unsigned body carries no authority, so the command reads no keyring entry, pin, or seed, and needs no terminal. The edited draft must pass the loader's unsigned checks for the profile, or it refuses with `sign_policy.policy_body_invalid`. The draft keeps its own sequence and gains no `signature`. Both builds check the protected-policy minimum and the fields under either protections-table spelling when the owner signs the draft. After the preview, the command takes the guard, reads the file and the profile again, and replaces the file. A difference refuses with `profile.policy_changed_during_edit`. Every draft outcome writes `Next: stellar-agent profile sign-policy --profile <NAME> --secret-env <VAR>` to stderr.

**Output.** Every success exits `0` with `profile`, `recipient`, `kind`, `changed`, `signed`, `policy_path`, `updated_rules`, `kinds_added`, `split_rules`, `edit_scope`, `ungated_tools`, `denied_tools`, `spending_summary`, and `warnings`. Rule indexes are zero-based. A signed change adds `owner_address`, `previous_sequence`, `sequence`, and `digest`, and its summary reads `authority_status = "verified"`. With a `total_budget` criterion, `warnings` adds `The changed policy digest starts a new total_budget allocation.` The allocation follows the signed body digest, and the new sequence changes that digest. A draft adds `next_steps` with the `profile sign-policy` command, and its summary reads `"draft"`. A note that cannot be written to stderr leaves the exit status `0`.

The signed result recomputes `spending_summary` from the same body at verified authority. Its configured policy bounds match the preview. A configured `contract_transfer_fee_cap` changes from `requires_signature` with no effective cap in the preview to `verified` with the configured effective cap in the result.

**Failure boundary.** Before the replace the policy file is unchanged; after it the change is complete, signed on the signed path and unsigned on the draft path. On the signed path, an existing pin advances to the signed body under the policy-state lock just before the replace. The pin is a keyring entry, so the signed path writes the keyring when a pin exists. With a pin entry, a window-state directory or lock file missing at a pin read refuses with `policy.pin_absent` and creates nothing. The pin is read before step 1 and at each recheck, before and after the owner seed prompt. Each of these pin reads is followed by the preparation of the body, step 4 or the recheck's prepared body. When the directory or the lock file goes missing between a pin read and that preparation, the preparation recreates both, reads the same pin, and the command goes on. A later refusal, such as a missing terminal, leaves them recreated, with the file and the pin unchanged. The publication also recreates them when they go missing after the last recheck, before the advance. Without a pin entry, the signed path creates no directory and can create the lock file in an existing one. A replace that fails after the advance leaves a pin that refuses the earlier file, and the refusal names the recovery: run `profile sign-policy`, which signs the installed body at the next sequence, then this command again. The draft path writes no keyring entry. The window counters and audit log stay untouched on both paths. The lock file `<policy_path>.authoring.lock` remains once opened, and refusals before the guard create none. A stdout failure after the replace exits `1`, and the file then holds the change. The startup advisory does not run before this command.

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

The ceremony stores an installation nonce and binds the signed policy to the profile, its endpoint host, and its oracle host.

```bash
stellar-agent profile enable-protections --profile operator
stellar-agent profile enable-protections --profile operator --check
stellar-agent profile enable-protections --profile operator --state
stellar-agent profile enable-protections --profile operator --rotate
```

The ceremony requires an explicit, nondefault protected profile with matching
stored and merged chain and RPC URL.
It also requires engine v1, an enrolled owner key and signer identity, an
oracle, and no key-scope findings. A profile without `oracle_provider_url` is
refused with `profile.protected_oracle_required` before any keyring entry is
read, and no nonce, pin, policy change, or audit row is written. A profile
that sets `oracle_provider_url` without its `providers.oracle` record does not
load, and the ceremony refuses it with `profile.enable_protections_precondition`
and the loader's message.
See [Oracle witness endpoint](../profiles.md#oracle-witness-endpoint) for the
refusals after an enabled profile's oracle is removed or moved.
A process with `STELLAR_AGENT_KEYRING_BACKEND` set to
any value is refused in every mode with
`network.protected_keyring_backend_unsupported` before the keyring initializes:
running `profile enable-mainnet` in any mode and signing transactions, payment authorizations, or SEP-10 challenges on a protected profile require the platform keyring.
Before the first nonce is written, a signed v2 policy
establishes the pin with its verified sequence, digest, and owner.
Create and sign that policy before running the ceremony.
Legacy mainnet may omit `[mainnet]`. Protected testnet requires either table with `chain = "stellar:testnet"`.
Either chain may omit all four installation binding fields together.
Initial pinning verifies the enrolled owner's signature, positive sequence,
scope, owner source, and applicable content restrictions. It creates no runtime
authority; strict loading still requires the binding fields.
The nonce recheck and absent-pin write hold the state lock.
A pin that appears during verification stays unchanged.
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
A full binding writes `classic_max_fee_per_op_stroops = 10000` into
`[protections]` or `[mainnet]` when the policy states no fee cap, and keeps an authored one.
Every enablement or rotation also inserts root
`contract_transfer_max_fee_stroops = 1000000` when absent and preserves explicit
values, including zero. Review both fee bounds before signing.
Every enablement or rotation also adds `"<asset>" = "1"` to `cross_check_thresholds` for each asset
other than XLM that a payment rule allows without an entry, and the result lists these assets in `cross_check_thresholds_added`.
The `next` list checks the profile and policy read before the rewrite fills
defaults. It lists fee-cap, optional authorization TTL, cross-check threshold,
and approval-credential hints only while their settings are missing or invalid.
An empty threshold table also gets its hint, unless the rewrite added an entry.
The `profile sign-policy` hint appears whenever `policy_needs_signature` is
`true`.

Before its first write, the ceremony writes the spending preview to stderr
as one JSON line. It holds `phase = "before_write"` and the
`spending_summary` of the rebound policy, with
`authority_status = "requires_signature"`. It summarizes the body
`profile sign-policy` signs from the written file, with the sequence signing
assigns. A policy pin or a signed installed policy gives that sequence, so a
second `--rotate` before signing also shows a summary. Without both, the
summary is `null` and the pin step refuses. A pin whose lock file is missing
cannot be read: the command refuses with `policy.pin_absent` before the preview
and writes nothing.

`window_state` in the preview is `recorded` when spending history exists for
the profile and `no_history` otherwise. The command reads that state without a
lock and does not rewrite it. It refuses before the preview, and writes nothing,
when the window state is altered, unreadable, or without its key or file. The
code is the one `--check` reports, mostly `policy.window_state_unverifiable`.

A preview that cannot be written refuses with
`profile.spending_preview_unwritable`, and nothing is written. Every later
refusal carries the preview at `error.details.preview`, and the result
repeats `spending_summary` and `window_state`.

After the spending preview, the ceremony takes the policy authoring guard and rechecks the file, nonce presence, and preview pin.
A changed body refuses with `profile.enable_protections_precondition` and `policy_file: changed during enablement`.
A changed authority state uses that code with `policy_state: changed during enablement`.
These refusals carry the preview, as do later pin-step refusals.
The guard stays through pinning, the audit row, nonce storage, and policy replacement.
`--check` and `--state` take no authoring guard.

`--check` adds `spending_summary` for the installed signed policy. Its
`authority_status` is `verified` when the verified load passed and
`unavailable` otherwise. The summary is `null` when no signed policy was
read. `--check` and `--state` write no preview.

`--check` also adds `total_budget_usage`, the committed use of each signed
`total_budget` bound. It first reads the window state authenticated without a
lock. The usage read then holds the shared window lock across the
pin read and a second authenticated state read. Neither read creates or
changes a file, lock, keyring value, or counter. Each row names `asset`, `scope_specificity`, `rule_indexes`,
`max_stroops`, `used_stroops`, and `remaining_stroops`. Amounts are exact
decimal stroop strings. Bounds of one asset with different maxima are
separate rows with the same use. Remaining is `"0"` when the use exceeds the
bound; the display floor changes no admission. The use counts settled sums,
rows, retained intent legs, and every persisted hold, including an expired
hold that no committed sweep has removed yet. A later write's sweep can free
that hold's capacity. The member is `[]` when the current pinned body has no
total bound and the usage read succeeds. It is `null` when the use is
unknown, including a failed usage read; the `total_budget_usage` check
explains the reason in `detail` and includes `code` when available.
Unknown use comes from a body that is not the pinned authority, such as a
signed body the pin does not name, a pin that
changes during the read, an absent pin or lock file, history from a build
before version 12, a retired digest, or an amount that cannot be summed. Those cases leave `valid` unchanged.
An authenticated state read that fails is a failed check with its code, such
as `policy.window_state_unverifiable`. The report is no spending authority
and no promise about a later admission. Version 16 window state carries
intent legs; usage adds no format version.

See [the policy schema and minimum](../profiles.md#mainnet-policy-body) for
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
`oracle_host` and differs from the primary host. See
[Oracle witness endpoint](../profiles.md#oracle-witness-endpoint) for the
signed thresholds and the unsigned oracle fields.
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
an enabled installation. To recover, remove the keyring entry with service
`stellar-agent-policy-window-<NAME>` and account `default-mainnet-enablement`
with the platform keyring tool, such as Keychain Access on macOS, Seahorse on
Linux, or Credential Manager on Windows. Then run
`profile enable-mainnet --profile <NAME>`: it pins the installed signed
policy and stores a new nonce. Sign the rebound policy at a higher sequence;
mainnet writes stay refused until then. That enablement trusts the installed
signed policy and its owner, as the first enablement of a new installation
does, so review the installed policy and the enrolled owner key first.
When only the policy-state lock file is missing and the pin entry exists,
the refusal names the lock file. Restoration depends on reaching lock
acquisition successfully; restoring only the lock preserves the existing nonce.
See [Policy-state restoration](#policy-state-restoration) for directory and
lock restoration conditions and conditional pin advancement.

`--state` reports installation nonce presence, independent of policy validity.
It requires an explicit, nondefault protected profile and the platform
keyring. It reconciles stored scope and name before nonce access, honors configured window-key coordinates and checks no ceremony
prerequisites, owner enrollment, policy body, or policy pin. It writes nothing.
It conflicts with both `--check` and `--rotate`.

```json
{"ok":true,"data":{"profile":"operator","state":"enabled","nonce_entry":{"service":"stellar-agent-policy-window-operator","account":"default-mainnet-enablement"}},"request_id":"..."}
```

States `enabled`, `absent`, and `unreadable` exit `0`, `3`, and `1`.
Only `unreadable` adds `"code":"profile.protections_enablement_invalid"` beside
`state` in `data`. No state exposes nonce bytes or backend error text.
Profile-load and keyring-initializer failures keep the error envelope and exit `1`.
They do not produce an `unreadable` state.

Use `--state` for nonce eligibility and `--check` for policy diagnostics.
After enablement, the stale signature makes `--check` fail while `--state`
remains `enabled`. A failed check never means the nonce is absent.
Sign the bound policy, then require a passing `--check`.

`--check` reports every check with the status `passed`, `failed`, or
`not_evaluated` and an optional detail.
It exits `1` when any check failed. The checks
are the preconditions, `verified_policy`, `pin`, `enablement`, every minimum
restriction in either build, `oracle_provider_url`, and `total_budget_usage`.
When the signed policy is read, missing approval credentials fail the
`approval_credentials` check.
`verified_policy` can report another policy error first.
Fix the failed checks and rerun `--check`.
The `oracle_provider_url` check fails when
the profile names no oracle, and its detail names what is missing. `--check`
reads the prerequisite state, keyring entries included, and writes no nonce,
pin, policy change, or audit row.
The restrictions are evaluated on the signed
document the load read, also when the verified load then fails. Without either
a `[protections]` or `[mainnet]` table, the fee cap and every table restriction fail. When the
verified load fails, `enablement` is `not_evaluated`. When no signed policy
was read, every restriction is `not_evaluated`. The `enablement` check
fails with `profile.protections_enablement_invalid` and the name of the binding
that does not match, such as `on_disk_host`, `merged_oracle_host`, or
`nonce_digest`. The `pin`
check passes with the pinned sequence, or with `absent (first use)` when
neither a pin entry nor an enablement nonce exists.
If `pin` is `not_evaluated`, fix the owner-key or policy error reported before
the pin comparison and rerun `--check`.
After those checks pass, a pin entry without its
policy-state lock file or window-state directory fails with
`policy.pin_absent` and names the lock file. `verified_policy` fails with the
same code while the lock file is missing, so no earlier signed file passes.
Directory and lock restoration require successful earlier checks; see
[Policy-state restoration](#policy-state-restoration) for the loading order,
conditional pin advancement, and `profile sign-policy` behavior.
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
- `policy.pin_unusable`: the pin cannot be read or is malformed, and nothing is written. Rerun once the keyring is reachable if it was unavailable. No command repairs a malformed pin in this release, since a replacement could lower its recorded sequence; create a profile under a new name.
- Strict audit errors retain their own codes.

#### Policy-state restoration

The V1 engine loads window state before creating its directory.
A missing state file counts as empty history only when its keyring generation
counter is absent. With an existing counter, loading refuses before directory
creation: protected profiles report `policy.window_state_unverifiable` in the
detail; standard profiles report a generation mismatch.
The error code depends on the command.
`pay`, `claim`, `accounts create`, `vault`, `trade`, and `smart-account multicall`
report `policy.engine_unavailable`.
`trustline` reports `trustline.policy_engine_unavailable`.
`mpp charge authorize` reports `mpp.state_unavailable`.
The MCP server refuses to start.
Restoring a directory or lock does not recover missing spending history.
If loading refuses because spending history is missing, create a profile under a new name.

After directory creation, the loader validates the policy signature and body,
then acquires the shared lock, creating its file if missing, and compares the pin.
If advancement is needed, it acquires the exclusive lock, compares again,
and advances the pin only if still needed. Earlier failures prevent later
restoration steps; a refusal before lock acquisition does not recreate the lock file.

The no-op engine skips policy-file rules.
On a protected profile, it refuses destructive tools.
Configure V1 for writes on a protected profile.
With an enrolled owner, it follows
the same window-state and verified-policy loading steps.
Without an enrolled owner, it skips window-state and verified-policy loading.
When a keyring store is registered, an existing pin or a failed pin lookup
refuses MCP startup and CLI commands that build the policy engine.
Resolve the reported owner-key or keyring error before retrying.

`profile sign-policy` reads the publication pin during preparation, before
owner seed access. With an existing pin, reaching this operation successfully
recreates a missing directory and lock. When both pin and directory are absent,
it creates neither. During publication, it conditionally advances an existing
pin under the exclusive lock before replacing the policy file.

### Key-rotation subcommands

The MCP server acquires its audit writer when an operation needs it, such as a commit preflight before signing. MCP balance reads do not acquire it. Under V1, payment simulations can reconcile overdue reservations, acquire the writer, and deliver owed accounting events.

The registry normally caches the writer and holds its lock until process exit. A replaced-file refusal during acquisition marks the cached writer for eviction. After callers release it, the next acquisition drops it and checks the file at the path against the anchor.

While held, the lock blocks rotation with `audit.writer_locked` in the error
detail, even if the operation that acquired it later fails.

Each rotation subcommand generates a fresh 32-byte secret from the OS CSPRNG, encodes it as URL-safe base64 (no padding), and atomically replaces one keyring entry the profile names. The command holds the secret in zeroizing memory and never logs or returns it. Every rotation subcommand takes the profile as either a positional `<NAME>` argument or a `--profile <NAME>` flag. Supply exactly one of the two; supplying both, or neither, is a usage error. Each rotation changes keyring state without network access and is not reversible. Rotate deliberately. Attestation-key, nonce-key, and counterparty-key rotations invalidate material minted under the old key. Audit-key and policy-state-key rotations re-sign the existing material under the new key. (The policy-file owner ed25519 key is not rotated here; it is enrolled with `enroll-owner-key`.)

| Subcommand | Keyring entry rotated | Key kind | Effect on outstanding material |
|---|---|---|---|
| `rotate-attestation-key` | approval-spine attestation HMAC key (`attestation_key_id`) | 32-byte HMAC | Attestations minted under the old key fail verification. Unattested pending requests can still be approved under the new key. |
| `rotate-audit-key` | audit-log chain-root HMAC key (`audit_log_hash_chain_key_id`) | 32-byte HMAC | Every existing per-file chain-root sidecar is re-signed with the new key, and the old key stops verifying. The checks and refusals are listed below the table. |
| `rotate-nonce-key` | HMAC nonce key (`mcp_nonce_key_alias`) | 32-byte HMAC | All outstanding nonces minted with the old key are invalidated. |
| `rotate-policy-state-key` | policy-window-state HMAC key (`policy_window_state_key_id`) | 32-byte HMAC | The persisted window-state store is re-signed under the new key, so accumulated `per_period_cap` / `rate_limit` history and unlisted and total-budget usage are preserved. Rotation refuses if the store file does not verify under the current key. Integrity failures and missing authenticated network provenance have no recovery verb; create a profile under a new name. Before rotation, file I/O failures refuse without changing state; retry after access is restored. The outcome of a failed rotation is described below the table. |

All of the above mint raw 32-byte HMAC keys.

`rotate-policy-state-key` replaces the key and re-signs the store under one hold of the store's lock. While another wallet process holds that lock, the rotation refuses and changes nothing; retry it. A stored key that is malformed or unreadable refuses too. If a later step fails, the command exits `1` with `internal.unexpected_state`, and the message names the stored key. With "the old key is stored; retry the rotation", retry it. With "the new key is stored and verifies the state", no action is needed. With "the state may not verify", retry the rotation once: it changes nothing if the state does not verify. If it refuses, create a profile under a new name. A process that ends between the key write and the file write leaves a store that the stored key does not verify. No command recovers from that. Restore the old key entry from a backup of the keyring, or create a profile under a new name.

`rotate-audit-key` runs these checks. Before any key write, rotation checks the log's entry tags under the old key and refuses with that check's code (`audit.entry_tag_invalid` among them). Before the key write, rotation fences the drained outbox. A queue that still holds a row refuses with `internal.unexpected_state` (`audit.outbox_unusable`), and unusable consent evidence refuses with `audit.outbox_evidence_unusable`. It then persists the new key, switches the held writer to it, and appends `audit_entry_tags_rekeyed` (cause `rotation`) once entry tags are in force, then its `keyring_key_written` row, both tagged under the new key. No log file is rewritten; an interrupted rotation is repaired at the next keyed open with an `open_repair` rekey row. Rotation re-signs every existing per-file chain-root sidecar with the new key. A failed read back of the new key and a failed re-sign report `internal.unexpected_state` (`audit.resign_incomplete`), and the message names the step; rerun the command. `audit verify` passes under the new key, and the old key stops verifying.

It takes the audit writer's exclusive lock, so it refuses while an MCP server holds that writer, and checks the tip anchor before touching the key. It checks the audit binding before it opens the writer: a changed binding refuses with `audit.log_binding_changed` and creates nothing at the path the profile names; an absent one is recorded. It mints a key only where no entry exists: a stored key it cannot read or decode refuses before anything is written, with the read failure's code or `internal.unexpected_state` (`audit.key_decode_failed`, `audit.key_length_error`). Investigate; if the stored audit key is corrupt, restore it from a copy of that keyring entry. A first mint applies only to a log without entry tags: on a log whose entry tags are in force or whose active file holds a tagged row, a rotation without the key refuses with `audit.chain_key_unavailable` and writes no key. A tagged log without a copy of its key is moved aside as evidence before a new key is minted (see [Audit-log recovery](../maintainers/audit-log-recovery.md#10-unreadable-or-undecodable-audit-key)).

The audit writer keeps the log's tip anchor and its companion entries, such as the carrier record, in the keyring. A keyring refusal on those entries before the key write reports the keyring's `auth.*` code and leaves the key unchanged. This includes the write of an anchor the writer owes. A platform refusal reports `auth.keyring_platform_error`. A Windows process without an interactive logon session reports `auth.keyring_interactive_session_required`. An owed anchor that cannot be written for another reason refuses with `audit.chain_key_unavailable` (`audit.tip_anchor_unavailable`), also with the key unchanged. Both refusals of an owed anchor write say that the audit key was not rotated and name the command to rerun. After a keyring refusal, rerun it once the keyring is reachable.

```bash
stellar-agent profile rotate-attestation-key default
stellar-agent profile rotate-audit-key default
stellar-agent profile rotate-nonce-key default
stellar-agent profile rotate-policy-state-key default
```

Each returns the profile name and a `rotated` flag. The attestation-key, audit-key, and policy-state-key rotations also report `key_kind` (`hmac_32_bytes`); the audit-key path also reports `sidecars_resigned`, the count of per-file chain-root sidecars re-signed with the new key. `rotate-nonce-key` returns only `profile` and `rotated`:

```json
{"ok":true,"data":{"profile":"default","rotated":true,"key_kind":"hmac_32_bytes"},"request_id":"..."}
```

```json
{"ok":true,"data":{"profile":"default","rotated":true,"key_kind":"hmac_32_bytes","sidecars_resigned":2},"request_id":"..."}
```

A further rotation subcommand, `profile rotate-counterparty-key <NAME>`, rotates the `stellar.toml` cache-integrity HMAC key (`counterparty_cache_key_id`); it invalidates every cached counterparty binding. `counterparty refresh <domain>` rewrites the binding for that domain, and `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the policy allowlist. Its data object adds `"key_kind": "hmac_32_bytes"` and `"cache_invalidated": true` to the `profile` and `rotated` fields. This rotates the same keyring entry as `stellar-agent counterparty rotate-hmac-key` (see [core operations](stellar-ops.md)); the two verbs are interchangeable. During a refresh both refuse with `counterparty.writer_locked` and keep the key.

Each rotation exits `1` with `validation.profile_not_found` if the profile does not exist, or with a keyring error if the platform keyring is unavailable.

Keyring references also pass the [profile key-scope check](../profiles.md#file-location-and-selection).
It refuses protected profiles (mainnet and protected testnet) with `profile.key_scope_conflict` and warns on standard testnet.

### `profile reset-window-state <NAME> --reason <REASON>`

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
live ordinary confirmed and pending counts and totals, scope specificity, bucket
and window, plus generations before and after.
Untimed pending exposure counts regardless of age.
Timed pending and exposure rows count through their conservative horizon,
including equality; see [accounting horizons](../concepts.md#accounting-horizons).
At most eight buckets appear, with bounded identifiers and a truncation flag;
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
notice once. No verb recovers such state; create a profile under a new
name. A different authenticated network refuses with
`policy.window_chain_mismatch`. Restore the profile's network, or create a
profile under a new name. Incomplete authenticated network provenance
refuses with `policy.window_chain_unverifiable`, including decoded versions 1 to 4.
No verb recovers missing provenance; create a profile under a new name.
Precommit refusals preserve the committed state. A persistence failure can leave
a prepared image; readers accept only an image matching the committed counter.
Retry after access is restored.
An authenticated newer format version refuses on every chain with
`profile.reset_window_state_newer_version` and changes nothing; use the build
that wrote it. A `v0.1.0-alpha.13` build cannot read a store this build has
written. It refuses the file, as not valid JSON or as a newer wire version,
and advises `profile reset-window-state`. Do not run that reset with the alpha.13 build.
It discards the spending state, and this build then refuses the profile with
`policy.window_chain_unverifiable`, which no verb recovers.
Once this build has written to the profile's audit log, `audit bind-carriers`
included, the alpha.13 build cannot open that log either. The log then holds
row kinds alpha.13 does not know.
The reset releases expired authorizations in memory before it writes the row.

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
Reset refuses while a smart-account intent remains open or retained; see
[Retained smart-account charges](../concepts.md#retained-smart-account-charges).

A reset row without `wiped` or `owner_authorization` retains its serialized form
and verifies unchanged. A reset row with either field verifies only with a
binary that hashes both fields. A binary that drops them refuses a log once a
checked root HMAC, successor row or tip anchor covers the new row.
Such a binary can still read an uncovered tail with both fields dropped.
If it then appends a row, a binary that hashes both fields refuses the extended
log at that row.
A `wiped` record without `retained_authorizations` keeps its serialized form.
A binary that drops that field from the row hash has the same consequences.

```bash
# A profile with a policy pin or an enrolled owner:
stellar-agent profile reset-window-state default --reason "clear verified window history" --owner-secret-env WALLET_OWNER_SK
# A profile with neither:
stellar-agent profile reset-window-state scratch --reason "clear verified window history"
```

### `profile reset-mpp-state <NAME> --acknowledge --reason <REASON>`

Recovers MPP authorization state after rollback or an unrecoverable generation
mismatch. Supply exactly one of positional `<NAME>` or
`--profile <NAME>`. Both `--reason <REASON>` and `--acknowledge` are required.

The acknowledgement keeps every record of the state file on disk when it
authenticates, and closes charges not yet committed as `expired_unresolved`.
Authorized, indeterminate, and settled statuses survive. Reset holds the MPP
store lock, keeps the key, and publishes the carried history above both
generation counters. A state file rolled back to an older copy before the reset
loses the records written after that copy. When the generation counter proves
the rollback, the result sets `stale_carry` and names it in one `warnings` line.

When no snapshot authenticates, reset discards every replay marker, rotates the
key, retains every valid generation counter, and atomically replaces the file
with an empty store strictly above their maximum through the guarded write.
An absent or malformed counter does not block the discard. A charge settled before that discard loses its
settled status. A stale carry and a discard both refuse, with
`mpp.challenge_expired`, every challenge that expires no later than six minutes
after the reset, which covers every charge whose record the reset could not
keep. A challenge with a later expiry is a new one. A payee's five-minute
challenge therefore prepares from about one minute after the reset. A
keyring access error, a file read error, or a state path that is not a regular
file refuses the reset before its audit row and changes nothing. A host clock
that cannot be read refuses with `wallet.clock_error` before the keyring opens.

Reset requires a usable audit log and writes `mpp_state_reset` with the
profile, discarded generation, carried generation, stale flag, and reason before
mutation. A secret key in the reason becomes `[REDACTED]` in the row and in the
result. The result adds `carried_records`, `carried_generation` (null on a
discard), `stale_carry`, and `warnings`. `discarded_generation` is null when the
committed counter was absent or malformed. An inaccessible counter refuses
before audit or mutation. A state file that authenticates while the committed
counter is absent or malformed, or the intent counter is malformed, cannot be
carried and refuses before audit or mutation; its message names the recovery,
a discarding reset after the state file is moved out of the MPP state
directory. Recovery after an interruption depends on its boundary:

- A discard interrupted after key rotation and before publication leaves no
  snapshot that authenticates under the new key. Opening refuses; rerun the
  reset to discard.
- A discard under a malformed committed counter interrupted after publication
  refuses on open with the anchor error, and reset refuses the carry. Move the
  state file out of the MPP state directory and rerun the reset to discard.
- An adoption interrupted at intent one resumes at generation two on open.
  If that attempt stops before publication, opening refuses because the intent
  cannot be told apart from anchor removal. Move the state file out and reset.
- A publication under an absent or valid committed counter completes on open
  when the intent names the authenticated snapshot.

Every reset requires acknowledgement. A blank or whitespace-only `--reason`
exits `1` with `validation.reason_empty` before anything changes.

A discarding reset row has no `carried_generation` and retains its serialized
form. A carrying row adds `carried_generation`, and `stale_carry` when it is
true. A carrying row verifies only with a binary that hashes
`carried_generation` and `stale_carry`. A binary that drops those fields has
the same consequences as for the `wiped` field of `reset-window-state`.

```sh
stellar-agent profile reset-mpp-state default --acknowledge --reason "MPP state recovery"
stellar-agent profile reset-mpp-state --profile default --acknowledge --reason "MPP state recovery"
```

Opening verified version 1 MPP state adopts it, records `mpp_state_adopted`,
and keeps its replay history. A profile whose
state key was minted but which never stored a charge has no history to adopt
and refuses with a missing anchor; resetting it discards nothing.

### `profile halt <NAME> [--reason <REASON>]`

```bash
stellar-agent profile halt default --reason "agent sent unexpected payments"
```

State-changing (writes the halt marker and one audit row; no network). The emergency stop: every action on the profile that signs or submits, and every MCP tool that is not read-only, refuses until `profile resume` runs. `stellar_toolset_invoke` applies the check to the tool its action routes to, so a read-only routed action answers. Operator-only.

- `<NAME>` (positional) or `--profile <NAME>`: the profile to halt. Supply exactly one.
- `--reason <REASON>`: optional, recorded in the marker, the refusal message, and the audit row. It is redacted first: a secret key becomes `[REDACTED]`. The limits apply to the reason as typed. A blank reason refuses with `validation.reason_empty`; a reason over 128 characters or holding a control character refuses with `validation.reason_invalid`. Both refusals change nothing.
- `--output <FORMAT>`: `json` (default) or `table`.

The command loads the profile first. A profile that does not load refuses with the profile's load or reconciliation code and writes no marker; the reason is examined only after the profile loads. It then writes `profiles/<name>.halt` in the data directory: a TOML file holding `halted_at` (RFC 3339 UTC, whole seconds) and the `reason`, written to a temporary file and renamed into place. Halting a halted profile rewrites the marker with the new time and reason. A marker write failure refuses with `io.halt_marker`.

After applicable structural, build, and endpoint refusals, these refuse with `profile.halted` and exit `1`, before signer reads or network requests:

- `pay` and `claim` (each except `--build-only`), `accounts create` in both its sponsored and its Friendbot mode, `accounts deploy-c`, `trustline`, `trade`, `vault deposit`, `vault withdraw`, `mpp charge authorize`, and `pool init`;
- `smart-account multicall`, `execute`, the `rules` and `signers` subcommands that change on-chain state, `migrate-verifier` (except `--dry-run`), the four `deploy-*` commands, and `timelock schedule`, `cancel`, and `execute`;
- every MCP tool that is not read-only, from the server's next call on (see [Emergency stop](../mcp.md#emergency-stop)).

The CLI verbs that only record or reconcile local state, `mpp receipt record`, `mpp settlement reconcile`, `mpp state prune`, and `tx status`, sign and submit nothing and stay usable for the operator.

```text
profile "default" is halted since 2026-10-31T12:00:00Z: agent sent unexpected payments; run "stellar-agent profile resume --profile default" to lift it
```

Read-only commands, `profile show`, `audit verify`, the operator ceremonies (`profile sign-policy`, `profile policy add-counterparty`, and the `enroll-*` and `rotate-*` subcommands), and the approval surfaces (`approve`, `approve serve`, and the remote approver) keep working, so the operator can inspect the profile and replace its keys while it is halted. A marker that exists but cannot be read, such as a directory, a link or a special file at its path, a file without read permission, or malformed or oversized content, refuses the same verbs and tools with `profile.halt_unreadable` until it is readable again. `profile resume` refuses it too, so the operator repairs the file or removes a directory by hand. `profile halt` replaces a link, a special file, or a damaged file, and `profile resume` then lifts the halt. On protected testnet, staged `pay` and `claim` modes, including `--build-only`, refuse with `profile.protected_writes_unavailable` before endpoint flags and halt.

The `profile_halted` audit row records the profile, `halted_at`, and the reason. The marker is written first, so the halt is in effect even when the row cannot be written. The result's `audit_row` field reports where the row went: `written`, `queued` when a running MCP server holds the audit writer and the row waits in the audit outbox, or `not_written` with the cause in the log.

When a running MCP server exits, it drains the outboxes of its cached keyed audit writers, except those marked for eviction. It exits on client EOF, on SIGINT or SIGTERM on Unix, and on Ctrl-C, Ctrl-Break, or console close on Windows. A queued `profile_halted` row then reaches the log at shutdown. A refused drain leaves the row queued and is logged. A row queued after that drain waits for the next draining writer. The drain waits at most two seconds for each writer's mutex, a bound on the mutex wait only. A writer still held after it keeps its rows queued. A second shutdown signal or console event during the shutdown wait or the drain exits at once with exit code 3, and undelivered rows stay queued.

```json
{"ok":true,"data":{"profile":"default","halted":true,"halted_at":"2026-10-31T12:00:00Z","reason":"agent sent unexpected payments","audit_row":"written"},"request_id":"..."}
```

The marker carries no signature. Anyone who can write the data directory can remove it, and `profile resume` does exactly that. The halt stops an agent that misbehaves; it does not defend against a compromised host account.

### `profile resume <NAME>`

```bash
stellar-agent profile resume default
```

State-changing (removes the halt marker and writes one audit row; no network). Operator-only.

- `<NAME>` (positional) or `--profile <NAME>`: the profile to resume. Supply exactly one.
- `--output <FORMAT>`: `json` (default) or `table`.

The command loads the profile first, like `profile halt`. On a halted profile it then runs three steps in order:

1. It reads the marker. A marker that cannot be read, such as a directory, a link, or a special file at the marker path, refuses with `profile.halt_unreadable` and writes no row.
2. It appends the `profile_resumed` row through the audit writer or the outbox. A row that cannot be appended refuses with its audit code and leaves the marker in place.
3. It removes the marker. A removal failure refuses with `io.halt_marker`; the marker stays, the profile stays halted, and the message tells the operator to fix the file and run `profile resume` again.

The marker is removed only after the row is written or queued in the audit outbox, and no agent action passes the halt check while the row is pending. A row queued in the outbox is reported as `queued`, and a dropped tail of queued rows that carry no reference, such as halt and resume, is not detected before delivery; see [audit-log recovery](../maintainers/audit-log-recovery.md). A `profile_resumed` row records that the command ran; the marker file decides the state. Exit code `1` means that the resume was refused, which leaves an existing marker in place, or that its output could not be written. In the second case stderr holds `writing the command output failed`, which does not say whether the marker was removed; `profile show` reports `halted`. Running `profile resume` again is safe: it removes a marker that is still there, and without one it only records another row. A removal failure in step 3, or an append in step 2 that reports an error after its row landed, leaves a `profile_resumed` row on a profile that stays halted. A running MCP server serves its next call normally; it needs no restart.

Resuming a profile that is not halted reports `halted: false` and `was_halted: false`, and exits `0` when the output is written. Its row is written when the audit writer is available and reported as `not_written` otherwise.

```json
{"ok":true,"data":{"profile":"default","halted":false,"was_halted":true,"audit_row":"written"},"request_id":"..."}
```

## `credentials`

The `credentials` group manages the WebAuthn passkey lifecycle for a profile. Passkeys are stored in a per-profile registry that holds only public metadata: credential name, a redacted credential ID, RP-ID, transports, and a registration timestamp. The private key never leaves the authenticator. Registered passkeys can be installed as WebAuthn signers on a context rule (see the `smart-account` commands).

Two flags are common to every subcommand:

- `--profile <NAME>`: the profile whose passkey registry to use. Optional; resolves from `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
- `--rp-id <DOMAIN>`: the WebAuthn relying-party ID. Default `localhost`, the correct loopback value for a local wallet. For a self-hosted deployment, set the deployment domain (for example `wallet.example.com`). The RP-ID must be a valid DNS domain string; IP literals are rejected by browser WebAuthn implementations. Changing the RP-ID after registration renders existing passkeys unusable.

`credential_id` values are redacted to first-five-last-five base64url everywhere they are printed.

Each subcommand fails with the verb-specific codes noted under it below or with the codes shared across the whole group. An agent can switch on `error.code` alone; `error.message` carries the human-readable detail only.

- Any subcommand given a malformed `--profile`: `credentials.invalid_profile_name`.
- Any subcommand, from the underlying `CredentialsError`: `credentials.not_found`, `credentials.duplicate_name`, `credentials.invalid_name`, `credentials.io_error`, `credentials.registry_parse_failed`, `credentials.registry_serialise_failed`, `credentials.state_dir_unavailable`, `credentials.approval_store_error`, `credentials.approval_store_unavailable`, `credentials.bridge_start_failed`, `credentials.bridge_shutdown_failed`, `credentials.atomic_write_failed`, `credentials.signing_failed`, `credentials.missing_public_key`, `credentials.malformed_public_key`, `credentials.registration_confirmation_mismatch`, `credentials.registration_confirmation_expired`, `credentials.audit_write_failed`, and `credentials.error` for any other internal variant.
- `add-passkey` only: `credentials.registration_tty_required`, `credentials.registration_confirmation_canceled`, `credentials.approval_store_dir_unavailable`, `credentials.approval_store_open_failed`, and `credentials.unknown_registration_outcome`.
- `add-passkey` audit refusals: `audit.chain_key_unavailable`, `audit.log_binding_changed`, `audit.tip_anchor_mismatch`, and `audit.tip_anchor_missing`.
- `add-passkey` on a profile it cannot load: that load's code. Those codes include `profile.name_mismatch`, `profile.key_scope_conflict`, `profile.non_overlayable_field`, `profile.protected_requires_explicit_profile`, `validation.mainnet_rpc_url_required`, `validation.config_invalid`, and `validation.provider_attestation_invalid`. Other load failures keep the loader's own validation code.

### `credentials add-passkey <NAME>`

State-changing (writes the registry; performs a browser WebAuthn ceremony). The command requires terminals on stdin and stderr for the confirmation code. Without both terminals it exits `1` with `credentials.registration_tty_required`. It also requires the profile's keyed audit writer. If the audit chain key, audit binding or tip anchor is not in order, it refuses with the matching `audit.*` code before the ceremony starts.

The command prints the wallet-owned bridge registration URL to stderr and opens it in the OS default browser. The URL names `localhost`, so the bridge binds `127.0.0.1` and `[::1]` on one port before it serves the page and closes both together; when either cannot be held, the command exits `1` with `credentials.bridge_start_failed` and a message that states why the pair could not be held. It polls the approval store until the bridge accepts the browser's response or the deadline elapses. The bridge verifies the response against the challenge it served on the page, the page's exact origin and the relying-party ID. It checks user presence and verification, and matches the posted credential ID and key against the authenticator's response. Once the bridge accepts the response, the page shows a confirmation code. The command asks for it at the terminal until the same deadline. Nothing is registered until the code typed at the terminal matches. The command then writes the `passkey_registered` audit row, followed by the credential metadata in the registry. A wrong code exits `1` with `credentials.registration_confirmation_mismatch`. The deadline at the prompt gives `credentials.registration_confirmation_expired`; end of input or Ctrl-C gives `credentials.registration_confirmation_canceled`. None of these refusals registers anything.

The browser opens through a private redirect file that only the current user can read. The browser launcher receives only that file's address, never the registration URL. The file is removed when the browser phase ends. If the browser cannot be launched, or does not show the page, open the printed URL yourself; polling continues either way. Anyone with the URL can attempt registration while the bridge accepts it. Registration requires the code from the operator's own page to match the code typed at the terminal. Keep the URL out of shared logs. Ctrl-C during polling stops the bridge, removes the redirect file, and exits `1` with `credentials.registration_user_canceled`.

- `<NAME>` (positional, required): a name for the credential. 1 to 64 printable ASCII characters; `/`, `\`, and `:` are not allowed.
- `--profile <NAME>`: profile override (see above).
- `--rp-id <DOMAIN>`: relying-party ID (default `localhost`).
- `--timeout-seconds <SECS>`: registration deadline. Default `300`.
- `--accept-rp-id-binding-risk`: skip the first-registration RP-ID binding warning.

On the first registration for a profile (the registry is empty), the command prints an RP-ID binding warning and prompts `[y/N]` before starting the ceremony, unless `--accept-rp-id-binding-risk` is set. Declining exits `1`.

```bash
stellar-agent credentials add-passkey laptop-key --rp-id wallet.example.com
```

On success, `data` carries the registered credential's metadata. Timeout, user
cancellation, and a missing approval-store entry all surface as `ok:false`
with `error.code` of `credentials.registration_timeout`,
`credentials.registration_user_canceled`, or
`credentials.registration_entry_missing` respectively. A declined
first-registration prompt is `credentials.rp_id_binding_warning_declined`
(the message points to the RP-ID guidance in `docs/remote-approval.md`).

```json
{"ok":true,"data":{"credential_id":"AABBC...IJJKK","credential_name":"laptop-key","rp_id":"wallet.example.com","registered_at_unix_ms":0},"request_id":"..."}
```

### `credentials list`

```bash
stellar-agent credentials list
```

Read-only. Lists the registered passkeys for the resolved profile and RP-ID.

- `--profile <NAME>`: profile override.
- `--rp-id <DOMAIN>`: relying-party ID (default `localhost`).

```json
{"ok":true,"data":{"credentials":[{"credential_id":"AABBC...IJJKK","credential_name":"laptop-key","rp_id":"localhost","registered_at_unix_ms":0}]},"request_id":"..."}
```

### `credentials show <NAME>`

```bash
stellar-agent credentials show laptop-key
```

Read-only. Prints the metadata for one named passkey, including its transports. No secret material is included.

- `<NAME>` (positional, required): the credential to show.
- `--profile <NAME>`: profile override.
- `--rp-id <DOMAIN>`: relying-party ID (default `localhost`).

Exits `1` with `error.code` `credentials.not_found` when the credential is not found.

### `credentials delete <NAME>`

```bash
stellar-agent credentials delete laptop-key --yes
```

State-changing (removes the registry entry). Verifies the credential exists, prompts `[y/N]` for confirmation, then deletes it. Deleting a passkey does not remove it as a signer from any on-chain rule.

- `<NAME>` (positional, required): the credential to delete.
- `--profile <NAME>`: profile override.
- `--rp-id <DOMAIN>`: relying-party ID (default `localhost`).
- `--yes`, `-y`: skip the confirmation prompt.

Declining the prompt exits `1` with `error.code` `credentials.delete_canceled`; a missing credential exits `1` with `credentials.not_found`.

## `approve`

`approve` is the operator-side half of the approval spine. When a signing-adjacent action requires an out-of-band approval, the agent surface (the MCP server) records a pending approval and returns an approval nonce. The wallet owner runs `approve --id <NONCE> --profile <name>` in a separate, trusted context to inspect a wallet-controlled summary and consent.

The command renders the pending request alongside the serving profile context.
The recorded process uid must match the approving local user.
Consent records an HMAC attestation, or persists a toolset grant and consumes its pending request.
Pending-approval attestations bind the profile, chain, nonce, subject digest, process uid, approval kind, creation time, expiry, and approver.
Mainnet attestations also bind the passkey presence receipt.
The agent verifies it before executing.
Mainnet consent requires a verified passkey assertion from an approval credential in the owner-signed policy.
The operator approves on the local passkey page or at the signed approval origin.
See [Mainnet write behavior](index.md#mainnet-write-behavior).
See [concepts](../concepts.md) for the attestation model and [toolsets](../toolsets.md) for first-invoke grants.

A `require_approval` rule's `ttl_secs` sets the pending entry's lifetime,
from 1 second to 604800 seconds (seven days); when omitted, the lifetime is 24
hours. Its optional `reason`, at most 512 characters, is shown in the
MCP approval response, `approve list` JSON and table output, the trusted
CLI approval prompt, and the browser detail and consent pages. The reason is display text and grants no authority.

The CLI summary and both inbox detail pages show the profile name, CAIP-2 chain id, endpoint authority, and enrolled signer.
An enrollment placeholder appears as `(not enrolled)`.
Pending browser pages show `Created <time>. Approve by <time> (in <duration>).`
Only pending protected consent pages that render an intent add `After approval, the action must run within <window>.`
The server renders the shorter of the entry lifetime and 900 seconds as whole minutes and seconds, such as `1 minute 40 seconds`.
Detail pages and consent pages without an intent show only the approval deadline.
Inbox rows that wait for a decision say `approve within` before the remaining duration.
A waiting row that cannot be approved, because its stored terms contradict each other, shows no duration.
Settled rows say `expired`, `approved`, `rejected` or `spent` instead.

Classic intent pages show `Fee cap per operation (stroops)`.
The value is the explicit per-operation fee when chosen, otherwise the tighter
of the profile cap and the signed policy cap.
Contract payment intent pages show `Total fee cap (stroops)` and a separate
`Inclusion bid (stroops)` row.

Canonical summaries render the stored intent. Canonical claims label balance ID,
asset and amount as ledger-entry facts, and the claimant as the selected source
in that entry. Standalone `approve --id` and inbox consent display those stored
facts without a witness read. The wallet checks them against the second endpoint
before signing. Different facts refuse with `simulation.divergence`, leaving the
operation and approval unchanged; use a new business ID for changed facts.
Legacy payment, claim and trustline summaries decode the attested envelope.
The effective source is the operation source when the operation has one, otherwise the transaction source.
A muxed destination shows as its `M...` address.
A stored contract payment shows its complete `C...` recipient, classic asset,
amount and total fee, with resource and inclusion components when available.
Its context must prove the asset contract and match the active network before
consent is recorded. A mismatched stored summary refuses use.
An envelope-only record supplies no total cap or policy origin to display.
The total fee cap limits the total fee of a payment to a contract address. Protected
profiles require it in the signed policy. On a standard profile, the profile
file also decides whether a second endpoint is compared.
A path payment shows the most the source pays and the least the destination receives.
Memos show their signed type: `none`, `text "<escaped value>"`, `id <n>`, `hash <hex>`, or `return <hex>`.
A legacy envelope-only claim names the balance by ID, so its asset and amount
read `not part of the signed claim transaction`.
Trustline summaries show the holder account, asset code, issuer, limit, fee, and sequence number.
The CLI names the action `trustline change (ChangeTrust)`.
The CLI limit reads `unlimited`, `0 stroops (removes the trustline)`, or the exact
stroop count and decimal asset amount.
Both inboxes label it `TRUSTLINE` and offer `Approve trustline`.
The detail headline reads `Remove <code> trustline` for a zero limit and
`Add or change <code> trustline` otherwise. The issuer has its own row.
An MPP charge summary shows the profile, network, payer, transport, authority, target, amount in the token's base units, token contract, recipient, challenge expiry, and fee.
Before the summary is shown and before consent is recorded, the profile, payer, amount, token contract, recipient, and challenge expiry are checked against the entry's authorization fingerprint, and the network against the passphrase digest the fingerprint binds.
A mismatch, or an entry that holds no binding digests, makes the entry inconsistent and prevents approval; an MPP entry without binding digests must be prepared again.
Every commit checks the approval again, including retries of ready charges with a nonce.
A missing, expired or rejected approval or a different transport, authority, target or simulated fee returns `mpp.approval_invalid`.
The inbox labels the simulated fee `checked at commit`.
MPP consent binds both the fingerprint and the prepared artifact.

Every value the summary shows is rendered with control characters visible: backslash, C0, DEL, C1, the line and paragraph separators, and every Unicode format character (category Cf) appear as escapes such as `\u{1b}` and `\u{202e}`.
The JSON that `approve list` and the other approval commands print carries the same characters as JSON `\uXXXX` escapes, so it parses to the same values.
Nothing is removed, so a value that holds such a character shows that it does.

A legacy payment, claim, or trustline request is inconsistent when its stored digest differs from the SHA-256 of its envelope, or the envelope does not decode as that kind. Canonical approvals bind the stored intent digest and retain their original challenge envelope.
An MPP charge request is inconsistent when the terms it shows do not match its authorization fingerprint.
An x402 payment is inconsistent when its invocation is not a token transfer.
A rule proposal is inconsistent when its chain does not name its network, or its stored digest is not the digest of the account, network, chain, rule and summary it shows.
The CLI shows such a request as `INCONSISTENT` with the reason and refuses it before the prompt, `--yes` included, with `approval.entry_inconsistent`.
Both inboxes label it `INCONSISTENT` and offer only Reject.
Nothing is attested for it on any surface.

Every `approve` subcommand, `approve status` and `approve revoke` included, returns failures with `error.code` and a plain diagnostic message.
These failures carry `approval.*` codes: `approval.unknown`, `approval.not_found`, `approval.revoked`, `approval.expired`, `approval.already_attested`, `approval.user_mismatch`, `approval.clock_error`, `approval.sha256_hex_error`, `approval.key_decode_failed`, `approval.key_length_error`, `approval.binding_mismatch`, `approval.grant_persist`, `approval.wrong_kind`, `approval.rejected`, `approval.consumed`, `approval.record_failed`, `approval.uid_unavailable`, `approval.denied`, `approval.store_dir_error`, `approval.permission_denied`, `approval.invalid_nonce_length`.
Other codes include `approval.writer_locked`, `approval.store_open_failed`, `approval.gc_failed`, `approval.entry_inconsistent`, `approval.operator_credential_revoked`, `approval.remote_authorization_unavailable`, `approval.presence_required`, `approval.presence_policy_unavailable`, `approval.presence_policy_busy`, `approval.presence_remote_unsupported`, `approval.origin_signed_remote`.
`approval.presence_invalid`: The passkey assertion fails verification; start a fresh consent.
`approval.presence_changed`: The pending request or policy differs from the displayed consent; reload it.
`approval.presence_expired`: The presence deadline expires; start a fresh consent.
`approval.presence_consumed`: The challenge is consumed; start a fresh consent.
`approval.presence_unavailable`: The presence ceremony cannot complete, or the approval summary cannot be shown on stderr; check the terminal, the local browser and the authenticator.
`approval.presence_canceled`: The presence ceremony is canceled; no approval is recorded.
`approval.presence_browser_required`: The ceremony requires a local browser; no approval is recorded.
`approval.listener_policy_stale`: The approval listener serves an earlier owner-signed protected policy; restart it under the current policy.
`approval.origin_signed_remote`: The owner-signed policy serves protected consent at its approval origin; approve there.
`approval.gc_failed` reports a collection failure from `approve gc`.
`approval.operator_credential_revoked` reports a remote approval whose operator credential is missing from the profile's `allowed_credentials` list or from the operator-credential store; `approval.remote_authorization_unavailable` reports that the profile's remote-approval authorization or the operator-credential store could not be read, or that the profile does not enable remote approval for that chain.
`approval.spent_record_unavailable`: The protected spent record is shared by rule approvals, standard testnet x402, and SEP-43 sign-only. Its cap is 16 markers. An x402 or SEP-43 spend needs one free marker and a rule approval needs two. An unreadable, unwritable or malformed record, or one without those free markers, refuses before releasing a signature or installing a rule. A matching protected nonce marker reports `policy.approval_consumed` on both rule-commit routes and toolset invoke, even while another commit holds the spent-record or pending-store lock. Without that evidence, an unavailable lock reports `approval.spent_record_unavailable`.
`approval.entry_inconsistent` reports a legacy payment, claim, or trustline request whose stored digest is not the digest of its stored envelope, or whose envelope does not decode; a rule proposal whose stored digest is not the digest of what it shows; an x402 payment whose invocation is not a token transfer; and an MPP charge request whose shown terms do not match what it would authorize.
Authentication, validation, and audit failures on approval paths carry their own codes.
A nonce the store does not hold gets a different answer on each path:
`approve --id` and `approve revoke` refuse with `approval.not_found`,
`approve status` and MCP `stellar_approval_status` return `approval.unknown`,
and an MCP commit that presents it refuses with `policy.approval_required`.

### `approve --id <NONCE> --profile <name>`

State-changing (records an attestation or a grant in the on-disk pending-approval store).

Consent operator-open requires a protected profile; standard testnet refuses with `approve.operator_open_protected_required`. Its policy-body classification grants no authority: the ceremony requires verified current policy, enablement and credentials.
Operator-open preserves verified presence and expiry.
With `--open-by-operator`, a signed-origin policy on either protected chain refuses before store access with `approval.origin_signed_remote`. Without that flag, either protected chain uses the verified current policy's signed origin and the shared remote admission path.

- `--open-by-operator`: Protected local consent only. Prints the presence URL once on stderr; conflicts with `--yes`.
- `--id <NONCE>` (required in this form): the approval nonce printed in the agent surface's simulate response.
- `--profile <NAME>`: the profile whose attestation key and pending-approval store to use. Optional; resolves from `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`.
- `--yes`: non-interactive auto-approve. Bypasses the stdin prompt; the wallet-controlled summary is still printed so there is a visible record, and a stderr that cannot be written does not stop the approval. Intended for trusted automation and tests, not routine operator use.
  It applies to standard testnet only. Mainnet refuses it before store access with `approve.yes_refused_on_mainnet`; protected testnet refuses with `approval.presence_required`.

On a protected profile the command prints the summary and reads no terminal input.
It opens the local passkey page, or prints the signed-origin approval link to stderr when policy configures that origin. On a standard-testnet profile, interactively, the command prints the summary and prompts `Approve? [y/N]:`; anything other than `y`/`yes` denies. When the summary cannot be written to stderr, the command refuses before the prompt with `internal.unexpected_state` and `approve.summary_unwritable` in the message. It exits `1` when the nonce is unknown, expired, already attested, created by a different local user, inconsistent, denied at the prompt, or on an I/O error.
On a protected profile, a payment, claim, trustline, or x402 approval without an authenticated durable record refuses with `approval.not_found`.
A revoked, spent, or expired durable record refuses with `approval.revoked`, `approval.consumed`, or `approval.expired`.

The `approval_attested` audit row is written, or queued, before the approval is persisted. When an MCP server holds that profile's audit writer, the row is queued in the audit outbox. The running process appends it to the log before any process loads a signing key for the approved action, unless the drain defers the batch; a protected consumption then refuses. The envelope's `audit` field says which happened: `"written"` or `"queued"`. The command refuses, persists nothing, and exits `1` when the writer is held by a process that does not drain the outbox (`audit.chain_key_unavailable` with the sub-code `audit.writer_locked` in its message). It does the same on any other audit failure. Examples are a missing audit key, a rolled-back log (`audit.tip_anchor_mismatch`), and a busy outbox (`audit.outbox_busy`).
On a protected profile, a value approval commits its durable consent before it reports success.
A rerun commits an attested entry's open consent, then reports `approval.already_attested`.

`approve --id` and `approve serve` refuse while a process that does not drain the outbox holds the writer.

For a smart account rule proposal the response also returns `approval_attestation`, which `stellar_rule_create_commit` takes. Every other approval prints `Approved. Repeat the request, or tell your agent to go on.` on stderr, and the agent repeats its call with the approval nonce alone.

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
The envelope's `request_id` is that consent request ID.

### `approve status`

```sh
stellar-agent approve status <approval-id> --profile <name>
```

Inspects the existing public approval nonce and prints the same JSON data as
MCP `stellar_approval_status {"approval_id":"<nonce>"}`. The chain comes from
the selected profile. Internal durable record IDs are not accepted as nonces.

The view requires `state` and `kind`. States are `pending`, `attested`,
`consumed`, `rejected`, `expired`, and `revoked`. Stored tombstones take precedence
over expiry and retain the original kind. Rejection reports `rejected_at_ms`
instead of `created_at_ms`; consumed entries include available `tx_hash` and
`outcome`. Consumed and rejected entries omit `subject_digest`.
On a protected profile, a rejection in the inbox sets a pending durable record
to `rejected` and keeps the times and the `business_id` of that record.

Available timestamps include `created_at_ms`, `expires_at_ms`, and the stored
protected consent time as `attested_at_ms`. Durable records can supply
`waiting_expires_at_ms`, `execution_expires_at_ms`, an operation-linked
`business_id`, and `open_attempt`. Missing optional facts are omitted.
Preparation populates the inbox.
On a protected profile, preparation in the CLI and MCP also opens a durable pending record.
Durable facts appear only for authenticated durable records, including after inbox cleanup.

Payment, claim, trustline, and x402 approvals expose `verification` with
`supported`, `valid`, and `reason`. Consent presence determines `attested`;
only cryptographic verification determines validity. Other pending kinds report
`verification: {"supported":false}` and top-level `valid:null`.
A supported entry that is still pending holds no attestation yet, so it
reports `valid: false` with `reason: "attestation_invalid"` until consent is
recorded.
Key or policy unavailability reports `verification_unavailable`.
Proof bytes, assertions, credential IDs, and link tokens are excluded.

Envelope approvals use `binding: "legacy-envelope"`; durable intent approvals
use `binding: "canonical-intent"`. A canonical intent exists only for a
payment, account creation, claim, or trustline prepared on a protected profile under a business id, so every
standard testnet approval reports `legacy-envelope`. Status grants no signing or retry authority
and reports `reusable:false` with `reuse_kind:"none"`.
It consumes, repairs, collects, and extends nothing.
Expiry is a read-only view at the supplied time, so clock rollback can revive
observational expiry because no durable watermark is stored.

Unknown and collected nonces return `approval.unknown`. Every inbox opening
failure returns `approval.store_open_failed` with a safe cause class.
Unreadable authenticated state refuses before inbox fallback.
The CLI refuses with `submission.record_unavailable`.
MCP refuses with `submission.record_unavailable`, or with `policy.engine_required` when its policy engine reads the window.
The MCP tool passes the policy gate first. A V1 policy without a matching rule refuses it with `policy.deny.no_matching_rule`.
For pending consent, use `approve --id <nonce> --profile <name>`.
Ended or invalid consent requires fresh preparation and consent.

### `approve revoke`

```sh
stellar-agent approve revoke --id <nonce> --profile default
stellar-agent approve revoke --id <nonce> --profile default --output table
```

Revokes an existing authenticated durable approval selected by its inbox nonce.
On a protected profile, approval preparation in the CLI and MCP opens a durable pending record.
The command acts only on existing durable records.
Standard testnet preparation opens no durable record, so those nonces return `approval.not_found`.
Retained protected-testnet records can be revoked.
The profile owner can revoke a pending record at any time, also after its waiting expiry,
and a consumed record inside its active window, also after inbox collection.
The inbox's distinct "Revoke approval" action requires an eligible pending entry and a live, unconsented pending durable record.
Local actions require the session, per-entry CSRF, session proof and matching entry identity.
Signed-origin actions also require a fresh assertion from a current-policy passkey.

The result contains state, expiry, both window deadlines, consent time, revoked time and closed time.
JSON uses the standard envelope; `--output table` prints escaped fields on separate lines and a refusal as the [error line](index.md#output-format).
Unknown nonces return `approval.not_found` and exit 1. Other failures retain their mapped code.
Success exits 0. A pending record can be revoked after its waiting expiry or operation closure. Consent requires a nonterminal linked operation and no approval closure marker.
A consumed record is revoked inside its window whatever the state of its operation.
Revoked records, and consumed records whose window ended, return their view without a write or audit row.
Both windows exclude their expiry boundary. Revocation sets the record's closure time to the revocation time and preserves consent, every other clock, operation history and accounting.

After a revocation, a consent commit under the record refuses with `approval.revoked`.
Revocation prevents every later mint under the record: first mints, unused-carrier remints, the payment mint under a used SEP-10 message authorization, and the x402 payload-release mint under a used Soroban intent authorization.
An x402 payload-release authorization minted before it releases no payload.
It does not affect any other authorization minted before it, which keeps its lifetime, or submissions already sent.
After a revocation commits, the wallet appends an `approval_revoked` audit event with tool `approval.revoked`.
It carries the durable record's approval kind, eight-character nonce prefix and origin, also after inbox collection.
Only signed-origin rows carry a credential pseudonym.
While a running MCP server holds the audit writer, the row is queued in the audit outbox and the server appends it.
The result then adds `audit_row: queued`. A row written to the log adds no field.
A row that neither the log nor the outbox takes exits 1 with the code of that failure.
A full outbox returns `audit.outbox_full`. A busy outbox, or a writer held by a process that does not drain it, returns `audit.chain_key_unavailable`, with `audit.outbox_busy` or `audit.writer_locked` in the cause.
The message is:
"The approval record is revoked, but its audit row cannot be appended: {cause}. Retrying does not repair the audit row."
The state remains revoked. Retrying returns the view without another revocation or append.

### `approve gc`

```bash
stellar-agent approve gc --profile default
```

State-changing. Opens the pending-approval store and collects expired pending, attested and rejected payloads without evidence, then reports the count.

- `--profile <NAME>`: the profile whose store to garbage-collect. Optional; same resolution as above.
- `--include-consumed`: also collects consumed payloads before expiry. Every consumed tombstone requires independent durable consumption evidence, even after expiry.

`evicted_count` counts each removed entry once, so an expired consumed entry counts one.
Submission receipts, protected spent markers and payment authorization state preserve replay protection independently of collected payloads. `gc` accepts a receipt marked submitted and approval-consumed, a protected nonce marker, authenticated durable Consumed state, or an MPP authorization that is Authorized, ReceiptObserved or in a terminal state (Settled, Failed, Refused, ExpiredUnresolved, AuthorizedWithheld or Indeterminate). On standard testnet, it also accepts the protected time floor at or past the expiry of a consumed x402 payment, rule, payment or trustline approval. This shortcut requires authenticated absence of retained protected origin and no protected entry evidence. Consumed tombstones without such evidence remain, even after expiry. Expired pending, attested and rejected payloads are collected without evidence.

When the `gc` subcommand is present, any `--id` is ignored. Evicting zero entries is a success.
The report names `profile` only when the name resolves to a saved profile.

```json
{"ok":true,"data":{"profile":"default","evicted_count":3},"request_id":"..."}
```

### `approve list`

```bash
stellar-agent approve list --profile default
```

Read-only. Lists unexpired entries of the profile's pending-approval store,
with wallet-controlled summaries and expiry, so the operator does not depend
on the agent relaying a nonce. `pending` contains only non-tombstone entries.
`resolved` contains consumed and rejected tombstones, distinguished by
`kind_name` values `Consumed` and `Rejected`, with the same entry shape.
Consumed tombstones stay in the store until collection, also past their TTL.
Collection requires independent consumption evidence; `approve gc --include-consumed`
also collects them before expiry. Rejected tombstones remain listed until expiry.
The default list omits expired entries; `--include-expired` shows retained tombstones.
Only an entry
with a request `kind_name`, such as `PaymentSimulated` or
`TrustlineSimulated`, awaits a decision.
`attested` is `true` only for a request entry that holds unspent consent, and a
`Consumed` entry reports `false`. To see that an approval was attested, read
`approve status`, whose `state` is `attested` while the consent is unspent, or
the `approval_attested` audit row.

- `--include-expired`: also show entries whose TTL has elapsed in `pending`
  and `resolved`. `expired_count` counts all expired entries in the snapshot,
  regardless of this flag.
- `--output json|table`: envelope JSON (default) or one sanitized row per
  entry. Live entries show `(expires in <duration>)`; expired entries show
  `(expired)`. Table output groups tombstones under `Resolved` when any are
  listed.

For a muxed destination the payment summary carries `to` (the M address) and
`to_base` (its G account); the table row reads `to <M> (base account <G>)`,
and `approve` prints `Base account:` below `To:`. The MCP `approval.summary`
carries `to` only.

The report names `profile` only when the name resolves to a saved profile.

```json
{"ok":true,"data":{"profile":"default","pending":[{"approval_nonce":"ABCxyzNonce","kind_name":"PaymentSimulated","created_at_unix_ms":1717000000000,"expires_at_unix_ms":1717086400000,"expired":false,"attested":false,"summary":{"kind":"payment","source":"GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY","to":"GDEST...","amount_stroops":"100000000","asset":"XLM","memo":null,"fee_stroops":"100","seq_num":12345}}],"resolved":[],"expired_count":0},"request_id":"..."}
```

Trustline table rows read
`trustline CODE:ISSUER_REDACTED limit LIMIT for HOLDER, memo MEMO`.
`LIMIT` is `unlimited`, `0 stroops (removes the trustline)`, or an amount such as
`12.3456789 USDC (123456789 stroops)`.
JSON uses `summary.kind: "trustline"` with the full holder and issuer.
Its `limit_stroops` is a decimal string, or `null` for unlimited.

For a consumed x402 approval, the tombstone's `tx_hash` holds the payment digest.
It is not a chain transaction hash. Protected payments hash the final envelope's base64 text.
Standard testnet hashes the signed authorization entries' XDR vector. JSON reports it redacted in `summary.tx_hash_redacted`.
Its table row reads
`spent (X402Payment), payment digest <redacted digest>, outcome <outcome>`.

For a consumed MPP approval, `tx_hash` holds the charge digest: the SHA-256 that the approval's attestation covers.
It is not a transaction hash either. The commit writes it before it signs, so the outcome is `unknown`.
Whether the charge is paid is in `mpp authorization status`.
Its table row reads
`spent (MppChargeSimulated), charge digest <redacted digest>, outcome unknown`.

### `approve serve`

```bash
stellar-agent approve serve --profile default
```

Starts a resident, loopback-only approval inbox: a local web page that lists
pending approvals as they arrive, renders each wallet-controlled summary, and
offers Approve and Reject. Approve drives the same attestation path as
`approve --id <nonce> --profile <name>`. The page displays the attestation only
for a smart account rule proposal, whose commit takes it.
Reject replaces the entry with a short-lived rejection marker so the agent's
next commit attempt is refused with the distinct `policy.approval_rejected`
code. (Answering `n` at the `approve --id <nonce> --profile <name>` prompt
records nothing, and the entry remains subject to retention; only the inbox's Reject
records an explicit rejection.)

Operator-open requires no display and launches no browser or private handoff.
The current policy is checked before browser handoff and binding.
A signed origin refuses with `approval.origin_signed_remote`; an invalid body retains its policy code.
Protected local `--no-open` refuses before presence state is loaded or policy pins advance. Protected-testnet `--remote` uses verified signed authority and requires explicit exposure consent.
Shutdown prints one JSON envelope in operator-open mode.

Ctrl-C stops the inbox, and a clean shutdown exits `0`. The command exits `1`
when the wait for Ctrl-C fails, the server does not stop cleanly, or the private
redirect file is not removed. It then prints `approve serve: <cause>` on stderr,
also with `--remote`. In operator-open mode the JSON envelope carries the cause
instead.

Each decision writes its audit row (`approval_attested` or `approval_rejected`)
before it takes effect. The inbox opens the audit log for each decision and
releases it before it answers. While a running MCP server holds the audit
writer, the inbox queues the row in the audit outbox, and the server appends it
to the log. A decision whose row can be neither written nor queued is refused
with `unavailable`, and the entry stays pending. `approve serve` refuses to
start, with exit code `1`, while a process that does not drain the outbox holds
the audit writer (`audit.chain_key_unavailable` with the sub-code
`audit.writer_locked` in its message).

A revocation in the inbox takes effect before its row, because it only takes
authority away. Its row is written or queued the same way, and the answer adds
`audit_row: queued` for a queued row. When the row can be neither written nor
queued, the approval is revoked and the answer carries the code and the cause
of the failure.

On a protected profile, `approve serve` needs a V1 profile that `profile enable-protections` has enabled (compatibility alias `enable-mainnet`). Without an enablement record the local inbox exits `1` with `approval.presence_policy_unavailable` before it binds a port.
On a protected profile, Approve with passkey requests a fresh verified assertion.
Final entry outcomes disable all available decision buttons, with half opacity
and a not-allowed cursor. Cancellation also disables them in a one-shot session.
Inbox cancellation shows the result and keeps Approve and Reject available for
a new ceremony. Retryable failures keep decisions available.
The terminal-style approve route refuses with `approval.presence_required`.
Reject works. Default protected mode refuses `--no-open` and browser-launch failures, and
prints only a startup notice and the port. It keeps the private redirect file
until shutdown. Standard testnet retains the manual URL handoff.

The printed URL contains a single-use bootstrap token: the first visit
exchanges it for an HttpOnly session cookie and an origin-scoped session
proof, and the token dies. The page keeps the proof in the tab's session
storage. Mutating requests require the session cookie, an origin-scoped
session proof, and a CSRF value. A standard-testnet inbox binds `127.0.0.1` only. A
protected inbox, whose URL names `localhost`, binds `127.0.0.1` and `[::1]` on
one port before it creates the token, serves the same session on both, and
closes both together; when either cannot be held it exits `1` with
`internal.unexpected_state` and `approve.serve_bind` in the message. The
server refuses non-loopback hosts and origins.

The inbox session expires after 15 minutes without operator activity or 8 hours after bootstrap. Background polling does not extend it. Restart `approve serve` to establish a new session.

Browsers send a loopback cookie to every port on the same host, so another
local service the browser visits can receive the session cookie. That service
cannot read the proof, so the cookie alone cannot approve or reject. It can
still read what the cookie authorizes, the inbox listing and the approval
details, until the session expires.

Unless `--no-open` is passed, the browser opens the URL through a private
redirect file that only the current user can read. The browser launcher
receives only that file's address, never the bootstrap URL, and the file is
removed when the server stops. If the browser cannot be opened, open the
printed URL yourself. Until its first use or until the server stops, the
printed URL grants an inbox session to whoever opens it, so keep it out of
shared logs.

- `--open-by-operator`: Protected local consent only. Prints the bootstrap URL once on stderr; conflicts with `--remote` and `--no-open`.
- `--port <PORT>`: fixed port (default: ephemeral). Use a fixed port when
  tunneling.
- `--no-open`: print the URL instead of opening a browser (default on
  headless standard-testnet hosts). A protected local server refuses it with
  `approval.presence_browser_required`; use `--open-by-operator` there.
- `--notify on|off`: best-effort OS notification on new entries (count only,
  never amounts or addresses).
- `--bell`: ring the terminal bell when more approvals wait than before. The
  local server prints `approvals pending: N` on stderr at that moment, with or
  without the bell. No effect with `--remote`.
- `--include-expired`: also list expired entries in the inbox, as its address with
  `?include_expired=1` does. They appear in the section `Settled or expired`, which
  always lists approved, rejected and spent entries. No effect with `--remote`.

Run `serve` as the same OS user as the agent's MCP server: approvals are
bound to the user that parked them, and a different user's consent is
refused (`approval.user_mismatch`).

Remote operation (agent on a remote or headless host): keep the server
loopback-bound and reach it through an SSH local port-forward with the same
port on both ends, then open the printed `127.0.0.1` URL in the local
browser:

```bash
ssh -L 8791:127.0.0.1:8791 wallet-user@agent-host   # then start: approve serve --port 8791 --no-open
```

The tunnel serves a testnet inbox, whose URL names `127.0.0.1`. A mainnet
inbox refuses `--no-open`, and its `--port` must be free on both `127.0.0.1`
and `[::1]`.

There is no OS-notification push for remote operators; the open inbox page
updates itself and the serve terminal prints a count line when new approvals
arrive.

### `approve serve --remote`

```bash
stellar-agent approve serve --remote --confirm-remote-exposure --profile default
```

Binds a TLS-protected, passkey-authenticated listener beyond loopback instead
of the local inbox above, for approving from a device other than the wallet
host, without an SSH tunnel. Requires the profile's `[remote_approval]` block
with `enabled = true` and `--confirm-remote-exposure` as a separate, explicit
consent flag; either alone refuses to start. See
[Remote approval](../remote-approval.md) for the full setup, trust model, and
walkthrough. A protected profile (mainnet or protected testnet) requires a signed approval origin for `--remote`.
The verified policy must also carry its SPKI pin.
Without them, startup refuses with `approval.presence_remote_unsupported`.
Protected-testnet remote serving uses the same signed listener admission through the CLI in both builds.

Use absolute paths for `cert_path` and `key_path`; relative values resolve against the process working directory.
Signed-origin serving requires explicit `cert_path` and `key_path`, enabled remote configuration, and a profile RP matching the signed host.
Signed listeners trust current policy credentials and enforce their counters once per login or decision.
Restart it after policy signing or TLS replacement.
Persistent serve requires `--confirm-remote-exposure`, accepts `--no-open`, and uses no display or browser opener.
One-shot consent needs no exposure flag and prints `<signed-origin>/approvals/<id>` to stderr without a token.
Login continues to that id; completion, cancellation, expiry and interruption close the listener.
An occupied configured socket reports `approval.listener_busy`; use the running inbox.

### `approve operator enroll`

Writes a WebAuthn credential to the profile's dedicated operator-approval
credential store, for use with `approve serve --remote`. Enrollment alone
never authorizes anything. The credential still has to be added to the
profile's `[remote_approval] allowed_credentials` list, a separate,
operator-controlled step. Runs entirely locally in both modes below; neither
touches the network.

A WebAuthn credential is bound to its `rp.id` at creation time, and that
binding is what decides which of the two modes applies:

- `--interactive`: for a loopback or SSH-tunneled `approve serve
  --remote` listener. Needs a terminal on stdin and stderr, and refuses with
  `approve.operator_enroll_tty_required` otherwise. Starts a one-shot local
  server and prints (and by default opens) an enrollment page. The printed
  URL contains a single-use bootstrap token: the first visit exchanges it
  for an HttpOnly session cookie and an origin-scoped session proof that the
  page keeps in the tab, and the token dies. Serving the page requires the
  cookie; both POSTs of the ceremony require the session cookie, the session
  proof, and a CSRF value. The session expires after 15 minutes without
  operator activity or 8 hours after bootstrap.

  The page requires a label before starting the ceremony.
  It trims surrounding whitespace and uses the label as the passkey's user
  name and display name. `--label` pre-fills the field.

  The ceremony runs in four steps:

  1. The page requests a registration challenge (`POST /enroll/challenge`).
     The server issues one random 32-byte challenge per ceremony; it expires
     after 300 seconds and is used once.
  2. Your authenticator creates the credential over that challenge for
     `rp.id` `localhost`, with user verification.
  3. The page posts the credential (`POST /enroll/credential`) with the
     authenticator's `clientDataJSON` and `attestationObject`. The server
     checks the type, the challenge, the exact origin, the relying-party
     hash, the user-presence, user-verification and attested-data flags, the
     credential id, and the ES256 P-256 key against what the page posted. It
     accepts only `none` attestation, so the check proves the response
     answers this ceremony's challenge, not the authenticator's make or
     model. A refused registration answers `registration_invalid`, an expired
     challenge `registration_expired`, an id already enrolled
     `duplicate_credential_id`, and a label that is empty, longer than 64
     bytes, or holds a control character `label_invalid`. The verified
     credential is staged; nothing is written yet.
  4. The page shows a confirmation code of 16 hex digits in four groups,
     computed from the challenge, the credential id and the public key it
     created. The command prompts for that code and names the label, with
     any control or format character shown as a visible escape. Only a
     matching code typed before the timeout writes the credential; the
     command never prints the expected code. One code is compared per
     ceremony.

  A wrong code (`approve.operator_enroll_confirmation_mismatch`), no code
  (end of input or Ctrl-C at the prompt,
  `approve.operator_enroll_confirmation_canceled`), or a code typed after
  the timeout (`approve.operator_enroll_confirmation_expired`) writes
  nothing and exits `1`. Ctrl-C before the page posts a credential stops the
  server, removes the redirect file, and exits `1` with
  `approve.operator_enroll_interactive_interrupted`; no registration before
  the timeout exits with `approve.operator_enroll_interactive_timeout`. The
  timeout covers the browser ceremony and the confirmation together.

  The confirmation code binds the terminal to the ceremony the page ran: a
  local process that obtains the session cannot enroll a credential of its
  own without the operator typing that credential's code. The browser opens
  through a private redirect file that only the current user can read, so
  the browser launcher never receives the bootstrap URL; the file is removed
  when the command ends. If the browser cannot be opened, open the printed
  URL yourself. Until its first use or until the command ends, the printed
  URL grants an enrollment session to whoever opens it, so keep it out of
  shared logs. The server binds `127.0.0.1` and `[::1]` on one port before it
  mints the bootstrap token, serves the same session on both, closes both
  together, and does not start when either cannot be held. It refuses
  non-loopback hosts and origins. Always produces a credential bound to
  `rp_id: "localhost"`, the only effective domain a loopback origin can
  claim. The stored sign count comes from the authenticator data the server
  verified.
- `--credential-id` / `--public-key` / `--rp-id` / `--label` (all four
  together): for a domain-configured remote listener. Imports the id and
  public key from a WebAuthn ceremony run elsewhere: normally the remote
  listener's own `GET /enroll` page, which has to be served from
  `https://<rp_id>` for the resulting credential to bind to that domain. See
  [Remote approval](../remote-approval.md) for that page's walkthrough. The
  command checks the shape of the id and the key; the operator who runs it
  vouches that they came from their own ceremony.

```bash
# Local or SSH-tunneled listener
stellar-agent approve operator enroll --interactive --label laptop

# Domain-configured remote listener: import a credential enrolled via its
# own /enroll page
stellar-agent approve operator enroll \
  --credential-id <B64URL> --public-key <B64URL> --rp-id <HOSTNAME> \
  --label laptop --sign-count <N>
```

- `--no-open`: print the enrollment URL instead of opening a browser
  (interactive mode only).
- `--timeout-seconds <SECS>`: interactive-ceremony timeout, covering the
  browser registration and the terminal confirmation (default: 300).
- `--sign-count <U32>`: seeds the clone-detection baseline from a counter
  read at enrollment time (argument mode only; interactive mode extracts
  this automatically). Advisory only: a caller reporting a false value only
  weakens that credential's own clone-detection baseline and never affects
  authorization, which is decided solely by `allowed_credentials`.

Every write to the operator-credential store (enrollment, removal, and the
sign-count update after each remote login) holds the store's lock file
(the store's path with `.lock` appended) across reading and replacing the
file, so concurrent
writers never lose an enrollment or lower a stored counter. A writer that
cannot take the lock writes nothing, and each path reports it in its own way:

- `approve operator enroll --interactive` and `approve operator remove`
  refuse with `approval.writer_locked`. Retry the command.
- `approve operator enroll` in argument mode refuses with
  `internal.unexpected_state`, whose message names
  `approve.operator_enroll_failed`. Retry the command.
- A remote login or testnet decision waits up to two seconds, then answers
  `503` `store_busy` with `retriable: true` if contention persists.
  The login page retries with a fresh challenge up to three times.

### `approve operator remove`

```bash
stellar-agent approve operator remove --credential-id <B64URL> --profile default
```

State-changing. Removes the enrolled operator credential with that id from
the profile's operator-credential store.

- `--credential-id <B64URL>` (required): the credential id to remove;
  values that start with `-` are accepted.
- `--profile <NAME>`: the profile whose store to edit. Resolves from
  `--profile`, then `STELLAR_AGENT_PROFILE`, then `"default"`. A name that
  is not a safe file name (an absolute path, a path separator, or `..`)
  refuses with `validation.config_invalid` before anything is read or
  written; `approve operator enroll` applies the same rule.

The command prints `{"removed": true}` when it removed a record and
`{"removed": false}` when none had that id, and exits `0` in both cases. It
never prints the credential id. It does not edit the profile. Lock
contention refuses with `approval.writer_locked`; any other store failure
refuses with `approve.operator_remove_failed`; neither writes anything.

To revoke an operator credential, remove its id from the profile's
`[remote_approval] allowed_credentials` list first, then run this command.
Either step alone already revokes the credential: a running listener reads
the list and the store at every login and decision and stops honoring the
credential at once. Doing both keeps a later edit of one of them from
authorizing the credential again. Operator credentials approve remote testnet
requests only and do not change the mainnet approval credentials of the
signed policy.

```json
{"ok":true,"data":{"removed":true},"request_id":"..."}
```

### `approve credential enroll`

```bash
stellar-agent approve credential enroll --profile operator --label laptop
```

Enrolls a WebAuthn approval credential for an owner-signed protected policy and
prints its policy entry. It writes nothing: no profile, policy, keyring entry,
or operator-credential store changes. The credential approves protected consent
only after the owner adds the entry to `[protections].approval_credentials`
(or the accepted legacy `[mainnet].approval_credentials` alias) and signs
the policy; see [Approval credentials](../profiles.md#approval-credentials).

Operator-open retains the terminal code, timeout, cancellation, and credential export.
Its installed-body guard refuses a signed origin before binding with `approval.origin_signed_remote`.
All operator-open URL lines read `Open this URL in your browser: <url>`.
Stdout remains one JSON envelope. The token is single-use; keep stderr private.

- `--open-by-operator`: Prints the local protected enrollment URL once on stderr, with no browser launch or private handoff.
- `--origin-from <PATH>`: enrolls at the signed approval origin of an unsigned policy body; see [Signed-origin enrollment](#signed-origin-enrollment). It conflicts with `--open-by-operator`.
- `--profile <NAME>` (required): a persisted protected profile. Neither an
  enabled installation nor an installed policy is required, so a credential can be
  enrolled before the policy that lists it.
- `--label <LABEL>`: pre-fills the page's required label field. The wallet's
  enrollment page trims surrounding whitespace and uses the label as the
  passkey's user name and display name, on loopback and with `--origin-from`.
  The remote approval host's enrollment page keeps the user name `operator`.
  The label is absent from the command output.
- `--timeout-seconds <SECS>`: one deadline for the browser registration and
  the terminal code, from 1 to 600 (default 300).

The command needs a terminal on stdin and stderr. Default mode also needs a local browser.
It starts a one-shot server on `127.0.0.1` and `[::1]`, one port for both.
Default mode opens the page at `http://localhost:<port>` through a private redirect file and keeps the bearer URL out of terminal output.
When either address cannot be held, the command exits `1` with `approve.credential_enroll_unavailable`.
The page creates a passkey with relying-party ID `localhost`
over the server's single-use challenge, and the server verifies the
registration as `approve operator enroll --interactive` does, user presence
and user verification included. The page then shows a 16-hex-digit
confirmation code derived from the credential under a mainnet-approval domain,
so a code from a remote-operator enrollment page never matches. Type it at the
terminal before the deadline. On success stdout carries one envelope and
stderr a reminder to add the entry, review the key, and sign the policy:

```json
{"ok":true,"data":{"profile":"operator","rp_id":"localhost","credential_id_b64url":"<id>","public_key_sec1_b64url":"<key>","credential_fingerprint":"sha256:<hex>","policy_entry_toml":"{ credential_id_b64url = \"<id>\", public_key_sec1_b64url = \"<key>\" }"},"request_id":"..."}
```

`credential_fingerprint` is the SHA-256 of a domain tag, the length-prefixed
credential ID, and the public key; mainnet audit rows name a credential by it.

#### Signed-origin enrollment

```bash
stellar-agent approve credential enroll --origin-from bootstrap.toml --profile mainnet
```

`--origin-from` enrolls the credential for the RP of a signed approval origin.
The file is an unsigned bootstrap policy body, installed or not, with `approval_origin` and `approval_cert_spki_sha256` together.
The command validates it as `profile policy-check` does: closed keys, the origin grammar, and the origin and pin pairing.
The protection table must name the actual testnet chain; mainnet permits an absent legacy chain.
An absent version 2 sequence is normalized for validation without writing it.
It checks no signature and needs no approval credential; an installed signed policy plays no role.
The origin supplies the page origin, its host the RP ID, and the pin the expected leaf certificate.
No request header, profile value or bind port supplies them.

The profile needs an enabled `[remote_approval]` table whose `rp_id` is the signed host.
The public starter checks profile-name identity (`profile.name_mismatch`) and
protected chain/passphrase agreement (`approval.presence_policy_unavailable`)
before TLS or binding. RP mismatch remains `approval.origin_profile_mismatch`.
Its `bind` names the backend socket, and its explicit `cert_path` and `key_path` name the TLS pair.
Before it binds, the command loads that pair and compares the leaf SPKI with the pin; it never generates a certificate.
The approving device must trust the certificate through a public CA or an installed private CA.

The command prints `Open this URL in your browser: <signed-origin>/enroll` and an eight-digit enrollment code on stderr.
The URL carries no secret. Type the enrollment code on the page; it opens the page session once.
The enrollment code lives the timeout, at most 600 seconds, and admits five attempts.
Four wrong codes followed by the right one succeed; the sixth attempt after five wrong codes ends the command.
The page then registers the passkey and shows its confirmation code, which you type at the terminal as in local mode.
One deadline covers the enrollment code, the registration and the terminal confirmation.
This mode needs no display and opens no browser. It still needs a terminal.
On success the envelope carries the same fields, with `rp_id` set to the signed host.
Nothing is written; add the exported entry to the policy and sign it.
Enrollment is a provisioning-tier step, like the `[remote_approval]` setup, and never runs as a runtime service.

Exits `1` on refusal, and exports nothing:

| Code | Message |
|---|---|
| `approve.credential_enroll_tty_required` | `Approval credential enrollment needs a terminal on stdin and stderr to type the code shown by the browser.` |
| `approve.credential_enroll_profile_required` | `Approval credential enrollment requires a persisted protected profile selected with --profile.` |
| `approval.presence_browser_required` | `Protected consent requires a local browser with WebAuthn user verification; no approval is recorded.` No display, or the browser did not open. |
| `approve.credential_enroll_confirmation_mismatch` | `The confirmation code does not match the browser credential; no policy credential is exported.` |
| `approve.credential_enroll_expired` | `The approval credential enrollment deadline has passed; no policy credential is exported.` |
| `approve.credential_enroll_canceled` | `Approval credential enrollment is canceled; no policy credential is exported.` Ctrl-C, or the prompt ended without a code. |
| `approve.credential_enroll_unavailable` | `The approval credential enrollment cannot start or complete; no policy credential is exported.` |
| `approve.credential_enroll_code_exhausted` | `The enrollment code attempt limit is exhausted; no policy credential is exported.` Signed-origin mode only. |
| `approve.credential_enroll_origin_missing` | `The policy body requires approval_origin and approval_cert_spki_sha256 for signed-origin enrollment.` Signed-origin mode only. |

In signed-origin mode an invalid body keeps its `policy.*` refusal.
The listener keeps its startup refusals: `approval.origin_profile_mismatch`, `approval.listener_busy`, `approval.cert_pin_mismatch` and `approve.remote_tls_unavailable`.
An absent or disabled `[remote_approval]` table reports `internal.unexpected_state` with `approve.remote_not_configured`.
An expired enrollment code reports `approve.credential_enroll_expired`.

A profile that does not load for a safety reason keeps the loader's refusal.
To revoke an approval credential, remove its entry from the policy and sign
the policy at a higher sequence.

## `audit`

The `audit` group verifies the per-profile audit log, an append-only, hash-chained JSONL record of transaction submissions, signed authorizations, approvals, and explicit key-management and lifecycle events. It also repairs the log's tip anchor, acknowledges outbox loss, and binds the audit carriers. MCP balance reads and payment simulations produce no automatic invocation row. Under V1, payment simulations can reconcile overdue reservations and deliver owed accounting events. Raw argument values are never logged; only argument key names are recorded. Typed value events retain each leg's amount, asset, and redacted destination, and a payment leg also retains the SHA-256 of its complete destination. The chain links each entry to the SHA-256 of the prior entry's canonical body, so any external modification breaks verification.

The chain and the per-file chain-root signatures verify a prefix of the log, so an older copy of the active file, or a truncated one, passes both. What pins the end of the chain is the tip anchor: the active file's entry count, last-entry hash, and byte offset, held in the platform keyring per log path. MCP value-signing and commit/submit tools check it for every profile before signing; CLI value-moving signing verbs require the check for persisted profiles. Synthesized CLI `pay`, `claim`, and `accounts create` can continue without a writer after a keyed-open failure, except `audit.log_binding_changed`. `audit verify --profile` checks the anchor too.

### `audit verify <LOG_PATH>`

Read-only. Walks the log at `<LOG_PATH>`, following rotation manifests across rotated files, and verifies that the hash chain is intact end to end. When `--profile` is supplied, it additionally loads that profile's audit chain-root HMAC key, verifies the chain-root sidecars, and checks the keyed entry tag of every entry from the log's boundary row on; without `--profile`, only the hash chain is checked, and `hmac_verified` and `entry_tags_verified` are reported as `false`.

`hmac_verified` is `true` when `--profile` supplies the audit key and every non-empty walked file's chain-root sidecar verifies over its first entry. Empty or whitespace-only files skip sidecar verification; the sidecar covers no later entry. `entry_tags_verified` is `true` when entry tags are in force and every entry past the boundary carries a valid tag. `entry_tags_boundary` names the newest `audit_entry_tags_started` or `audit_entry_tags_rekeyed` row with a valid tag as `{file, line, kind}`, or is `null`. An entry past the boundary with a missing or wrong tag exits `1` with `audit.entry_tag_invalid`, naming the line and `missing` or `mismatch`. An `entry_tags_absorbed` warning reports rows the boundary row absorbed without a tag check, `entries_quarantined` rows a repair quarantined, and `entry_tags_rekeyed_at_open` a rekey a keyed open appended.

The tip anchor is checked only when `--profile` is supplied and `<LOG_PATH>` is the log that profile configures. The anchor names a path, not a profile, so comparing it against a file it does not describe would report a mismatch that means nothing. Every other case reports `anchor.status` as `"not_checked"` with the reason and still verifies the chain in full. `anchor.status` `"verified"` means the anchored entry is intact at the anchored offset and the active file ends at or past it. A log that moved forward past its anchor passes the anchor check; entries past the anchor are authenticated only when `entry_tags_verified` is `true`. A log behind it, or one whose tip is not the anchored tip, fails with `audit.tip_anchor_mismatch`.

When no anchor is stored for the profile's own log, the command checks for evidence of prior anchoring. Each of these shows the log was anchored: an audit binding recorded for the profile, a chain-root sidecar beside the active file, or an anchoring row or a sign of entry tags in it. That last is an `audit_tip_anchored` row of any reason, an entry-tag row, a row that carries an `entry_tag`, or `entry_tags: true` on the rotation handoff the file chains from. The entry-tag rows are `audit_entry_tags_started`, `audit_entry_tags_rekeyed`, and `audit_entries_quarantined`. With any of them the command fails with `audit.tip_anchor_missing`, and the message says `anchor: missing` and names the evidence. For an empty active file, only the sidecar counts as evidence. Profile verification checks the hash chain and HMAC sidecars before reporting anchor agreement, unless this missing-anchor rule applies. The missing-anchor check follows an unkeyed chain walk and precedes HMAC verification. Without evidence, a log reports `anchor.status` as `"not_checked"` only if its chain and HMAC checks pass.

Verifier failures use `audit.chain_broken`, `audit.rotation_gap`, `audit.hmac_mismatch`, `audit.hmac_sidecar_missing`, `audit.entry_tag_invalid`, `audit.too_many_rotated_files`, `audit.non_regular_file_log_path`, `audit.parse_error`, `audit.path_contract`, `audit.log_not_found`, `audit.io_error`, `audit.signer_set_canonical_body`, `audit.partial_rotation`, `audit.tip_anchor_mismatch`, `audit.tip_anchor_missing`, `audit.outbox_rows_missing`, `audit.outbox_busy`, `audit.outbox_unusable`, `audit.outbox_evidence_unusable`, `audit.carrier_replaced`, `audit.carriers_unbound`, `audit.carrier_identity_unavailable`, `audit.carrier_binding_incomplete`, `audit.tip_anchor_unavailable`; see [security internals](../maintainers/security-internals.md#audit-hash-chain).
Profile and ownership pre-checks carry their own codes.

- `<LOG_PATH>` (positional, required): path to the audit log file. By default this is `${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/audit/<profile>.jsonl` on Linux, `~/Library/Application Support/Soneso.stellar-agent/audit/<profile>.jsonl` on macOS, and `%LOCALAPPDATA%\Soneso\stellar-agent\data\audit\<profile>.jsonl` on Windows.
- `--profile <NAME>`: the profile whose chain-root HMAC key verifies the sidecars. Optional; when omitted, only the hash chain is verified. The profile's audit binding is read and never written: a changed or unparseable binding exits `1` with `audit.log_binding_changed`.
- `--output <FORMAT>`: `json` (default), or `table` for [one line per field](index.md#output-format).

On Unix, the command refuses to verify a log whose parent directory is owned by a different user, since such a directory would let its owner substitute log files or sidecars. That refusal exits `1` with `internal.invariant_violated`, and the message starts with `audit.path_owner_mismatch:` and names both user ids. It runs before any other check. It exits `0` when the chain is intact and `1` on any integrity violation (a broken chain, a rotation gap, an HMAC mismatch, a missing sidecar, an invalid entry tag, an unparseable line, a tip-anchor mismatch, or a missing tip anchor), a path-contract failure, or an I/O error.

A `pruned_prefix` warning reports `first_file`, the oldest file walked, and
`pruned_files`, the count in `<log>.pruned`. The marker seeds that file's first
entry and is authenticated when an audit key is supplied. Verification checks
every retained entry and bridge, and the warning leaves the verdict successful.

`outbox_pending` counts complete queued consent, rejection, revocation, halt, and resume lines. With `--profile` and the profile's log path, verification checks the keyring commitment under the outbox lock after the chain walk. A missing or changed committed prefix, or a complete line past it, fails with `audit.outbox_rows_missing`; a held lock fails with `audit.outbox_busy`. Verification authenticates tagged rows, owner state, and both evidence files under the stored key. An unusable row, or an outbox that is not a regular file or is over the read limit, fails with `audit.outbox_unusable`, and unusable evidence fails with `audit.outbox_evidence_unusable`. The outbox lock is taken through the carrier record, so the check also fails with `audit.carrier_replaced`, `audit.carriers_unbound`, or `audit.carrier_identity_unavailable`. It fails with `audit.outbox_rows_missing` when the retired generation's watched owner state or legacy commitment changed. Under owner state, a dropped tail of queued rows that carry no reference, such as halt and resume rows, passes this check. Without a profile, no commitment is checked. The separate count inspection can report `outbox_torn_tail`, `outbox_unparseable`, or `outbox_unreadable` warnings.

An `outbox_loss_acknowledged` warning names each loss acknowledgement's file, line, `expected_rows`, and `found_rows`. It leaves the chain verdict unchanged.

```bash
stellar-agent audit verify ~/.local/share/stellar-agent/audit/default.jsonl --profile default
```

```json
{"ok":true,"data":{"entries_verified":42,"files_walked":2,"hmac_verified":true,"entry_tags_verified":true,"entry_tags_boundary":{"file":"default.jsonl","line":3,"kind":"audit_entry_tags_started"},"per_file":[],"warnings":[],"audit_writer_degraded":false,"anchor":{"status":"verified","reason":null},"outbox_pending":0},"request_id":"..."}
```

### `audit reanchor --profile <NAME> --acknowledge-rollback`

State-changing (writes the keyring anchor, appends one to three audit rows, then drains the audit outbox; no network). The only way out of an `audit.tip_anchor_mismatch`, `audit.tip_anchor_missing`, or `audit.log_binding_changed` refusal. Operator-only: an agent must never run it on its own initiative.

- `--profile <NAME>` (required): the profile whose configured `audit_log_path` and audit keyring coordinate identify the anchor.
- `--acknowledge-rollback` (required to act on a rolled-back log): accept the log's current tip as authoritative.
- `--acknowledge-binding-change` (required to act on a changed binding): accept a log path or audit key that differs from the profile's recorded audit binding.
- `--acknowledge-unauthenticated-tail` (required when the log's entry tags are in force and its active file ends in entries without a valid tag): keep the entries past the last authenticated entry and quarantine them.

| Recorded binding | Current path's anchor | Flags required | Rows appended |
|---|---|---|---|
| Equal or absent | Any | `--acknowledge-rollback` | `rollback_acknowledged` |
| Changed or unreadable | Agrees, or absent without prior anchoring evidence | `--acknowledge-binding-change` | `binding_changed` |
| Changed or unreadable | Disagrees, cannot be parsed, or absent with prior anchoring evidence | Both | `rollback_acknowledged`, then `binding_changed` |

In every row, an unauthenticated tail also requires `--acknowledge-unauthenticated-tail`. The command then appends `audit_entries_quarantined` with the tail's count directly after those entries, before its other rows, lists `unauthenticated_tail` first in `acknowledged`, and reports `quarantined_rows`. Readers skip quarantined entries. Without such a tail the flag is ignored. A tail that ends on a rotation handoff without a valid tag refuses with `internal.unexpected_state`, whose detail begins `audit.reanchor_failed` and names the line to remove.

The first row covers both anchor refusals: an anchor that disagrees with the log (`audit.tip_anchor_mismatch`), and an absent anchor on a log that shows it was anchored before (`audit.tip_anchor_missing`). In the binding-changed rows, an absent anchor disagrees when a chain-root sidecar or the row evidence of the missing-anchor rule shows prior anchoring. Without evidence it agrees.

A flag the matrix does not require is ignored. The binding and the flags are checked before the repair writer opens. For a changed binding, the anchor's disagreement is decided again under the writer's lock. A missing flag changes nothing and exits `1` with `validation.acknowledgement_required`, naming the flag. Without `--acknowledge-rollback` on an equal or absent binding the command reports the anchor in force and the anchor it would write, both as `<entry count>:<byte offset>`, changes nothing, and exits `1` with `validation.acknowledgement_required`. This report takes no lock and needs no audit key, so it also answers beside a running server. It covers the log as long as it was when the command opened it. It names a last row that is not complete by its byte offset, because `--acknowledge-rollback` refuses such a log. The message then gives the steps that remove the row; see [Truncated last entry](../maintainers/audit-log-recovery.md#23-truncated-last-entry). Moving the anchor forgives whatever made the log disagree with it, and the command cannot tell a restored backup from tampering. That judgment is the operator's, and the operator makes it before the anchor moves.

After the operator investigates, reanchor accepts an intact prefix with the required flags. It replays the whole log first and refuses a broken chain. It repairs a log unkeyed only when no audit key is stored; a key that cannot be read or used refuses with the code of that read. It writes the current tip as the anchor, bumps the current path's re-anchor counter held in the keyring once, and appends the rows, each carrying that count. `rollback_acknowledged` names the superseded anchor. `binding_changed` names the anchor of the log path the previous binding named, or none when the record was unreadable. The rows are permanent: the log carries its own record that a rollback or a binding change was accepted. The new binding is stored last, so a run that stops earlier leaves the refusal in place, and an absent binding is recorded after a rollback repair. The envelope lists the conditions acknowledged and how the recorded binding compared.

Queued consent, rejection, revocation, halt, and resume rows follow the repair rows and are counted in `outbox_drained`. A drain refusal leaves the repair in force and exits `0`. It omits `outbox_drained`, since every queued row stays queued, and lists the refusal under `warnings`: `audit.outbox_unusable`, `audit.outbox_busy`, `audit.outbox_rows_missing`, or the condition an append refused on, such as `audit.io_error`.

Recovery takes all three audit carriers with immediate try-locks and refuses with `audit.carriers_busy` when any is held. Stop an MCP server that holds this profile's writer before a rollback repair. See [Key-rotation subcommands](#key-rotation-subcommands) for acquisition and replacement eviction. A binding change needs no stop: a server running the edited profile refuses before it opens the new path, so it holds no lock there. A server still running the old profile refuses after the acknowledgement until it restarts.

```bash
stellar-agent audit reanchor --profile default                          # report only, exits 1
stellar-agent audit reanchor --profile default --acknowledge-rollback
stellar-agent audit reanchor --profile default --acknowledge-binding-change
```

```json
{"ok":true,"data":{"profile":"default","previous_anchor":"42:18104","current_anchor":"39:16820","reanchor_count":1,"acknowledged":["rollback"],"quarantined_rows":0,"recorded_binding":"equal","previous_binding_anchor":null,"outbox_drained":0},"request_id":"..."}
```

For the causes worth ruling out before acknowledging, see [Audit-log recovery](../maintainers/audit-log-recovery.md).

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
A loss of the retired generation alone leaves the active queue unchanged.
Approve affected actions again to record fresh consent.

The result contains `profile`, `expected_rows`, `found_rows`, `drained`, `discarded`, `revoked_approvals`, and `revoked_grants`; `discarded` counts the complete lines dropped without being appended.
A change to the retired generation's watched state is a loss, reported after any loss in the active queue.
For a legacy commitment, `expected_rows` and `found_rows` are its counts at retirement and now.
For an owner-state watch, `expected_rows` is the selected count at retirement and `found_rows` is zero.
Acknowledgement resets the watch to the observed state.
The watch reads stored state, not the retired file; unreserved keyed appends need not change it.
No loss returns `audit.outbox_loss_not_found` without an acknowledgement, and a log rolled back behind its tip anchor returns `audit.tip_anchor_mismatch`. Recovery takes all three audit carriers with immediate try-locks and refuses with `audit.carriers_busy` when any is held.
An intact committed row that does not parse, or that is not an operator row, returns `audit.outbox_unusable` before anything is revoked or written.
Under owner state, a failed closed prefix delivers nothing, and an unidentified generation line advances the owner generation.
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
`audit.carriers_busy` when any is held. It verifies the committed operator
rows and the tagged rows after them, and authenticates the evidence image. It
copies those rows into a new outbox generation, appends `audit_carriers_bound`,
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

## The governance loop

`approve` and `audit verify` are the operator's two touch points in the guardrail loop:

1. The agent surface evaluates an action against the policy engine. An action that needs operator consent records a pending approval and returns its nonce instead of executing.
2. The wallet owner runs `approve --id <NONCE> --profile <name>` in a trusted context, reads the wallet-controlled summary, and consents. The command records an attestation or a toolset grant.
   Pending-approval attestations bind profile, chain, nonce, subject digest, local user, approval kind, creation time, expiry, and approver.
   Mainnet attestations also bind the passkey presence receipt.
3. The agent surface verifies the attestation and executes. The commit writes its transaction audit events to the hash-chained audit log.
4. The operator periodically runs `audit verify` to confirm the log has not been tampered with, supplying `--profile` to check the chain-root HMAC sidecars and the tip anchor as well as the hash chain.

Key rotation backs this loop. After `rotate-attestation-key`, attestations minted under the old key fail verification, and unattested pending requests can still be approved under the new key. `rotate-audit-key` re-keys the chain root and re-signs every existing per-file sidecar. See [concepts](../concepts.md) for the full model.

## x402 owner approval

These approval steps apply to protected profiles and standard testnet.
Supply `approval_nonce` when the policy requires approval, on either network.
On standard testnet, a clock reading before approval creation refuses the approval without consuming it.

When the policy requires approval, the x402 tools queue the payment and return
`data.approval`. The owner approves with `stellar-agent approve`.
Repeat with `approval_nonce` to pay once.
Each x402 payment call on a protected profile also needs `business_id`.
Queueing signs nothing, reads no signing seed, and runs no SEP-10.
On a protected profile, Allow without proof pays in one call; a supplied proof must verify.

The CLI labels spent x402 approvals with `payment digest`.
On a protected profile, this hashes the final envelope's base64 text.
On standard testnet, this hashes the XDR vector of signed authorization entries.
Standard testnet spends approval inside the transmit gate before its authorized audit row and signed RPC request.
Protected payments retain consumption in authorization state after releasing the consent payload.
