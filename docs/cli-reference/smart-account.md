# CLI reference: smart-account

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

The chain and endpoints come from the resolved profile. Optional `--network` must equal the profile's chain.
Optional RPC flags override standard-testnet endpoints; a protected profile refuses either RPC flag, including equal values.
Without a secondary flag, the profile's `secondary_rpc_url` applies. RPC flags refuse URLs containing credentials.

Only the endpoints stored in the profile authorize charge closure. Endpoint overrides can bound signatures but cannot close charges.

Environment variables and programmatic overlays do not change which endpoints authorize charge closure.

The `smart-account` command group, alias `sa`, governs an on-chain OpenZeppelin smart-account: its context rules, its signer sets and thresholds, and the policy contracts attached to each rule. It manages the supporting infrastructure: the verifier registry, the multicall router registry, and the upgrade timelock. It also submits multicall bundles through the registered router.

The following commands check for a halt, then refuse protected profiles before checking network or RPC flags, contacting an endpoint or accessing a signer. Mainnet returns `network.mainnet_write_forbidden`. Testnet with `protections = "mainnet-equivalent"` returns `profile.protected_writes_unavailable`. Deployment dry runs follow the same checks.

- Rule writes, policy writes, and the signer verbs that sign: `add`, `remove`, `set-threshold`, `set-weighted-threshold`, `set-signer-weight`, and `batch-add`.
- `execute`, `multicall`, and `migrate-verifier` submit mode.
- Timelock `schedule`, `cancel`, and `execute`, and all four deployment commands.

The following operations have no structural refusal:

- `smart-account register-multicall` / `smart-account unregister-multicall` accept `mainnet` as a local-registry key.
- The read-only verbs (`smart-account rules get`, `smart-account rules get-spending-limit`, `smart-account rules list` / `smart-account list-rules`, `smart-account list-verifiers`, `smart-account list-intents`, `smart-account timelock list-pending`) allow mainnet inspection.
- `smart-account rules verify-pins`, `smart-account signers list`, and `smart-account signers refresh` load no signer, sign nothing, and write nothing on chain, so they accept a mainnet profile. They keep their local audit writes. On a persisted profile they need `profile rotate-audit-key` first, and otherwise refuse with `audit.chain_key_unavailable`. The mainnet endpoint rules above still apply.

For the terms used here ([profile](../profiles.md), policy engine, approval
spine, audit log, [context rule](../concepts.md), auth digest), see
[concepts](../concepts.md).
The shared flags (`--profile`, `--network`, `--rpc-url`, `--secondary-rpc-url`,
`--timeout-seconds`, `--output`, and the signer-source group) are defined once
on the [CLI reference index](index.md#global-conventions).
On this page, an explicitly named profile whose file is missing refuses.
This page names each flag a command takes and only describes the flags specific
to that command.

Every command prints one JSON envelope on stdout and returns exit code `0` on success, `1` on any error (see [output envelope and exit codes](index.md#output-envelope-and-exit-codes)).

## Signer source

The write verbs use the shared signer-source group: exactly one of `--signer-secret-env <VAR>` (an env-var name holding the source-account S-strkey) or `--sign-with-ledger` (the two are mutually exclusive, and the command refuses if neither is supplied), with `--account-index <INDEX>` selecting the Ledger BIP-44 index (default `0`). See [signer source](index.md#signer-source). Operations authorized by smart-account context rules sign the [auth digest](../concepts.md), which binds the authorizing rule ids. Timelock writes use direct G-key Soroban authorization for the proposer or canceller; `timelock execute` passes no executor.

The examples on this page that sign with `--signer-secret-env WALLET_SK` read the source-account seed from `WALLET_SK`. Before the first of them, run this line on its own, paste the seed when prompted, and press Enter (see [Pass a secret seed](../getting-started.md#pass-a-secret-seed)):

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

After the last of those examples, run `unset WALLET_SK` to remove the seed from the shell.

## Pre-submission checks

Smart-account writes require a secondary RPC on the same network and on a host other than the primary's. The check compares normalized host names. Distinct names can resolve to the same machine; choose independently operated endpoints. Signing refuses unavailable or disagreeing ledger observations. The expiry bound assumes at least one independently operated endpoint reports the chain honestly. Ledger observations may differ by at most two in either order. Signature expiry is 100 ledgers beyond the lower observation. The simulated ledger height must lie between the lower observation minus two and the higher observation plus two, inclusive. A height below this range permits one unsigned re-simulation against the same pair. A height above it, or a replacement outside it, refuses with `simulation.divergence.ledger_skew`. Recovery runs within the same pre-submit deadline. The wallet signs no smart-account or timelock call whose base fee or simulated resource fee exceeds 10,000,000 stroops (1 XLM).

Every verb that signs a transaction authorized by a rule other than rule `0` checks each such rule before anything is simulated or signed: `smart-account execute`, `smart-account multicall`, the `smart-account rules` and `smart-account signers` write verbs, and `smart-account migrate-verifier` (see that verb). For each authorizing rule other than `0`, in ascending order, the wallet:

1. Holds the rule's lock. A verb holds the lock of each rule it signs under while it signs, and a concurrent verb on the same rule waits for it. A lock not acquired before the pre-submit budget (`--timeout-seconds`) ends refuses with `sa.auth_entry_construction_failed` at stage `rule_lock`.
2. Reads the rule's [signer-set baseline](#smart-account-signers--signer-set-lifecycle) from the audit log, with no RPC. A rule without one refuses with `sa.signer_set_missing_baseline`; run `signers list --rule-id N` once to record it. [`rules list`](#smart-account-rules-list) shows which rules have one. An audit-log integrity error refuses with `sa.audit_log`.
3. Runs the [pinned-hash drift check](#pinned-hash-drift-check).
4. Compares the rule's signer set, read through both RPC endpoints, with the baseline in the baseline's version; a version 1 baseline is compared through its version 1 projection. A changed set writes a `SaSignerSetDiverged` row and refuses with `sa.signer_set_diverged`. Endpoints that disagree refuse with `network.rpc_divergence`.

Each step runs for every rule before the next step starts, so when several faults coexist the refusal is the earliest step's. The steps share one deadline: an elapse during a baseline read or a comparison refuses with `sa.auth_entry_construction_failed` at stage `baseline_read` or `signer_set_compare`. Rule 0, the bootstrap rule, is exempt from the rule lock, the signer-set check and the pin check; it has no pins, and the submit path never reads a baseline for it. A verb that locks a rule itself, such as a signer verb or `migrate-verifier`, compares that rule before it submits and the submit path does not compare it again.

Nothing is sent when a check refuses. `smart-account multicall` reports the refusal as `sa.multicall_failed` at phase `policy_gate`, naming the inner code and its reason. A verb that reads an id from the transaction's return value checks the simulated return value before it signs. `signers add`, `rules add-policy` and `rules create` refuse a value of another shape with `sa.deployment_failed`, and nothing is signed or sent. The add step of `migrate-verifier` reports the same refusal as `sa.verifier_migration_failed` at phase `submit_simulate`. A verb holds a rule's lock through its signing, which can wait on a hardware signer or a passkey, and through its confirmation. A concurrent verb on the same rule then refuses at stage `rule_lock` when its own pre-submit budget ends.

Signing verbs without a value effect count against V1 rate limits under their policy identifier. A charge that cannot be recorded refuses with `submission.intent_record_unavailable` before any signature.

The identifiers are `stellar_smart_account_rules`, `stellar_smart_account_signers`, `stellar_smart_account_migrate_verifier` and `stellar_smart_account_timelock_cancel`.

### Pinned-hash drift check

`smart-account rules create` pins every verifier and policy contract a rule references. The audit log records each contract's full 32-byte code hash in the rule's `SaContextRuleCreatedV2` row, and for a CAP-85 external reference also its owner, its tag, and the full hash the tag resolves to. Every verb that signs a transaction authorized by a rule checks that rule against its pin record before anything is simulated or signed, as step 3 of the [pre-submission checks](#pre-submission-checks). `smart-account migrate-verifier` checks the migrating rule's policies and skips its verifiers, the contracts it moves the rule away from and to (see that verb). For each authorizing rule other than `0`, the wallet reads the rule's verifier and policy addresses from both RPC endpoints, which must agree on the rule, and compares each live contract with its pin:

- A changed hash, a repointed or different external reference, or a changed executable kind refuses with `sa.verifier_hash_drift` / `sa.policy_hash_drift` and writes a `SaVerifierHashDrift` / `SaPolicyHashDrift` audit row carrying the command's request id. A rule whose pin record holds policy pins while the rule has no policy on chain refuses with `sa.pinned_policy_absent` and writes no drift row. Repair it with `rules add-policy` authorized under rule `0`, which pins the added policy and replaces the stale pins, or reinstall the rule. A rule with a policy on chain whose pin record pins no policy refuses with `sa.policy_pin_missing` and writes no drift row, since the live policy would run unchecked. The record misses the pin when another client added the policy, when a wallet that pins no added policies did, or when the pin row was not written. Repair it with the steps of [Policy without a pin](#policy-without-a-pin). A rule holding an `External` signer whose pin record pins no verifier refuses with `sa.pinned_verifier_absent` and writes no drift row, since the live verifier would sign unchecked. The record misses the pin when a verb was interrupted between its confirmation and its pin rows, when its outcome was never resolved, when its pin row was not written, or when the signer was added through another client. Repair it with [`signers refresh --rule-id N`](#smart-account-signers-refresh), which pins the live verifier.
- A rule whose pin record pins a verifier hash the allowlist marks revoked or retired refuses signing with `sa.verifier_wasm_revoked` / `sa.verifier_wasm_retired` once the live verifier matches the pin, and writes no drift row. No flag overrides it. `migrate-verifier` skips the migrating rule's verifier check, so it can move the rule away from that hash, and a repair can also be authorized through rule `0`. `rules verify-pins` reports only the pin comparison, so a matching revoked verifier reports `match`.
- A selected pin record that holds eight-byte hash prefixes (a `SaContextRuleCreated` or `SaContextRulePinsUpdated` row with at least one hash) refuses with `sa.wasm_pin_incomplete` before anything is simulated or signed. A prefix cannot authenticate the code it names, so no override flag bypasses the refusal and no byte of the pin is taken from the chain or the allowlist. Recover by reviewing the intended full hashes and reinstalling the rule through an independently authorized rule such as rule `0`; the reinstall runs the allowlist and mutability checks of `rules create`.
- A check that cannot run refuses with `sa.pin_check_unavailable`. Its message leads with the inner wire code: an RPC failure or divergence, an instance the wallet cannot read, or a record with more than one verifier or policy pin (`sa.multiple_pinned_hashes_unsupported`). The baseline read, which runs first, reports an audit-log integrity error as `sa.audit_log`, under the migrating rule of `migrate-verifier` too.
- A rule without a pin record, such as one installed outside the wallet, is not checked for drift or verifier status. A rule whose created row was not written counts as such a rule (see [Unwritten pin rows](#unwritten-pin-rows)). Rule 0, the bootstrap rule, is exempt from the rule lock, the signer-set check and the pin check; it has no pins, and the submit path never reads a baseline for it.

A write verb whose `--auth-rule-id` names a rule other than `0` compares its signer-set baseline and any executable pins with the chain. Where a pin is checked, all 32 bytes of the live code hash must equal the pinned hash. An external reference must also match its pinned owner, tag, and full resolved hash. Changes to a verifier, policy, or signer outside the wallet can refuse the rule's own administration. Authorize the repair through rule `0`, or reinstall the rule.

The pin record is one `SaContextRuleCreatedV2`, `SaContextRulePinsUpdatedV2`, `SaContextRuleCreated` or `SaContextRulePinsUpdated` row: the newest one with the account digest of the rule, or without such a row the newest one that names the rule in the older form (see [Account and network of a pin record](#account-and-network-of-a-pin-record)). The wallet writes only the full-hash `V2` rows. A selected `SaContextRuleCreated` or `SaContextRulePinsUpdated` row with hashes is a prefix record and refuses with `sa.wasm_pin_incomplete`. `smart-account migrate-verifier`, `signers add`, `signers batch-add`, `rules add-policy` and `rules remove-policy` write a `SaContextRulePinsUpdatedV2` row when they change the verifier or policy set of a pinned rule (see those verbs). The check therefore follows the wallet's own changes. The signer verbs, the policy verbs and `migrate-verifier` read the record and write their row under the rule's lock, so two of them on one rule never overwrite each other's pins. `smart-account signers refresh` writes one when it pins the live verifier of a record that pins none. `smart-account rules verify-pins` runs the same comparison on demand without signing, and reports a live verifier the record does not pin as verifier `drift`, and a live policy under a record that pins no policy as policy `drift`.

Every read of a rule's signer set decodes the whole set. The wallet cannot decode an unknown signer kind, a malformed signer, or an `External` signer with empty key data. A rule holding such a signer is refused for every operation that reads it, including this check and the signer-set baseline, with `sa.deployment_failed` and the signer's index in the reason. When this check refuses a signing verb, `sa.pin_check_unavailable` carries that code and reason. A signer delegated to a contract address is readable, and [`rules create --signer-delegated`](#smart-account-rules-create) installs one. Only a comparison with a version 1 signer-set baseline cannot represent it (see [`signers refresh`](#smart-account-signers-refresh)). Remove such a rule with `smart-account rules delete --rule-id N --auth-rule-id M`, where rule `M` is one the wallet can read; `--auth-rule-id` defaults to the deleted rule.

### Account and network of a pin record

The rows of a pin record show the smart account by its first and last five characters only. `SaContextRuleCreatedV2`, `SaContextRulePinsUpdatedV2` and `SaContextRuleDeleted` therefore also hold `account_digest`, a SHA-256 digest of the network passphrase and the full account address. The wallet writes it in each of these rows.

The account, the rule ID and the network passphrase of the command decide which rows belong to a rule. The wallet reads none of them from the log.

- The newest row with the rule ID and the digest of the command is the pin record. It wins over every row without a digest, also over a newer one.
- A row without a digest comes from an older release. It counts only while the log holds no pin row of the rule with the digest. Its rule ID, its ten visible account characters and, where it has one, its `chain_id` must then be equal to those of the command.
- A deletion with a digest removes the rows with that digest, and the rows without one that show its account and chain. A deletion without a digest removes only rows without one.

A pin update that an older release writes for a rule of this release does not count: signing refuses the changed code until the pins are refreshed, for example by a reinstall.

Two accounts can share the ten visible characters. For a rule that an older release installed, three limits then stay until it is reinstalled:

- The pin record can be that of the other account. The check can then refuse the right code, or accept code that the rule was not installed with. A pin update starts from the same record, so the limit stays after it.
- A deletion under the other account can hide the rule from `audit_log_missing` in `rules list` and from the warning that `migrate-verifier` logs.
- The startup advisory leaves out a record without a digest when one with a digest has the same rule ID and visible characters, unless the two name different chains.

If a profile holds several accounts, reinstall each such rule through another rule such as rule `0`.

The digest does not authenticate a row. The chain-root key and the [tip anchor](../maintainers/security-internals.md#keyring-held-tip-anchor) do that where the profile has them.

### Policy without a pin

`sa.policy_pin_missing` means that the rule holds a policy and its pin record pins none. Review the code and the parameters of the live policy first, then:

1. Compare the signers, the threshold and the policies of the rule on the chain with the intended state. `signers list --rule-id N` shows the signers and the threshold.
2. If the output reports `baseline` as `diverged` and the chain matches the intended state, run `signers refresh --rule-id N --accept-divergence`. A simple-threshold policy that another client attached changes the set, since the baseline records the threshold. Without this step, the next one refuses with `sa.signer_set_diverged`.
3. Remove the policy with `rules remove-policy --rule-id N --policy-id P --auth-rule-id 0`. Only the output of a successful `rules add-policy` reports a policy id. For any other policy, read `policy_ids` from the read-only `get_context_rule` function of the account contract; its order is the order of `policies`.
4. Add the policy again with `rules add-policy --rule-id N --auth-rule-id 0` and its parameters. The add pins it.

Both policy verbs need `--auth-rule-id 0`: without the flag they authorize under rule `N`, which refuses again. Between steps 3 and 4 the rule runs without the policy, so nothing enforces its threshold or limit. A reinstall of the rule through rule `0` replaces these steps.

### Unwritten pin rows

A change can confirm on chain while the audit log refuses a row of the rule's pin record. These rows are `SaContextRuleCreatedV2`, `SaContextRulePinsUpdatedV2` and the override rows. The verb then returns `sa.pin_record_write_failed` with the transaction hash.

- The change is on chain. Do not repeat it.
- Run `stellar-agent smart-account rules verify-pins --account <C_STRKEY> --rule-id <ID>` with the profile and network of the call. The check compares the chain with the record that the log holds now. A write can fail after the row reached the file, so the record can be the old or the new one, and this check shows which. The check does not show whether an override row exists.
- If it reports `drift` or `no_pin`, review the intended code and reinstall the rule through another rule such as rule `0`. A rule installed outside the wallet reports `no_pin` too.
- If it reports `unavailable`, remove the cause that `unavailable_wire_code` names, then run the check again. A record with more than one pin (`sa.multiple_pinned_hashes_unsupported`) or with hash prefixes (`sa.wasm_pin_incomplete`) needs the reinstall.
- After a failed `signers add` or `signers batch-add`, `signers list` shows the ids of the added signers.

`signers refresh` submits nothing. Its error carries no transaction hash, and it never reports `verifier_pinned: true` for a row that was not written. A `migrate-verifier` pair stops with its pending add; complete it with the printed commands (see [`migrate-verifier`](#smart-account-migrate-verifier)). Until then the rule can have no verifier on chain, and the check reports `no_contracts` for it.

A verb that already returns `sa.baseline_write_failed`, `sa.install_state_mismatch`, `sa.signer_set_diverged` or an unresolved submission keeps that error. The refused pin row is a warning in the log then. After a confirmed change, the messages of the first two end with the same check. A `sa.baseline_write_failed` of `signers refresh` names no check, since no pin row was attempted.

Someone who can fill the disk, change the permissions of the audit log or lock it can make a row fail:

- Without the row of a rule's first policy, signing refuses with `sa.policy_pin_missing`.
- Without the created row of a new rule, later signatures run without a code comparison, because a rule without a record counts as installed outside the wallet. A caller that ignores the error keeps an unchecked rule.

A profile that points to another audit log finds no pin record either, so its signatures run without the comparison once the rule has a baseline there.

### Audit row order

The rows a confirmed verb writes, in order. A row that does not apply is skipped. A rule without a pin record gets no pin rows, and an override row exists only for an applied override flag. A confirmed transaction whose result was not the intended change writes a `SaSignerSetDiverged` row in place of its state row (see each verb). The signer verbs, the policy verbs, `signers refresh` and `migrate-verifier` write every row up to and including the pins row under the rule's lock; `migrate-verifier` holds it through each pair's last row. The created, pins and deleted rows of a rule hold the [account digest](#account-and-network-of-a-pin-record).

| Verb | Rows |
|---|---|
| `rules create` | override rows, `SaContextRuleCreatedV2`, `SaSignerSetBaselinedV2` (reason `confirmed_install`), `SaRawInvocation` |
| `rules delete` | `SaContextRuleDeleted`, `SaRawInvocation` |
| `signers add`, `signers batch-add` | one `SaSignerAddedV2` row per added signer, override rows, `SaContextRulePinsUpdatedV2` (reason `signer_added`) |
| `signers remove`, `signers set-threshold` | `SaSignerRemovedV2` / `SaThresholdChangedV2` |
| `signers refresh` | `SaSignerSetDiverged` (a changed set accepted with `--accept-divergence`), `SaSignerSetBaselinedV2`, override rows and `SaContextRulePinsUpdatedV2` (reason `baseline_refreshed`) when it pins the live verifier |
| `rules add-policy`, the simple-threshold policy | `SaThresholdChangedV2`, override rows, `SaContextRulePinsUpdatedV2` (reason `policy_added`), `SaPolicyAdded`, `SaRawInvocation` |
| `rules add-policy`, any other policy | override rows, `SaContextRulePinsUpdatedV2` (reason `policy_added`), `SaPolicyAdded`, `SaRawInvocation` |
| `rules remove-policy`, the simple-threshold policy | `SaThresholdChangedV2`, `SaContextRulePinsUpdatedV2` (reason `policy_removed`), `SaPolicyRemoved`, `SaRawInvocation` |
| `rules remove-policy`, any other policy | `SaContextRulePinsUpdatedV2` (reason `policy_removed`), `SaPolicyRemoved`, `SaRawInvocation` |
| `migrate-verifier`, per pair | `SaSignerRemovedV2`, `SaContextRulePinsUpdatedV2` (reason `verifier_migrated`), `SaSignerAddedV2`, `SaVerifierMigrated` |

---

<a id="smart-account-rules--context-rule-lifecycle"></a>

## `smart-account rules`: context-rule lifecycle

Manages the OpenZeppelin context rules on a smart-account. Each rule has a `rule_id` (a `u32`), a name (OZ cap: 20 bytes), an optional expiry ledger, a signer set (OZ cap: 15 signers), and up to 5 policy contracts.

The `--auth-rule-id` flag on the write verbs names the rule whose signers authorize the operation; where it is optional it defaults to the rule being modified (`--rule-id`). The exception is `rules set-spending-limit`, whose default is `0`: a spending-limit rule is CallContract-scoped and can never authorize its own retune (see that verb's entry).

Every `rules` subcommand prints JSON for both `--output` values. `rules list` logs a warning on `--output table`; the other `rules` subcommands print JSON without one.

### `smart-account rules create`

Installs a new context rule (OZ `add_context_rule`) and returns the newly minted `rule_id`. Signs and submits, then records the confirmed rule as its signer-set baseline, as **Signer-set baseline** in this section describes. Testnet only.

Duplicate signers refuse as `validation.address_invalid`, naming the repeated and original positions. WebAuthn metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a credential id of 1 to 191 bytes (at most 256 bytes combined). Each `--signer-ed25519` entry checks its hex encoding and 32-byte length before resolving or parsing its verifier, in input order. These checks precede the audit writer and signer load. Malformed verifier addresses refuse as `sa.auth_entry_construction_failed` with the same fixed verifier-address messages as `signers add`.

Flags:

- `--account <C_STRKEY>` (required): smart-account contract address.
- `--name <STRING>` (required): rule name; an empty name refuses as `validation.address_invalid` (`--name must not be empty`); over 20 bytes refuses as `validation.rule_name_too_long`.
- `--context <SPEC>`: the rule's context type. `default` (also the default when the flag is omitted) authorizes any invocation; `call-contract:<C_STRKEY>` scopes the rule to invocations of one target contract; `create-contract:<64_HEX_WASM_HASH>` scopes it to creating a contract with that wasm hash. A malformed spec is refused before any network call, naming the accepted grammar. See [Agent delegation](../agent-delegation.md) for the `call-contract` shape for scoping an autonomous agent to one token contract.
- `--signer-delegated <STRKEY>`: a delegated signer, given as a G-strkey for an ed25519 account or a C-strkey for a contract whose own authorization decides for the signer. Repeatable. Only an account delegate counts as the delegated fallback of `--accept-no-delegated-fallback`.
- `--signer-webauthn <CREDENTIAL_NAME>`: a passkey signer, resolved from the profile's passkey registry (see [`credentials add-passkey`](profile-and-governance.md)). Repeatable. Stored metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a 1-to-191-byte credential id. Malformed entries refuse as `validation.address_invalid` before the audit writer and signer load. The verifier contract address is read from the verifier registry, which is populated by `smart-account deploy-webauthn-verifier`.
- `--signer-ed25519 <HEX_PUBKEY_64>`: a first-class External-Ed25519 signer (a raw 32-byte ed25519 public key). Repeatable. Each entry validates its hex encoding and 32-byte length before resolving or parsing its verifier, in input order. The recommended shape for an autonomous agent's own key (see [Agent delegation](../agent-delegation.md)): no funded classic account is required. Encodes the same on-chain shape as [`signers add --signer-ed25519`](#smart-account-signers-add).
- `--verifier <C_STRKEY>`: Ed25519-verifier contract override for `--signer-ed25519`. Omitted, it resolves from the verifier registry (populated by `smart-account deploy-ed25519-verifier`), failing closed if none is registered.
- `--accept-no-delegated-fallback`: acknowledge an External-only rule (no delegated ed25519-G-key fallback). Required when `--signer-webauthn` or `--signer-ed25519` signers, or both, are given and no `--signer-delegated` is a G-strkey; without it the command refuses with `validation.passkey_only_rule_no_delegated_fallback` after printing a stderr warning. A contract delegate is not a fallback signer: it is not a key the operator holds. An invalid `--signer-delegated` value is refused before this check.
- `--accept-mutable-verifier`: proceed even if a referenced verifier or policy contract is mutable. It has an admin/owner key, or its executable is an owner-managed external reference (reason `owner-managed external reference`). The envelope reports `mutable_override: true`. For an external reference the pin records the owner, the tag, and the full 32-byte resolved code hash. The envelope lists them in `pinned_verifier_executable_refs` / `pinned_policy_executable_refs`, and the pinned hashes in `pinned_verifier_wasm_hashes` / `pinned_policy_wasm_hashes` as 64 lowercase hex characters. When the resolved hash, reference identity, or executable kind differs from the pin, the [pinned-hash drift check](#pinned-hash-drift-check) refuses signing under the rule with `sa.verifier_hash_drift` / `sa.policy_hash_drift`. It refuses in `execute`, `multicall`, the rule and signer write verbs, and `migrate-verifier` for the rule's policies. A rule whose record holds policy pins while the rule has no policy on chain refuses with `sa.pinned_policy_absent`. A rule holding an `External` signer while its record pins no verifier refuses with `sa.pinned_verifier_absent`, and a check that cannot run refuses with `sa.pin_check_unavailable`. `--accept-unknown-verifier` is also required when the resolved hash is not in the allowlist. The wallet refuses an external reference with no live tag entry, an undecodable instance, or an instance returned under an unrequested key. It also refuses a contract with no Wasm code (no instance at the address, or a built-in executable such as the Stellar Asset Contract), a non-Wasm executable, or an executable that changes during install. These cases return `sa.contract_instance_unsupported`. The reason is `external reference with no live tag entry`, `undecodable instance`, `no Wasm code`, `non-Wasm executable`, or `executable changed during install`. Neither override flag admits them, because the wallet cannot pin their code.
- `--accept-unknown-verifier`: proceed even if a referenced verifier or policy WASM hash (for an external reference, the hash its tag resolves to) is not in the allowlist. The envelope reports `unknown_override: true`.
- `--auth-rule-id <U32>`: authorizing rule id(s). Repeatable. Default `[0]` (the bootstrap rule installed at deploy time).
- `--valid-until <LEDGER>`: expiry ledger sequence, or `none` for a permanent rule. Default `none`. A value is refused as `validation.valid_until_invalid` unless it is `none` in any ASCII letter case or a decimal integer from `0` through `4294967295`, with an optional leading `+`. After simulation and before signing, an expiry more ledgers ahead than the profile's [`session_rule_max_horizon_ledgers`](../profiles.md#cross-check-mcp-and-scan-bounds) is refused as `validation.session_rule_horizon_exceeded`.
- Shared: `--profile`, signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

At least one `--signer-delegated`, `--signer-webauthn`, or `--signer-ed25519` is required. More than 15 signers are refused as `validation.context_rule_caps_exceeded`.

Before submission each referenced verifier and policy contract is identified and probed. A refusal from that step (`sa.verifier_wasm_not_in_allowlist`, `sa.verifier_wasm_revoked`, `sa.verifier_wasm_retired`, `sa.policy_wasm_not_in_allowlist`, `sa.verifier_mutable`, `sa.policy_mutable`, `sa.contract_instance_unsupported` or `network.rpc_divergence`) carries no `rule_id` and its message names no rule, because the rule has no on-chain id yet. No flag overrides `sa.verifier_wasm_revoked` or `sa.verifier_wasm_retired`. When `--accept-mutable-verifier` or `--accept-unknown-verifier` admits a contract, the audit log records `SaMutableContractOverride` or `SaUnknownContractOverride` after the install confirms, carrying the new rule's id, before the `SaContextRuleCreatedV2` row. A refused install writes no override row.

**Signer-set baseline.** After the install confirms, both RPC endpoints (`--rpc-url` and `--secondary-rpc-url`) read the new rule at or past the confirmation ledger. Its signers, and its simple-threshold policy with its threshold when the rule has one, must be the ones the command authorized. The wallet records them as a `SaSignerSetBaselinedV2` row with reason `confirmed_install` before the `sa.ok` row, so the [signer verbs](#smart-account-signers--signer-set-lifecycle) work on the rule at once. The rule stays on chain without a baseline, and the command exits non-zero, in these cases:

- `sa.install_state_mismatch`: the observed rule is not the authorized definition, or the transaction's return value carried no rule id. The message names the transaction. Inspect the rule with `rules get --rule-id N`, then either delete it with `rules delete --rule-id N --auth-rule-id 0` or accept it with `signers refresh --rule-id N`, which also pins a live verifier the rule's pin record does not pin. The rule cannot authorize its own removal without a baseline. When the rule id could not be read, find the rule with `rules list` first. No override row and no `SaContextRuleCreatedV2` row is written then, since neither has a rule id to carry, so an applied override flag is not recorded. A simulated return value without a rule id is refused before the install is signed, with `sa.deployment_failed` (see [pre-submission checks](#pre-submission-checks)).
- `sa.baseline_write_failed` with the transaction hash: the rule could not be observed within `--timeout-seconds` (stage `observe`) or the audit log did not confirm its baseline row (stage `write`). `signers refresh --rule-id N` records the chain state; see [`signers refresh`](#smart-account-signers-refresh) for a refusal.

When the created row or an override row is not written, the command returns `sa.pin_record_write_failed` with the transaction hash. The rule is installed and has its baseline, and it can lack its pin record. Check it with `rules verify-pins` (see [Unwritten pin rows](#unwritten-pin-rows)).

```bash
stellar-agent smart-account rules create \
  --account CABC...WXYZ \
  --name agent-ops \
  --signer-delegated GABC...WXYZ \
  --signer-secret-env WALLET_SK
```

### `smart-account rules get`

Reads a single rule by id (OZ `get_context_rule`). Read-only; no signing, no submission. `mainnet` is accepted. The envelope reports `present: true` or `present: false`.

Flags:

- `--account <C_STRKEY>` (required): smart-account contract address.
- `--rule-id <U32>` (required): rule index to fetch.
- `--source-account <G_STRKEY>` (required): any funded account on the target
  network; used only to assemble the simulation envelope. It is not debited and
  not signed for.
- Shared: `--profile`, `--network`, `--rpc-url`, `--timeout-seconds`, `--output`.

```bash
stellar-agent smart-account rules get \
  --account CABC...WXYZ \
  --rule-id 1 \
  --source-account GDEF...WXYZ
```

### `smart-account rules set-name`

Renames a rule (OZ `update_context_rule_name`). Signs and submits. Testnet only.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule to rename.
- `--name <STRING>` (required): new name; same 20-byte cap as `create`.
- `--auth-rule-id <U32>` (optional): authorizing rule id; defaults to `--rule-id`. The authorizing rule passes the [pre-submission checks](#pre-submission-checks), its signer-set baseline included.
- Shared: `--profile`, signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

```bash
stellar-agent smart-account rules set-name \
  --account CABC...WXYZ \
  --rule-id 1 \
  --name treasury \
  --signer-secret-env WALLET_SK
```

### `smart-account rules set-valid-until`

Changes a rule's expiry (OZ `update_context_rule_valid_until`). Signs and submits. Testnet only.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule to update.
- `--valid-until <LEDGER|none>` (required): a ledger sequence sets explicit
  expiry; `none` clears it (permanent rule). A value is refused as
  `validation.valid_until_invalid` unless it is `none` in any ASCII letter
  case or a decimal integer from `0` through `4294967295`, with an optional
  leading `+`. After simulation and before signing, an
  expiry more ledgers ahead than the profile's
  [`session_rule_max_horizon_ledgers`](../profiles.md#cross-check-mcp-and-scan-bounds)
  is refused as `validation.session_rule_horizon_exceeded`.
- `--auth-rule-id <U32>` (optional): defaults to `--rule-id`. The authorizing rule passes the [pre-submission checks](#pre-submission-checks), its signer-set baseline included.
- Shared: `--profile`, signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

```bash
stellar-agent smart-account rules set-valid-until \
  --account CABC...WXYZ \
  --rule-id 1 \
  --valid-until none \
  --signer-secret-env WALLET_SK
```

### `smart-account rules delete`

Removes a rule (OZ `remove_context_rule`). Signs and submits. Testnet only.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule to delete.
- `--auth-rule-id <U32>` (optional): defaults to `--rule-id`. The authorizing rule passes the [pre-submission checks](#pre-submission-checks), its signer-set baseline included.
- Shared: `--profile`, signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

```bash
stellar-agent smart-account rules delete \
  --account CABC...WXYZ \
  --rule-id 1 \
  --signer-secret-env WALLET_SK
```

### `smart-account rules verify-pins`

Verifies a rule's pinned verifier and policy WASM hashes against the live on-chain contracts (drift detection). It loads no signer, signs nothing, and submits nothing, and it accepts a mainnet profile. Drift rows still go to the local audit log, so a persisted profile needs its audit key (see the intro). Exit code is `1` when either pin status is `drift` or the command refuses, for example with `network.rpc_divergence` when the endpoints disagree on the rule, otherwise `0`. The JSON envelope is well-formed in every case.

Each `*_pin_status` is one of `match`, `drift`, `unavailable`, `no_pin`, or `no_contracts`. `no_pin` means that the rule has no pin record; both statuses report it, also for a rule without a verifier and a policy. `no_contracts` means that the rule has a pin record and there is nothing to compare: no verifier on chain, or no policy on chain and no policy pin in the record. `drift` also covers a pinned policy with no policy on chain: the pin record holds policy pins while the rule has none, and `policy_pin_status` is `drift` with an empty observed list. It covers a live verifier the record does not pin too: the rule holds an `External` signer while the record pins no verifier, and `verifier_pin_status` is `drift` with an empty observed list; `signers refresh` repairs it. A live policy under a record that pins no policy makes `policy_pin_status` `drift` in the same way; see [Policy without a pin](#policy-without-a-pin) for the repair.

The rule's verifier and policy addresses come from a `get_context_rule` simulation. Without `--source-account`, it simulates from a sentinel source and fetches no account. With `--source-account <G_STRKEY>`, the wallet fetches that account, which must exist on both endpoints, and simulates from it; the account is never debited. The WASM-hash reads take no source account.

A rule with one drifted and one unavailable pin reports both statuses, carries the unavailable probe's code in `unavailable_reason`, and exits 1.
A failed executable read reports `sa.deployment_failed` in `unavailable_reason`.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule whose pins to verify.
- `--source-account <G_STRKEY>` (optional): an existing account to use as the simulation source. A malformed value refuses with `validation.address_invalid` before the audit log opens and before any RPC.
- `--rpc-url <URL>`: optional standard-testnet override; absent uses the profile endpoint. Protected profiles refuse the flag.
- Shared: `--profile`, `--network`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

Envelope: `{ smart_account, rule_id, verifier_pin_status, policy_pin_status, pinned_verifier_hashes, pinned_policy_hashes, observed_verifier_hashes, observed_policy_hashes, observed_verifier_executable?, observed_policy_executable?, pinned_verifier_executable_refs?, pinned_policy_executable_refs?, mutable_override, unknown_override, unavailable_reason?, chain_id }`. Each hash is the full code hash as 64 lowercase hex characters. An `observed_*_hashes` entry is `null` for a contract with no Wasm code or an external reference with no live tag entry, which have no hash. `observed_*_executable` is aligned with `observed_*_hashes`: an entry is the bounded summary of an external-reference executable (owner, tag and resolved hash) or `no code`, and `null` for a plain WASM executable. `pinned_*_executable_refs` is aligned with `pinned_*_hashes`: an entry is the pinned external reference (`owner_redacted`, `tag`, `ref_key_hex`, `resolved_hash`) and `null` for a position pinned by its WASM hash. The four fields are omitted when empty.

```bash
stellar-agent smart-account rules verify-pins \
  --account CABC...WXYZ \
  --rule-id 1
```

### `smart-account rules add-policy`

Adds a policy contract to a rule (OZ `add_policy`). The per-rule policy cap (5) is checked before simulation via a `get_context_rule` pre-fetch; a sixth policy is refused as `validation.context_rule_caps_exceeded`. Signs and submits. Testnet only. Returns the assigned `policy_id`.

`--kind <raw|spending-limit|simple-threshold|weighted-threshold>` (default `raw`) selects the install-parameter mode:

- `--kind raw` (default): the caller supplies `--policy-address` and a hand-encoded `--install-param`. Works with any policy contract.
- `--kind spending-limit`: the wallet resolves the deployed OZ spending-limit policy from the [`VerifierRegistry`](../agent-delegation.md) (or an explicit `--policy` override) and builds the typed `SpendingLimitAccountParams` install parameter internally. Refused client-side before any network call when `--limit <= 0` or `--period == 0` (mirroring the on-chain `InvalidLimitOrPeriod` constraint). Refused after the rule read, before simulation and submission, when the target rule's context type is not `call-contract` (mirroring `OnlyCallContractAllowed`): see [Agent delegation](../agent-delegation.md).
- `--kind simple-threshold`: the wallet resolves the deployed OZ simple threshold-policy (signer-count based; use `smart-account deploy-policy --kind simple-threshold` first) and builds the `SimpleThresholdAccountParams { threshold }` install parameter from `--threshold`. Refused client-side when `--threshold == 0`.
- `--kind weighted-threshold`: the wallet resolves the deployed OZ weighted-threshold policy (`smart-account deploy-policy --kind weighted-threshold`) and builds the `WeightedThresholdAccountParams { signer_weights, threshold }` install parameter from one or more `--weighted-signer-delegated` / `--weighted-signer-webauthn` flags plus `--threshold`. Refused client-side when the signer-weight set is empty, when `--threshold == 0`, or when `--threshold` exceeds the sum of the supplied weights.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule to add the policy to.
- `--policy-address <C_STRKEY>`: policy contract address. Required with `--kind raw`; rejected with the other kinds.
- `--install-param <SCVAL_BASE64>`: a standard-base64 XDR `ScVal` install parameter (not base64url), passed to `add_policy` as given (raw passthrough). One exception: when the policy is recognized as the allowlisted simple-threshold policy, the parameter must be exactly `{ threshold: U32(t) }` with `t >= 1`, or the add refuses with `sa.simple_threshold_install_refused`. Required with `--kind raw`; rejected with the other kinds. An `--install-param` value that fails standard base64 XDR `ScVal` decoding within depth 500 and 10 MiB is refused as `validation.xdr_argument_malformed`, naming `--install-param`.
- `--limit <STROOPS>`: spending limit in stroops (`--kind spending-limit`, required). The `i128` amount the rolling window admits before the policy panics `SpendingLimitExceeded`.
- `--period <LEDGERS>`: rolling-window length in ledgers (`--kind spending-limit`, required).
- `--policy <C_STRKEY>`: policy contract override for `--kind spending-limit`, `--kind simple-threshold`, and `--kind weighted-threshold`; rejected with `--kind raw`. When omitted, the address resolves from the registry entry that `smart-account deploy-policy` writes for that kind. A missing entry fails closed with a deploy-first hint.
- `--threshold <U32>`: signer threshold (`--kind simple-threshold` / `--kind weighted-threshold`, required with both). For `simple-threshold` this is the minimum signer count; for `weighted-threshold` this is the minimum total weight.
- `--weighted-signer-delegated <G_STRKEY=WEIGHT>`: one Delegated (ed25519) signer-weight pair (`--kind weighted-threshold`). Repeatable.
- `--weighted-signer-webauthn <CREDENTIAL_NAME=WEIGHT>`: one External WebAuthn signer-weight pair, resolved by credential name from the passkeys registry (`--kind weighted-threshold`). Repeatable. Stored metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a 1-to-191-byte credential id (at most 256 bytes combined). Malformed entries refuse as `validation.address_invalid` before the audit writer and signer load.
- `--auth-rule-id <U32>` (optional): authorizing rule id(s). Repeatable. Defaults to `--rule-id`.
- `--accept-mutable-verifier`: pin a policy that is mutable (admin/owner key, or an owner-managed external reference). Applies only as described under "Pin record" below; the audit log then records `SaMutableContractOverride`, carrying the rule id, after the add confirms; a refused add writes none.
- `--accept-unknown-verifier`: pin a policy whose hash is outside the policy allowlist (the simple-threshold, weighted-threshold and spending-limit Wasms the wallet vendors). Same scope; the audit log then records `SaUnknownContractOverride`, carrying the rule id, after the add confirms.
- Shared: `--profile`, signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

The add holds the lock of `--rule-id` and of every `--auth-rule-id` other than `0` from before its first read until its pin rows are written. A concurrent verb on the rule, such as `signers add`, therefore runs before or after the whole add. Under the lock, whatever the policy, the wallet compares the chain with the rule's version 2 [signer-set state](#smart-account-signers--signer-set-lifecycle). A rule without one refuses with `sa.signer_set_missing_baseline` (run `signers list --rule-id N`), a version 1 state with `sa.signer_set_baseline_legacy` (run `signers refresh --rule-id N`) and a changed chain with `sa.signer_set_diverged`. The wallet then reads the policy's executable through both RPC endpoints, to tell whether it is the simple-threshold policy, and plans the pin record. The add signs under `--auth-rule-id`, so those rules pass the [pre-submission checks](#pre-submission-checks); the target's signer set is compared once, under its lock. The wallet sends nothing on a refusal.

**Simple-threshold policy.** When the policy's executable is the simple-threshold policy (`--kind simple-threshold`, or a `--kind raw` address that runs it), the add records the threshold in the rule's signer-set state:

- The install parameter must be the `{ threshold: u32 }` map with a non-zero threshold; the add refuses anything else with `sa.simple_threshold_install_refused` before signing.
- A rule that already has a simple-threshold policy refuses with `sa.threshold_policy_identification_failed`. The wallet sends nothing.
- After the add confirms, both endpoints are read at or past the confirmation ledger. The signers must be unchanged and the threshold the parameter's on the added policy; a `SaThresholdChangedV2` row records it. A different result writes a `SaSignerSetDiverged` row and refuses with `sa.signer_set_diverged` naming the transaction hash. A result that cannot be observed or recorded returns `sa.baseline_write_failed`. The wallet writes the pin and `SaPolicyAdded` rows in either case, since the policy is on chain.

The add attaches any other policy without a signer-set state row. A simulated return value that carries no policy id, for any policy, refuses the add before it is signed with `sa.deployment_failed`; nothing is sent, and only the `SaRawInvocation` row is written. A confirmed add whose return value still carries no policy id returns `sa.baseline_write_failed` at stage `observe` with the transaction hash, writes its pin rows and no `SaPolicyAdded` row; `rules get --rule-id N` shows the attached policy's id. [Audit row order](#audit-row-order) lists the rows of each outcome.

**Pin record.** When the rule has a pin record and the policy is not already attached to it, the add keeps the record in step with the rule's policies. The record is read, and the rule's policies observed, under the rule's lock. Before submission the policy is identified and probed as `rules create` probes one. A hash outside the policy allowlist fails with `sa.policy_wasm_not_in_allowlist` and a mutable contract with `sa.policy_mutable` unless the matching flag above is set. An unpinnable instance fails with `sa.contract_instance_unsupported` regardless. After the add confirms, a `SaContextRulePinsUpdatedV2` row (reason `policy_added`) records the policy pins with the new pin appended, so later signing under the rule checks the policy too. When the rule has no policy on chain, the row replaces the policy pins with the added policy's pin. A record with two policy pins is refused by every checked signing verb with `sa.pin_check_unavailable` (inner code `sa.multiple_pinned_hashes_unsupported`), the same outcome as a rule installed with two policies. When a pin row is not written, the add returns `sa.pin_record_write_failed` with the transaction hash (see [Unwritten pin rows](#unwritten-pin-rows)). Signing then refuses with `sa.policy_pin_missing` when the record pins no policy. A rule without a pin record stays unpinned: nothing is probed and no row is written.

```bash
stellar-agent smart-account rules add-policy \
  --account CABC...WXYZ \
  --rule-id 1 \
  --policy-address CPOL...WXYZ \
  --install-param AAAAAQ== \
  --signer-secret-env WALLET_SK
```

```bash
stellar-agent smart-account rules add-policy \
  --account CABC...WXYZ \
  --rule-id 1 \
  --kind spending-limit \
  --limit 50000000 \
  --period 17280 \
  --signer-secret-env WALLET_SK
```

```bash
stellar-agent smart-account rules add-policy \
  --account CABC...WXYZ \
  --rule-id 1 \
  --kind weighted-threshold \
  --weighted-signer-delegated GOPER...WXYZ=2 \
  --weighted-signer-webauthn my-passkey=1 \
  --threshold 2 \
  --signer-secret-env WALLET_SK
```

### `smart-account rules remove-policy`

Removes a policy from a rule by its on-chain `policy_id` (OZ `remove_policy`). Signs and submits. Testnet only.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule to remove the policy from.
- `--policy-id <U32>` (required): on-chain policy id to remove.
- `--auth-rule-id <U32>` (optional): authorizing rule id(s). Repeatable. Defaults to `--rule-id`.
- Shared: `--profile`, signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

The removal holds the lock of `--rule-id` and of every `--auth-rule-id` other than `0` from before its first read until its pins row is written. A concurrent verb on the rule, such as `signers add`, therefore runs before or after the whole removal, and neither loses the other's pin. Under the lock, whatever the policy, the wallet compares the chain with the rule's version 2 signer-set state, with the refusals of [`rules add-policy`](#smart-account-rules-add-policy). A rule without a signer-set state refuses with `sa.signer_set_missing_baseline` before any RPC. A rule with a state that is not on chain refuses from the comparison's rule read. A `--policy-id` the rule does not hold refuses with `sa.deployment_failed` after the comparison. The comparison reads every attached policy's executable through both RPC endpoints, and the wallet reads the removed policy's again to tell whether it is the simple-threshold policy. A policy whose executable cannot be read refuses with `sa.deployment_failed` when the read fails. An undecodable instance or an external reference with no live tag entry gives `sa.contract_instance_unsupported`, and endpoints that disagree give `network.rpc_divergence`. The removal signs under `--auth-rule-id`, so those rules pass the [pre-submission checks](#pre-submission-checks). The wallet sends nothing on a refusal. Remove a rule whose policy stays unreadable with `rules delete --rule-id N --auth-rule-id 0`.

**Simple-threshold policy.** When the removed policy is the simple-threshold policy, the removal records the cleared threshold. Its observed simple-threshold policy must be the removed one; otherwise the removal refuses with `sa.threshold_policy_identification_failed`. After the removal confirms, the signers must be unchanged and the threshold gone; a `SaThresholdChangedV2` row records it. A different result refuses with `sa.signer_set_diverged` naming the transaction hash, and the pin and `SaPolicyRemoved` rows are still written. [Audit row order](#audit-row-order) lists the rows of each outcome.

The wallet cannot observe a rule with two simple-threshold policies, so the signer verbs refuse it with `sa.threshold_policy_identification_failed`. Removing one of the two repairs it when the rule has a version 2 signer-set state, recorded before the rule gained its second policy. Such a rule with no state refuses with `sa.signer_set_missing_baseline`; remove it with `rules delete --rule-id N --auth-rule-id 0`. The removal requires the rule's signers to equal its state's signers before submission, else it writes a `SaSignerSetDiverged` row and refuses with `sa.signer_set_diverged`. After confirmation it records the remaining policy's threshold, with no previous threshold. Removing a policy other than the two simple-threshold policies from such a rule refuses with `sa.threshold_policy_identification_failed`, and so does a rule with three or more simple-threshold policies.

**Pin record.** When the rule has a pin record, the wallet reads it and observes the policy's hash under the rule's lock, before submission. After the removal confirms, a `SaContextRulePinsUpdatedV2` row (reason `policy_removed`) records the policy pins without the pin equal to that hash in all 32 bytes; a pin sharing only a prefix with it stays. When the policy is the rule's only policy and the record holds a single policy pin, that pin is dropped even when the policy differs from its pin. The rule then has no policy and no policy pin, and a later `rules add-policy` pins its policy afresh. Otherwise, when no pin equals the hash, the wallet writes no row. Removing the last policy under a record with two or more policy pins leaves the rule refused with `sa.pinned_policy_absent`. A `rules add-policy` authorized under rule `0` that re-pins a policy, or a reinstall of the rule, clears the refusal. When the write of that row fails, the removal returns `sa.pin_record_write_failed` with the transaction hash (see [Unwritten pin rows](#unwritten-pin-rows)).

```bash
stellar-agent smart-account rules remove-policy \
  --account CABC...WXYZ \
  --rule-id 1 \
  --policy-id 0 \
  --signer-secret-env WALLET_SK
```

### `smart-account rules list`

Enumerates the active context rules on a smart-account through an on-chain scan. Read-only; no signing. `mainnet` is accepted. Protected profiles require `--source-account <G_STRKEY>`. This is the canonical name for the enumeration; it produces the same JSON envelope as `smart-account list-rules` and takes the same flags (see [`smart-account list-rules`](#smart-account-list-rules)). Each rule's `baseline` reports its signer-set baseline in the profile's audit log; a rule reporting `none` needs one `signers list --rule-id N` before any signature under it.

```bash
# Standard testnet profile, with the default simulation source.
stellar-agent smart-account rules list --profile testnet --account CABC...WXYZ
```

### `smart-account rules get-spending-limit`

Reads an installed spending-limit policy's budget state: identifies the policy attached to `--rule-id` via wasm-hash allowlist lookup, reads its on-chain `get_spending_limit_data`, and computes the rolling-window budget snapshot. Read-only; no signing; no submission; no audit-log emission. `mainnet` is accepted.

The returned `in_window_spent` and `remaining_budget` are exact only as of
`as_of_ledger`: a point-in-time estimate, not a guarantee for a future
submission.
Forward ledger movement past that point only grows headroom (older spend entries
fall out of the rolling window), but an intervening spend shrinks it.
A later `set-spending-limit` or agent transfer can still cause
`SpendingLimitExceeded`.

Trust boundary: policy identification compares the policy WASM hashes across the
profile's primary and secondary endpoints when the profile stores a secondary.
The rule read and the budget read use the primary endpoint alone.
It is an advisory view, not a signing input.
The write verbs keep the full two-RPC consultation.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule whose spending-limit policy to read.
- `--source-account <G_STRKEY>` (required): source account for the simulation
  envelope. Any funded account on the target network works (read-only path; no
  signing).
- Shared: `--profile`, `--network`, `--rpc-url`, `--timeout-seconds`, `--output`.

Envelope:
`{ smart_account, rule_id, policy_address, spending_limit, period_ledgers, in_window_spent, remaining_budget, as_of_ledger, window_cutoff_ledger, history_entries, cached_total_spent }`.
`spending_limit`, `in_window_spent`, `remaining_budget`, and
`cached_total_spent` are decimal strings (i128, stroops), not JSON numbers,
because a raw JSON number above `2^53` cannot be represented exactly by an
`f64`-backed parser.
`cached_total_spent` is the on-chain cached total verbatim, for transparency.
It is not used to compute `in_window_spent` (the on-chain cache is not evicted
on read, so it can include entries already outside the rolling window).

```bash
stellar-agent smart-account rules get-spending-limit \
  --account CABC...WXYZ \
  --rule-id 1 \
  --source-account GABC...WXYZ
```

### `smart-account rules set-spending-limit`

Retunes an installed spending-limit policy's limit (OZ `set_spending_limit`) without resetting the rolling spend history. Signs and submits. Testnet only.

`set_spending_limit` changes only the limit; the period is
immutable once installed.
Retuning the period requires `remove-policy` followed by
`add-policy --kind spending-limit`, which resets the spend history (the OZ
contract's `install` initializes empty history).
There is no way to change the period without that reset.

Refused client-side before any network call when `--limit <= 0` (mirroring the on-chain `InvalidLimitOrPeriod` constraint). Pre-reads the current spending-limit data before submitting, both to report `old_limit` in the audit row and to fail closed early if no spending-limit policy is installed on the rule. Before signing, both RPC endpoints must return this rule. The command refuses with `network.rpc_divergence` when they disagree, and with `sa.deployment_failed` when an answer is for another rule.

Flags:

- `--account <C_STRKEY>` (required).
- `--rule-id <U32>` (required): rule whose spending-limit policy to retune. This
  rule keys the policy's storage; it does not authorize the call.
- `--auth-rule-id <U32>`: rule that authorizes the retune. Default `0` (the bootstrap rule), not `--rule-id`. The retune executes on the smart account itself. A CallContract-scoped target rule refuses that context on chain (`UnvalidatedContext`). Supply another admin-capable rule id when the bootstrap rule has been replaced. An authorizing rule other than `0` passes the [pre-submission checks](#pre-submission-checks).
- `--limit <STROOPS>` (required): new spending limit, in stroops. Must be
  positive.
- Signer-source group (see [Signer source](#signer-source)); the signer must satisfy the `--auth-rule-id` rule.
- Shared: `--profile`, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

```bash
stellar-agent smart-account rules set-spending-limit \
  --account CABC...WXYZ \
  --rule-id 1 \
  --limit 80000000 \
  --signer-secret-env WALLET_SK
```

---

<a id="smart-account-signers--signer-set-lifecycle"></a>

## `smart-account signers`: signer-set lifecycle

Manages the signer set and threshold of a context rule. All verbs take `--account <C_STRKEY>` and `--rule-id <U32>` (both required), `--profile`, `--network`, `--rpc-url`, `--secondary-rpc-url`, and `--timeout-seconds`. None of these verbs accept `--output` (passing it is rejected). The verbs that sign take the signer-source group and structurally refuse `mainnet` (see the intro).

`list` and `refresh` take no signer-source group and accept a mainnet profile: they load no signer, sign nothing, and write nothing on chain. Their optional `--source-account <G_STRKEY>` names an existing account as the source of the read simulations (`get_context_rule`, and `get_threshold` on a rule with a simple-threshold policy), and a malformed value refuses with `validation.address_invalid`. Without it, the simulations use a sentinel source and fetch no account. Their baseline, divergence, override, and pin rows still go to the local audit log. On a persisted profile they need `profile rotate-audit-key` first, and otherwise refuse with `audit.chain_key_unavailable`.

Every verb waits for the rule's lock at most `--timeout-seconds`, then refuses with `sa.auth_entry_construction_failed` at stage `rule_lock`; another verb on the same rule holds the lock while it signs and records.

**Signer-set baseline.** The audit log keeps each rule's signer-set state: a baseline row, then one state row per signer change the wallet makes. A version 2 state records every signer's full identity, an `External` signer by the SHA-256 and the length of its whole key data. It also records the rule's simple-threshold policy and threshold, or no threshold when the rule has no simple-threshold policy. A version 1 state keeps the first 16 bytes of an `External` signer's key data. Both RPC endpoints (`--rpc-url` and `--secondary-rpc-url`) read the rule, the executable of each attached policy and the threshold, and must agree; otherwise the verb refuses with `network.rpc_divergence`.

- Every signature under a rule other than `0` compares the chain with the rule's state before signing, through the [pre-submission checks](#pre-submission-checks). This covers the signer verbs, `execute`, `multicall`, authorizing rules of `rules` write verbs, and the passkey path. The wallet refuses signing under a rule whose pin record pins a verifier hash the allowlist marks revoked or retired with `sa.verifier_wasm_revoked` or `sa.verifier_wasm_retired`; no flag overrides it. A rule without a state refuses with `sa.signer_set_missing_baseline`; run `signers list --rule-id N` to record one. `signers add`, `remove`, `set-threshold`, and `batch-add` require version 2 state. So do `rules add-policy` and `rules remove-policy` for any policy, and a `migrate-verifier` removal. Version 1 refuses these operations before any RPC with `sa.signer_set_baseline_legacy`; run `signers refresh --rule-id N` once. Other signatures compare version 1 state through its version 1 projection. A changed chain writes `SaSignerSetDiverged` and refuses with `sa.signer_set_diverged`; nothing is sent.
- After the transaction confirms, both endpoints are read again at or past the confirmation ledger, and the result must be exactly the intended change. It is recorded as a `SaSignerAddedV2`, `SaSignerRemovedV2` or `SaThresholdChangedV2` row. A different result writes a `SaSignerSetDiverged` row and refuses with `sa.signer_set_diverged` naming the transaction hash.
- When the confirmed result cannot be observed within `--timeout-seconds` (stage `observe`) or the audit log does not confirm its row (stage `write`), the verb returns `sa.baseline_write_failed` with the transaction hash. The transaction stands; `signers refresh --rule-id N` records the chain state, and [`signers refresh`](#smart-account-signers-refresh) says what to do when it refuses. The same holds for the confirmed removal and add of a [`migrate-verifier`](#smart-account-migrate-verifier) pair. On a pinned rule, a confirmed `add` or `batch-add` writes its pin rows once. They follow the state row when the change is recorded, and precede the refusal when the result is not observed or not the intended change. The pin record then holds every verifier the transaction added. When the state row is not written, the pin rows are attempted and are usually refused too. When the change is recorded and the write of a pin row fails, the verb returns `sa.pin_record_write_failed` with the transaction hash (see [Unwritten pin rows](#unwritten-pin-rows)). An error the verb already returns stays, and the refused pin row is a warning in the log. After an error, `signers list` shows the ids a batch added. A record left without the added verifier's pin refuses the next signature under the rule with `sa.pinned_verifier_absent`; the same `signers refresh` pins the live verifier.

**A rule without a version 2 row.** A rule may have no signer-set state row. The exception is a rule that `signers list` or `signers refresh` recorded while it held a simple-threshold policy; that row is version 1. `rules list` reports `none` or `v1` for these rules. A non-zero rule reporting `none` needs one `signers list --rule-id N` before any signature it authorizes. This includes `execute`, `multicall`, `rules set-name`, `rules set-valid-until`, and `rules delete`. A rule reporting `v1` signs through the version 1 projection. Run `signers refresh --rule-id N` once before `signers add`, `remove`, `set-threshold`, or `batch-add`. Also refresh before `rules add-policy` or `rules remove-policy` for any policy, and before a `migrate-verifier` removal. `set-weighted-threshold`, `set-signer-weight`, and `set-spending-limit` compare version 1 state through the projection. A version 1 row cannot compare a rule that lost its simple-threshold policy or gained a contract delegate, so signing refuses. Compare the signers, the threshold and the policies of that rule on the chain with the intended state. Only if they match, record the state with `signers refresh --rule-id N --accept-divergence`.

### `smart-account signers list`

Reads the rule's signer set through both RPC endpoints and compares it with the rule's audit-log state. When the `(rule_id, account)` pair has no state, it writes a `SaSignerSetBaselinedV2` audit row to anchor future divergence detection; otherwise it writes nothing. A rule without a simple-threshold policy is baselined with no threshold. Submits no on-chain transaction, but is state-changing on the audit log. Accepts a mainnet profile. A rule holding a signer the wallet cannot decode is refused with `sa.deployment_failed` naming the signer's index, and no baseline is written. Delete such a rule with `smart-account rules delete --rule-id N` authorized by a rule the wallet can read (see [pinned-hash drift check](#pinned-hash-drift-check)).

The envelope reports `signer_count`, `threshold` (`null` when the rule has no simple-threshold policy), `snapshot_version` (`2`), the `signer_ids` with parallel `signer_kinds` and `signer_summaries` lists, and `baseline`. A `signer_kinds` entry is `delegated_ed25519`, `external` (a passkey signer included) or `delegated_contract`; a `signer_summaries` entry renders the signer's identity as first-8 hex projections. `baseline` is `none` when this call wrote the first baseline, otherwise `matched`, `diverged` or `not_comparable`. `not_comparable` reports a version 1 state the wallet cannot compare the chain with, because the rule holds a signer delegated to a contract address or has no simple-threshold policy.

```bash
stellar-agent smart-account signers list \
  --account CABC...WXYZ \
  --rule-id 0
```

### `smart-account signers refresh`

Compares the chain with the rule's audit-log state and writes a fresh `SaSignerSetBaselinedV2` audit row. Use it to re-anchor after an intentional out-of-band signer change, and to repair a rule refused with `sa.pinned_verifier_absent`. Use it once to upgrade a version 1 state, which the wallet compares with the version 1 form of the chain's signer set. State-changing on the audit log only. Accepts a mainnet profile. Same flags as `list`, including the optional `--source-account`, plus:

- `--accept-divergence`: record the chain state even when it differs from the rule's state, or when a version 1 state cannot be compared with it. Use it only after the signers, the threshold and the policies of the rule on the chain match the intended state. Without the flag, a differing set writes a `SaSignerSetDiverged` row and refuses with `sa.signer_set_diverged`, and an incomparable version 1 state refuses the same way without writing a row. With the flag, a differing set writes the `SaSignerSetDiverged` row and then the baseline, and the command prints one warning line on stderr.
- `--accept-mutable-verifier`: pin a live verifier that is mutable (admin/owner key, or an owner-managed external reference). Applies only as **Verifier pin** describes; the audit log then records `SaMutableContractOverride`, carrying the rule id.
- `--accept-unknown-verifier`: pin a live verifier whose hash is outside the verifier allowlist. Same scope; the audit log then records `SaUnknownContractOverride`, carrying the rule id.

**After `sa.baseline_write_failed`.** Run the refresh without `--accept-divergence`. A failed write can leave its complete row in the log, so the error does not prove that the log misses the change. When the refresh refuses with `sa.signer_set_diverged`, compare the signers, the threshold and the policies of the rule on the chain with the intended state. `signers list --rule-id N` shows the signers and the threshold; the read-only `get_context_rule` function of the account contract shows the policies. Only if they match, repeat the refresh with `--accept-divergence`. If they differ, another change followed yours, and it needs a review first. When the audit log refuses the refresh with `audit.tip_anchor_mismatch` because of a row that landed behind an error, [`audit reanchor`](profile-and-governance.md#audit-reanchor---profile-name---acknowledge-rollback) comes first.

**Verifier pin.** A rule whose pin record pins no verifier while the rule holds `External` signers is refused by every signature under it with `sa.pinned_verifier_absent`. The refresh repairs it once its comparison accepts the chain, with or without `--accept-divergence`. Before the baseline is written, each distinct live verifier is identified and probed as `rules create` probes one. A mutable verifier fails with `sa.verifier_mutable` and a hash outside the allowlist with `sa.verifier_wasm_not_in_allowlist` unless the matching flag is set. An unpinnable instance fails with `sa.contract_instance_unsupported` regardless, and a verifier the allowlist marks revoked or retired fails with `sa.verifier_wasm_revoked` or `sa.verifier_wasm_retired` regardless: repair such a rule with `migrate-verifier` to an allowed verifier, or remove it. A refusal writes no baseline and no pin row. After the baseline, the override rows and a `SaContextRulePinsUpdatedV2` row (reason `baseline_refreshed`) add the verifier's pin, the policy pins unchanged, and the command prints one warning line on stderr. When one of these rows is not written, the refresh returns `sa.pin_record_write_failed` without a transaction hash, and the baseline stands. Two verifier addresses whose pins are equal, in all 32 bytes of the hash and in executable reference, share one pin. Live verifiers whose pins differ refuse with `sa.multiple_pinned_hashes_unsupported` before the baseline or any pin row is written, since a rule is pinned to one verifier. Recover by deleting the rule with `rules delete --rule-id N --auth-rule-id 0`, or by reinstalling it. A record that already pins a verifier is left as it is while the rule holds `External` signers, whatever the live verifier runs, and a rule without a pin record gets none. A rule with no `External` signer whose record pins one verifier loses that pin, since such a pin protects nothing. After the baseline, a `SaContextRulePinsUpdatedV2` row (reason `baseline_refreshed`) records the record without a verifier pin, the policy pins unchanged.

The envelope reports `signer_count`, `threshold` (`null` without a simple-threshold policy), `snapshot_version`, `previous_baseline` (`none`, `matched`, `diverged` or `not_comparable`) and `verifier_pinned` (`true` when the refresh pinned the live verifier). A rule holding a signer the wallet cannot decode cannot be re-anchored: `refresh` refuses it like `list`, with the signer's index in the reason.

```bash
stellar-agent smart-account signers refresh \
  --account CABC...WXYZ \
  --rule-id 0
```

### `smart-account signers add`

Adds one signer to a rule (OZ `add_signer`). Signs and submits. Testnet only. The per-rule signer cap (15) is checked before submission via a `get_rule` pre-fetch; a sixteenth signer is refused as `validation.context_rule_caps_exceeded`. Returns the `new_signer_id`.

Exactly one of the following signer-source forms is required (mutually exclusive group):

- `--signer-delegated <G_STRKEY>` (alias `--new-signer`): a delegated ed25519 signer.
- `--signer-ed25519 <HEX_PUBKEY_64>`: a first-class external Ed25519 signer: the raw 32-byte public key, hex-encoded. The recommended signer shape for an autonomous agent's own key: see [Agent delegation](../agent-delegation.md). Optional `--verifier <C_STRKEY>` overrides the verifier contract; when omitted it resolves from the verifier registry's registered Ed25519 verifier for the target network (deploy one via `smart-account deploy-ed25519-verifier`), failing closed if none is registered.
- `--signer-external <C_STRKEY>`: a custom external-verifier signer with caller-supplied key data. Requires `--signer-key-data <HEX>`. `--signer-ed25519` is the typed equivalent for the Ed25519 verifier specifically and produces the identical on-chain signer entry.
- `--signer-webauthn <CREDENTIAL_NAME>`: a passkey signer resolved from the profile's passkey registry; the verifier address is read from the verifier registry. Stored metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a 1-to-191-byte credential id (at most 256 bytes combined). Malformed entries refuse as `validation.address_invalid` before the audit writer and signer load.

Plus:

- `--signer-key-data <HEX>`: raw hex key-data for an external signer; required with, and only valid with, `--signer-external`.
- `--accept-mutable-verifier`: pin a new verifier that is mutable (admin/owner key, or an owner-managed external reference). Applies only as described under "Pin record" below; the audit log then records `SaMutableContractOverride`, carrying the rule id, after the add confirms; a refused add writes none.
- `--accept-unknown-verifier`: pin a new verifier whose hash is outside the verifier allowlist. Same scope; the audit log then records `SaUnknownContractOverride`, carrying the rule id, after the add confirms.
- Shared: `--profile`, signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`.

The add first compares the target rule with its version 2 state under its lock. It then passes the [pinned-hash drift check](#pinned-hash-drift-check) before signing under `--rule-id`.

**Pin record.** When the new signer is `External` (`--signer-ed25519`, `--signer-external`, `--signer-webauthn`) and the rule has a pin record, the add keeps the record in step with the rule's verifiers. Before submission, a verifier address the rule does not already use is identified and probed as `rules create` probes one. A hash outside the allowlist fails with `sa.verifier_wasm_not_in_allowlist` and a mutable contract with `sa.verifier_mutable` unless the matching flag above is set. An unpinnable instance fails with `sa.contract_instance_unsupported` regardless, and a hash the allowlist marks revoked or retired fails with `sa.verifier_wasm_revoked` or `sa.verifier_wasm_retired` regardless. After the add confirms, a `SaContextRulePinsUpdatedV2` row (reason `signer_added`) records the verifier pins, one per distinct pin, in full hash and executable reference, whether or not the resulting state is then recorded. A signer on a verifier the rule already uses, or on a new verifier whose pin equals a recorded pin, leaves them unchanged. A signer on a new verifier with another pin appends its pin. A record with two verifier pins is refused by every checked signing verb with `sa.pin_check_unavailable` (inner code `sa.multiple_pinned_hashes_unsupported`), the same outcome as a rule installed with two verifiers. When the rule has no `External` signer, [`signers refresh`](#smart-account-signers-refresh) removes the record's sole verifier pin and its reference before the add, as after a `migrate-verifier` pair whose repoint was not written. The policy pins, the policy references and the override flags stay as they are. When a pin row is not written, the add returns `sa.pin_record_write_failed` with the transaction hash (see [Unwritten pin rows](#unwritten-pin-rows)). A rule without a pin record stays unpinned and no pin row is written. Every new verifier is still observed before submission, so on such a rule the add can refuse with `sa.verifier_wasm_revoked`, `sa.verifier_wasm_retired`, `sa.contract_instance_unsupported`, `network.rpc_divergence` or `sa.deployment_failed`, and the pin record stays absent.

```bash
stellar-agent smart-account signers add \
  --account CABC...WXYZ \
  --rule-id 0 \
  --signer-delegated GNEW...WXYZ \
  --signer-secret-env WALLET_SK
```

```bash
stellar-agent smart-account signers add \
  --account CABC...WXYZ \
  --rule-id 1 \
  --signer-ed25519 3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29 \
  --signer-secret-env WALLET_SK
```

### `smart-account signers remove`

Removes a signer by its on-chain id (OZ `remove_signer`). Signs and submits. Testnet only. Refused (with a safe-ordering hint) if removing the signer would drop `signer_count` below `threshold`: lower the threshold first, then remove. A rule whose policies include no simple-threshold policy, such as a weighted-threshold rule, refuses with `sa.threshold_policy_identification_failed` before submission. Another policy decides which signers suffice there. A rule without any policy has no threshold to check.

Extra flag:

- `--signer-id <U32>` (required): the on-chain signer id to remove, from `smart-account signers list`.

```bash
stellar-agent smart-account signers remove \
  --account CABC...WXYZ \
  --rule-id 0 \
  --signer-id 2 \
  --signer-secret-env WALLET_SK
```

### `smart-account signers set-threshold`

Changes the rule's signing threshold via the threshold-policy contract's `set_threshold`. Signs and submits. Testnet only. The threshold-policy contract is the attached policy whose executable hash is in the simple-threshold allowlist. A rule with none refuses with `sa.threshold_policy_not_installed`, and a rule with more than one with `sa.threshold_policy_identification_failed`.

Extra flag:

- `--new-threshold <U32>` (required): the new threshold. There is no `--auth-rule-id` override on this verb; the authorizing rule is `--rule-id`.

```bash
stellar-agent smart-account signers set-threshold \
  --account CABC...WXYZ \
  --rule-id 0 \
  --new-threshold 2 \
  --signer-secret-env WALLET_SK
```

### `smart-account signers set-weighted-threshold`

Changes a rule's weighted-threshold policy's `threshold` (OZ `set_threshold` on the weighted-threshold policy contract). Signs and submits. Testnet only. The policy is identified by wasm-hash allowlist lookup (a separate allowlist from the simple threshold-policy's: the two kinds never cross-identify); zero or multiple matches refuse with the typed `sa.weighted_threshold_not_installed` / `sa.weighted_threshold_policy_identification_failed`. Refused after the policy, rule, and weight reads, before signing and submission, when the new threshold is `0` or exceeds the checked sum of current signer weights. Before signing, both RPC endpoints must return this rule. The command refuses with `network.rpc_divergence` when they disagree, and with `sa.deployment_failed` when an answer is for another rule.

Extra flags:

- `--new-threshold <U32>` (required).
- `--auth-rule-id <U32>` (optional): rule that authorizes the change. Defaults to `--rule-id`: a weighted policy commonly sits on a Default-scoped rule that self-authorizes. Pass an explicit admin-capable rule id when `--rule-id` names a CallContract- or CreateContract-scoped rule: a scoped rule cannot validate the `execute` auth context and can never authorize its own retune (the same constraint documented for `rules set-spending-limit`). An authorizing rule other than `0` has its signer-set baseline checked before signing (see [pre-submission checks](#pre-submission-checks)).

```bash
stellar-agent smart-account signers set-weighted-threshold \
  --account CABC...WXYZ \
  --rule-id 1 \
  --new-threshold 2 \
  --signer-secret-env WALLET_SK
```

### `smart-account signers set-signer-weight`

Changes one signer's weight in a rule's weighted-threshold policy (OZ `set_signer_weight`). Signs and submits. Testnet only. Refused client-side when the adjusted weight sum (current sum minus the target signer's old weight plus the new weight) would fall below the current threshold. Before signing, both RPC endpoints must return this rule. The command refuses with `network.rpc_divergence` when they disagree, and with `sa.deployment_failed` when an answer is for another rule.

Exactly one of the following identifies the target signer (mutually exclusive group):

- `--signer-delegated <G_STRKEY>`: a delegated ed25519 signer.
- `--signer-ed25519 <HEX_PUBKEY_64>`: a first-class external Ed25519 signer; optional `--verifier <C_STRKEY>` override. Validates hex encoding and 32-byte key length before resolving or parsing the verifier.
- `--signer-external <C_STRKEY>`: a custom external-verifier signer; requires `--signer-key-data <HEX>`.
- `--signer-webauthn <CREDENTIAL_NAME>`: a passkey signer resolved from the profile's passkey registry. Stored metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a 1-to-191-byte credential id (at most 256 bytes combined). Malformed entries refuse as `validation.address_invalid` before the audit writer and signer load.

Plus:

- `--new-weight <U32>` (required): the target signer's new weight.
- `--auth-rule-id <U32>` (optional): same default-to-`--rule-id` / scoped-rule override rule as `set-weighted-threshold`. An authorizing rule other than `0` has its signer-set baseline checked before signing (see [pre-submission checks](#pre-submission-checks)).

```bash
stellar-agent smart-account signers set-signer-weight \
  --account CABC...WXYZ \
  --rule-id 1 \
  --signer-delegated GTARGET...WXYZ \
  --new-weight 2 \
  --signer-secret-env WALLET_SK
```

### `smart-account signers batch-add`

Adds several signers to a rule in one transaction (OZ `batch_add_signer`). Signs and submits. Testnet only. Refused client-side if the batch is empty, or if `current_signer_count + batch_len` would exceed the per-rule signer cap (15). Emits one `SaSignerAddedV2` audit row per signer. Returns `new_signer_ids`, grouped by kind (`--signer-delegated`, then `--signer-webauthn`, then `--signer-ed25519`) and in input order within each kind: each entry is the id the chain assigned to that signer. A rule without a simple-threshold policy accepts a batch.

Flags (each repeatable, any combination, at least one signer required across all three):

- `--signer-delegated <G_STRKEY>`: one Delegated (ed25519) signer per occurrence.
- `--signer-webauthn <CREDENTIAL_NAME>`: one WebAuthn passkey signer (resolved from the profile's passkey registry) per occurrence. Stored metadata must decode from unpadded base64url to a 65-byte key starting with `0x04` and a 1-to-191-byte credential id (at most 256 bytes combined). Malformed entries refuse as `validation.address_invalid` before the audit writer and signer load.
- `--signer-ed25519 <HEX_PUBKEY_64>`: one first-class External-Ed25519 signer per occurrence; `--verifier <C_STRKEY>` (optional) overrides the verifier used for all `--signer-ed25519` entries in the call. Each entry validates its hex encoding and 32-byte length before resolving or parsing its verifier, in input order.
- `--accept-mutable-verifier`, `--accept-unknown-verifier`: as on `signers add`.

The batch keeps the rule's pin record in step as `signers add` does (see "Pin record" there). Each distinct new verifier address the rule does not use is probed before submission. After confirmation, one `SaContextRulePinsUpdatedV2` row (reason `signer_added`) records the resulting verifier pins.

```bash
stellar-agent smart-account signers batch-add \
  --account CABC...WXYZ \
  --rule-id 1 \
  --signer-delegated GNEW1...WXYZ \
  --signer-ed25519 3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29 \
  --signer-webauthn my-passkey \
  --signer-secret-env WALLET_SK
```

---

## `smart-account execute`

Submits one `CallContract` invocation against an external contract, authorized
by a named context rule and signed by an External-Ed25519 rule signer, with a
separate fee-paying envelope signer.
This is the delegation surface: an agent holding only its own ed25519 seed
submits a call through its scoped rule.
See [Agent delegation](../agent-delegation.md) for the full walkthrough.
Signs and submits.
The command refuses mainnet and protected testnet before any RPC call or key access.

Before signing, `execute` sizes the call as an unvalued contract call. A value rule matching `stellar_smart_account_execute` without `allow_opaque_signing` refuses it with `policy.deny.unsizable_value_effect`.

Count limits charge the call as one intent. The charge stays from the first signer call on, a failed call included.

Two distinct signers participate (neither is the other):

- The **rule signer** (`--rule-signer-ed25519-secret-env`) authorizes the smart-account call. It is the agent's own key; it never needs a funded classic account.
- The **fee-payer signer** (`--signer-secret-env` / `--sign-with-ledger`, the standard [signer source](index.md#signer-source) group) pays the transaction fee and signs the envelope.

Flags:

- `--account <C_STRKEY>` (required): the smart account whose rule authorizes the call (`auth_address`).
- `--contract <C_STRKEY>` (required): the external target contract (`target_contract`). For most delegated calls this differs from `--account`.
- `--function <NAME>` (required): the contract function to invoke.
- `--arg <SCVAL_BASE64>`: one standard-base64 XDR `ScVal` argument, in call order. Repeatable. The arguments undergo a bounded XDR decode (depth 500, length bounded by the argument's own encoded length) and are canonically re-encoded for submission. A value that fails decoding is refused as `validation.xdr_argument_malformed`, naming its argument index, starting at 0.
- `--auth-rule-id <U32>` (required): authorizing rule id(s). Repeatable, with no default. The delegation call names a specific scoped rule. A default bootstrap rule (`[0]`) could authorize against the wrong rule or produce an on-chain refusal that hides the caller's mistake.
- `--rule-signer-ed25519-secret-env <VAR>` (required): environment variable holding the rule signer's S-strkey seed.
- `--expect-rule-signer <64_HEX>`: fail closed, before any signing, if the seed-derived public key differs from this value. Surfaces a misconfigured environment variable before any signing.
- `--verifier <C_STRKEY>`: Ed25519-verifier contract override. Omitted, it resolves from the verifier registry (populated by `smart-account deploy-ed25519-verifier`), failing closed if none is registered.
- Shared: `--profile`, fee-payer signer-source group, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output`.

The smart account authorizes the named call alone. The simulated authorization must have that call as its root, with the same contract, function, and arguments, and no sub-invocations. A target whose call needs further authorization from the smart account, such as a contract that moves the account's tokens on its behalf, refuses with `simulation.divergence.auth_contexts` before anything is signed. A call on the token itself, such as the `transfer` below, needs none.

On success the envelope carries `status: "submitted"`, `contract`, `function`, `arg_count`, `auth_rule_ids`, `rule_signer_pubkey_first8` (never the full key or seed), `verifier_address`, and `tx_hash`. On-chain refusals (spending-limit cap, scope mismatch, expired rule) surface through the same typed `SaError` wire codes and message annotations (for example `[OZ:SpendingLimitExceeded]`, `[OZ:UnvalidatedContext]`) every other smart-account write verb renders. A refusal carries the contract error and, for a code in the known-code table, its OZ name, for example `Error(Contract, #3221) [OZ:SpendingLimitExceeded]`. The code is the one the simulation's event-log order names first. It is shown only when an `error` diagnostic event of the invoked contract, or of a smart account the auth entries name, carries it. Unknown codes remain numeric, including `Error(Contract, #3213)`. Otherwise the message carries the top-level error, for example `Error(Auth, InvalidAction)`, or a reason that error names without a code, such as `[OZ:ContextRuleNotFound]`. The wire code and the timelock failure label are the same in both cases.

Before anything is simulated or signed, every `--auth-rule-id` other than `0` goes through the [pre-submission checks](#pre-submission-checks) against the profile's audit log. The checks read through the same endpoints as the submission. A version 1 authorizing rule compares through its projection. Its own refusals are `sa.threshold_policy_not_installed`, `sa.threshold_policy_identification_failed`, and `sa.deployment_failed`.

This example also reads the agent's seed from `AGENT_SK` (see [Pass a secret seed](../getting-started.md#pass-a-secret-seed)). Run this line on its own, paste the agent's seed when prompted, and press Enter:

```bash
printf 'AGENT_SK seed: ' && read -rs AGENT_SK && echo && export AGENT_SK
```

```bash
stellar-agent smart-account execute \
  --account CABC...WXYZ \
  --contract CTOK...WXYZ \
  --function transfer \
  --arg AAAAEgAAAAA... \
  --arg AAAAEgAAAAA... \
  --arg AAAACgAAAAA... \
  --auth-rule-id 3 \
  --rule-signer-ed25519-secret-env AGENT_SK \
  --signer-secret-env WALLET_SK
unset AGENT_SK
```

No MCP tool exposes this verb; see [MCP: why there is no agent-facing execute tool](../mcp.md#why-there-is-no-agent-facing-execute-tool).

---

## `smart-account multicall`

Submits an atomic multicall bundle (1 to 50 invocations) through the registered multicall router contract for the target network. Signs and submits. The router address is resolved from the local registry (`<canonical_data_root>/networks.toml`). Mainnet and protected testnet refuse before any registry, writer or signer access. A signer source is required.

Spending capacity is charged before smart-account authorization signing. A failed re-simulation keeps that charge, and the final transaction reuses it without charging the bundle twice.

Each `--invocation` has the form `<target>:<fn>:<json-args>`. The target is a contract C-strkey, the function is a Soroban symbol, and the arguments are a JSON array.

The four argument forms are an integer (`I128`), a string (`String`), `null` (`Void`), and `{"scval": "<base64 XDR ScVal>"}`. The object has exactly that one member. Its string contains standard-base64 XDR and decodes under untrusted-input limits. Ledger-only values, other objects, booleans and nested JSON arrays are refused. Use the `scval` form for an `Address`, including the wallet sender and recipient of a transfer. Strings remain strings.

For a wallet transfer, pass `[{"scval": "<wallet Address XDR>"}, {"scval": "<recipient Address XDR>"}, 30]` as the transfer arguments. The placeholders represent standard-base64 `ScVal::Address` encodings.

Flags:

- `--smart-account <C_STRKEY>` (required): the smart-account executing the bundle.
- `--rule-id <U32>` (required): the context rule authorizing the bundle.
- `--invocation <TARGET:FN:JSON_ARGS>` (required, repeatable, 1 to 50): one invocation descriptor. More than 50 values are refused as `validation.bundle_too_large`.
- `--secondary-rpc-url <URL>`: secondary RPC for cross-verification and the ledger witness. Resolved from the flag, else the profile's `secondary_rpc_url`, else `smart_account.ledger_witness_unavailable`. The ledger-observation limits are in [Pre-submission checks](#pre-submission-checks).
- `--fee <STROOPS>`: per-op base fee in stroops (default 100). The transaction bids this fee for inclusion, and the simulated resource fee is added to it. Unlike the deploy verb, `auto[:pNN]` is rejected here.
- Signer-source flags are required (one of `--signer-secret-env` or `--sign-with-ledger`); `--account-index <INDEX>` defaults to `0`.
- Shared: `--profile`, `--network`, `--rpc-url`, `--timeout-seconds`.

A `--rule-id` other than `0` goes through the [pre-submission checks](#pre-submission-checks) before the bundle is simulated; a refusal surfaces as `sa.multicall_failed` at phase `policy_gate`, naming the inner code and its reason. A simulated authorization tree that holds a call outside the bundle refuses before anything is signed, as `sa.multicall_failed` at phase `sign` naming `simulation.divergence.auth_contexts`. When both endpoints agree on the unsigned simulation, a base fee or simulated resource fee above the [limit for a call](#pre-submission-checks) refuses as `sa.multicall_failed` at phase `simulate` naming `sa.deployment_failed`. When they disagree, the bundle refuses first at phase `rpc_divergence`.

The policy gate values the encoded calls the transaction carries. A `transfer(Address from, Address to, i128 amount)` with the smart account as `from` counts against value criteria and bundle caps in the called contract's token. The destination is `to`, which can be an account or contract.

Every other call is unsizable. A matched per-call value criterion refuses it with audit code `multicall.unsizable_value_effect` unless the rule sets `allow_opaque_signing = true`. Value-summing bundle caps always refuse generic calls. `minimum_reserve` requires an account view that bundle evaluation does not supply, so it fails closed even with the opaque exemption. `counterparty_allowlist` also fails closed when its legacy path lacks a destination.

A bundle can target the smart account's own entrypoints, including `add_signer`, through the typed argument form. Such self-calls bypass manager install probes. A rule installed by a self-call has no pin record, so its signing is not status-checked until a pin record exists. `signers refresh` refuses to pin a revoked or retired verifier, so such a rule is repaired by `migrate-verifier` or removal.

Multicall requires `policy.engine = "v1"` and evaluates the selected profile's signed policy with persisted window state. Match `wallet_multicall` or `*`; `wallet_multicall` is this CLI command's policy identifier.

Only an allow decision submits the bundle. The policy refusals are:

- A Noop profile refuses with `policy.engine_required` before the command acquires the audit writer; its message names multicall and `policy.engine = "v1"`.
- A V1 policy that cannot be loaded or verified, and an unknown engine kind, refuse with `policy.engine_unavailable`.
- Policy-gate refusals render `sa.multicall_failed` at phase `policy_gate` and write an `SaMulticallBundleDenied` audit row; the command sends nothing.
- A matching deny rule records audit code `multicall.explicit_rule_deny`; a persisted bundle-rate limit records `multicall.rate_limit_exceeded`.
- A `require_approval` rule records audit code `multicall.approval_required`. The reason names the approval requirement and states that this submission path has no approval route.
- Any other non-allow decision records audit code `multicall.unexpected_decision`.

```bash
stellar-agent smart-account multicall \
  --smart-account CABC...WXYZ \
  --rule-id 0 \
  --invocation 'CAPP...WXYZ:record:["invoice-42",1000000]' \
  --secondary-rpc-url https://rpc2.example \
  --signer-secret-env WALLET_SK
```

---

## Infrastructure and timelock verbs

Deploy-time, registry-management, migration, and upgrade-timelock operations that sit alongside the context-rule and signer lifecycle.

### `smart-account deploy-webauthn-verifier`

Deploys the OpenZeppelin WebAuthn-verifier WASM and records its address in the verifier registry (`<canonical_data_root>/networks.toml`). Idempotent: if the registry already holds an entry for the target network with the same WASM hash, it returns `status: "already_deployed"` with no RPC traffic. Signs and submits unless `--dry-run`. Testnet only.

Exactly one deployer source is required (mutually exclusive group): `--deployer-secret-env <VAR>` or `--sign-with-ledger`.

Flags:

- `--deployer-secret-env <VAR>`: env-var name holding the deployer S-strkey.
  Mutually exclusive with `--sign-with-ledger`.
- `--sign-with-ledger`: use a connected Ledger as the deployer.
- `--profile <NAME>`: see [Profile](index.md#profile).
- `--account-index <INDEX>`: Ledger BIP-44 index. Default `0`.
- `--network <NETWORK>`: optional assertion that must match the profile chain.
- `--rpc-url <URL>`: optional standard-testnet override; absent uses the profile endpoint.
- `--fee <STROOPS|auto[:pNN]>` (optional): selects the base fee per operation; [Shared flags](stellar-ops.md#shared-flags) lists accepted integers and percentiles.
  Without this flag, the base is 100 stroops, regardless of the profile fee.
  Simulation adds the Soroban resource fee to that base.
  The wallet signs no upload or deployment whose base fee or simulated resource fee exceeds 100,000,000 stroops (10 XLM).
- `--timeout-seconds <SECONDS>`: default `60`.
- `--output <FORMAT>`: `json` (default) or `table`.
- `--dry-run`: derive the verifier address with no network access or signing;
  returns `status: "dry_run"`.

This example reads the deployer seed from `DEPLOYER_SK`; set it as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows, and unset it after the command.

```bash
stellar-agent smart-account deploy-webauthn-verifier --deployer-secret-env DEPLOYER_SK
```

### `smart-account deploy-ed25519-verifier`

Deploys the OpenZeppelin Ed25519-verifier WASM and records its address in the
verifier registry.
Same idempotency, signer modes, and flags as `deploy-webauthn-verifier` above.
This is the verifier bootstrap for first-class external Ed25519 signers
(`smart-account signers add --signer-ed25519`).
See [Agent delegation](../agent-delegation.md).

This example reads the deployer seed from `DEPLOYER_SK`; set it as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows, and unset it after the command.

```bash
stellar-agent smart-account deploy-ed25519-verifier --deployer-secret-env DEPLOYER_SK
```

### `smart-account deploy-spending-limit-policy`

Deploys the OpenZeppelin spending-limit-policy WASM and records its address in the verifier registry. Same idempotency, signer modes, and flags as `deploy-webauthn-verifier` above. The policy is a per-network singleton: one deployed instance serves every account and context rule on the network, so this only needs to run once per network. Attach the deployed policy to a rule via [`smart-account rules add-policy --kind spending-limit`](#smart-account-rules-add-policy).

This example reads the deployer seed from `DEPLOYER_SK`; set it as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows, and unset it after the command.

```bash
stellar-agent smart-account deploy-spending-limit-policy --deployer-secret-env DEPLOYER_SK
```

### `smart-account deploy-policy`

Deploys any one of the three OpenZeppelin policy contracts through a single verb, selected by `--kind`. Same idempotency (`status: "already_deployed"` on a repeat run with the same deployer, no RPC traffic), signer modes, and shared flags as `deploy-webauthn-verifier` above. Each kind uses its own salt-domain prefix, so different kinds deployed by the same deployer on the same network derive different addresses. This is the recommended entry point for deploying any policy; `deploy-spending-limit-policy` deploys the same spending-limit policy as `deploy-policy --kind spending-limit`.

Extra flag:

- `--kind <simple-threshold|spending-limit|weighted-threshold>` (required):
  which policy contract to deploy.
  - `simple-threshold`: signer-count-based threshold policy. Attach via
    [`rules add-policy --kind simple-threshold`](#smart-account-rules-add-policy).
  - `spending-limit`: rolling-window spending-limit policy. Attach via
    [`rules add-policy --kind spending-limit`](#smart-account-rules-add-policy).
  - `weighted-threshold`: weighted-signer quorum policy. Attach via
    [`rules add-policy --kind weighted-threshold`](#smart-account-rules-add-policy);
    tune via
    [`signers set-weighted-threshold`](#smart-account-signers-set-weighted-threshold)
    / [`signers set-signer-weight`](#smart-account-signers-set-signer-weight).

This example reads the deployer seed from `DEPLOYER_SK`; set it as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows, and unset it after the command.

```bash
stellar-agent smart-account deploy-policy \
  --kind weighted-threshold \
  --deployer-secret-env DEPLOYER_SK
```

### `smart-account migrate-verifier`

Builds and optionally executes a plan that moves all `External` signers from one verifier to another across every context rule on a smart-account. Dry-run is read-only and renders the plan as JSON; without `--dry-run` it signs and submits `remove_signer` / `add_signer` pairs. On mainnet and protected testnet, only the read-only dry run is available. It loads no signer and also works while halted.

Pre-flight gates (fail-closed): the destination verifier hash must be in the allowlist, its audit status must be `Audited`, `Provisional`, or `Unaudited`, and the destination contract must be immutable.

The plan reads every active rule's signer set in full. A rule holding a signer the wallet cannot decode refuses the whole plan, dry-run included, with `sa.verifier_migration_failed` at phase `plan_build`; the reason names the rule, the signer's index and why it does not decode. Delete that rule (see [pinned-hash drift check](#pinned-hash-drift-check)), then migrate.

Each pair runs under the migrating rule's lock as two checked signer mutations; the lock is held from the removal's comparison to the pair's last row, and released between two pairs.

1. The removal compares the rule with its newest [signer-set state](#smart-account-signers--signer-set-lifecycle), which must be version 2. A rule without one refuses with `sa.signer_set_missing_baseline`, a version 1 state with `sa.signer_set_baseline_legacy`, both before any RPC, and a changed chain with `sa.signer_set_diverged`.
2. The pair's plan is checked against the compared set before anything is sent. The signer must still hold an `External` identity on the rule, and the add must restore its key data on the destination verifier; otherwise the pair refuses with `sa.verifier_migration_failed` at phase `plan_build`.
3. The removal's preconditions are checked, as `signers remove` checks them (below).
4. The removal is sent. The confirmed rule must be the compared set without the signer, and is recorded as `SaSignerRemovedV2`.
5. On a rule with a pin record, a `SaContextRulePinsUpdatedV2` row (reason `verifier_migrated`) names the destination verifier's full hash as the rule's verifier pin, with the policy pins unchanged. A rule without a pin record stays unpinned, and a record that already names the destination alone, compared in all 32 bytes, is not rewritten. A rule whose pin record holds eight-byte hash prefixes refuses with `sa.wasm_pin_incomplete` before its removal is sent. When this row is not written, or the pin record cannot be read, the pair stops with `sa.pin_record_write_failed` and its pending add.
6. The add compares the rule with the removal's row. Its simulated return value must be a signer id before it is signed. The confirmed rule must hold the removed key data on the destination under that id, every other signer and the threshold unchanged, and is recorded as `SaSignerAddedV2`.
7. `SaVerifierMigrated` records the pair.

Signer verbs and every other signature under a migrated rule then compare against the add's row; no refresh is needed. Both transactions of each pair sign under the migrating rule. The [pinned-hash drift check](#pinned-hash-drift-check) runs on that rule's policies, refusing with `sa.policy_hash_drift`, `sa.pinned_policy_absent`, `sa.policy_pin_missing` or `sa.pin_check_unavailable`. It skips the rule's verifiers: the migration's gates already vetted the destination, and the source verifier may be the drifted contract being replaced.

The removal's preconditions refuse before anything is sent:

- `sa.threshold_unreachable`: the rule's threshold equals its signer count, a 1-of-1 rule included. Each pair signs under the migrating rule with the source key alone, so that key must be a Delegated signer of the rule, and the rule's threshold must stay reachable after the removal. `add_signer` signs under the target rule alone, so no other rule can add a signer to it. Delete such a rule with `rules delete --rule-id <N> --auth-rule-id 0` and install it again with the destination verifier. Running `signers add` for the destination first and `signers remove` second is no alternative: on a pinned rule the add appends a second verifier pin, and the removal then refuses with `sa.pin_check_unavailable`.
- `sa.threshold_policy_identification_failed`: the rule has policies and none is the simple-threshold policy. A weighted policy keys its weights by signer value, and the restored signer on the new verifier would hold none.

**Partial failure.** A pair that stops after its removal was sent returns the add that completes it as `pending_add`, and the command prints the line that completes it on stderr, before the JSON envelope. A re-run of `migrate-verifier` does not find a removed signer, since the planner matches the signers the rule holds; it migrates the signers no pair has started. The printed `signers add` carries the signer-source, `--profile`, `--network` and `--timeout-seconds` flags of the invocation. The printed `signers refresh` signs nothing and carries the same flags without the signer source. Add the `--rpc-url` and `--secondary-rpc-url` flags of the invocation yourself: the output never echoes an endpoint URL, since one can carry a credential. A second line on stderr names the endpoint flags to add. The cases, decided on the pair's error:

- The removal confirmed and was recorded, and the add failed: `run: stellar-agent smart-account signers add --account <C> --rule-id <N> --signer-external <C_DEST> --signer-key-data <HEX> ...`.
- The removal confirmed, and the write of its state row or its pin row failed (`sa.baseline_write_failed`, `sa.pin_record_write_failed`), or the signers differ from the recorded state (`sa.signer_set_diverged`). The divergence carries the removal's hash when the confirmed removal left another state, and no hash when the chain changed between the two steps. The line is `run: stellar-agent smart-account signers refresh --account <C> --rule-id <N> ..., then:` the `signers add`. The refresh drops the one verifier pin of a rule without an `External` signer, and the add pins the destination. A record with more than one verifier pin keeps its pins, and signing refuses with `sa.pin_check_unavailable`; reinstall such a rule through another rule such as rule `0`.
- The removal's outcome is unknown (`submission.tx_timeout`, `submission.tx_already_submitted` or `submission.hash_mismatch`, with `remove_confirmed: false`): once the removal is confirmed, run the refresh, then the `signers add`. A re-run of `migrate-verifier` that finds an empty plan means the removal landed, and the refresh then the printed add complete the pair. If the removal is not found, re-run `migrate-verifier`.
- The add's outcome is unknown (`add_tx_hash` set): once the add is confirmed, run the refresh. If the add is not found, run the `signers add`.

The printed refresh is the same in every case and never carries `--accept-divergence`, because no error proves that the log misses the removal. When it refuses with `sa.signer_set_diverged`, compare the signers, the threshold and the policies of the rule on the chain with the intended state. That state is the rule without the removed signer, and with the added signer once the add is confirmed; the threshold and the policies are unchanged. Only if they match, repeat the refresh with `--accept-divergence`. The printed line says so, and so do the JSON messages of `sa.baseline_write_failed` and `sa.signer_set_diverged`. [`signers refresh`](#smart-account-signers-refresh) covers an audit log that refuses first.

A pair that stops before its removal was sent prints no line: nothing changed on chain. A pair whose add confirmed returns no pending add; its error names the refresh.

A pair repoints the rule's pin record to the destination once its removal was sent. When that write fails, check the record with `rules verify-pins` (see [Unwritten pin rows](#unwritten-pin-rows)). On a rule with several affected signers, a signing under the rule refuses with `sa.verifier_hash_drift` while the record names the destination and a signer is still on the source verifier. The pairs themselves skip the verifier check. The printed `signers add` of a failed pair on such a rule is refused the same way. Its line therefore names `re-run migrate-verifier for the remaining signers of rule <N>` after the repair step (the refresh, or the wait for an unknown outcome) and before the `signers add`. The re-run compares the rule with its newest state row, so it follows the refresh. After a removal with an unknown outcome that is not found on chain, the source signer is still live. While the record names the destination, every signing under the rule refuses with `sa.verifier_hash_drift` until `migrate-verifier` is re-run, which finds the signer on the source verifier and completes the pair.

The plan and result envelopes carry `from_hash` and `to_hash`, and each affected rule and step its `current_hash`, as full code hashes of 64 lowercase hex characters. The result envelope lists, for each step, `key_data_hex` (the key data its add restores, so the step's `signers add` can be rebuilt from the plan), the submitted hashes and, for a completed pair, `new_signer_id`. `failed_step_remove_tx_hash` names a confirmed removal of the failed pair. `pending_add` carries `rule_id`, `signer_id`, `to_verifier_address`, `key_data_hex`, `remove_tx_hash`, `remove_confirmed`, `add_tx_hash` (an add with an unknown outcome) and `recovery_command`.

Flags:

- `--account <C_STRKEY>` (required): smart-account to migrate.
- `--from <HASH_HEX>` (required): 64-char hex SHA-256 of the source verifier WASM; only `External` signers whose verifier matches are included.
- `--to <C_STRKEY>` (required): destination verifier contract.
- `--dry-run`: plan only, no transactions submitted.
- Shared: `--profile`, signer-source group (required for submit, not for dry-run), `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`.

```bash
stellar-agent smart-account migrate-verifier \
  --account CABC...WXYZ \
  --from 678006909b50c6c365c033f137197e910d8396a2c68e9281327a2ed7dbf4b27a \
  --to CNEW...WXYZ \
  --dry-run
```

### `smart-account list-verifiers`

An entry's status controls the signer and rule commands' install refusals and every signing path's refusal under a rule pinned to that hash. No override admits a revoked or retired verifier.

Enumerates the compile-time verifier allowlist with its audit-status taxonomy. Read-only; no network calls, no signing. The only flag is `--output <FORMAT>` (`json` default; `table` supported).

```bash
stellar-agent smart-account list-verifiers --output table
```

### `smart-account list-rules`

Enumerates the active context rules on a smart-account by scanning the on-chain `[0, max_scan_id)` rule-id space and returning each active rule in `rule_id` order. Read-only; no signing. `mainnet` is accepted. Protected profiles require `--source-account <G_STRKEY>` as described below. This is the alias backing `smart-account rules list`; both produce the same envelope.

Flags:

- `--account <C_STRKEY>` (required): smart-account to query.
- `--source-account <G_STRKEY>` (optional): simulation source account. Protected profiles, including protected testnet, require an explicit source. Standard testnet defaults to the interop deployer. Supplied values must be exact G-strkeys. Missing protected or invalid sources refuse with `validation.address_invalid` before audit opening and RPC work. The account is never debited.
- `--rpc-url <URL>`: optional standard-testnet override; absent uses the profile endpoint. Protected profiles refuse the flag.
- `--secondary-rpc-url <URL>`: on standard testnet, accepted, logged with a warning, and ignored; `list-rules` reads through the primary endpoint only. Protected profiles refuse the flag.
- `--network <NETWORK>`: optional assertion that must match the profile chain.
- `--profile <NAME>`.
- `--max-scan-id <N>`: override the scan upper bound. Must be in `1..=10000`; values outside that range are rejected at parse time. When unset, the profile value is used, else `50`.
- `--timeout-seconds <SECONDS>`: default `60`; covers the full enumeration, the baseline reads included.
- `--output <FORMAT>`: `json` default; `--output table` is accepted, logs a warning, and renders the JSON envelope.

Each entry of `rules` carries `rule_id`, `name`, `context_type_label`, `signer_count`, `policy_count`, `valid_until` (omitted for a permanent rule) and `baseline`. `baseline` is the rule's signer-set baseline in the profile's audit log: `none` (no state row), `v1`, `v2`, `unreadable` (an audit-log integrity error for that rule) or `unknown` (the log was not read). Every signature under a rule other than `0` needs the baseline: a rule reporting `none` refuses with `sa.signer_set_missing_baseline` until one `signers list --rule-id N` records it. Rule `0` reports its own state like any rule. A rule the shared context-rule decoder refuses fails the listing with `sa.deployment_failed`, and the reason names the rule id. Rule reads refuse `sa.deployment_failed` for a `Delegated` signer with more than two items or an `External` signer with more than three. They also refuse invalid `policies`/`policy_ids` lists (required, equally sized, unique addresses/`u32` ids). Migration planning also refuses these cases.

```bash
# Standard testnet profile, with the default simulation source.
stellar-agent smart-account list-rules --profile testnet --account CABC...WXYZ

# Protected profile, with an explicit funded simulation source.
stellar-agent smart-account rules list --profile protected --account CABC...WXYZ \
  --source-account GABC...WXYZ
```

### `smart-account list-intents`

Lists the profile's signed smart-account intents from the verified window state. It signs and sends nothing.
An unreadable window store, or a missing one after a committed generation, refuses with `submission.record_unavailable` and exit code 1.
A profile that never had a window store lists nothing.

| Flag | Description |
| --- | --- |
| `--profile <NAME>` | Profile to inspect. |
| `--output <FORMAT>` | Output format. `table` is accepted but prints JSON after a warning. |

Each entry carries `intent_id`, `status`, `auth_address` redacted to its first and last five characters, `legs`, `greatest_expiration_ledger`, `admitted_at_ms`, `bound_tx_hash` when bound, and `accounting_horizon`. Each entry also carries `expiry_observed_at_ms`, `retained_until_ms`, `purpose`, `schedule_terminal`, and `reset_explanations`.

The intent view reports the accounting horizon, retention boundary, operation purpose, and schedule terminal state without changing state.

`accounting_horizon` is `open` for executable or unclassified authority. Otherwise it is the admitted accounting horizon in milliseconds. `retained_until_ms` is the separate inclusive retention boundary.

The closure, retention, and reset-blocking rules are in [Retained smart-account charges](../concepts.md#retained-smart-account-charges).

Total-budget legs charge the pinned policy allocation before signing, including repeated criteria for the same asset.
Cancellation with the original unexposed proof releases those legs. Exposure, binding, and replay remove that cancellation authority.
Witnessed closure does not refund totals, because the authorization may have been used before closure.
Collection conserves the charge in settled sums, and linked submission bookkeeping adds no second debit.
Window state with total-bearing intents requires a build supporting version 16.
Ordinary payments continue within the remaining signed allocation; reset does not replenish it.
Different authority requires `profile sign-policy --profile <profile> --secret-env OWNER_SEED`.
Checked outcome recovery on CLI and MCP dispatch and status settles classic attempts only; no CLI or MCP path, including `tx status`, releases exposed signed intents' totals of unknown outcome without proof of non-use.

`reset_explanations` carries the reasons an open intent cannot close.

### `smart-account register-multicall`

Registers a deployed multicall router address and its WASM hash in the local registry (`<canonical_data_root>/networks.toml`). State-changing on a local file plus an audit row. Idempotent. Refuses if `--wasm-sha256` does not equal the binary's compiled-in `MULTICALL_WASM_SHA256` (typo and config-plant defense). An existing entry with another digest fails lookup and blocks registration for its network: remove it with `smart-account unregister-multicall` on its normal path, without `--force`, then register.

Flags:

- `--network <NETWORK>`: optional assertion that must match the profile chain.
- `--address <C_STRKEY>` (required): deployed router contract address.
- `--wasm-sha256 <HEX>` (required): 64-char lowercase hex; must match the
  compiled-in router WASM hash.
- `--profile <NAME>`: for the audit-log path.

```bash
stellar-agent smart-account register-multicall \
  --address CRTR...WXYZ \
  --wasm-sha256 2bf863ffdeba3315e1d9ca4fc2a970b2f16fe72ca92a7fdef0166eb3699db69d
```

### `smart-account unregister-multicall`

Removes the multicall router registry entry for a network. State-changing on a local file plus an audit row.

The normal path validates the stored entry and removes it. The `--force` path is for registry-file corruption recovery: it bypasses strkey/hex validation and locates the entry by network name. `--force` requires interactive `[y/N]` confirmation on a TTY, or `--yes-i-have-verified-the-prior-values` for non-TTY invocations; the audit row is written before the file is mutated.

Flags:

- `--network <NETWORK>`: optional assertion that must match the profile chain.
- `--force`: corruption-recovery bypass.
- `--yes-i-have-verified-the-prior-values`: suppress the confirmation prompt for
  `--force` on a non-TTY.
- `--profile <NAME>`: for the audit-log path.

```bash
stellar-agent smart-account unregister-multicall --network testnet
```

<a id="smart-account-timelock--openzeppelin-upgrade-timelock"></a>

### `smart-account timelock`: OpenZeppelin upgrade timelock

Schedule, cancel, execute, and list pending operations on an OpenZeppelin timelock contract. The signer must hold the PROPOSER role for `schedule` and the CANCELLER role for `cancel`; `execute` needs no role. All four share `--timelock <C_STRKEY>` (required), `--rpc-url`, `--secondary-rpc-url`, `--network`, and `--profile`; the write verbs add the signer-source group. On mainnet and protected testnet, `schedule`, `cancel` and `execute` refuse. The read-only `list-pending` remains available.

Without `--secondary-rpc-url`, the profile secondary applies. A configured protected-profile secondary requires its provider attestation and a host distinct from the primary. If neither source supplies a secondary, `list-pending` reads through the primary alone.

Timelock writes follow the secondary-RPC and ledger-observation rules in [Pre-submission checks](#pre-submission-checks).

Timelock envelopes carry an exact maximum ledger before signing. The maximum ledger is exclusive.

See [signed intent closure](../concepts.md#retained-smart-account-charges) for schedule closure and retained authority.

#### `smart-account timelock schedule`

Schedules an operation (PROPOSER role). Signs and submits.
The operation salt is derived non-deterministically and is returned in the JSON
output as the `salt` field (64-char lowercase hex).
Record it immediately: the matching `execute` call requires it, and it cannot
be recomputed later. `cancel` takes the operation ID from
`operation_id_full_hex` instead.
On success the envelope also carries `operation_id_full_hex`.
Once a signed request has left the wallet, an error carries both values in `details`, because the operation can still land.

Scheduling authorizes value: once the delay passes, anyone can execute the operation without a wallet signature. `schedule` is sized as an unvalued contract call under `stellar_smart_account_timelock_schedule`. A matched value rule without `allow_opaque_signing` refuses it with `policy.deny.unsizable_value_effect`.

Flags add:

- `--target <C_STRKEY>` (required): the target contract.
- `--function <NAME>` (required): the function to call on execute.
- `--delay-ledgers <N>` (required): minimum delay in ledgers before execution.
- Signer-source group.

This example reads the proposer seed from `PROPOSER_SK`; set it as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows, and unset it after the command.

```bash
stellar-agent smart-account timelock schedule \
  --timelock CTLCK...WXYZ \
  --target CTGT...WXYZ \
  --function upgrade \
  --delay-ledgers 100 \
  --signer-secret-env PROPOSER_SK
# Save "salt" for execute and "operation_id_full_hex" for execute or cancel.
```

#### `smart-account timelock cancel`

Cancels a pending operation (CANCELLER role). Signs and submits, then cross-confirms the on-chain cancellation event.

Flags add:

- `--operation-id <HEX>` (required): the 64-char hex id from `schedule`.
- Signer-source group.

This example reads the canceller seed from `CANCELLER_SK`; set it as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows, and unset it after the command.

```bash
stellar-agent smart-account timelock cancel \
  --timelock CTLCK...WXYZ \
  --operation-id abcdef01...89abcdef \
  --signer-secret-env CANCELLER_SK
```

#### `smart-account timelock execute`

Executes a ready operation on a timelock in open-execution mode, where no executor is configured. The command passes no executor address, so it cannot execute on a timelock that restricts execution to EXECUTOR role holders. The signer pays the fee and needs no timelock role. A pre-flight dual-RPC state check guards the ready-window race and fails closed if the operation is not ready. The `--target`, `--function`, `--operation-id`, and `--salt` must exactly match the scheduled operation, since OpenZeppelin re-derives the operation id from them. `timelock execute` is sized the same way as `schedule`, under `stellar_smart_account_timelock_execute`.

Flags add:

- `--target <C_STRKEY>` (required).
- `--function <NAME>` (required).
- `--operation-id <HEX>` (required).
- `--salt <HEX>` (required): the 64-char lowercase hex `salt` field from the
  `schedule` command's JSON output.
- Signer-source group.

This example reads the executor seed from `EXECUTOR_SK`; set it as [Pass a secret seed](../getting-started.md#pass-a-secret-seed) shows, and unset it after the command.

```bash
stellar-agent smart-account timelock execute \
  --timelock CTLCK...WXYZ \
  --target CTGT...WXYZ \
  --function upgrade \
  --operation-id abcdef01...89abcdef \
  --salt 11223344...aabbccdd \
  --signer-secret-env EXECUTOR_SK
```

#### `smart-account timelock list-pending`

Lists pending operations for a timelock contract by cross-referencing the local audit log with a dual-RPC `get_operation_state` query. Read-only; no signing. `mainnet` is accepted.

Flags: `--timelock <C_STRKEY>` (required), `--rpc-url`, `--secondary-rpc-url`, `--network`, `--profile`.

```bash
stellar-agent smart-account timelock list-pending --timelock CTLCK...WXYZ
```

---

## Related pages

- [CLI reference index](index.md): shared flags, output envelope, mainnet-write
  refusal.
- [Concepts](../concepts.md): context rules, auth digest, policy engine,
  approval spine, audit log.
- [Profiles](../profiles.md): profile schema, keyring entry references,
  thresholds.
- [Agent delegation](../agent-delegation.md): scoping an autonomous agent to one
  contract under a spending cap.
