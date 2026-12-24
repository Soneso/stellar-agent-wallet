# Smart-account governance

See [Mainnet configurations and scope](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

The `smart-account` CLI group (alias `sa`) governs an on-chain OpenZeppelin smart-account: its context rules, the signer sets and thresholds on each rule, the policy contracts attached to a rule, and the supporting infrastructure (verifier registry, multicall-router registry, upgrade timelock). Every command prints one JSON envelope on stdout and returns exit code `0` on success, `1` on any error.

This file is self-contained. For the MCP tool surface and result-envelope shape see `./mcp-tools.md`. For the value-transfer / DeFi verbs see `./defi.md`.

The operator runs the governance and deployment examples on this page.
Agents propose rules through MCP's two-phase rule tools and wait for operator
approval. Delegated execution runs through the CLI's operator authority under
the on-chain rules of the agent's key.
Deployment bypasses the wallet policy engine. Administration verbs count against matching V1 rate limits, and `smart-account execute` and timelock `schedule` and `execute` refuse under a value rule without `allow_opaque_signing`. Multicall requires V1 and accepts only Allow. Its approval refusal exposes
`sa.multicall_failed`, with audit code `multicall.approval_required`.
See [signing coverage](cli-reference.md#signing-and-approval-coverage).

## Output envelope and amount/asset conventions

- Envelope: `{ ok, data | error, request_id }`. On success `ok: true` with a `data` object; on error `ok: false` with an `error` object carrying a wire code (for example `network.mainnet_write_forbidden`, `validation.rule_name_too_long`, `sa.threshold_policy_identification_failed`).
- Amounts are always decimal strings with a unit, for example `"10 XLM"`, never JSON numbers. Assets are `native` / `XLM` or `CODE:GISSUER`. (The governance verbs take no amount strings. `--fee` and the spending-limit `--limit` take integer stroops.)
- MCP tools take `chain_id`, the CAIP-2 id of the target network, and most tools require it. The CLI reads the network from the profile; `--network <testnet|mainnet>` only asserts the profile's chain.

## Mainnet write refusal

Smart-account writes check halt and profile support before network flags, RPC or signing-key access. Mainnet returns `network.mainnet_write_forbidden`. Testnet with `protections = "mainnet-equivalent"` returns `profile.protected_writes_unavailable`.

This covers rule and signer mutations, `execute`, `multicall`, `migrate-verifier` submissions and timelock writes (`schedule`, `cancel`, `execute`). All four deployment verbs refuse protected profiles even with `--dry-run`. A migration dry run remains available.

Exceptions:

| Verb | Mainnet behavior |
|------|------------------|
| `smart-account register-multicall` / `unregister-multicall` | Accept `mainnet` as a local-registry key. |
| Read-only verbs | `smart-account rules get`, `smart-account rules get-spending-limit`, `smart-account rules list` / `smart-account list-rules`, `smart-account list-verifiers`, `smart-account list-intents`, `smart-account timelock list-pending` accept `mainnet` after profile admission and their source prerequisites. Rule enumeration requires an explicit source under protection. |
| `rules verify-pins`, `signers list`, `signers refresh` | Load no signer, sign nothing, and write nothing on chain, so they accept `mainnet`. They keep their local audit writes: on a persisted profile they need `profile rotate-audit-key` first, and otherwise refuse with `audit.chain_key_unavailable`. The mainnet endpoint rules still apply. |

## Signer source (write verbs)

Write verbs take a signer-source group: exactly one of `--signer-secret-env <VAR>` (an env-var name holding the source-account S-strkey) or `--sign-with-ledger` (mutually exclusive; the command refuses if neither is given). `--account-index <INDEX>` selects the Ledger BIP-44 index (default `0`). Pass the variable name, never the secret. The examples on this page that sign with `--signer-secret-env WALLET_SK` read the source-account seed from `WALLET_SK`. Before the first of them, the operator sets it as [Pass a secret seed](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#pass-a-secret-seed) shows. In the operator's terminal, run this line on its own, paste the seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

After the last of those examples, the operator runs `unset WALLET_SK` to remove the seed from the shell. An example that reads another `*_SK` variable follows the same steps with that name: the operator sets it before the command and unsets it after.

Operations authorized by smart-account context rules sign the auth digest, which binds the authorizing rule ids. Timelock writes use direct G-key Soroban authorization for the proposer or canceller; `timelock execute` passes no executor.

Shared flags available on most verbs: `--profile`, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`, `--output` (`json` default or `table`). `--output` is available on `rules`, `execute`, `list-rules`, `list-verifiers`, `list-intents`, and the four `deploy-*` verbs. `list-rules`, `rules list`, and `list-intents` log a warning on `--output table` and print JSON. The other `rules` subcommands print JSON without a warning. `list-verifiers`, `execute`, and the four `deploy-*` verbs render tables. The `signers`, `timelock`, `migrate-verifier`, `multicall`, `register-multicall`, and `unregister-multicall` verbs do not accept it.

## Context rules

A context rule has a `rule_id` (`u32`), a name (OZ cap: 20 bytes), an optional expiry ledger, a signer set (OZ cap: 15 signers), and up to 5 policy contracts. On the write verbs `--auth-rule-id` names the rule whose signers authorize the operation; where it is optional it defaults to the rule being modified (`--rule-id`). The exception is `rules set-spending-limit`, whose `--auth-rule-id` defaults to `0`, because a CallContract-scoped spending-limit rule cannot authorize its own retune. Rule `0` is the bootstrap rule installed at deploy time and is the default authorizer.

### `smart-account rules` verbs

| Verb | Purpose | Flags | Notes |
|------|---------|-----------|-------|
| `create` | Install a rule (OZ `add_context_rule`); returns new `rule_id` | `--account` (req), `--name` (req), `--context <SPEC>` (default `default`), `--signer-delegated <G\|C>` (repeatable), `--signer-webauthn <CRED>` (repeatable), `--signer-ed25519 <HEX_PUBKEY_64>` (repeatable, opt `--verifier <C>` override), `--accept-no-delegated-fallback`, `--accept-mutable-verifier`, `--accept-unknown-verifier`, `--auth-rule-id` (repeatable, default `[0]`), `--valid-until <LEDGER\|none>` (default `none`) | Testnet only. At least one `--signer-delegated`, `--signer-webauthn`, or `--signer-ed25519` required. `--signer-delegated` takes a G-strkey account or a C-strkey contract; External signers need an account delegate or `--accept-no-delegated-fallback`; a rule with only contract delegates needs no acknowledgement. Each `--signer-ed25519` entry checks its hex encoding and 32-byte length before resolving or parsing its verifier, in input order. After the install confirms, the observed rule's signer identities and simple threshold must equal the proposal's. The observation is recorded as a `SaSignerSetBaselinedV2` baseline (reason `confirmed_install`), so the signer verbs work on it at once. The name, context, expiry, and other policy attachments are not compared. Otherwise the rule stays on chain without a baseline: `sa.install_state_mismatch` (delete it with `rules delete --rule-id N --auth-rule-id 0` or accept it with `signers refresh --rule-id N`), or `sa.baseline_write_failed` with the transaction hash. `sa.pin_record_write_failed` means the rule is installed and its pin record can be missing (see "Unwritten pin rows"). `--context` scopes the rule: `default` matches any invocation, `call-contract:<C>` scopes it to one contract, `create-contract:<64_HEX_WASM_HASH>` scopes it to deploying one wasm hash. Malformed specs refuse before any network call. |
| `get` | Read one rule (OZ `get_context_rule`) | `--account` (req), `--rule-id` (req), `--source-account <G>` (req) | Read-only, mainnet OK. Source account is for simulation only, not debited. Envelope: `present: true\|false`. |
| `set-name` | Rename (OZ `update_context_rule_name`) | `--account`, `--rule-id`, `--name` (all req), `--auth-rule-id` (opt, default `--rule-id`) | Testnet only. 20-byte name cap. An `--auth-rule-id` other than `0` passes the pre-submission checks. |
| `set-valid-until` | Change expiry (OZ `update_context_rule_valid_until`) | `--account`, `--rule-id`, `--valid-until <LEDGER\|none>` (all req), `--auth-rule-id` (opt) | Testnet only. `none` clears expiry (permanent rule). An `--auth-rule-id` other than `0` passes the pre-submission checks. |
| `delete` | Remove a rule (OZ `remove_context_rule`) | `--account`, `--rule-id` (req), `--auth-rule-id` (opt) | Testnet only. An `--auth-rule-id` other than `0` passes the pre-submission checks. |
| `verify-pins` | Drift-check pinned verifier/policy WASM hashes vs on-chain | `--account`, `--rule-id` (req), `--source-account <G>` (opt) | Read-only, mainnet OK; takes no signer-source group. `--source-account` names an existing account as the simulation source; without it the simulation uses a sentinel source and fetches no account. Exit `1` if any pin status is `drift`. Envelope adds `observed_*_executable` (external-reference summary or `no code`, `null` for plain WASM) and `pinned_*_executable_refs` (pinned owner and tag, `null` for a WASM pin), aligned with the full-hash lists `pinned_*_hashes` / `observed_*_hashes` (64 lowercase hex characters each) and omitted when empty. An `observed_*_hashes` entry is `null` for a contract with no Wasm code (summary `no code`) or an external reference with no live tag entry (resolved `unset`), which have no hash. A pin record of eight-byte prefixes reports both statuses `unavailable` with `sa.wasm_pin_incomplete`. |
| `add-policy` | Attach a policy (OZ `add_policy`); returns `policy_id` | `--account`, `--rule-id` (req); `--kind <raw\|spending-limit\|simple-threshold\|weighted-threshold>` (default `raw`); raw: `--policy-address <C>`, `--install-param <SCVAL_BASE64>` (req); spending-limit: `--limit <STROOPS>`, `--period <LEDGERS>` (req), `--policy <C>` (opt override); simple-threshold: `--threshold <U32>` (req), `--policy <C>` (opt override); weighted-threshold: `--threshold <U32>` (req), `--policy <C>` (opt override), plus one or more `--weighted-signer-delegated <G=WEIGHT>` / `--weighted-signer-webauthn <CRED=WEIGHT>`; `--auth-rule-id` (opt, repeatable); `--accept-mutable-verifier` / `--accept-unknown-verifier` (opt) | Testnet only. Per-rule cap of 5 enforced via pre-fetch. The add holds the lock of the rule and of its non-zero auth rules until its pin rows are written, so a concurrent `signers add` runs before or after it. Under the lock, for any policy, the rule needs a version-2 baseline matching the chain (`sa.signer_set_missing_baseline`, `sa.signer_set_baseline_legacy` or `sa.signer_set_diverged` otherwise); then the policy's executable is read through both endpoints. On a pinned rule the policy is probed (policy allowlist and mutability, the two flags as on `rules create`). After the add confirms, `SaContextRulePinsUpdatedV2` (reason `policy_added`) records its pin; with no policy on chain the row replaces the policy pins with the added policy's pin. Two policy pins make every checked signing verb refuse with `sa.pin_check_unavailable`. Raw `--install-param` is standard-base64 XDR `ScVal` (not base64url), passed through raw. Attaching the simple-threshold policy needs a non-zero `{ threshold: u32 }` parameter (`sa.simple_threshold_install_refused` otherwise); a rule that already has one refuses with `sa.threshold_policy_identification_failed`. Once it confirms, `SaThresholdChangedV2` records the threshold; a result that is not the intended change refuses with `sa.signer_set_diverged` and the transaction hash, and the pin and policy rows are still written. Row order: `SaThresholdChangedV2` (simple-threshold policy only), override rows, `SaContextRulePinsUpdatedV2`, `SaPolicyAdded`, `SaRawInvocation`. A simulated return value that carries no policy id refuses the add before signing with `sa.deployment_failed`. A confirmed add whose return value still carries no policy id returns `sa.baseline_write_failed` at stage `observe` with the transaction hash and writes its pin rows; `rules get --rule-id N` shows the attached policy's id. `--kind spending-limit` resolves the deployed policy from the registry, builds the typed install param, and refuses client-side if `--limit <= 0`, `--period == 0`, or the rule's context type is not `call-contract`. `--kind weighted-threshold` refuses client-side if the signer-weight set is empty, `--threshold == 0`, or `--threshold` exceeds the weight sum. `--weighted-signer-webauthn` checks passkey metadata (unpadded base64url 65-byte `0x04` key and 1-to-191-byte credential id, at most 256 bytes combined). It refuses malformed entries as `validation.address_invalid` before the audit writer and signer load. |
| `remove-policy` | Detach a policy (OZ `remove_policy`) | `--account`, `--rule-id`, `--policy-id <U32>` (all req), `--auth-rule-id` (opt, repeatable) | Testnet only. The removal holds the lock of the rule and of its non-zero auth rules until its pins row is written, so a concurrent `signers add` runs before or after it and its verifier pin survives. Under the lock, for any policy, a rule without a signer-set state refuses with `sa.signer_set_missing_baseline` before any RPC. A rule with a state that is not on chain refuses from the comparison's rule read, and a `--policy-id` the rule does not hold refuses with `sa.deployment_failed` after the comparison. A version-1 state refuses with `sa.signer_set_baseline_legacy` and a changed chain with `sa.signer_set_diverged`. A policy whose executable cannot be read refuses with `sa.deployment_failed`, `sa.contract_instance_unsupported` or `network.rpc_divergence` (remove a rule whose policy stays unreadable with `rules delete --rule-id N --auth-rule-id 0`). Detaching the simple-threshold policy needs the observed threshold policy to be the removed one, and records the cleared threshold as `SaThresholdChangedV2`. Removing one of two simple-threshold policies, a state the signer verbs refuse, repairs the rule when it has a version-2 baseline recorded before it gained its second policy: its signers must equal the baseline's, and the wallet records the remaining policy's threshold. Without a baseline it refuses with `sa.signer_set_missing_baseline`; delete it with `rules delete --rule-id N --auth-rule-id 0`. Removing a policy other than the two from such a rule refuses with `sa.threshold_policy_identification_failed`. Row order: `SaThresholdChangedV2` (simple-threshold policy only), `SaContextRulePinsUpdatedV2`, `SaPolicyRemoved`, `SaRawInvocation`. On a pinned rule, after the removal confirms, `SaContextRulePinsUpdatedV2` (reason `policy_removed`) drops the pin equal to the removed policy's hash. The single pin of a rule's only policy is dropped even when the policy differs from its pin; otherwise no matching pin writes no row. Removing the last policy under a record with two or more policy pins leaves the rule refused with `sa.pinned_policy_absent` until `rules add-policy` under rule `0` re-pins a policy or a reinstall replaces the rule. |
| `list` | Enumerate active rules (on-chain scan) | same as `smart-account list-rules` | Read-only, mainnet OK. Alias of `smart-account list-rules`. Requires an explicit source under protection; standard testnet permits omission. Reports each rule's signer-set `baseline` (see "Rule enumeration"). |
| `get-spending-limit` | Read an installed spending-limit policy's budget state | `--account`, `--rule-id`, `--source-account <G>` (all req) | Read-only, mainnet OK. Identifies the policy, reads `get_spending_limit_data`, computes the rolling-window snapshot. Envelope includes `spending_limit`, `period_ledgers`, `in_window_spent`, `remaining_budget`, `as_of_ledger`, `window_cutoff_ledger`, `history_entries`, `cached_total_spent`; the i128 amount fields are decimal strings, not JSON numbers. `in_window_spent`/`remaining_budget` are exact only as of `as_of_ledger`: a point-in-time estimate, not a guarantee for a future submission. |
| `set-spending-limit` | Retune the limit (OZ `set_spending_limit`) without resetting spend history | `--account`, `--rule-id`, `--limit <STROOPS>` (all req); `--auth-rule-id <U32>` (opt, default `0`) | Testnet only. Refuses client-side if `--limit <= 0`. Mutates ONLY the limit: the period is immutable post-install; changing it requires `remove-policy` + `add-policy`, which DOES reset history. |

At creation, an empty name refuses with `validation.address_invalid` (`--name must not be empty`); a name over 20 bytes refuses with `validation.rule_name_too_long`. Duplicate signers refuse with `validation.address_invalid`, naming the repeated and original positions. Passkey metadata needs an unpadded base64url 65-byte key starting with `0x04` and a credential id of 1 to 191 bytes (at most 256 bytes combined). Malformed metadata refuses with `validation.address_invalid` before the audit writer and signer load. A rule with `--signer-webauthn` or `--signer-ed25519` signers, no G-strkey `--signer-delegated` signer, and no `--accept-no-delegated-fallback` refuses with `validation.passkey_only_rule_no_delegated_fallback`.

Create example:

```bash
stellar-agent smart-account rules create \
  --account CABC...WXYZ \
  --name agent-ops \
  --signer-delegated GABC...WXYZ \
  --signer-secret-env WALLET_SK
```

`verify-pins` reports each `*_pin_status` as one of `match`, `drift`, `unavailable`, `no_pin`, `no_contracts`. `no_pin` means that the rule has no pin record, also for a rule without a verifier and a policy. `no_contracts` means that a record exists and there is nothing to compare. `drift` also covers a pinned policy with no policy on chain: `policy_pin_status` is `drift` with an empty observed list. A live verifier the record does not pin also reports verifier `drift`, and a live policy under a record that pins no policy reports policy `drift`.

A rule with one drifted and one unavailable pin reports both statuses, carries the unavailable probe's code in `unavailable_reason`, and exits 1.
A failed executable read reports `sa.deployment_failed` in `unavailable_reason`.

## Signer kinds

The wallet labels signer sources in the `signers add` envelope and observed kinds in `signers list`. The labels are:

| `signer_source` in `signers add` | `signer_kinds` in `signers list` | OZ signer | How added |
|---|---|---|---|
| `delegated` | `delegated_ed25519` | `Signer::Delegated(Address)` with a G-strkey account | `--signer-delegated <G>` (alias `--new-signer`) |
| `ed25519` | `external` | External Ed25519 verifier and public key; no funded classic account required, HSM/keyring-holdable, cheap rotation | `--signer-ed25519 <HEX_PUBKEY_64>`; optional `--verifier <C>` |
| `external` | `external` | External verifier and raw key data | `--signer-external <C>` with `--signer-key-data <HEX>` |
| `webauthn` | `external` | External WebAuthn verifier and passkey data (65-byte `0x04` key followed by 1-to-191-byte credential id, at most 256 bytes combined) | `--signer-webauthn <CRED>` |
| No add source | `delegated_contract` | `Signer::Delegated(Address)` with a contract | `rules create --signer-delegated <C>` |

The wallet cannot decode an unknown signer kind, a malformed signer, or an `External` signer with empty key data. A rule holding such a signer is refused for every operation with `sa.deployment_failed`, and the reason names the signer's index. Delete it with `smart-account rules delete --rule-id N --auth-rule-id M`, where rule `M` is one the wallet can read. A signer delegated to a contract address is readable, and `rules create` installs one.

## Signer-set and threshold lifecycle

All `smart-account signers` verbs take `--account <C>` and `--rule-id <U32>` (both required), `--profile`, `--network`, `--rpc-url`, `--secondary-rpc-url`, `--timeout-seconds`. None accept `--output`. The verbs that sign take the signer-source group and refuse mainnet and protected testnet. `list` and `refresh` take no signer-source group and accept `mainnet`. Their optional `--source-account <G>` names an existing account as the simulation source; without it the simulation uses a sentinel source and fetches no account. Their audit rows still need the profile's audit key.

Every signature under a non-zero rule compares its signer set with its audit-log baseline through both RPCs before signing. This covers signer mutations, `execute`, `multicall`, authorizing `rules` write rules, and the passkey path (see "Pre-submission checks"). Mutations record the confirmed result as version 2 state. `sa.signer_set_missing_baseline` requires `signers list`. `sa.signer_set_baseline_legacy` requires one `signers refresh` before `signers add`, `remove`, `set-threshold`, or `batch-add`. It also covers `rules add-policy` and `rules remove-policy` for any policy, and a `migrate-verifier` removal. `sa.signer_set_diverged` means that the chain and the recorded state differ. The operator inspects with `list` and compares the signers, the threshold and the policies of the rule on the chain with the intended state; only if they match, run `refresh --accept-divergence`. `sa.baseline_write_failed` means the log did not confirm the result of the change. Run `refresh` without `--accept-divergence`. If it refuses with `sa.signer_set_diverged`, the operator makes the same comparison before `--accept-divergence`. If the audit log refuses with `audit.tip_anchor_mismatch` because of a row that landed behind an error, the operator runs `audit reanchor` first. `sa.pin_record_write_failed` means the change is on chain and the write of its pin row failed (see "Unwritten pin rows"). Refresh also pins a live verifier when the pin record pins none (`sa.pinned_verifier_absent`). Each verb waits for the rule's lock at most `--timeout-seconds`, then refuses with `sa.auth_entry_construction_failed` at stage `rule_lock`.

Version 2 compares signer additions, removals, any key-data byte swapped, id reassociations, and Delegated contract-address replacements. It also compares simple-threshold values and that policy's attachment or detachment outside the wallet. Version 1 sees only 16 bytes of External key data and has no contract-delegate form; `signers refresh` records version 2. The comparison holds the rule's lock, and both RPC endpoints must agree. Rule 0 skips the lock, signer-set check, and pin check. On a rule with a pin record, each live verifier is compared with the verifier pin, and each live policy with the policy pins. All 32 bytes of the live code hash must equal the pinned hash. An external reference must also match its pinned reference identity and full resolved hash. A pin record of eight-byte prefixes refuses signing with `sa.wasm_pin_incomplete` until the rule is reinstalled through an independently authorized rule such as rule 0. A rule with a live policy whose record pins no policy refuses with `sa.policy_pin_missing`. During a `migrate-verifier` pair, the migrating rule skips its verifier pin check. The attached policy set itself is not recorded. A policy attached outside the wallet whose full code hash and reference identity match a pin is not detected by pins. A rule without a pin record has no code check. Coverage excludes weighted-policy weights and thresholds, spending-limit configuration, arbitrary policy storage, rule scope and expiry, identical or commonly stale endpoints, and observation-to-settlement changes. It excludes weighted-threshold or spending-limit attachment and detachment outside the wallet, subject to the code check. Re-simulation does not prove equality at execution.

| Verb | Purpose | Extra flags | Notes |
|------|---------|-------------|-------|
| `list` | Read the signer set through both RPCs; baseline if none exists, otherwise compare | `--source-account <G>` (opt) | Mainnet OK. Writes a `SaSignerSetBaselinedV2` audit row on first sight of a `(rule_id, account)` pair and nothing afterwards. Envelope: `signer_count`, `threshold` (`null` without a simple-threshold policy), `snapshot_version`, `signer_ids`, `signer_kinds`, `signer_summaries`, `baseline` (`none`, `matched`, `diverged`, `not_comparable`). No on-chain tx. |
| `refresh` | Compare with the baseline and re-anchor it | `--accept-divergence`, `--accept-mutable-verifier`, `--accept-unknown-verifier`, `--source-account <G>` (opt) | Mainnet OK. Audit-log write only; use after an intentional out-of-band signer change, once on a rule whose baseline is version 1 (`sa.signer_set_baseline_legacy`), and on a rule refused with `sa.pinned_verifier_absent`. A changed set, or a version 1 baseline the chain cannot be compared with, refuses with `sa.signer_set_diverged` unless `--accept-divergence` is set. Set it only after the operator compared the signers, the threshold and the policies with the intended state and they match. When the rule's pin record pins no verifier while the rule holds `External` signers, the refresh probes each live verifier as `rules create` does. A mutable or unknown verifier needs the matching flag (`sa.verifier_mutable` / `sa.verifier_wasm_not_in_allowlist`), and an unpinnable one refuses with `sa.contract_instance_unsupported` regardless. A verifier the allowlist marks revoked or retired refuses with `sa.verifier_wasm_revoked` / `sa.verifier_wasm_retired`, and no flag admits it; repair such a rule with `migrate-verifier` to an allowed verifier, or remove the rule. After the baseline it writes the override rows and `SaContextRulePinsUpdatedV2` (reason `baseline_refreshed`) pinning the verifier. Two verifier addresses whose pins are equal, in hash and executable reference, share one pin. Live verifiers whose pins differ refuse with `sa.multiple_pinned_hashes_unsupported` before the baseline or any pin row is written; delete the rule (`rules delete --rule-id N --auth-rule-id 0`) or reinstall it. A record that already pins a verifier is left alone. Envelope adds `previous_baseline` and `verifier_pinned`. |
| `add` | Add a signer (OZ `add_signer`); returns `new_signer_id` | exactly one of `--signer-delegated <G>` (alias `--new-signer`) / `--signer-ed25519 <HEX_PUBKEY_64>` (optional `--verifier <C>` override) / `--signer-external <C>` / `--signer-webauthn <CRED>`; `--signer-key-data <HEX>` required with and only with `--signer-external` | Testnet only. Per-rule cap of 15 checked via pre-fetch. `--signer-webauthn` checks passkey metadata (unpadded base64url 65-byte `0x04` key and 1-to-191-byte credential id, at most 256 bytes combined). It refuses malformed entries as `validation.address_invalid` before the audit writer and signer load. `--signer-ed25519` fails closed if no verifier is registered and `--verifier` is omitted (deploy one via `smart-account deploy-ed25519-verifier`). On a pinned rule, an External signer on a verifier the rule does not use yet is probed first (allowlist and mutability, `--accept-unknown-verifier` / `--accept-mutable-verifier` as on `rules create`) and, after the add confirms, `SaContextRulePinsUpdatedV2` (reason `signer_added`) records one pin per distinct verifier; two verifier pins make every checked signing verb refuse with `sa.pin_check_unavailable`. |
| `remove` | Remove a signer (OZ `remove_signer`) | `--signer-id <U32>` (req) | Testnet only. Refused if removing would drop `signer_count` below `threshold`; lower the threshold first. A rule whose policies include no simple-threshold policy, such as a weighted-threshold rule, refuses with `sa.threshold_policy_identification_failed` before submission. |
| `set-threshold` | Change quorum threshold via the threshold-policy contract `set_threshold` | `--new-threshold <U32>` (req) | Testnet only. No `--auth-rule-id` override (the authorizing rule is `--rule-id`). The threshold-policy contract is found by WASM-hash allowlist lookup; no match refuses with `sa.threshold_policy_not_installed`, more than one with `sa.threshold_policy_identification_failed`. |
| `set-weighted-threshold` | Change a weighted-threshold policy's threshold (`set_threshold` on that policy) | `--new-threshold <U32>` (req); `--auth-rule-id <U32>` (opt, default `--rule-id`) | Testnet only. Refuses client-side if `0` or above the current signer-weight sum. Use an admin rule for `--auth-rule-id` when `--rule-id` is scoped (CallContract/CreateContract). |
| `set-signer-weight` | Change one signer's weight in a weighted-threshold policy (`set_signer_weight`) | `--new-weight <U32>` (req); target signer: one of `--signer-delegated <G>` / `--signer-ed25519 <HEX_PUBKEY_64>` (opt `--verifier`) / `--signer-external <C>` (req `--signer-key-data`) / `--signer-webauthn <CRED>`; `--auth-rule-id` (opt, same default) | Testnet only. Refuses client-side if the adjusted weight sum would fall below the current threshold. `--signer-webauthn` checks passkey metadata (unpadded base64url 65-byte `0x04` key and 1-to-191-byte credential id) and refuses malformed entries as `validation.address_invalid` before the audit writer and signer load. `--signer-ed25519` checks hex encoding and 32-byte key length before resolving or parsing its verifier. |
| `batch-add` | Add MULTIPLE signers in ONE transaction (OZ `batch_add_signer`); returns `new_signer_ids` | one or more, repeatable, any combination: `--signer-delegated <G>` / `--signer-webauthn <CRED>` / `--signer-ed25519 <HEX_PUBKEY_64>` (opt `--verifier` override for all `--signer-ed25519` entries) | Testnet only. Per-rule cap of 15 checked client-side. Refuses an empty batch. `--signer-webauthn` checks passkey metadata (unpadded base64url 65-byte `0x04` key and 1-to-191-byte credential id) and refuses malformed entries as `validation.address_invalid` before the audit writer and signer load. Each `--signer-ed25519` entry checks hex encoding and 32-byte key length before resolving or parsing its verifier, in input order. Returns the id the chain assigned to each signer, grouped by kind (`--signer-delegated`, then `--signer-webauthn`, then `--signer-ed25519`) and in input order within each kind. Keeps a pinned rule's pin record in step as `add` does, with the same two override flags. |

The signer and rule commands refuse a verifier the allowlist marks revoked or retired at install with `sa.verifier_wasm_revoked` or `sa.verifier_wasm_retired`, and the wallet refuses signing under a rule whose pin record pins such a hash. No flag overrides either refusal. Rule 0 and a rule without a pin record are not status-checked.

Quorum update sequence: to raise then add, or to lower then remove, order matters. It runs on an installed rule with a simple-threshold policy; the bootstrap rule `0` a deploy creates has none:

```bash
# Lower threshold before removing a signer
stellar-agent smart-account signers set-threshold --account CABC...WXYZ --rule-id 1 --new-threshold 1 --signer-secret-env WALLET_SK
stellar-agent smart-account signers remove --account CABC...WXYZ --rule-id 1 --signer-id 2 --signer-secret-env WALLET_SK
```

## Verifier and policy WASM-hash pinning

Verifier contracts are governed by a compile-time allowlist; no central server is consulted. Each entry carries a SHA-256 WASM hash and an audit status. `list-verifiers` reports them as `wasm_hash_first8`, `wasm_hash_full`, and `audit_status`, which is `audited`, `provisional`, `unaudited`, `revoked`, or `retired`:

| Status | Meaning | Install gate | Advisory |
|--------|---------|--------------|----------|
| `audited` | Auditor-attested (`auditor` + `audited_at` fields) | Allowed | None |
| `provisional` | Named-party internal artifact review; no external audit report yet (`attested_by` + `attested_at` fields) | Allowed | None |
| `unaudited` | No audit attached | Allowed | None |
| `revoked` | Disclosed-vulnerable (`revoked_at` + `reason`) | Refused by signer and rule commands at install and by every signing path under a rule whose pin record pins the hash; no flag overrides it. Rule 0 and a rule without a pin record are not status-checked | Fires on every CLI invocation until migrated |
| `retired` | `revoked` past 24-month retention (`revoked_at` + `retired_at`; reason dropped) | Refused by signer and rule commands at install and by every signing path under a rule whose pin record pins the hash; no flag overrides it. Rule 0 and a rule without a pin record are not status-checked | Still fires |

`smart-account list-verifiers` enumerates the allowlist with this taxonomy (read-only, no network, only flag is `--output`). It has two `provisional` OZ `multisig-webauthn-verifier-example` entries: the canonical v0.7.2 (WASM SHA-256 `9427e3dd71fb29115c6f0efdf2f703b32fec566b151421f991c3b4e248ebb1f7`), which new deployments use, and the legacy v0.7.1 (WASM SHA-256 `678006909b50c6c365c033f137197e910d8396a2c68e9281327a2ed7dbf4b27a`), still recognized for verifier contracts already deployed on-chain. The two versions share an identical ABI. A third `provisional` entry is the OZ `multisig-ed25519-verifier-example` (WASM SHA-256 `ea13b07083a8275e7bade954e4ccc1827495f253c18dc06edcc49104c11fb725`), the verifier for External Ed25519 signers.

Override flags on `smart-account rules create`:

- `--accept-mutable-verifier`: proceed even if a referenced verifier or policy contract is mutable. It has an admin/owner key, or its executable is an owner-managed external reference (envelope reports `mutable_override: true`). For an external reference the pin records the owner, the tag, and the full 32-byte resolved code hash. The envelope lists them in `pinned_verifier_executable_refs` / `pinned_policy_executable_refs`, and the pinned hashes in `pinned_verifier_wasm_hashes` / `pinned_policy_wasm_hashes`. When the resolved hash, reference identity, or executable kind differs from the pin, the pinned-hash drift check (below) refuses signing under the rule with `sa.verifier_hash_drift` / `sa.policy_hash_drift`. It refuses in `execute`, `multicall`, the rule and signer write verbs, and `migrate-verifier` for the rule's policies. A rule whose record holds policy pins while the rule has no policy on chain refuses with `sa.pinned_policy_absent`. A rule holding an `External` signer while its record pins no verifier refuses with `sa.pinned_verifier_absent`, and a check that cannot run refuses with `sa.pin_check_unavailable`. `--accept-unknown-verifier` is also required when the resolved hash is outside the allowlist. The wallet refuses an external reference with no live tag entry, an undecodable instance, or an instance returned under an unrequested key. It also refuses a contract with no Wasm code (no instance at the address, or a built-in executable such as the Stellar Asset Contract), a non-Wasm executable, or an executable that changes during install. These cases return `sa.contract_instance_unsupported`. The reason is `external reference with no live tag entry`, `undecodable instance`, `no Wasm code`, `non-Wasm executable`, or `executable changed during install`. Neither override flag admits them, because the wallet cannot pin their code.
- `--accept-unknown-verifier`: proceed even if a referenced verifier or policy WASM hash is not in the allowlist (envelope reports `unknown_override: true`).

A refusal raised while the referenced contracts are probed before install (`sa.verifier_wasm_not_in_allowlist`, `sa.verifier_wasm_revoked`, `sa.verifier_wasm_retired`, `sa.policy_wasm_not_in_allowlist`, `sa.verifier_mutable`, `sa.policy_mutable`, `sa.contract_instance_unsupported`, `network.rpc_divergence`) carries no `rule_id`, because the rule has no on-chain id yet. No flag overrides `sa.verifier_wasm_revoked` or `sa.verifier_wasm_retired`. An applied override is recorded as `SaMutableContractOverride` / `SaUnknownContractOverride` after the install confirms, carrying the new rule's id, before `SaContextRuleCreatedV2`; a refused install writes no override row.

The policy allowlist holds the simple-threshold, weighted-threshold and spending-limit Wasms the wallet vendors; `rules add-policy` takes the same two flags for the policy it attaches.

Drift detection: `smart-account rules verify-pins` compares a rule's pinned verifier and policy hashes against the live on-chain contracts (see the rules table).

Pre-submission checks run before anything is simulated or signed. Every verb that signs under a rule other than `0` runs four steps for each such rule, in ascending rule order and under one deadline. This covers `execute`, `multicall`, the `rules` and `signers` write verbs, and `migrate-verifier`. It holds the rule's lock (stage `rule_lock` when the lock is not acquired in time). It reads the rule's signer-set baseline with no RPC (`sa.signer_set_missing_baseline` without one; `sa.audit_log` on an audit-log integrity error). It runs the pinned-hash drift check (step 3). It compares the rule's signer set through both RPCs with the baseline (`sa.signer_set_diverged`, `network.rpc_divergence`). Each step runs for every rule before the next starts, so the earliest step's refusal wins. An elapse during a baseline read or a comparison refuses with `sa.auth_entry_construction_failed` at stage `baseline_read` or `signer_set_compare`; during the pin check, with `sa.pin_check_unavailable`. `multicall` reports refusals of these checks as `sa.multicall_failed`. Most refusals render at phase `policy_gate`; a `sa.deployment_failed` keeps its `simulate` or `submit` phase. A version 1 authorizing rule with a contract delegate cannot form its projection and refuses at phase `simulate`. A signer-set read that refuses with `sa.contract_instance_unsupported` renders at phase `submit`. A verb that holds the rule's lock itself (a signer verb, `migrate-verifier`) compares the rule before it submits. A verb that reads an id from the return value (`signers add`, `rules add-policy`, `rules create`) refuses a simulated return value of another shape with `sa.deployment_failed` before signing. The add step of `migrate-verifier` reports the same refusal as `sa.verifier_migration_failed` at phase `submit_simulate`.

Pinned-hash drift check (step 3): the wallet compares the rule's live verifiers and policies with its pin record, a `SaContextRuleCreatedV2`, `SaContextRulePinsUpdatedV2`, `SaContextRuleCreated` or `SaContextRulePinsUpdated` audit row. The newest row with the `account_digest` of the account and network wins. Only without such a row, the newest row of an older release counts, matched by ten visible account characters and the `chain_id`. The wallet writes only the `V2` rows; a row of the other two kinds that holds hashes is an incomplete record. All 32 bytes of each code hash must match, and a contract with no Wasm code matches no pin.

A rule that an older release installed has no digest. If another account in the profile has the same ten characters, the record can be that of the other account. The check can then refuse the right code or accept code that the rule was not installed with. If a profile holds several accounts, tell the operator to reinstall such rules through another rule such as rule `0` (limits: `docs/cli-reference/smart-account.md`, "Account and network of a pin record").

- Drift refuses with `sa.verifier_hash_drift` / `sa.policy_hash_drift` and writes a drift audit row carrying the request id. A rule whose pin record holds policy pins while the rule has no policy on chain refuses with `sa.pinned_policy_absent` (no drift row). Repair it with `rules add-policy` authorized under rule `0`, which pins the added policy and replaces the stale pins, or reinstall the rule. A rule with a policy on chain whose pin record pins no policy refuses with `sa.policy_pin_missing` (no drift row). See "Policy without a pin" for the repair. A rule holding an `External` signer whose pin record pins no verifier refuses with `sa.pinned_verifier_absent` (no drift row). Repair it with `signers refresh --rule-id N`, which pins the live verifier. A rule whose pin record pins a verifier hash the allowlist marks revoked or retired refuses with `sa.verifier_wasm_revoked` / `sa.verifier_wasm_retired` once the live verifier matches the pin (no drift row, no override flag); `migrate-verifier` moves the rule to an allowed verifier, since it skips the migrating rule's verifier check.
- A selected record that holds eight-byte hash prefixes (an older `SaContextRuleCreated` or `SaContextRulePinsUpdated` row with hashes) refuses with `sa.wasm_pin_incomplete` before signing; no override flag bypasses it, and no older row without a digest is used instead. Review the intended full hashes and reinstall the rule through an independently authorized rule such as rule `0`.
- A check that cannot run refuses with `sa.pin_check_unavailable`, whose message leads with the inner code (RPC failure, or `sa.multiple_pinned_hashes_unsupported` for a record with two verifier or policy pins). An audit-log integrity error is reported earlier, by the baseline read, as `sa.audit_log`, under the migrating rule of `migrate-verifier` too.
- A rule without a pin record (installed outside the wallet, or whose created row was not written) is not checked for drift. A rule with a pin record and no `External` signer is not checked for a verifier. Rule 0, the bootstrap rule, is exempt from the rule lock, the signer-set check and the pin check; it has no pins, and the submit path never reads a baseline for it. The wallet sends nothing in any refusal.
- `migrate-verifier` checks the migrating rule's policies and skips its verifiers. `signers add` / `batch-add` / `migrate-verifier` / `rules add-policy` / `rules remove-policy` write `SaContextRulePinsUpdatedV2` when they change a pinned rule's verifiers or policies, so the wallet's own changes do not lock the rule out. The signer verbs, the policy verbs and `migrate-verifier` read the record and write that row under the rule's lock, so a concurrent pair on one rule never loses a pin. A `signers add` whose new verifier's pin equals a recorded pin (full hash and executable reference) keeps the list unchanged. `signers refresh` writes one (reason `baseline_refreshed`) when it pins the live verifier of a record that pins none, and when it drops the one verifier pin of a rule with no `External` signer.
- A rule whose verifier, policy, or signers changed outside the wallet is refused for its own administration too: authorize the repair through rule `0`.

Policy without a pin (`sa.policy_pin_missing`): ask the operator to review the policy's code and parameters, then:

1. The operator compares the signers, the threshold and the policies of the rule on the chain with the intended state. `signers list --rule-id N` shows the signers and the threshold.
2. If the output reports `baseline` as `diverged` and the chain matches the intended state, run `signers refresh --rule-id N --accept-divergence`. A simple-threshold policy that another client attached changes it, and the removal refuses with `sa.signer_set_diverged` before this step.
3. `rules remove-policy --rule-id N --policy-id P --auth-rule-id 0`. Only a successful `rules add-policy` reports a policy id; otherwise the operator reads `policy_ids` from the account contract's `get_context_rule`.
4. `rules add-policy --rule-id N --auth-rule-id 0` with the policy's parameters, which pins it.

Without `--auth-rule-id 0` both policy verbs authorize under rule `N` and refuse again. Between steps 3 and 4 nothing enforces the threshold or limit of the policy. A reinstall of the rule through rule `0` replaces the steps.

Unwritten pin rows: a change can confirm on chain while the audit log refuses a row of the pin record. The verb then returns `sa.pin_record_write_failed` with the transaction hash (`signers refresh` submits nothing and carries no hash). This covers `rules create`, `rules add-policy`, `rules remove-policy`, `signers add`, `signers batch-add`, `signers refresh` and `migrate-verifier`.

- Do not repeat the change; it is on chain.
- Run `stellar-agent smart-account rules verify-pins --account <C_STRKEY> --rule-id <ID>` with the profile and network of the call. If it reports `drift` or `no_pin`, ask the operator to review the intended code and reinstall the rule through another rule such as rule `0`. If it reports `unavailable`, remove the cause that `unavailable_wire_code` names, then run the check again.
- After a failed add, `signers list` shows the ids a batch added.
- Do not ignore the error on a new rule: without its created row, later signatures run without a code comparison.
- A `migrate-verifier` pair stops with its pending add; follow the printed commands.

## Smart-account infrastructure

The chain and endpoints come from the resolved profile. Optional `--network` must equal the profile's chain.
Optional RPC flags override standard-testnet endpoints; a protected profile refuses either RPC flag, including equal values.
Without a secondary flag, the profile's `secondary_rpc_url` applies. RPC flags refuse URLs containing credentials.

Smart-account writes require a secondary RPC on the same network and on a host other than the primary's. The check compares normalized host names. Distinct names can resolve to the same machine; choose independently operated endpoints. Signing refuses unavailable or disagreeing ledger observations. The expiry bound assumes at least one independently operated endpoint reports the chain honestly. Ledger observations may differ by at most two in either order. Signature expiry is 100 ledgers beyond the lower observation. The simulated ledger height must lie between the lower observation minus two and the higher observation plus two, inclusive. A height below this range permits one unsigned re-simulation against the same pair. A height above it, or a replacement outside it, refuses with `simulation.divergence.ledger_skew`. Recovery runs within the same pre-submit deadline.

`rules get`, `rules get-spending-limit`, and all four deployment verbs accept `--profile`. Explicitly named missing profiles refuse.
Protected signers must match `mcp_signer_default.account`, including both signers on `execute`. Protected profiles refuse runtime environment-seed flags before identity preflight, backend initialization, or environment reads. A placeholder or malformed pin refuses before fetching the signer's public key. Runtime Ledger and keyring resolver stages verify independent owner and stored identity evidence before device or key access, then retain the resolved-key comparison. `rules verify-pins` reads both endpoints from the profile; on standard testnet, `--rpc-url` and `--secondary-rpc-url` override them; protected profiles refuse both flags.

### Verifier deploy and migration

`smart-account deploy-webauthn-verifier` deploys the OZ WebAuthn-verifier WASM and records its address in the verifier registry (`<canonical_data_root>/networks.toml`). Idempotent: if the registry already holds a same-WASM-hash entry for the network it returns `status: "already_deployed"` with no RPC traffic. Testnet only.

- Deployer source (exactly one): `--deployer-secret-env <VAR>` or `--sign-with-ledger`; `--account-index <INDEX>` default `0`.
- `--profile` selects the chain and endpoints. `--rpc-url` overrides standard-testnet endpoints only. Without the flag, the profile endpoint applies. `--fee <STROOPS|auto[:pNN]>` (`auto` = p95; also `auto:p50`/`auto:p75`/`auto:p95`/`auto:p99`; absent uses the command default of 100 stroops, without reading the profile fee, plus the simulated Soroban resource fee). `--timeout-seconds` default `60`.
- `--dry-run` derives the verifier address with no network access or signing; returns `status: "dry_run"`.

```bash
stellar-agent smart-account deploy-webauthn-verifier --deployer-secret-env DEPLOYER_SK
```

`smart-account deploy-ed25519-verifier` and `smart-account deploy-spending-limit-policy` deploy the OZ Ed25519-verifier and spending-limit-policy WASMs respectively, with the same idempotency, signer modes, and flags as `deploy-webauthn-verifier` above. Both are per-network singletons. Deploy once per network. The Ed25519 verifier backs `--signer-ed25519`; the spending-limit policy backs `rules add-policy --kind spending-limit`.

```bash
stellar-agent smart-account deploy-ed25519-verifier --deployer-secret-env DEPLOYER_SK
stellar-agent smart-account deploy-spending-limit-policy --deployer-secret-env DEPLOYER_SK
```

`smart-account deploy-policy --kind <simple-threshold|spending-limit|weighted-threshold>` deploys any of the three policy contracts through one verb, same flags/idempotency as above; recommended over `deploy-spending-limit-policy`. Each kind uses its own salt domain, so the three kinds deployed by the same deployer on the same network land at different addresses.

```bash
stellar-agent smart-account deploy-policy --kind weighted-threshold --deployer-secret-env DEPLOYER_SK
```

`smart-account migrate-verifier` builds and optionally executes a plan that moves all `external` signers from one verifier to another across every context rule. Dry-run is read-only and renders the plan as JSON; without `--dry-run` it signs and submits `remove_signer` / `add_signer` pairs. On mainnet and protected testnet, only the read-only dry run is available. It loads no signer and also works while halted. Pre-flight gates (fail closed): destination verifier hash must be allowlisted, its audit status must be `audited`, `provisional`, or `unaudited`, and the destination contract must be immutable. Each pair runs under the rule's lock as two checked signer mutations. The removal compares the rule with its version-2 state (`sa.signer_set_missing_baseline`, `sa.signer_set_baseline_legacy`, `sa.signer_set_diverged`), checks the plan (`sa.verifier_migration_failed` at phase `plan_build`) and the removal's preconditions, then records `SaSignerRemovedV2`. On a pinned rule `SaContextRulePinsUpdatedV2` (reason `verifier_migrated`) then names the destination's hash as the rule's verifier pin. The add compares against the removal's row, records `SaSignerAddedV2`, then `SaVerifierMigrated`; no refresh is needed afterwards. Each pair signs under the migrating rule: the drift check runs on its policies (`sa.policy_hash_drift` / `sa.pinned_policy_absent` / `sa.policy_pin_missing` / `sa.pin_check_unavailable`) and skips its verifiers.

- Preconditions (refused before any send): `sa.threshold_unreachable` when the rule's threshold equals its signer count, a 1-of-1 rule included; `sa.threshold_policy_identification_failed` for a rule with policies and no simple-threshold policy. The source key must be a Delegated signer of the rule. A rule that cannot be administered under itself is deleted (`rules delete --rule-id N --auth-rule-id 0`) and reinstalled with the destination. Adding the destination first and removing the source second leaves two verifier pins, and the removal refuses with `sa.pin_check_unavailable`.
- Partial failure: a pair that stops after its removal was sent returns `pending_add` (`rule_id`, `signer_id`, `to_verifier_address`, `key_data_hex`, `remove_tx_hash`, `remove_confirmed`, `add_tx_hash`, `recovery_command`) and prints the completing line on stderr. Removal recorded, add failed: run the printed `signers add`. `sa.baseline_write_failed`, `sa.pin_record_write_failed` or `sa.signer_set_diverged`: run the printed `signers refresh --account C --rule-id N`, then the `signers add`. The printed refresh never carries `--accept-divergence`. If it refuses with `sa.signer_set_diverged`, the operator compares the signers, the threshold and the policies of the rule on the chain with the intended state; only if they match, repeat it with `--accept-divergence`. A record with more than one verifier pin keeps its pins, and signing refuses with `sa.pin_check_unavailable`; reinstall that rule. Removal with an unknown outcome (`submission.*`, `remove_confirmed: false`): once it is confirmed, the refresh, then the `signers add`; if it is not found, re-run `migrate-verifier`. Add with an unknown outcome: once confirmed, the refresh; if not found, the `signers add`. Add the invocation's `--rpc-url` / `--secondary-rpc-url` yourself; the output never echoes a URL. A re-run of `migrate-verifier` does not find a removed signer.
- A pair repoints the pin record to the destination once its removal was sent; `rules verify-pins` shows the record when that write failed. While the record names the destination, signing under a rule with remaining source signers refuses with `sa.verifier_hash_drift` until they migrate. The printed line then names `re-run migrate-verifier for the remaining signers of rule <N>` after the refresh or the wait for an unknown outcome, and before the `signers add`.

- `--account <C>` (req), `--from <HASH_HEX>` (req, 64-char hex SHA-256 of the source verifier WASM), `--to <C>` (req, destination verifier), `--dry-run`, signer-source group (required for submit, not for dry-run).

```bash
stellar-agent smart-account migrate-verifier \
  --account CABC...WXYZ \
  --from 678006909b50c6c365c033f137197e910d8396a2c68e9281327a2ed7dbf4b27a \
  --to CNEW...WXYZ \
  --dry-run
```

### Rule enumeration

`smart-account list-rules` (alias backing `smart-account rules list`) scans the on-chain `[0, max_scan_id)` rule-id space and returns each active rule in `rule_id` order. Read-only, mainnet OK. Each rule's `baseline` reports its signer-set baseline in the profile's audit log: `none`, `v1`, `v2`, `unreadable` (an audit-log integrity error) or `unknown` (the log was not read). A rule reporting `none` refuses every signature under it with `sa.signer_set_missing_baseline` until one `signers list --rule-id N` records the baseline.
Rule reads refuse `sa.deployment_failed` for a `Delegated` signer with more than two items or an `External` signer with more than three. They also refuse invalid `policies`/`policy_ids` lists (required, equally sized, unique addresses/`u32` ids). Migration planning also refuses these cases.

- `--account <C>` is required. `--source-account <G>` is required under protection, including protected testnet. Standard testnet defaults to the interop deployer when omitted. Every supplied string must be an exact, funded G-strkey. Missing protected or invalid sources refuse with `validation.address_invalid` before audit opening and RPC work. The account is never signed with or debited.
- `--rpc-url` is an optional standard-testnet override; absent, the profile endpoint applies. `--secondary-rpc-url` is accepted, logged with a warning, and ignored. Protected profiles refuse both flags. Optional `--network` must match the profile chain; `--profile` selects the profile.
- `--max-scan-id <N>` accepts `1..=10000`, using the profile bound or `50` when absent. `--timeout-seconds` defaults to `60`; `--output` selects the output format.

### Multicall router registry

`smart-account register-multicall` records a deployed multicall-router address and its WASM hash in `<canonical_data_root>/networks.toml` (local file plus audit row, idempotent). Refuses if `--wasm-sha256` does not equal the binary's compiled-in router WASM hash. An existing entry with another digest fails lookup and blocks registration for its network: remove it with `smart-account unregister-multicall` on its normal path, without `--force`, then register.

- `--network` (optional assertion against the profile chain), `--address <C>` (req), `--wasm-sha256 <HEX>` (req, 64-char lowercase hex), `--profile`.

`smart-account unregister-multicall` removes the entry. The normal path validates and removes. `--force` is for registry-file corruption recovery (bypasses strkey/hex validation, locates by network name) and needs interactive `[y/N]` confirmation on a TTY or `--yes-i-have-verified-the-prior-values` for non-TTY; the audit row is written before the file is mutated.

- `--network` (optional assertion against the profile chain), `--force`, `--yes-i-have-verified-the-prior-values`, `--profile`.

## Multicall submission

`smart-account multicall` submits an atomic multicall bundle (1 to 50 invocations) through the registered router for the target network. Signs and submits. The router address is resolved from the local registry. Mainnet and protected testnet refuse before any registry, writer or signer access. Signer source required.

Each `--invocation` has the form `<target>:<fn>:<json-args>`. The target is a contract C-strkey, the function is a Soroban symbol, and the arguments are a JSON array.

The four argument forms are an integer (`I128`), a string (`String`), `null` (`Void`), and `{"scval": "<base64 XDR ScVal>"}`. The object has exactly that one member. Its string contains standard-base64 XDR and decodes under untrusted-input limits. Ledger-only values, other objects, booleans and nested JSON arrays are refused. Use the `scval` form for an `Address`, including the wallet sender and recipient of a transfer. Strings remain strings.

For a wallet transfer, pass `[{"scval": "<wallet Address XDR>"}, {"scval": "<recipient Address XDR>"}, 30]` as the transfer arguments. The placeholders represent standard-base64 `ScVal::Address` encodings.

| Flag | Meaning |
|------|---------|
| `--smart-account <C>` (req) | Smart-account executing the bundle |
| `--rule-id <U32>` (req) | Context rule authorizing the bundle |
| `--invocation <TARGET:FN:JSON_ARGS>` (req, repeatable, 1 to 50) | One invocation descriptor |
| `--secondary-rpc-url <URL>` | Secondary RPC for cross-verification and the ledger observation of signing: the flag, else the profile's `secondary_rpc_url`, else `smart_account.ledger_witness_unavailable`. |
| `--fee <STROOPS>` | Per-op base fee, default `100`; `auto[:pNN]` is rejected here (unlike the deploy verbs) |

The policy gate values the encoded calls the transaction carries. A `transfer(Address from, Address to, i128 amount)` with the smart account as `from` counts against value criteria and bundle caps in the called contract's token. The destination is `to`, which can be an account or contract.

Every other call is unsizable. A matched per-call value criterion refuses it with audit code `multicall.unsizable_value_effect` unless the rule sets `allow_opaque_signing = true`. Value-summing bundle caps always refuse generic calls. `minimum_reserve` requires an account view that bundle evaluation does not supply, so it fails closed even with the opaque exemption. `counterparty_allowlist` also fails closed when its legacy path lacks a destination.

The wallet charges the bundle before signing, and a failed re-simulation keeps the charge.

A bundle can target the smart account's own entrypoints, including `add_signer`, through the typed argument form. Such self-calls bypass manager install probes. A rule installed by a self-call has no pin record, so its signing is not status-checked until a pin record exists. `signers refresh` refuses to pin a revoked or retired verifier, so such a rule is repaired by `migrate-verifier` or removal.

Multicall requires `policy.engine = "v1"` and evaluates the selected profile's signed policy with persisted window state. Match `wallet_multicall` or `*`; `wallet_multicall` is this CLI command's policy identifier. Only an allow decision submits the bundle:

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
  --invocation 'CCTR...WXYZ:set_value:[42]' \
  --secondary-rpc-url https://rpc2.example \
  --signer-secret-env WALLET_SK
```

## Upgrade timelock (`smart-account timelock`)

Schedule, cancel, execute, and list pending operations on an OpenZeppelin timelock contract. The signer must hold the PROPOSER role for `schedule` and the CANCELLER role for `cancel`; `execute` needs no role. All four share `--timelock <C>` (req), `--rpc-url`, `--secondary-rpc-url`, `--network`, `--profile`; the write verbs add the signer-source group. On mainnet and protected testnet, `schedule`, `cancel` and `execute` refuse. The read-only `list-pending` remains available. Without the secondary flag, the profile secondary applies. A configured protected-profile secondary requires its provider attestation and a host distinct from the primary. If neither source supplies a secondary, `list-pending` reads through the primary alone. Timelock write verbs refuse with `smart_account.ledger_witness_unavailable`.

| Verb | Role | Extra flags | Notes |
|------|------|-------------|-------|
| `schedule` | PROPOSER | `--target <C>` (req), `--function <NAME>` (req), `--delay-ledgers <N>` (req) | Salt is derived non-deterministically and returned as the `salt` field (64-char lowercase hex). The envelope also carries `operation_id_full_hex`. Once a signed request has left the wallet, an error carries both values in `details`, because the operation can still land. Record the salt immediately. `execute` requires it with the operation id, and it cannot be recomputed. `cancel` takes the returned `operation_id_full_hex`. |
| `cancel` | CANCELLER | `--operation-id <HEX>` (req, 64-char hex from schedule) | Cross-confirms the on-chain cancellation event. |
| `execute` | none | `--target <C>` (req), `--function <NAME>` (req), `--operation-id <HEX>` (req), `--salt <HEX>` (req) | Executes a ready operation on a timelock in open-execution mode, where no executor is configured. The command passes no executor address, so it cannot execute on a timelock that restricts execution to EXECUTOR role holders. The signer pays the fee. Dual-RPC ready-window check, fails closed if not ready. `--target`, `--function`, `--operation-id`, `--salt` must exactly match the scheduled operation, since OZ re-derives the operation id from them. |
| `list-pending` | none | none | Read-only, mainnet OK. Cross-references the local audit log with a dual-RPC `get_operation_state` query. |

The schedule-then-execute flow centers on the returned `{operation_id_full_hex, salt}`. The schedule step reads the proposer seed from `PROPOSER_SK`, and the execute step reads the executor seed from `EXECUTOR_SK`. The operator sets each as [Pass a secret seed](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#pass-a-secret-seed) shows and unsets it after its command.

```bash
# 1. Schedule (PROPOSER). Save the "salt" and operation id from the JSON output.
stellar-agent smart-account timelock schedule \
  --timelock CTLCK...WXYZ \
  --target CTGT...WXYZ \
  --function upgrade \
  --delay-ledgers 100 \
  --signer-secret-env PROPOSER_SK

# 2. After the delay, execute with the exact saved target/function/operation-id/salt.
stellar-agent smart-account timelock execute \
  --timelock CTLCK...WXYZ \
  --target CTGT...WXYZ \
  --function upgrade \
  --operation-id abcdef01...89abcdef \
  --salt 11223344...aabbccdd \
  --signer-secret-env EXECUTOR_SK
```

To abort before the delay elapses, cancel with the operation id. This example reads the canceller seed from `CANCELLER_SK`; the operator sets it as [Pass a secret seed](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#pass-a-secret-seed) shows and unsets it after the command.

```bash
stellar-agent smart-account timelock cancel \
  --timelock CTLCK...WXYZ \
  --operation-id abcdef01...89abcdef \
  --signer-secret-env CANCELLER_SK
```

## Agent-signed execute

`smart-account execute` submits one `CallContract` invocation against an external contract, authorized by a named on-chain context rule and signed by an External-Ed25519 rule signer. Before signing, `execute` sizes the call as an unvalued contract call. A value rule matching `stellar_smart_account_execute` without `allow_opaque_signing` refuses it with `policy.deny.unsizable_value_effect`. Count limits charge the call as one intent. This is the CLI surface for the agent-delegation flow; see the [agent delegation guide](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/agent-delegation.md) in the wallet repository's `docs/` directory. Mainnet and protected testnet refuse before any RPC call or key access. No MCP tool equivalent exists; see [why there is no agent-facing execute tool](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/mcp.md#why-there-is-no-agent-facing-execute-tool) in the MCP guide. The typed-tool consent model has no meaningful preview for an arbitrary-invocation verb.

Two distinct signers: `--rule-signer-ed25519-secret-env <VAR>` (req) is the agent's own key that authorizes the call (full mlock ceremony; no funded account needed); the ordinary signer-source group (`--signer-secret-env` / `--sign-with-ledger`) is the fee-payer that pays the transaction fee and signs the envelope.

| Flag | Required | Notes |
|------|----------|-------|
| `--account <C>` | yes | Smart account whose rule authorizes the call (`auth_address`). |
| `--contract <C>` | yes | External target contract (`target_contract`); usually different from `--account`. |
| `--function <NAME>` | yes | Contract function to invoke. |
| `--arg <SCVAL_BASE64>` | no, repeatable | One standard-base64 XDR `ScVal` per argument, in order. The arguments undergo a bounded XDR decode (depth 500, length bounded by the argument's own encoded length) and are canonically re-encoded for submission. A value that fails decoding refuses with `validation.xdr_argument_malformed`, naming its argument index, starting at 0. |
| `--auth-rule-id <U32>` | yes, repeatable | No default; name the scoped rule that authorizes the call. |
| `--rule-signer-ed25519-secret-env <VAR>` | yes | The agent's S-strkey seed env var. |
| `--expect-rule-signer <64_HEX>` | no | Fail closed before signing if the derived pubkey differs. |
| `--verifier <C>` | no | Ed25519-verifier override; else resolves from the registry (`smart-account deploy-ed25519-verifier`). |

Success envelope: `status: "submitted"`, `contract`, `function`, `arg_count`, `auth_rule_ids`, `rule_signer_pubkey_first8`, `verifier_address`, `tx_hash`. On-chain refusals render the same typed `SaError` wire codes and OZ annotations (`[OZ:SpendingLimitExceeded]`, `[OZ:UnvalidatedContext]`, etc.) every other smart-account write verb uses. A refusal carries the contract error and, for a code in the known-code table, its OZ name, for example `Error(Contract, #3221) [OZ:SpendingLimitExceeded]`. The code is the one the simulation's event-log order names first. It is shown only when an `error` diagnostic event of the invoked contract, or of a smart account the auth entries name, carries it. Unknown codes remain numeric, including `Error(Contract, #3213)`. Otherwise the message carries the top-level error, for example `Error(Auth, InvalidAction)`, or a reason that error names without a code, such as `[OZ:ContextRuleNotFound]`. The wire code and the timelock failure label are the same in both cases.

Before simulating, every `--auth-rule-id` other than `0` passes the four pre-submission checks (see "Pre-submission checks"); the refusals below come from the pinned-hash drift check. The simulated authorization must have the named call as its root, with no sub-invocations, or signing refuses with `simulation.divergence.auth_contexts`. A verifier or policy that differs from its pin refuses with `sa.verifier_hash_drift` / `sa.policy_hash_drift`, and a check that cannot run with `sa.pin_check_unavailable`. A rule whose record holds policy pins while the rule has no policy on chain refuses with `sa.pinned_policy_absent`. A rule holding an `External` signer while its record pins no verifier refuses with `sa.pinned_verifier_absent`. A rule whose pin record pins a verifier hash the allowlist marks revoked or retired refuses with `sa.verifier_wasm_revoked` / `sa.verifier_wasm_retired`. Nothing is signed or sent on a refusal.

This example also reads the agent's seed from `AGENT_SK`, set as [Pass a secret seed](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#pass-a-secret-seed) shows. In the operator's terminal, run this line on its own, paste the agent's seed when prompted, and press Enter. The line reads the seed from the terminal, so the operator runs it, not the agent.

```bash
printf 'AGENT_SK seed: ' && read -rs AGENT_SK && echo && export AGENT_SK
```

```bash
stellar-agent smart-account execute \
  --account CABC...WXYZ \
  --contract CTOK...WXYZ \
  --function transfer \
  --arg AAAAEgAAAAA... --arg AAAAEgAAAAA... --arg AAAACgAAAAA... \
  --auth-rule-id 3 \
  --rule-signer-ed25519-secret-env AGENT_SK \
  --signer-secret-env WALLET_SK
unset AGENT_SK
```

## External-contract submit convention

When a smart-account authorizes a call into an external contract (a DeFi adapter, a router, a token), the auth-entry locator distinguishes the contract being invoked from the wallet credential providing the authorization:

- The invoked contract is the target.
- The wallet credential address is the auth address (defaults to the target when not overridden; pass it explicitly for entrypoints that require a different C-strkey credential address; G-strkey addresses are rejected at strkey parse).
- One or more authorizing context-rule ids bind the auth digest; a single rule id is auto-expanded to match the number of invocation contexts.

This is the same convention the higher-level value-transfer and DeFi verbs use under the hood when the source is a smart-account.

## Retained smart-account charges

A bounded invocation charge closes when a later policy check or admission witnesses both profile endpoints above every authorization and envelope bound.

A schedule charge closes when both endpoints, above every authorization expiration, report its operation done or unset.

Intents without an authenticated purpose remain open. Calls whose authorization tree names `approve`, `increase_allowance` or `approve_for_all` retain their charges without closure by authorization expiry.

Timelock envelopes carry an exact maximum ledger before signing. The maximum ledger is exclusive.

Each queried window counts a closed charge through the later of its observation plus that window and its admitted accounting horizon.

A closed intent record remains until more than one week has passed since its observation.

Only the endpoints stored in the profile authorize charge closure. Endpoint overrides can bound signatures but cannot close charges.

Reset refuses while an intent remains open or retained. A closed and pruned intent does not block reset.

`smart-account list-intents` takes `--profile` and `--output`. The intent view reports the accounting horizon, retention boundary, operation purpose, and schedule terminal state without changing state.

`accounting_horizon` is `open` for executable or unclassified authority. Otherwise it is the admitted accounting horizon in milliseconds. `retained_until_ms` is the separate inclusive retention boundary.
