# Dedicated-user validation record

The [deployment recipe](../dedicated-user.md) requires real-host evidence before operational use.
No real-host run is recorded here. Native unit tests do not establish host isolation.
Every macOS result is conditional: validated by the real-host run.

## Procedure

Each validation run collects one provisioning order on a freshly bootstrapped host.
A platform needs two runs, so two record directories: one with `--phase local` and one with `--phase signed-origin`.
After the first run, copy its record directory off the host, then reset the host to its freshly bootstrapped state before the second run.
Run the macOS scripts over ssh to collect the session without a wallet desktop.

```bash
scripts/deploy/validate-linux.sh --record <dir> --phase local \
  --rpc-url <https URL> --providers <fragment> --policy <policy file>
scripts/deploy/validate-linux.sh --record <dir> --phase signed-origin \
  --rpc-url <https URL> --providers <fragment> --policy <policy file> \
  --bind <addr> --rp-id <host> --cert <certificate PEM>
```

`validate-macos.sh` takes the same options.
Both validators require Python 3 to parse JSON evidence.
`--record`, `--phase`, `--rpc-url`, `--providers`, and `--policy` are required in both phases.
`--bind`, `--rp-id`, and `--cert` are required in the signed-origin phase and refused in the local phase.
The local phase refuses these options even when their supplied values are empty.
No option names a private key: `provision remote-key` prompts for it on the terminal.
A missing, refused, or unknown option, such as `--key`, exits 64 before the record directory exists.
Name a record directory that does not exist yet; the script creates it with mode 0700 and refuses an existing path with exit 64.

Run the scripts as the operator. Wallet-account operations use the installed wrappers through sudo.
The approval UID probe runs the installed native executable as the operator against the private fixture.
Before any provisioning step, a run requires `cli-launch profile show` to refuse with "the profile is missing".
On an installation that is not fresh it records the provisioning observation incomplete and runs no `provision` form; it never runs `profile init` over an existing profile.
Each provisioning step runs only after every earlier step ended as expected.
After the first unexpected result, the later steps record `blocked`, the provisioning observation records failed, and every observation that needs a provisioned profile records incomplete.
The run pauses after each credential enrollment: add the exported entry to the policy file, then press Enter, and the next `policy-install` opens the file again.
The lock and the following unlock run after the final `--check`.

Root actions run in a separate root terminal.
For guided drift checks, the script prints each root command with its paths quoted and waits for Enter; typing `skip` leaves the observation incomplete.
Evidence for these checks is the wrapper's exit code and fixed refusal reason after the change, followed by its successful control after restoration.
The operator enters the Linux password-lock status from the second field of `passwd -S`; `L` and `LK` indicate a locked password.
The root-assisted `approval-uid` fixture is checked through the native executable as the operator.
The `acl-refusal` fixture targets the home: it records the home's listing before the injected entry and after the restore.
Both inspections must succeed with nonempty, equal listings; failed or empty measurements leave the observation incomplete after the restore and control.
Until the restore is confirmed, an interrupted run prints the restore command and records the observation incomplete.
The `approval-uid` fixture copies the profile and the approvals file into a private directory of the operator and runs the native `approve` there; only `approval.user_mismatch` is ok, and the script removes the directory, also on an early exit.
For `approval-commit` and `audit-writer-race`, create a pending Mainnet payment with a new `business_id` through the MCP client, enter its approval id, approve it at the ceremony, and paste the `stellar_pay_commit` result.
The commit result and the approval id are operator-entered.
A complete JSON object with top-level boolean `"ok": true` and a 64-hex `data.tx_hash` is ok; other envelopes are incomplete.
The paste stops at a complete JSON value or 200 lines; invalid or truncated JSON remains incomplete at that bound.
The `initialize` request is the only request a script sends to an MCP server.
Its response must be a complete JSON object with top-level numeric ID 1, a `result` member, and no top-level `error`.
On exit or interruption, the collector closes its server's input and waits up to five seconds for both the sudo monitor (`ps -p`) and wallet server (`pgrep`).
It calls `wait` only after `ps` shows the monitor gone.
A timeout records `server end: running`; the process-refusal and mcp-stdio observations assess it as failed.
The operator cannot signal root sudo or the wallet account, so the collector sends neither TERM nor KILL to these processes.
It prints a root `pkill -TERM` command matching the installed wallet server and the sudo monitor PID to inspect with `ps`.
If TERM fails, root must send KILL to the remaining processes; the collector returns without waiting for them or retrying the join on exit.
Signed-upgrade evidence requires valid SHA-256 measurements before and after the upgrade; missing or invalid digests leave the observation incomplete.

A wrapper step keeps standard output and standard error in memory; its entry records the command, the exit code, the refusal line, native error codes, and the signs of a missing command, verb, or option.
A ceremony, the credential enrollments and the approvals, keeps standard input and standard error on the terminal, so single-use URLs and codes reach the operator and no file.
Only an enrollment's standard output, the exported entry, enters the record.
Do not record seeds, provider values, passwords, PEM contents, or bootstrap URLs.
Use neither `security dump-keychain -d` nor `-g` when recording access metadata.

Each entry header holds the observation ID, the phase, the platform version, and the SHA-256 of the installed executable.
Each entry ends with `assessment: ok`, `failed`, `incomplete`, or `not applicable`; incomplete covers inconclusive, not collected, blocked, and not available.
A `binary-identity` entry supports the record.
The script exits 1 when an observation or the binary identity failed, 2 when one is incomplete, 0 when every observation is ok, and 64 for a usage error.
A run that exits 2 satisfies no acceptance row of the observations it left incomplete.

## Record

| ID | Platforms | Measurement | Linux status | macOS recorded state |
|---|---|---|---|---|
| `account` | both | Non-admin account, fixed home, disabled login | Not recorded | Not recorded |
| `private-directories` | both | Home and data-root owner and 0700 modes | Not recorded | Not recorded |
| `profile-integrity` | both | Profile owner, 0600 mode, and symlink refusal | Not recorded | Not recorded |
| `installed-ownership` | both | Executable and project-file ownership | Not recorded | Not recorded |
| `acl-refusal` | both | Extended ACL refusal | Not recorded | Not recorded |
| `argument-refusal` | both | Argument refusal, exit 64 | Not recorded | Not recorded |
| `ownership-eligibility-refusal` | both | Ownership and eligibility refusal, exit 65 | Not recorded | Not recorded |
| `process-refusal` | both | Conflicting-process refusal, exit 66 | Not recorded | Not recorded |
| `keychain-unlock` | both | Keychain unlock | Not recorded | Not recorded |
| `keychain-lock` | both | Keychain lock | Not recorded | Not recorded |
| `file-denial` | both | Other-user file access denial | Not recorded | Not recorded |
| `keyring-denial` | both | Other-user keyring access denial | Not recorded | Not recorded |
| `mcp-stdio` | both | Non-TTY MCP stdio through the client command | Not recorded | Not recorded |
| `platform-write` | both | Platform keyring write | Not recorded | Not recorded |
| `platform-read` | both | Platform keyring read | Not recorded | Not recorded |
| `provisioning-local` | both | Local provisioning order and final check | Not recorded | Not recorded |
| `provisioning-signed-origin` | both | Signed-origin provisioning order and final check | Not recorded | Not recorded |
| `approval-commit` | both | Guided approval and commit round trip | Not recorded | Not recorded |
| `integrated-interfaces` | both | Integrated wrappers, `profile enable-mainnet --state`, binding-free signing, initial-pin verification, and signed-origin listeners and enrollment | Not recorded | Not recorded |
| `audit-writer-race` | both | Native audit writer lock race | Not recorded | Not recorded |
| `approval-uid` | both | Approval UID binding | Not recorded | Not recorded |
| `daemon-reuse` | Linux | D-Bus and keyring daemon reuse | Not recorded | Not applicable |
| `access-lists` | macOS | Keychain access lists with `security dump-keychain -a` | Not applicable | Not recorded |
| `designated-requirement` | macOS | Binary designated requirement | Not applicable | Not recorded |
| `signed-upgrade` | macOS | Signed-binary upgrade retains access | Not applicable | Not recorded |
| `dialog-counts` | macOS | Dialog counts, including zero item-access prompts | Not applicable | Not recorded |
| `no-desktop-session` | macOS | Operation without a wallet desktop session | Not applicable | Not recorded |

The ACL rule of `acl-refusal` is the wrappers' rule: on Linux every entry beyond the three base entries refuses, and on macOS every allow entry refuses while deny entries alone are accepted.
The `private-directories` entry keeps the operator's listing of the home, with its ACL entries on macOS, so the run shows whether the account's home carries a template entry.
The macOS SSH run has no wallet desktop session, validated by the real-host run.
