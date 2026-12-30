# Output for scripts

After this page, a script can read the answers.
`stellar-agent --help` lists every command, and `stellar-agent <command> --help`
every option.

A command prints one line of JSON on standard output. When it worked:

```json
{"ok":true,"data":{"profile":"guarded","halted":true,"halted_at":"2026-12-26T13:37:24Z","reason":"agent acts strangely","audit_row":"written"},"request_id":"6ea50cff-ce90-4549-adfd-a85bfba8fccd"}
```

When it did not:

```json
{"ok":false,"error":{"code":"profile.load_failed","message":"the requested profile failed to load: the requested profile was not found in the wallet configuration"},"request_id":"9217e74d-8869-4f44-a2e0-a237c14be16b"}
```

Decide by `error.code`, not by the message. Questions, previews, and progress go to
standard error. For people, some commands take `--output table`.

| Exit code | Meaning |
|---|---|
| 0 | Done |
| 1 | Refused or failed; `error` says why |
| 2 | `mcp serve`: wrong arguments |
| 65 | `profile policy-check` and `profile apply-fragment`: the input is not valid |
| 3 | `profile enable-protections --state`: protections are off. `profile policy-check --origin`: the draft names an approval address. `mcp serve`: a second Ctrl-C |

Look closer at these:

- `tx status` ends with 0 when the lookup worked, also for a failed payment. Read
  the result.
- Some commands can end with 1 although the answer has `ok: true`:
  `profile enable-protections --check` when a check fails,
  `profile enable-protections --state` when the state is unreadable, and
  `trustline` while it waits for your approval. On a protected profile, a command
  that you repeat with the same `--business-id` continues the operation or prints
  its state, and also ends with 1 until the operation has succeeded.
