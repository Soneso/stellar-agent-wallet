# Repair

Read when the wallet is stopped, does not start, cannot reach its keys, or its log does not
verify.

Find the cause first and change nothing. Never delete or edit files in the wallet folder to
make an error go away: they hold the record of what was spent. If the owner thinks that
somebody is stealing, run `stellar-agent profile halt main --reason "suspicion"` at once,
then ask.

## The wallet is stopped

`stellar-agent profile show main` shows `halted`, the time, and the reason. Tell the owner the
reason, and what you did right before it. Only they lift the stop, in their own terminal,
because a stop that the agent can lift protects nobody:

```bash
stellar-agent profile resume main
```

## No tools, or the server ends at once

Start the server by hand, with the same path and profile as in the MCP settings:

```bash
stellar-agent mcp serve --profile main < /dev/null
```

It always ends here, because no agent program is connected. If the last error says that "the
MCP client must stay connected", the wallet itself is fine: check the path and the profile
name in the MCP settings, on a Linux desktop also `DBUS_SESSION_BUS_ADDRESS` as in step 4 of
[SKILL.md](../SKILL.md#set-up-on-testnet), and restart the agent program. Any other error
names the cause:

- **Owner key not found in the keyring**: the keyring is locked, or the owner is not
  registered yet. See step 4 of [mainnet.md](mainnet.md#4-register-the-owner-owner).
- **Protections or signature**: rules that were changed count only once the owner has signed
  them again. The owner runs `stellar-agent profile enable-protections --profile main --check`,
  which lists what is missing. If `audit_log` failed, go to
  [The log does not verify](#the-log-does-not-verify) first. If the rules have a total budget, tell
  them before they sign that every signature starts it at zero again.

## The keyring is locked or missing

- **Mac**: the system asks for permission, in a window that only the owner sees. They allow
  it.
- **Linux**: the owner logs in to the desktop or unlocks the keyring. If the wallet works in
  the terminal but not for you, check `DBUS_SESSION_BUS_ADDRESS` in the MCP settings, as in
  step 4 of [SKILL.md](../SKILL.md#set-up-on-testnet). A server without a desktop needs
  [its own setup](server.md).
- **Windows**: the wallet must run in a normal login session, not as a service.

Do not move an existing wallet to a keyring in a variable or a file to get around this. A
mainnet or rehearsal profile refuses it, and any program that reads the variable can read
every key.

## The log does not verify

The log shows what the wallet did. A restored backup, a full disk, and somebody who hides a
payment can look the same, so the repair can erase the only trace. You look and explain. The
owner decides and runs each command that accepts a change, and also the `audit reanchor` that
only shows one.

1. **Stop every writer.** The owner closes the agent program, the approval page, and every
   other command of this wallet. A repair refuses with `audit.carriers_busy` while one of them
   runs. Your own agent program runs a server of this wallet too. If you go on in it, the owner
   switches that server off there until step 6 is done, and you check that no process
   `stellar-agent mcp serve` of this profile is left.
2. **Copy first.** Copy the whole `audit` folder of the
   [wallet folder](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md#where-the-files-are)
   to a place outside it. If `audit_log_path` in `stellar-agent profile show main` names a file
   outside that folder, copy this file too. Change nothing before that, and keep the copy.
3. **Read the code.** Check the configured log by profile name.

   ```bash
   stellar-agent audit verify --profile main --output table
   ```

   With `audit.chain_key_unavailable` or `internal.unexpected_state`, the code that counts is
   the next `audit.` code in the message. Another command can show a code that this check does
   not find. Use that one.
4. **Find the cause with the owner.** Were files restored or synchronized, was the disk full,
   did the computer crash? If nothing explains it, somebody may have changed the log. The owner
   then compares the payments of the account in a public Stellar explorer with what they expect,
   before anything else.
5. **Repair** with the entry for the code below. It moves files out of the `audit` folder, never
   deletes them.
6. **Verify again** with the command from step 3. Start the agent program only when it answers
   without an error, and read its `warnings`.

### `audit.log_not_found`

Check `audit_log_path` in `stellar-agent profile show main`. If the log is missing there,
look in the wallet folder, beside it, and in a backup. If you find it, put it back with its
older files, and verify again. Otherwise start a new log as below.

### `audit.writer_locked`

Another program of this wallet is using the log, usually the agent program with its server. This is
no sign of damage. Close the program and try again. To look up a payment while the server runs, ask
`stellar_transaction_status`.

### `audit.tip_anchor_mismatch` or `audit.tip_anchor_missing`

The file is shorter, longer, or older than the wallet remembers, or the wallet has lost what it
remembered. The first command only shows what would change. The second accepts the file for good:

```bash
stellar-agent audit reanchor --profile main
stellar-agent audit reanchor --profile main --acknowledge-rollback
```

### `audit.entry_tag_invalid`

The wallet did not sign an entry. Show the owner the line that the message names. If only the
last entries are affected and the chain is intact, the owner can keep them, marked as
unverified:

```bash
stellar-agent audit reanchor --profile main --acknowledge-rollback --acknowledge-unauthenticated-tail
```

If the command refuses, start a new log as below.

### `audit.parse_error`

A write may have stopped midway, or someone may have shortened a complete last line. The owner
runs `stellar-agent audit reanchor --profile main` without another option. If it names the byte where
an incomplete last row starts, the owner cuts the log to exactly that number of bytes, and you verify
again. On macOS and Linux, fill in the number and both full paths. Copy the second path from
`audit_log_path` in `stellar-agent profile show main`:

```bash
head -c BYTES "/path/to/the/copy/main.jsonl" > "/path/to/audit/main.jsonl"
```

If `audit.tip_anchor_mismatch` says the file is shorter than the wallet remembers,
the cut leaves out previously recorded data. A clean `audit verify` does not prove that the write stopped midway.
In both cases, the owner first checks the payments in a public Stellar explorer as in step 4.
Only then follow the instructions for `audit.tip_anchor_mismatch` if it appeared.

The message of `audit.partial_rotation` can name the same damage, as a truncated entry.

If another line is damaged, or an editor changed the line ends, put back a copy with the original
bytes. Without one, start a new log.

### `audit.chain_broken`, `audit.rotation_gap`, `audit.hmac_mismatch`, `audit.hmac_sidecar_missing`, or `audit.history_unverified`

Entries or older files are missing or changed, and no command can repair that. Two causes are
harmless, and each has its own way out:

- **A change of the audit key was interrupted**, or a program without the key wrote an older file.
  Only when the owner knows that this happened, and has checked the whole history, they run
  `stellar-agent profile rotate-audit-key main`. It signs all files again. After a manipulation, it
  would sign the changed history.
- **The message says `prune_marker_names_neither_boundary`**, and the whole folder was restored with
  all older files. Move `main.jsonl.pruned` out of the folder and verify again. Nothing has to be
  accepted.

If you find the missing file, for example in a backup, put it back and verify again. Otherwise
**start a new log**. The old one stays as evidence:

1. Move the log `main.jsonl`, its older files `main.jsonl.` with a time in the name, every
   matching `.root_hmac` file, and `main.jsonl.pruned` out of the `audit` folder. Leave the
   `.lock` files and `main.jsonl.outbox` there.
2. The owner runs the two commands of `audit.tip_anchor_mismatch` above.

### `audit.partial_rotation`

The wallet was interrupted while it started a new file. Move the file that the message names out
of the `audit` folder: a `.tmp` file, or a `.root_hmac` file without its log file. For the second,
first make sure that the log file was not moved somewhere else. If the message names a truncated
entry, go on with `audit.parse_error`. If it says that a new file could not be created, close and
start the program again.

### `audit.rotation_bridge_unusable` or `audit.non_regular_file_log_path`

A file in the `audit` folder cannot belong to the log. With `non_regular_file_log_path`, the
message does not name it: look for a link, a folder, or another entry that is no normal file.
If it is not an older file of this log, move it
out. If it is one, it was cut or changed: put back a copy, or start a new log.

### `audit.too_many_rotated_files`

More than 21 older files lie beside the log. The wallet itself keeps 10. Move out only files that
the owner knows were copied in, for example from a backup, each with its `.root_hmac` file, and
verify again. If none were copied in, the wallet could not remove its old files: start a new log.
The old one stays as evidence.

### `audit.outbox_unusable` or `audit.outbox_rows_missing`

Approvals, stops, and other entries that waited for the log are damaged or gone. Show the owner
the file `main.jsonl.outbox` from the copy. Leave the file itself where it is: the command still
saves the entries before the damage, as far as it can prove them. All later entries are lost, also
intact ones. The owner accepts this loss:

```bash
stellar-agent audit acknowledge-outbox-loss --profile main --reason "checked with the owner"
```

This also takes back all approvals that are not used yet and all permissions of toolsets. The owner
gives again what they still want. With `audit.outbox_loss_not_found`, no loss was found.

If this command itself answers `audit.outbox_unusable`, read its message:

- With `without an audit key`, leave the file in place. The key is the problem, so go on with the
  [entry for the key](#auditkey_decode_failed-auditkey_length_error-or-a-key-that-is-lost-or-cannot-be-read).
- Otherwise the wallet cannot use the file. Move `main.jsonl.outbox` out of the folder and keep it.
  Then the owner runs the command again.

`audit.outbox_busy` is no damage: another command still runs. Close it and try again.

### `audit.outbox_evidence_unusable`

The stored state of the approvals does not fit its files, and no command repairs that. Leave every
writer stopped. Keep the files and the entries of the keyring as they are, because they are the only
evidence of what was approved. With a backup of the keyring, the owner puts back the last entry they
trust, whose account name ends in `-owner`. Then verify again. Without a backup, ask as under
[Nothing here fits](#nothing-here-fits).

### `audit.carriers_unbound`, `audit.carrier_replaced`, or `audit.carrier_binding_incomplete`

Files beside the log were replaced, for example by a restored backup, or this command was
interrupted. The owner runs it, again if necessary:

```bash
stellar-agent audit bind-carriers --profile main
```

### `audit.log_binding_changed`

The profile names another log or another key than before. Find out who changed the profile. If it
was a mistake, change it back. If it was intended, the owner runs:

```bash
stellar-agent audit reanchor --profile main --acknowledge-binding-change
```

If the refusal also asks for `--acknowledge-rollback`, the log does not fit what the wallet
remembers, or the wallet remembers nothing. Find out why before the owner adds it.

If its `warnings` name `audit.carriers_unbound`, go on with the entry above.

### `audit.tip_anchor_unavailable`

The wallet cannot read or write what it remembers of the log. Treat it as a
[locked keyring](#the-keyring-is-locked-or-missing), and try again. Do not run `audit reanchor`:
the log itself is not in doubt.

If the message says `outbox state is unusable`, somebody changed an entry of the keyring. Keep it,
and ask as under [Nothing here fits](#nothing-here-fits).

### `audit.key_decode_failed`, `audit.key_length_error`, or a key that is lost or cannot be read

First treat it as a locked keyring, because then the key comes back unchanged. If the stored key
is lost or damaged, the owner puts the entry back from a backup of the keyring. Without one, the
old log can no longer be checked with its key:

1. Move all files of the log out of the `audit` folder, as for a new log, and also
   `main.jsonl.outbox`.
2. If the entry still exists, the owner removes it with the keyring program of the system.
   `audit_log_hash_chain_key_id` in `stellar-agent profile show main` names it.
3. The owner runs these commands. If the first one lists `audit.outbox_rows_missing` under
   `warnings`, they accept that loss as above before the second. If that is refused with
   `without an audit key`, no command helps: ask as under [Nothing here fits](#nothing-here-fits).

   ```bash
   stellar-agent audit reanchor --profile main --acknowledge-rollback
   stellar-agent profile rotate-audit-key main
   ```

On a wallet under [its own system user](server.md), these commands do not exist. Copy the log
and ask in the [Discussions](https://github.com/Soneso/stellar-agent-wallet/discussions).

## Nothing here fits

The owner can ask in the
[Discussions](https://github.com/Soneso/stellar-agent-wallet/discussions). Before they post the
output of `profile show`, they remove the addresses.
