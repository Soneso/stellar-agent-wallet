# Audit-log recovery

Operator guidance for the states the audit log can be found in that block a writer from opening, or a value-moving verb from signing. Every one of them is deliberate: the audit log is tamper-evidence, and a writer that recovers silently from a suspicious state destroys the evidence it exists to keep.

For the cryptographic detail behind these states see [Security internals](security-internals.md#audit-hash-chain).

## 1. Tip-anchor mismatch

**Wire code:** `audit.tip_anchor_mismatch`

**What it means.** The keyring holds a tip anchor for the log file: the number of entries in it, the SHA-256 hash of its last entry, and the byte offset just past that entry. The log at that path diverges from that tip. It is shorter than the anchor, the entry ending at the anchored offset is not the anchored entry, or the entries up to that offset are not as many as the anchor says. A live writer also refuses growth beyond its own last append offset, including complete foreign rows or a torn prefix. Once the log holds its `audit_entry_tags_started` row, a keyed writer also refuses a log that grew past the anchor when an entry of that tail carries no valid entry tag; the reason is `unauthenticated_tail`.

**Why it is checked at all.** The hash chain links each entry to its predecessor, and each file's `.root_hmac` sidecar signs that file's first entry. Both verify a prefix. Restoring yesterday's copy of the active log, or truncating the last few entries off it, leaves a log that passes the chain walk and the root signature and looks clean. The anchor is the only thing that knows how far the log had got. The anchor, the re-anchor counter, and the audit binding live in the keyring, outside the log file. Anyone who can restore the keyring's own storage together with the log can restore an older state. With a headless keyring backend these entries are kept in a file on the same host. Anyone who can write that file can restore older entries or delete one, which needs no key material. A deleted binding is recorded again from the profile file at the next keyed use. A deleted anchor is refused while anything shows it was written (section 1.1). Protected write readiness refuses a headless backend, because a restored copy of its file can make a truncated log and its anchor agree.

**Where it surfaces.**

- MCP value-signing and commit/submit tools require the keyed audit writer for persisted and synthesized profiles, before signing-key access or submission.
- CLI value-moving signing verbs require it for persisted profiles; `pay`, `claim`, and `accounts create` attempt a keyed open for synthesized profiles and can continue without a writer.
- CLI `tx receipt clear` uses the same origin-aware check before mutation; synthesized profiles still refuse `audit.log_binding_changed` in all these paths.
- `stellar-agent audit verify --profile <name> <log-path>`, when the path is the one that profile configures.
- `stellar-agent profile rotate-audit-key <name>`, before the key is rotated.

**Causes, in the order worth checking.**

1. A restore: the audit directory, the profile's data root, or the whole home directory was restored from a backup or a filesystem snapshot. Check the log's modification time against the times of the runs you expect to see in it.
2. A truncation: the file was clipped by a log-management tool, a failed copy, or a disk-full condition. `stellar-agent audit verify <log-path>` without `--profile` tells you whether the remaining prefix is intact.
3. A second machine: two hosts sharing a profile directory over a network filesystem, or a profile directory synced by a file-sync client, each anchor independently in their own keyring. The anchor is per host.
4. Tampering: someone with write access to the audit directory removed rows. Nothing about a rollback distinguishes this from case 1 on its own; the modification times, the contents, and your own change record do.
5. An unauthenticated tail (reason `unauthenticated_tail`). Entries were appended past the anchor by something that does not hold the profile's audit key: a forged row, or a row written by a build without entry tags. `stellar-agent audit verify --profile <name> <log-path>` names the first such line with `audit.entry_tag_invalid`. Inspect those entries before deciding: the repair keeps them, and `--acknowledge-unauthenticated-tail` quarantines them so readers skip them.

**Recovery.**

Establish which of the five it was before running the repair. Once the anchor moves, the evidence that it had moved is gone from the anchor. Only the row the repair writes remains.

```
stellar-agent audit verify <log-path>                       # is the remaining prefix intact
stellar-agent audit reanchor --profile <name>               # report only, writes no row or anchor, exits 1
stellar-agent audit reanchor --profile <name> --acknowledge-rollback
```

When the profile's audit binding has also changed, the verb needs `--acknowledge-binding-change` as well; see section 4. For an unauthenticated tail it also needs `--acknowledge-unauthenticated-tail`: it appends `audit_entries_quarantined { quarantined_count }` directly after those entries, then its `audit_tip_anchored` rows, and reports `quarantined_rows`. Without the flag it exits 1 with `validation.acknowledgement_required` and writes nothing. A tail that ends on a rotation handoff without a valid tag refuses with `internal.unexpected_state`, whose detail begins `audit.reanchor_failed` and names that line; remove the line, then rerun the repair.

The reporting form reads the log as long as it was when opened. It names a last row that is not complete by its byte offset, because the acknowledging form refuses such a log, and it names the steps of section 2.3. It prints the anchor in force and the anchor it would write, both as `<entry count>:<byte offset>`, and exits 1. A stored anchor that cannot be parsed at all is reported as `unusable (<field count> colon-separated fields, <n> bytes)` rather than echoed. This includes a corrupted value and a value in another format. The acknowledging form replaces it. Every other verb refuses on such a value: reading it as "nothing is anchored" would turn a corrupted anchor into a silently disarmed guard. The reporting form only reads: it takes no lock, needs no audit key, and creates nothing at an absent path, so it also answers beside a running server. The acknowledging form replays the whole log first (a log whose own chain is broken is refused here, not blessed). It writes the current tip as the anchor, increments a monotonic per-path re-anchor counter in the keyring, and appends an `audit_tip_anchored` row naming the superseded anchor. That row is permanent: the log carries its own record that a rollback was accepted, including how far back it went.

**Growth underneath a live writer** refuses with the reason "the log is longer than the writer's last append". The writer stays latched after that refusal. Stop the process, preserve a copy of the log, and inspect the added bytes. They can be the writer's own: a write that failed after its row reached the file leaves that row in the log, and the next append refuses it as growth. The anchor then names the row that was refused, not the one in the log, so the two counts can be equal while the last entries differ. An intact row of the writer stays in the log. Restore the last known intact prefix only after establishing which bytes are foreign or torn. Verify the repaired chain, then use the reporting and acknowledging `audit reanchor` forms above if the owed-row anchor requires repair. A chain that does not verify needs its bytes repaired first, because re-anchoring cannot fix a splice, unless `audit verify` reports only `rotation_handoff_in_active_file` and that handoff is the intact last line of the log: `audit reanchor` then finishes the rotation. An intact tail ahead of the anchor at open remains acceptable, including a tail left by an anchor-write outage.

**A log replaced underneath a live writer** can also cause this refusal.
The MCP server normally caches an acquired writer until process exit.
Replacing the log by `mv` leaves its handle on the previous file until that
handle closes. Each acquisition and append compares the file at the path
against the open handle. A mismatch refuses with `audit.tip_anchor_mismatch`
and a message naming the replacement.

A replaced-file refusal during acquisition marks the cached writer for eviction. While callers
retain it, acquisitions continue to refuse. After callers release it, the
next acquisition drops the cached writer and opens the file at the path.
That file must satisfy the tip anchor. Overwriting the log in place (`cp`,
`>`, or a restore that writes through) preserves its identity; the tip
comparison detects divergence.

The process then stops using that writer. The caller holding it is refused on its next row, and every later request is refused with the same message until nothing references it. The next value verb then opens the file at the path and checks that file against the anchor.

**A row refused on a replaced log leaves the anchor one entry ahead.** An append that is refused records, in the keyring, the row it was obliged to write: its count, its hash, and where it would have ended. That record retries once immediately and remains best-effort. When the keyring itself rejects it, the refusal still stands for the writer that made it and for every caller still holding that writer, but it does not survive the process. The signature described below is then absent, and the log looks like one that simply stopped. The action that row was going to prove has already committed, so the obligation outlives the process that failed to meet it. No file at the path satisfies the anchor afterward, including a byte-identical copy of the log as it stood a moment earlier. An anchor exactly one entry ahead of a log whose own chain verifies cleanly is that signature. `audit verify <log-path>` will report the chain intact while the anchored count exceeds the entry count by one. Treat it as a row that was owed and not written, establish what happened to the file, and recover with the acknowledging repair below. The `audit_tip_anchored` row it writes names the superseded anchor, which is the permanent record that a row went missing.

The same durability applies to a log truncated, extended, or overwritten in place inside that span: the append refuses on the file's length or on the entry at its own last append, and anchors the owed row identically. One row can still be lost, in the adjacent syscalls between an append's check and its write; the anchor then describes the displaced file, which is what turns the loss into a refusal rather than into silence.

The MCP server acquires its audit writer when an operation needs it, such as a commit preflight before signing. MCP balance reads do not acquire it. Under V1, payment simulations can reconcile overdue reservations, acquire the writer, and deliver owed accounting events.

Recovery takes all three audit carriers with immediate try-locks and refuses
with `audit.carriers_busy` when any is held. Stop a server holding that
profile's writer, repair, and start it again. `profile rotate-audit-key`
refuses a held writer with `audit.chain_key_unavailable`, whose message names
`audit.writer_locked`.

**Queued operator rows.** After its `audit_tip_anchored` rows, the acknowledging repair drains the audit outbox (section 8), so rows `stellar-agent approve`, `approve revoke`, `profile halt`, and `profile resume` queued while the log was refused follow the repair rows. If the drain refuses, the repair still stands: the verb exits 0, omits `outbox_drained`, and lists the refusal under `warnings` (`audit.outbox_unusable`, `audit.outbox_busy`, `audit.outbox_rows_missing`, or the condition an append refused on, such as `audit.io_error`). Every queued row stays queued for the next drain, which appends again any row the refused drain had appended. The reporting form leaves the log, the anchor, and the outbox unchanged.

### 1.1 Missing tip anchor

**Wire code:** `audit.tip_anchor_missing`

**What it means.** No tip anchor is stored for the log path, yet something shows that one was written. Three facts outlive a deleted anchor:

- an audit binding recorded for the profile before this use (section 4);
- a `.root_hmac` chain-root sidecar beside the active file, which a keyed writer writes with the file's first entry;
- an anchoring row in the active file: an `audit_tip_anchored` row of any reason, an entry-tag row (section 7), or any row that carries an entry tag. `entry_tags: true` on the rotation handoff the file chains from counts the same way.

For an empty active file only the sidecar counts: a rotation renames the sidecar with its archive, so an empty file that still has one was truncated. The refusal names the fact it found. Adopting such a log would take a truncated file as the baseline and the removed rows would leave no trace, so the writer refuses and writes neither an anchor nor a row.

**Where it surfaces.** The same places as a mismatch (section 1). `stellar-agent audit verify --profile <name> <log-path>`, for the path that profile configures, reports it after the chain walk with a message that says `anchor: missing`. Without `--profile` the verb reads no keyring and checks no anchor.

**Causes.** The keyring entry holding the anchor was deleted: by a keyring tool, by a reset of the keyring, or by someone covering a truncation. A crash or a keyring failure between a file's first keyed entry and its first anchor write leaves the same state. A log with a chain-root sidecar and no stored anchor refuses once. So does a log whose keyed use recorded the binding on an empty file and only unkeyed writers appended to it afterward.

**Recovery.** Check the log's prefix and establish why the anchor is gone, as for a mismatch. Then run:

```
stellar-agent audit verify <log-path>
stellar-agent audit reanchor --profile <name>               # report only, writes no row or anchor, exits 1
stellar-agent audit reanchor --profile <name> --acknowledge-rollback
```

The reporting form prints the anchor in force as `none`. The acknowledging form anchors the current tip, bumps the re-anchor counter, and appends a `rollback_acknowledged` row with `previous_anchor: null`. That row is the permanent record that a missing anchor was accepted.

## 2. Partial rotation

**Wire code:** `audit.partial_rotation`. A writer open on a value verb reports it as a detail sub-code under `audit.chain_key_unavailable`.

Rotation renames the active log to an archive, renames its `.root_hmac` sidecar alongside, and creates a fresh active file. A crash part-way through leaves a directory state the writer refuses to open, rather than guessing. Sections 2.1 to 2.3 describe the three shapes an open detects. A failed creation of the new active file is the state of section 2.6.

### 2.1 Orphan sidecar

A `<stem>.<timestamp>.root_hmac` sidecar exists with no matching `<stem>.<timestamp>` log file: the sidecar rename completed, the log rename did not, and the process ended in between. A log rename that fails while the process runs does not leave this state behind on its own: the rotation renames the sidecar back.

A prune that stopped after it deleted an archive leaves the same shape. The next keyed open removes such a sidecar without a refusal. It does so only when the `<log>.pruned` marker verifies under the profile's key and names a later archive as the oldest one kept. An open without the key, and one whose marker is missing, unreadable, or signed under another key, refuses as above. `stellar-agent audit reanchor` accepts the sidecar and leaves it in place.

Recovery: confirm the archive log really is absent rather than moved elsewhere. If it is absent, the rotation never happened and the sidecar belongs to the still-active file. Move the orphan sidecar out of the audit directory to a location outside it, then reopen. The next keyed open writes the active file's missing sidecar again once the tip anchor proves the file. `profile rotate-audit-key` re-signs every sidecar in the chain deterministically.

### 2.2 Mid-rename temporary file

The writer refuses temporary entries belonging to the log it opens. For active basename `<stem>`, these are `<stem>.tmp`, `<stem>.root_hmac.tmp`, `<stem>.pruned.tmp`, `<archive>.tmp`, and `<archive>.root_hmac.tmp`.

An `<archive>` must match that log's rotated archive pattern: `<stem>.YYYYMMDDTHHMMSS`, `<stem>.YYYYMMDDTHHMMSSmmm`, or the millisecond form followed by `-` and decimal digits. Matching uses exact names, so extending another profile's name does not join its lineage.

Temporary files of another log, and unrelated temporary files, do not refuse the open. Sidecar and pruning-marker writes use a sibling temporary file followed by a rename; a leftover in this lineage indicates an interrupted operation.

Recovery: preserve and inspect the named `.tmp` entry for this log. Move it out of the audit directory and reopen.

### 2.3 Truncated last entry

The active log's last line is not parseable JSON: the process died mid-append, before `fsync` completed. A writer without a tip anchor also refuses with this state at the append after one that failed part-way.

A complete last row that lacks only its newline is not torn. The writer adds the newline before it appends, once its checks accept the file. A file that ends before its anchored offset still refuses as a tip-anchor mismatch (section 1), also when only the newline is missing.

Recovery: the entries before it are intact.

1. Stop every process that uses this log. A running one can still be writing the row.
2. Run `stellar-agent audit reanchor --profile <name>` without another option. It names the byte offset at which an incomplete last row starts, and changes nothing. If it names none, the row was completed and nothing has to be cut.
3. Keep a copy of the file, then truncate it to that number of bytes, which is the end of the last complete line.
4. Run `stellar-agent audit verify --profile <name> <log-path>`. When it accepts the log, the anchor agrees and no re-anchor is needed.

Expect a tip-anchor mismatch in step 4 if the truncation removed a row the anchor had already counted; section 1 applies.

A row with whitespace before or after its JSON refuses with `audit.parse_error` in the writer and in `audit verify`. The writer never writes one; a text editor that ends lines with `\r\n` does. Recovery: restore the file from a copy with its original bytes, then reopen.

### 2.4 Unusable rotation bridge

**Detail sub-code:** `audit.rotation_bridge_unusable` (under `audit.chain_key_unavailable`, or `internal.unexpected_state` from the audit verbs)

A file created by a rotation chains its first entry off the outgoing file's rotation-handoff entry, so opening the active file means reading that handoff out of the newest archive. This state means the archive's last entry is not a handoff naming that archive, or its line is not a valid row.

Causes: the archive was truncated mid-entry, its last line was changed (whitespace around the JSON, a `\r\n` line end, or a malformed timestamp), or something that is not a rotated sibling of this log was placed in the audit directory under a name matching the rotated-sibling pattern (`<stem>.<compact timestamp>`).

The same code, with the reason "a file already exists under the rotation's archive name", refuses a rename onto an existing file. A rotation renames the active file and its sidecar only to names that are free. The writer names each archive so it sorts after every existing archive of the log. A fresh rotation therefore finds its name taken only by a stray `<name>.root_hmac` sidecar without its archive. An open, or an append after a failed handoff write, whose active file ends on a rotation handoff naming an existing file refuses before anything is written. Recovery: identify the file under that name. Move a stray sidecar without its archive out of the directory. If it is a genuine archive of this log, the handoff at the end of the active file was not written by the writer; investigate it as tampering (section 1).

The same code, with the reason "the archive names after the newest archive are exhausted", means the rotation found no name that sorts after the newest archive, which the message names. The writer takes the current millisecond when that sorts after the archive. Otherwise it continues from the archive's name with a six-digit counter, so a clock set back or standing still keeps the names in creation order. The names run out only after 999,999 rotations while the clock stays behind the newest archive. A file placed in the directory under a name ending in a counter of six nines exhausts them at once. The rotation writes nothing. Recovery: check the system clock and the newest archive, and move a file that is not a genuine archive of this log out of the directory.

The writer refuses rather than seeding the replay from an unverified hash. Recovery: list the audit directory, identify the file the message names, and confirm it is a genuine archive of this log. If it is not, move it out of the directory and reopen. If it is, it was truncated or changed; `stellar-agent audit verify <log-path>` reports where.

The check is structural: it confirms the shape, not the archive's chain or its signature. `audit verify` is what establishes the bridge's integrity, walking every file and requiring each one's chain-root signature under the profile's key.

A newest archive that is present and is no regular file, such as a directory or a link, refuses the open with `audit.non_regular_file_log_path`. Recovery: move the entry out of the directory and restore the archive.

### 2.5 Rotation and the anchor

Rotation advances the anchor onto the outgoing file's handoff entry and leaves it there. The file the rotation creates has no entry of its own to name, so it inherits nothing until its first append; the guard stays armed on the previous generation's tip throughout.

An anchor naming the newest archive's handoff is recognized automatically on the next open, with no operator action and no row. That match is the fingerprint of a rotation, and nothing an attacker can write to the filesystem produces it: appending a handoff to a copy of the log yields a different tip hash. Restoring the directory to its pre-rotation state, or to an older archive-and-active pair, therefore refuses: neither holds an archive whose handoff is the anchored one, even though both restored states pass the chain walk.

There is no anchor value meaning "this file is empty". Offset 0 is a prefix of every file, so such a value would make every file read as ahead of the anchor and a restore would be absorbed rather than refused.

A keyring write outage can leave the stored anchor on the pre-handoff tip when
both the handoff and first new-file anchor fail. The live writer retains the
repair coordinates. After process exit, open and `audit verify` report
`audit.tip_anchor_mismatch` on this honest log. Verify the chain and investigate
the outage, then use `audit reanchor --profile <name> --acknowledge-rollback`.

### 2.6 Failed creation of the new active file

Both renames completed, and the writer could not create the new active file. The message names the archive and the kind of the I/O failure. The writer refuses every later append and acquisition with the same message until its process ends.

Recovery: end the process and start again. The next open creates the active file and continues the chain from the archive. When the message says that the file already exists, first inspect the file at the active path, because the writer did not create it. Move it out of the audit directory unless you can account for it, then start again.

## 3. What the anchor and the entry tags do not protect

The anchor detects rollback and truncation. The entry tags detect appended forgeries past the log's boundary row.

The entry-to-entry chain hash is unkeyed. Someone who can write the log file can append a well-formed entry that chains correctly off the current tip; the chain walk and the anchor accept it, because the tip moved forward, which is what an honest append also looks like. The `.root_hmac` sidecar signs only each file's first entry. Every entry a keyed writer appends also carries an `entry_tag`, an HMAC over the entry's hash under a key derived from the profile's audit key. Past the boundary row, an entry without a valid tag is refused by keyed writers (`unauthenticated_tail`) and by `audit verify --profile` (`audit.entry_tag_invalid`), and the readers stop at the writer's verified tip, so they never act on it.

What stays open:

- Code that can read the profile's audit key can compute valid tags.
- Rows before the boundary row are covered by the anchor only. The boundary row absorbs an unanchored tail once and records how many rows it absorbed.
- `audit verify` without `--profile` checks no tag.
- Zero-config logs, written without an audit key, carry no tags.
- Tags stripped inside the anchored prefix fail keyed verify until the next keyed open appends `audit_entry_tags_rekeyed { cause: open_repair }`, which `audit verify` reports as a warning.

What the substrate gives you: entries cannot be edited or removed without detection, the log cannot be rewound without detection, a file cannot be substituted for another without detection, and past the boundary row an entry cannot be appended without the audit key.

The anchor is also not a cross-host guarantee. It is held in the local keyring and describes one path on one host. Section 1 describes what a restore of the keyring's own storage allows and why mainnet readiness refuses a headless backend.

It is also not continuous in time. The anchor is written after the entry it covers is fsynced, because failing an append over a keyring error would misreport a row that was written. That leaves three states, and they differ in kind:

- Lagging: between an entry's fsync and its anchor write landing, the anchor names the previous entry of this file. A rollback to that entry or later is absorbed; anything earlier is still refused. The write retries once immediately, then on the next append or keyed acquisition. The MCP server's exit drain retries it as well. After process exit, rollback to the previous anchor silently loses the unanchored tail. An outage widens the lag to the appends made during the outage.
- Off, no anchor yet: until the first keyed append on a log path, nothing is anchored: a new profile, or a log written only by unkeyed writers. A changed `audit_log_path` is refused by the audit binding until it is acknowledged (section 4). Adoption takes the file as it finds it. A rollback performed before that first acquisition becomes the baseline, silently, because there is no earlier anchored state to compare it against. Once a keyed writer has run, a deleted anchor no longer returns the log to this state (section 1.1).
- Off, freshly rotated file: from a rotation until the first append into the new file has its anchor write land, the anchor still names the archive's handoff. Any prefix of the new file, down to empty, is accepted if it chains from that handoff. Normally one append wide; a keyring outage spanning that append holds it open.

Entries already in an archive are guarded throughout all three: a rolled-back prefix of the pre-rotation file cannot chain from the archive's handoff and is refused. A checked keyed writer verifies the whole retained history at open and every keyed acquisition. A failed history check refuses with the detail sub-code `audit.history_unverified`; section 11 describes recovery. Use `audit verify --profile` to inspect a log you have reason to doubt.

## 4. Scope of the anchor

The anchor names one path inside one profile's keyring namespace. Its keyring service is the profile's audit-key service (`stellar-agent-audit-<profile>` by default) and its account is that key's account plus a digest of the lexically normalized log path, so:

- A changed `audit_log_path` or audit key has an anchor coordinate of its own, with nothing stored at it. The audit binding refuses that change until the operator acknowledges it; see **Audit binding** below.
- Paths that differ only by `.` or `..` components resolve to the same anchor. Paths that differ through a symlink do not: normalization is lexical, never `canonicalize`, because the coordinate has to be derivable before the log file exists.

**Two profiles must not share a log path.** Each holds its own anchor for that file, under its own audit service, and each advances only on its own appends. The profile that appended last is ahead; the other lags by everything the first wrote. A rollback to the lagging anchor is then refused by one profile and absorbed by the other, and whichever runs first decides which answer the operator sees. The configuration is unsupported; give each profile its own log file.

To check for it, run `stellar-agent profile show <name>` on every profile on the host and compare the `audit_log_path` values. Two profiles reporting the same path are in this state, whether or not either has refused anything yet.

### Audit binding

**Wire code:** `audit.log_binding_changed`

**What it means.** The keyring records, for each persisted profile, the SHA-256 of its lexically normalized `audit_log_path` and its audit-key coordinate. The record sits at service `stellar-agent-auditbinding-<profile>`, account `default`. The profile names a different log path or audit key than the record, or the record cannot be parsed. Every keyed audit writer refuses before it loads the audit key. The value-moving verbs and tools, on the zero-config profile too, exit with the code before signing. The read-only smart-account verbs, `approve --id <nonce>`, `approve serve`, `audit verify --profile`, `credentials add-passkey` (before its ceremony), and `profile rotate-audit-key` and `profile reset-window-state` exit with it too. So do `profile enable-mainnet`, `profile reset-mpp-state`, `audit bind-carriers`, and `audit acknowledge-outbox-loss`. A command whose audit row is best effort skips the row and continues: the other `profile` enroll and rotate verbs. A refusal creates nothing at the path the profile names.

**When the record is written.** The first keyed use of a persisted profile records it from the profile file, once the audit key has loaded; a profile with no audit key records nothing. A synthesized zero-config profile only compares, and records nothing. Unkeyed writers neither read nor write it.

**Causes.** An operator edited `audit_log_path` or `audit_log_hash_chain_key_id` in the profile file, or the file was edited or replaced by someone else. A value set through a `STELLAR_AGENT_*` environment variable is refused at load and never reaches this check.

**Recovery.** Establish who changed the profile and why. A binding change needs no MCP server stop: a server running the edited profile refuses before it opens the new path, so it holds no lock there. A server still running the old profile refuses after the acknowledgement until it restarts. The zero-config profile has no profile file, and `audit reanchor` loads only a profile file. On that profile, first restore the `default.toml` that recorded the binding, or write one that names the log. Then run:

```
stellar-agent audit reanchor --profile <name> --acknowledge-binding-change
```

| Recorded binding | Current path's anchor | Flags required | Rows appended |
| --- | --- | --- | --- |
| Equal or absent | Any | `--acknowledge-rollback` | `rollback_acknowledged` |
| Changed or unreadable | Agrees, or absent without prior anchoring evidence | `--acknowledge-binding-change` | `binding_changed` |
| Changed or unreadable | Disagrees, cannot be parsed, or absent with prior anchoring evidence | Both | `rollback_acknowledged`, then `binding_changed` |

An anchor agrees when `audit verify` would accept it; a file ahead of its anchor agrees. An absent anchor is covered by the first row: with an equal or absent binding the verb needs `--acknowledge-rollback` for it as for a mismatch (section 1.1). In the changed-binding rows an absent anchor disagrees when a chain-root sidecar or an anchoring row (section 1.1) shows prior anchoring, and agrees otherwise: a changed binding names a log path and audit key no anchor was written for yet, so only the log can show that one was. The verb decides this before it opens the writer and again under the writer's lock, where it reads the rows from its replay of the active file. A missing flag refuses with `validation.acknowledgement_required`, names the flag, and writes nothing. On success the verb anchors the current tip, bumps the current path's re-anchor counter once, and appends the rows, each carrying that count. `binding_changed` names the old path's anchor as `previous_anchor`, or none when the record was unreadable. The new binding is stored last, so a run that stops earlier leaves the refusal in place and a rerun appends its rows again. The envelope lists the conditions acknowledged and how the record compared. Queued operator rows follow the repair rows, as in section 1.

**Two data roots, one keyring.** The default `audit_log_path` derives from the OS data directory, which follows `$HOME` and `$XDG_DATA_HOME`. Two profile files of one name in two data roots that share one keyring bind different digests and refuse each other. Set an explicit `audit_log_path` in the profile file in such a deployment.

## 5. Adoption

A log with no anchor records adoption on first keyed use when nothing shows prior anchoring: no recorded audit binding, no `.root_hmac` sidecar, and no anchoring row (section 1.1) in the file. A log with any of the three is refused with `audit.tip_anchor_missing` (section 1.1). A log with keyed history first needs `stellar-agent audit bind-carriers --profile <NAME>` with every wallet process stopped (section 8.5).

Adoption replays the active file before recording its tip. A broken active
chain refuses adoption. Adoption signs the active root at byte zero, so an
unkeyed single-file log passes its first keyed open.
The keyed open then checks the whole retained history;
a missing archive root tag refuses use until the operator checks and re-signs
that history with `profile rotate-audit-key`, as section 11 describes.

On success the current tip becomes the anchor and an `audit_tip_anchored` row with reason `adopted` is appended. An adoption writes its row only for a non-empty file: an empty file stores no anchor and gets no row, and its first append writes the first anchor. A non-empty file gets exactly one such row per adoption.

### 5.1 The entry-tag boundary

The first acquisition by a writer that holds the audit key and the anchor store appends `audit_entry_tags_started { anchored_count, absorbed_count }`, tagged like every row. From that row on, entry tags are in force: every later entry must carry a valid tag, and each rotation handoff carries `entry_tags: true`, so the rule survives rotation and prune. `anchored_count` is the stored anchor's count, 0 for an adopted log. `absorbed_count` counts the rows the acquisition took without a tag check: the tail past the anchor, the rows of a file a rotation completed, or every row of an adopted file. `audit verify` warns `entry_tags_absorbed` when that count is nonzero; inspect those rows, since nothing authenticated them. A failed boundary append does not fail the acquisition; the next one retries it. Mainnet readiness requires tags in force and refuses with the detail sub-code `audit.tip_anchor_unavailable` (section 9) until the row is written.

Once a log's entry tags are in force, or its active file holds a row that carries an entry tag, a writer without the audit key refuses it with `audit.chain_key_unavailable`. A writer without the key and without the anchor store also refuses a log with a chain-root sidecar or an anchoring row. Builds without entry tags cannot parse the entry-tag rows and refuse a log that holds them with `audit.parse_error`.

## 6. Appends made without the anchor

The zero-config best-effort path and read-only smart-account verbs open the
log unkeyed when the profile's audit key does not load. They do not move the
anchor, and they refuse a log that shows keying (section 5.1). The CLI startup
advisory scans without a writer. A finding acquires the profile's keyed writer
to append an advisory row. Its unkeyed fallback applies only to a persisted
profile whose audit key does not load and whose log shows no keying.

Appends of an unkeyed writer leave the log ahead of the anchor. Before the
boundary row, the next keyed acquisition replays that tail, confirms it chains
from the anchored tip, and advances the anchor. The appended rows serve as the
record, so this reconciliation writes no row. Past the boundary, an untagged
tail refuses (section 1).

The same path absorbs the crash window between an entry's `fsync` and the anchor write. The entry is durable and tagged, the anchor is one behind, and the next reconciliation closes the gap.

## 7. Reading the tip-anchor rows

```
grep '"kind":"audit_tip_anchored"' <log-path>
```

| Field | Meaning |
| --- | --- |
| `reason` | `adopted`, the log was taken under anchor protection at its current tip. `rollback_acknowledged`, an operator accepted a rolled-back log. `binding_changed`, an operator accepted a profile whose log path or audit key differs from its recorded binding. |
| `entry_count` | Entries in the active file when the anchor was adopted or repaired, before the first row of that adoption or repair. Every row of one repair carries the same count. |
| `previous_anchor` | The superseded anchor as `<entry count>:<byte offset>`. For `binding_changed`, the anchor of the log path the previous binding named. `null` for an adoption, and for a binding change whose record was unreadable or whose old path had no anchor. |
| `reanchor_count` | The current path's re-anchor counter after this repair. One repair bumps it once, so a `rollback_acknowledged` row and the `binding_changed` row after it carry the same count. `null` for an adoption. |

A `rollback_acknowledged` or `binding_changed` row is the thing to look for when reading a log's history: it marks a point where the log's own continuity was accepted rather than proven. A `rollback_acknowledged` row names how many entries and bytes were given up. A `binding_changed` row names where the previous log ended.

Three more rows record the entry tags:

| Kind | Fields | Meaning |
| --- | --- | --- |
| `audit_entry_tags_started` | `anchored_count`, `absorbed_count` | Entry tags are in force from this row; the counts are those of section 5.1. |
| `audit_entry_tags_rekeyed` | `cause` | Entries after this row are tagged under the key this row's tag verifies under. `rotation`: `profile rotate-audit-key` switched the key. `open_repair`: a keyed open found entries past the newest keyed start whose tags fail under the current key, after an interrupted rotation or stripped tags. `audit verify` warns `entry_tags_rekeyed_at_open` for the latter. |
| `audit_entries_quarantined` | `quarantined_count` | `audit reanchor --acknowledge-unauthenticated-tail` kept that many entries directly before this row, in the same file, without a valid tag. Readers skip them; `audit verify` warns `entries_quarantined`. |

## 8. The audit outbox

`stellar-agent approve --id` writes its `approval_attested` row before it persists the approval. When a running MCP server holds the audit writer, the command cannot append to the log itself. It queues the row in the audit outbox, and the server appends it. An `approve serve` inbox acquires the log for each decision and queues its approval, rejection, and revocation rows the same way. `stellar-agent approve revoke` queues its `approval_revoked` row the same way, after the revocation takes effect. `stellar-agent profile halt` and `stellar-agent profile resume` queue their `profile_halted` and `profile_resumed` rows the same way.

**Files beside the log.**

| File | Purpose |
| --- | --- |
| `<log>.outbox` | Queued rows: JSON lines, mode `0600`. A line holds an audit entry, a tagged row `{"k":"row",...}`, or a generation line `{"k":"gen",...}`. Each entry carries the timestamp of the consent, rejection, revocation, halt, or resume it records. |
| `<log>.outbox.lock` | Held by every append and every drain while it touches the outbox. Waited on for up to 2 s, then `audit.outbox_busy`. |
| `<log>.drain.lock` | Held for its whole life by every writer that drains: in the MCP server, in every keyed CLI verb, and in `approve serve` during one decision. `approve --id`, `approve revoke`, `profile halt`, `profile resume`, and each inbox decision read it to tell a draining holder from one that does not drain. |

**Legacy state only.** **Keyring commitment.** These rules hold while the log has no owner item.
The audit key's service stores the queue's count and SHA-256 chain head for each outbox generation. Below, `<tip-account>` stands for `<audit-account>-tip-<path-digest>`.
The active commitment uses `<tip-account>-outbox-g<G>`, where G is `generation` in `<tip-account>-carriers`.
Without a carrier record, generation 0 uses `<tip-account>-outbox`.
The retired watch reads the account selected by `retired.generation` using the same rule (section 8.4).
An unkeyed append checks the committed prefix, syncs its new line, then stores the updated commitment.
A failed state write truncates the line back and refuses the append.
A keyed append writes a tagged row and stores no commitment.
It reads the commitment only when the queue has no generation line and ends without a newline.
It then refuses with `audit.outbox_rows_missing` when a committed row is missing, and leaves the queue unchanged; restore the newline when only that is lost.

**Legacy state only.** **Drain order.** A draining writer checks the commitment, appends committed rows, stores zero state, then truncates the outbox.
Section 8.6 describes owner-state drains, including the validated tagged generation-zero suffix beyond a raw committed legacy prefix.
Only operator rows (`approval_attested`, `approval_attested_remote`, `approval_rejected`, `approval_rejected_remote`, `approval_revoked`, `profile_halted`, `profile_resumed`) drain; other committed kinds refuse with `audit.outbox_unusable` (section 8.1).
**Drain points for both states.** Drains run:

- when it opens, right after the tip-anchor check;
- on every keyed acquisition in a running process, under the same lock as that check;
- before each row of its own;
- when the MCP server exits on client EOF, on SIGINT or SIGTERM on Unix, or on Ctrl-C, Ctrl-Break, or console close on Windows, for cached keyed writers except those marked for eviction.

A command that consumes an approval acquires the writer after it reads the approval and before it loads a signing key. A queued consent row is therefore in the log before the key is touched, unless the drain defers its batch; a protected consumption then refuses. `audit reanchor` drains after its repair rows. The repair writer never drains when it opens, and the reporting form opens no writer.

**Legacy state only.** **Delivery.** A crash between commitment reset and truncation leaves zero state and complete lines whose rows end the log.
The next drain recognizes that batch, truncates the outbox, and appends nothing.
A crash before reset can repeat appends; repeated rows retain their `request_id`.
An append that never returned `Ok` can leave a torn final segment; the next append or drain discards it with a warning.
An append discards it only behind every committed row.

**A row alone does not prove persisted consent.** The consent row is written, or queued, before the approval is persisted.
A crash before replacement leaves a row without an attestation; a persistence failure after replacement can leave both on disk.
Recovery reopens the durable image and verifies it instead of treating the failed call's memory as committed state.
Find the entry whose nonce starts with the row's `nonce_prefix` in `stellar-agent approve list --profile <name> --include-expired`.
An attested entry records persisted consent, but protected signing also requires the authenticated publication, window commit and delivered evidence.
A listed toolset gate entry is inconclusive because its removal after a persisted grant is best effort.
An entry already removed by `approve gc` cannot be judged from the inbox alone.

**Timestamps.** A drained row keeps the timestamp of the operator action it records. Every draining writer drains before its own rows, so the log stays in time order. Three cases can still put an older timestamp after a newer one. The first is a row from a writer that does not drain: the CLI startup advisory, an unkeyed zero-config writer, or the `audit reanchor` repair rows. The second is a repeated row after a crash. The third is the adoption row an acquisition appends when its drain refuses. `audit verify` can then report `backward_timestamp_jump`; with the `request_id` of a repeated row, or the row's kind, that warning is explained.

**Legacy state only.** **Committed queue.** A missing, shortened, changed, or reordered committed prefix refuses with `audit.outbox_rows_missing` before delivery, as does a complete line past the commitment.
This blocks keyed acquisition and approval consumption until the operator acknowledges the loss.
A line past the commitment is one an append left after a crash between its line sync and its commitment, or one written outside the wallet.
An interrupted append can leave an uncommitted operator row.
Approval consent and resuming a halted profile require the row to commit first, so such a row records an approval or a resume that never took effect.
A halt marker takes effect before its audit row is queued, so an uncommitted `profile_halted` row can record a halt that is in effect; `stellar-agent profile show <name>` reports the halt state from the marker.
A revocation also takes effect before its row, so an uncommitted `approval_revoked` row records a revocation that is in effect.
Until the acknowledgement, `approve --id` refuses, and so does `profile resume` on a halted profile.
An absent keyring state reads as zero for an outbox without a commitment.
Raw deletion or restoration of keyring entries rests on the [platform keyring's access controls](#1-tip-anchor-mismatch).
The commitment does not authenticate who queued a row.

`audit verify --profile` checks the commitment under the outbox lock when the path is the profile's log.
It reports `outbox_pending` separately and warns about torn, unparseable, or unreadable queued lines.

### 8.1 Unusable outbox

**Detail sub-code:** `audit.outbox_unusable` (under `audit.chain_key_unavailable`)

**What it means.** A queued line of `<log>.outbox` does not parse, does not authenticate, sits out of place, or holds a row that is not an operator row. The error's reason names the class. The reason `queue that is not a regular file` means that a link, a directory, or another special entry stands at the path. The reason `queue file over the read limit` means that the file is larger than 64 rows of 1 MiB and a generation line of 110 bytes. Every append to such an outbox refuses as well. Every drain refuses, so every keyed acquisition refuses too, and the outbox is left unchanged. `audit verify` lists unparseable line numbers under an `outbox_unparseable` warning, and an outbox it cannot count, for either of the two reasons above too, under an `outbox_unreadable` warning. With `--profile` on the profile's own log it fails with `audit.outbox_unusable` instead.

**Recovery.** These steps apply to a queue without owner state.
When the first line of `<log>.outbox` is a generation line, follow section 8.6 instead.

1. Stop the processes that use the profile: the MCP server, `approve serve`, and any CLI verb.
2. Inspect the file. For the two reasons above, look at the entry with `ls -l <log>.outbox` and do not print it. Otherwise run `cat -n <log>.outbox`. Each intact line is one operator row, with its `kind`, `ts`, and `request_id`; a consent row also carries `nonce_prefix`.
3. Move the file out of the audit directory: `mv <log>.outbox <somewhere-else>/outbox.saved`. The keyring still records the committed rows, so the next acquisition reports `audit.outbox_rows_missing`.
4. Follow section 8.3. The acknowledgement records the loss, removes every decided approval from the approval inbox, revokes every toolset grant, appends no queued row, and resets the commitment. Approve the affected actions again.

The saved file can hold consent rows whose approvals may already have taken effect. Keep it with the incident record.

### 8.2 Busy outbox

**Detail sub-code:** `audit.outbox_busy` (under `audit.chain_key_unavailable`)

**What it means.** The outbox lock stayed held for the whole 2 s wait. Another process is appending to or draining the outbox, or a process holding it has stopped responding.

**Recovery.** Retry. If it persists, find the process holding `<log>.outbox.lock` (`lsof <log>.outbox.lock` on Unix) and stop it; the lock is released when its holder exits. `approve --id` refuses with this code and persists nothing, so retrying it is safe.

### 8.3 Lost or changed committed rows

**Detail sub-code:** `audit.outbox_rows_missing`

This section applies to a queue without owner state.
The acknowledgement also applies under owner state, as section 8.6 describes.

The keyring records a committed prefix that the outbox does not hold unchanged and in order.
Every keyed writer acquisition and every draining write refuses.
An unkeyed append also refuses, so it cannot persist consent into a divergent queue.
A keyed append also refuses when the queue has no generation line and ends without a newline.
Otherwise it queues its tagged row, and the next drain refuses the divergent queue.

Stop processes using the profile and preserve the outbox for inspection.
After investigating, the operator runs:

```bash
stellar-agent audit acknowledge-outbox-loss --profile default --reason "Queue inspected; missing consent requires fresh approval"
```

The command checks the log's tip anchor and takes its writer and drain locks.
It checks that the loss holds. When the committed prefix is intact, every committed line must parse and be an operator row.
It appends `audit_outbox_loss_acknowledged` with the number of approvals and grants it removes next.
It then removes from the approval inbox every unexpired entry that holds an attestation or a recorded passkey assertion and is neither consumed nor rejected, and revokes every toolset grant.
It writes no `revoked` state to a durable mainnet approval record.
A mainnet consent whose queued row was lost still cannot authorize: the commit requires the row's exact Delivered evidence and refuses with `approval.consent_undelivered`.
Undecided requests remain.
It then appends the committed prefix when it is intact and nothing otherwise, stores zero state, and truncates the outbox, discarding every other line.
The operator approves affected actions again, creating new consent rows.

The result reports `profile`, `expected_rows`, `found_rows`, `drained`, `discarded`, `revoked_approvals`, and `revoked_grants`. `discarded` counts the complete lines the truncation dropped without appending them.
Recovery takes all three audit carriers with immediate try-locks and refuses with `audit.carriers_busy` when any is held.
A log rolled back behind its tip anchor refuses with `audit.tip_anchor_mismatch`; follow section 1 first.
No divergence refuses with `audit.outbox_loss_not_found` and writes no acknowledgement.
An intact committed line that does not parse, or that is not an operator row, refuses with `audit.outbox_unusable` before anything is revoked or written.
Follow section 8.1 for that line, then rerun the acknowledgement.
An append refusal after the acknowledgement row leaves the queue and commitment in place; a rerun records the loss again.
A crash or a failed removal after the acknowledgement row leaves the loss in place too. The rerun counts and removes what is still present, so the rows together can count an item twice, never too few.
`audit verify` reports each acknowledgement as an `outbox_loss_acknowledged` warning without changing the chain verdict.

**Retired-watch refusal.** A detail that names a retired audit outbox generation reports a change to the watched state of the generation the last carrier binding retired (section 8.4).
The watched store value differs from its value at retirement. This check does not read the retired file.
The active queue can be intact; `audit verify --profile` reports it as usual.
Inspect the retired file that the binding's `audit_carriers_bound` row names in `retired_file`, then run the same acknowledgement.
For a legacy commitment, `expected_rows` and `found_rows` are its counts at retirement and now.
For an owner-state watch, `expected_rows` is the selected count at retirement and `found_rows` is zero.
It revokes as above, appends the intact active queue, and resets the retired watch to the state it observed.
When active and retired losses coexist, `expected_rows` and `found_rows` describe the active queue.
The same acknowledgement also resets the retired watch to the observed state; it leaves no second acknowledgement pending.
For a watch-only loss under owner state, the acknowledgement records the retired loss and resets the watch; the clean active queue stays unchanged (section 8.6).

### 8.4 Carrier identities and generations

The keyring entry `<tip-account>-carriers` records version 1, the generation,
the writer, drain and outbox lock identities, and the retired watch. Unix
identities contain the device and inode; Windows identities contain the volume
serial and file index. Windows carrier handles share reads and writes but do
not share deletion.

An ordinary writer open, drain probe, or outbox append locks each lock file at
its path, then compares the identity of the locked handle with this record and
refuses a different file with `audit.carrier_replaced`. The recovery verbs take
the carriers differently; see section 8.5. An outbox holder also confirms its
generation after opening the data handle. A binding that starts a new
generation before that open makes the holder refuse with
`audit.carrier_replaced`, and a retry takes the new generation.

A log without keyed evidence enrolls generation 1 at its first keyed open:
it has no tip anchor, no generation-0 commitment, no outbox file, and no entry
in the active file or in any rotated archive that carries an entry tag. That
open takes all three carriers with one try-lock each, refusing with
`audit.carriers_busy` when any is held, syncs the lock files and their
directory, and then stores the record. Every other log without a record refuses
keyed use with `audit.carriers_unbound` until `audit bind-carriers` runs.

Restoring, moving or remounting the audit directory changes the recorded
identities; run `audit bind-carriers` afterward.

Generation 0 uses `<tip-account>-outbox`; generation G uses
`<tip-account>-outbox-g<G>`. The retired watch records the generation the last
binding retired, its watched state at retirement, and its retired outbox file name.
The watched state is a legacy commitment or `owner:sha256:<hex>:<rows>`.
The owner watch hashes the raw owner value and records the selected row count.
An ordinary bound outbox acquisition compares the watched value with the keyring.
A change refuses with `audit.outbox_rows_missing` (section 8.3, "Retired-watch refusal").
Keyed appends defer this check to the drain. Unreserved keyed appends can change
the retired file without changing either watched store value.

| Code | Meaning and action |
| --- | --- |
| `audit.carrier_replaced` | A held lock file is not the one the keyring records, or the outbox generation changed while a holder waited. Stop every wallet process and bind the carriers; a generation change needs only a retry. |
| `audit.carriers_unbound` | A log with keyed history has no carrier record. Stop every wallet process and bind the carriers. |
| `audit.carrier_identity_unavailable` | The platform cannot identify a held file. Use a supported filesystem and platform. |
| `audit.carriers_busy` | A recovery verb or an enrollment cannot take all three carriers immediately. Stop every wallet process and retry. |
| `audit.carrier_binding_incomplete` | A staged generation exists. Rerun carrier binding with every wallet process stopped. |

The audit verbs report these codes directly as their envelope codes; value verbs report `audit.chain_key_unavailable` with the carrier code at the head of the message. An incomplete binding that an evidence read finds is the exception: the audit verbs report `internal.unexpected_state` with `audit.carrier_binding_incomplete` at the head of the detail. The queue check in `audit verify --profile` can fail with `audit.carrier_replaced`, `audit.carriers_unbound`, or `audit.carrier_identity_unavailable`.
A held outbox returns `audit.outbox_busy`; a changed retired watched state returns `audit.outbox_rows_missing`.

### 8.5 Bind carriers

Run `stellar-agent audit bind-carriers --profile <NAME>` with every wallet
process stopped. A recovery open (binding, re-anchor, acknowledgement) takes all
three carriers at their paths without the record, refusing a held one with
`audit.carriers_busy`, so it can repair a replaced or unbound carrier; a fresh
log's first keyed open does the same before it records them. The binding then
enforces the tip anchor and defers draining. A log with no audit key can enroll
before its first key rotation; evidence of a keyed log still requires that key.
From the current generation G, which is 0 without a record, it:

1. Verifies generation G's outbox: its committed prefix and every valid tagged
   row after it.
2. Copies those rows to `<log>.outbox.g<G+1>`, syncs the file and
   directory, and stores generation G+1's commitment.
3. Appends `audit_carriers_bound`, recording both generations, the row count,
   and the retired file name.
4. Stores the three held identities and generation G+1, with generation G's
   watched state from the verified snapshot as the retired watch.
5. Renames `<log>.outbox` to `<log>.outbox.retired-g<G>`, then moves the staged
   file to `<log>.outbox` and syncs the directory. When an earlier binding
   already retired generation G, as after a lost carrier record, the retired
   file takes the first free name `<log>.outbox.retired-g<G>.<n>` across the
   whole `u64` range of `<n>`, and the earlier file stays.

The result contains `profile`, `generation`, `carried_rows` and `retired_file`.
`retired_file` is the retired file's name, or `null` when the log had no outbox
file to retire. When a retired file exists, keep it while investigating stale
holders.

An interruption leaves a staged file that refuses every other open with
`audit.carrier_binding_incomplete`. Once the record names the staged
generation, every append to the queue refuses with the same code. Only names `<log>.outbox.g<N>` with a
canonical number are stages; a file such as `<log>.outbox.gz` is never removed.
Before the record names the staged generation, a rerun discards the stage and
repeats the procedure, so an interruption there can leave an extra
`audit_carriers_bound` row but cannot publish the new queue. After it, a rerun
installs a stage that holds exactly the carried rows and finishes the
renames. A stage that does not is rewritten in place from the rows of the
retired generation, read from the retired file once the first rename completed
and from `<log>.outbox` before that, and steps 2 to 5 repeat. Those rows are
verified before anything changes, and the stage stays throughout, so the
binding remains marked incomplete until the renames finish. That rerun leaves
the retired watch to the next ordinary acquisition, which refuses while a
changed retired watched state is not acknowledged.
When `<log>.outbox` exists beside the stage, and the recorded retired file
exists or the log had no outbox file to retire, the rerun refuses and changes
nothing: move the staged file aside and run the command again, which then
carries the rows of the installed queue or reports their loss.

An interrupted binding recognizes a delivery by a holder without owner state
when its commitment is zero and every source row matches the active log tail
in order.
It clears that delivered source before restaging an empty queue, so another
interruption retains the recognition.
A partial match refuses without changing the source or stage.
The retired watch still requires acknowledgement, while the empty successor
reports no pending row loss.

`audit reanchor` and `audit acknowledge-outbox-loss` always take all three
carriers at their paths with try-locks. When the carriers are not the recorded
ones, reanchor skips its drain and reports the carrier refusal in `warnings`.
A changed retired watched state also skips the drain and reports
`audit.outbox_rows_missing`. Acknowledgement also resets the retired watch to
the value it acknowledges. Neither verb records carrier identities; run
`audit bind-carriers` afterward.

### 8.6 Queue under owner state

A keyed writer's first drain of a queue that holds a tagged row cuts the queue over.
`profile rotate-audit-key` also stores owner state of generation one for a queue without owner state, before its fence.
The keyring then holds owner state at the active commitment's account with the suffix `-owner`.
The first line of `<log>.outbox` is then a generation line, `{"k":"gen",...}`.
Each later row carries its queue generation, its position, and a tag under the audit key.

**What refuses.** `audit acknowledge-outbox-loss` records the loss, delivers the authenticated prefix, and discards the remaining rows.
Without a loss it refuses with `audit.outbox_loss_not_found` before it revokes a permission or writes anything.
A changed retired watched state is also acknowledged.
For a watch-only loss, the verb records it and resets the retired watch; the active queue and its commitment stay unchanged.
A drain refuses a queue whose generation line, positions, or closed batch the owner state does not hold.
It reports `audit.outbox_rows_missing` or `audit.outbox_unusable` and leaves the queue unchanged.

**Recovery.** Keep `<log>.outbox` in place, and keep the keyring entries.
Preserve the file for inspection, then acknowledge its loss to deliver the authenticated prefix and discard the remaining rows.
Fix the cause the refusal names, then run a keyed CLI verb or start the MCP server.
Its drain delivers the queued rows at least once and publishes the next generation line.
A repeated row keeps its `request_id`.

**Rotation fence.** `profile rotate-audit-key` replaces the drained queue with a fence before it writes the new key.
The fence is a generation line whose tag is all zeros, which no key verifies.
While it stands, every keyed append refuses with `audit.outbox_unusable`.
The rotation then publishes the line under the new key.
When a rotation stops after the fence, the next keyed acquisition signs the line again under the key the keyring holds.
Rerun `profile rotate-audit-key` when it reported a failure.
Every keyed writer open compares its key with the key the keyring holds before it writes anything.
An open that holds the replaced key refuses with `audit.key_replaced`.
Run the verb again, or let the MCP server acquire the writer again: each acquisition loads the stored key.

**Consent evidence.** Evidence initialization adds two files beside the queue: `<log>.outbox.evidence.0` and `<log>.outbox.evidence.1`.
Each file is exactly 364,668 bytes: a 124-byte header, up to 4,096 records of 89 bytes, and zero padding.
The header holds `SAEV0001`, the scope, the evidence generation, the time floor, the record count, the predecessor head, and the tag.
The tag is HMAC-SHA256 under the audit key over ASCII `stellar-agent-consent-evidence-tag:v1`, followed by the whole file with bytes 92 through 123 zeroed.
The head is SHA-256 over ASCII `stellar-agent-consent-evidence:v1`, followed by the whole tagged file.
The owner value then takes version 2: `{"v":2,"g":G,"closed":C,"legacy":L,"e":{"g":E,"head":H}}`.
Its `e` commits the evidence generation and the head of one file, and the value carries no recent digests.
Initialization turns each recent digest of a version 1 owner into a migration pin, and a pin never counts as delivery.
Both files receive the initial image, written and synced, before the owner value is stored.
A read of the committed image writes nothing.
Any authenticated image of the owner's scope above the committed generation proves an older owner entry, and the next keyed read recommits the newest one.
Two distinct authenticated images of the owner's scope at that generation refuse with `owner rollback`.
An image that matches no committed head refuses with `head`, and an older image never stands in for it.
A missing or version 1 owner beside either evidence file refuses with `evidence image without owner`.
A drain under such an owner defers a selected batch that holds a consent row and leaves its bytes unchanged; a batch without consent rows still delivers.
Every refusal uses `audit.outbox_evidence_unusable` with a fixed reason.
Ordinary appends and payments that need no approval never read the evidence files.
A drain reads them before selected consent rows and while repairing an exact rotation fence.
An ordinary drain defers the entire selected batch on `owner rollback`, leaving its bytes and protected items unchanged.
Unrelated payments without approval continue; explicit evidence queries and evidence-dependent loss classification retain the refusal.

**Admission and lifetime.** Every admitted approval retains its slot throughout every permitted use.
The 4,096 slots count Reserved, Queued, Delivered, and unresolved migration pins together.
Admission refuses a new identity at capacity with `approval.evidence_capacity`; existing approvals remain usable within their signed limits.
Capacity refusal requires no ceremony and evicts no live grant.
The producer supplies authenticated `WireApproval.id`, immutable expiry, and verified clocks before presenting consent.
Retention ends at checked waiting expiry plus the lesser of the rule duration and 900,000 milliseconds.
This deadline retains evidence without extending signed authority.
An identical identity and expiry retries idempotently; conflicting facts refuse.
Appenders reserve slots and bind exact queue references under the active carrier before writing rows.
A failed row write keeps Queued evidence; retargeting requires the old digest to be absent from the held queue.
Only an anchored writer marks a matching Queued record Delivered.
The closed batch hashes every ordered row independently of evidence membership.
Unreserved compatibility rows audit without creating live evidence.

**Integrated admission and publication.** An integrated request is presented only after its committed pending record holds a reservation.
Admission requires a readiness proof of the whole owner scope from stored state, then explicit owner initialization, then the reservation.
Readiness refuses with `owner scope shared or unreadable` when a sibling profile names an audit scope coordinate, or a profile file or the profiles directory cannot be read.
It refuses with `live grant without delivery facts` while the verified window holds a live consent of an enforced kind without delivery facts.
Such a grant ends at its execution expiry against the greater of wall time and the evidence floor, or at the end of its operation.
It also ends at once with `stellar-agent approve revoke --id <NONCE> --profile <NAME>`; readiness never revokes it.
Readiness takes no window lock and writes nothing to the window, so a concurrent older binary on the same store can still record such a grant.
A grant held only in the inbox, without a window record, is outside the proof and refuses at use for an enforced kind.
A retry reuses the committed record's nonce, signed clocks, and facts; a refused presentation keeps the record and its slot.
Integrated consent succeeds only after the window commit holds the receipt, the authenticated sink, and the exact queued reference.
The strict mainnet attester stores a sink handoff in the same inbox replacement as the attestation blob and receipt.
The handoff is an HMAC under the attestation key with domain `stellar-agent-consent-publication:v1`.
Recovery takes the sink only from a verified handoff, and a `written` or `recovered` row never becomes direct anchoring.
A repeated publication returns the committed consent only for an identical receipt, delivery, and reference, and refuses after payload release.
First and repeated consent require a nonterminal linked operation and no approval closure marker.
Queued success reports `audit.outbox_queued` at once and never waits for delivery.

The CLI confirmation routes for payment, account creation, claim, and trustline use the shared kind capability.
When enabled, they reserve before inbox insertion, summary display, and presence.
The audited pending open borrows the held writer; an existing request reacquires its slot through the keyed outbox without that writer.
Both paths refuse an unready scope, uninitialized evidence with `consent evidence not initialized`, and unresolved migration pins with `unresolved migration pin`.
All four production kind capabilities are enabled: payment, which covers account creation, claim, trustline, and x402 payment.

CLI publication verifies the original receipt and handoff under policy admission.
It releases the writer, inbox, and admission before the window commit, and returns a witness or success only after that commit.
An already published `approve --id` repeat performs no proof verification or consent commit.

Both inbox listeners select publication through the same kind capability.
When enabled, the challenge precheck reacquires the record's reservation before either challenge form is issued.
A fresh approve reacquires it again before the row, then attests through the strict direct writer, which stores the handoff.
Every inbox response that shows a value attestation verifies the handoff under policy admission and shows it only after the window commit.
These are the fresh, repeated, raced, consumed-assertion retry, and stored-page responses; inbox consent is always direct.
Before the handoff of an uncommitted consent, the listener reacquires the reservation and checks the inventory, and a failure refuses and commits no consent.

The MCP payment, account creation, claim, trustline, and both x402 producers select publication through the same kind capability.
The x402 payment capability is enabled, so both x402 tools reserve, publish, and consume through the integrated route.
When enabled, an MCP producer opens or selects the committed record and reserves before it stores the inbox entry or returns an approval block.
The audited open borrows the held value audit writer, and the entry is stored only after that writer is released.
A conflicting open answers with the validated winner. Only authenticated disposable
losing work is eligible for removal.
A retry validates the retained winner before reacquiring the committed record's slot and returning the linked approval block, so a full scope still answers a valid retry.
Revoked, consumed and expired records return their approval refusal before reacquisition; ended operation links also refuse before evidence changes.
Reservation rereads and checks the current authenticated record.
A refusal keeps its wire code, such as `approval.evidence_capacity` or `audit.outbox_evidence_unusable`, and exposes no approval block.
Direct and Toolset payments select an exact retained binding before build or admission.
A matching binding keeps its payload and clocks. A fresh payment binds only
after reservation.
A crash between the reservation and the inbox insert leaves a reserved record without an entry, and a retry refuses with `approval.not_found`.
After authenticated status and recovery identity checks, a missing or collected
linked payload returns `approval.not_found`, including after its waiting expiry.
Within the same invocation, only its original complete candidate can fill
that gap, and only if its facts match the authenticated record.
Collection retains a rejected payload until its expiry.
A lost entry of an outer toolset approval leaves the operation open when the payment's own rules allow it.
A toolset preparation of that live record refuses with `approval.not_found`.
A toolset commit whose nonce the running server still holds also refuses; after a restart that commit refuses with `nonce.expired`.
A direct `stellar_pay_commit` still completes it under policy authority, because the allowing rule needs no approval.
A record that `stellar_pay` prepared directly completes this way within its window.
A canonical record from either preparation route completes directly under its stored intent.
A legacy envelope-only record needs its retained envelope, a live nonce and expiry.
Its commit must leave more than 30 seconds before the envelope's deadline.
For every other lost entry the business id ends there.
That operation ends at its waiting expiry; prepare the operation again under a new business id.
The readiness proof precedes every admission and every reacquisition.

A crash after the pending open retains its identity even if reservation or insertion fails.
A missing winner on retry refuses. It releases no evidence and creates no replacement grant.
A crash after the consent row but before inbox persistence leaves no authenticated grant.
A present Queued row and a Delivered row cannot be retargeted to a different consent digest.
A missing queued row permits the existing retry protocol; direct row-only recovery can append another row.
Within the record's waiting interval, an attested inbox entry without window publication retries its original receipt, sink, reference, and clocks without another ceremony or row.
Once waiting expires, integrated reacquisition refuses unless authenticated consent supplies an execution interval.
Missing, edited, or foreign handoffs refuse publication.
A pre-counter commit failure returns no success; an exact authenticated post-counter record completes successfully even if compaction fails.
Recoverable failures retry the same CLI command. Unrecoverable row-only bindings wait for expiry and a fresh preparation, or use `approve revoke --id` to end the grant.
Use `audit verify` to inspect evidence failures; never erase evidence to make a retry succeed.

**Lifecycle and clocks.** Release follows authenticated revocation or final operation termination, outside the policy-window lock.
First consumption and a missing approval record do not authorize release; retryable consumed grants retain their proof.
`approve revoke --id` releases its grant at once; integrated admission, each recovery pass, and each CLI revocation of an enforced kind release every retained ended grant, so a failed or deferred release retries.
Explicit floor advancement removes records expiring at or below the persistent maximum clock, and migration pins never expire through clock collection.
Admission can reclaim expired slots before refusing capacity.
Every Approval mint, claim, consumption, and signing expiry check of an enforced kind uses the greater of wall time and the evidence floor, read fresh for that decision.
A floor that cannot be read refuses as a storage error, never as expiry.
Recoverable storage and publication errors retry the existing grant without another ceremony.
Production activation requires authenticated sink provenance, retained references, publication and lifecycle adapters, and the per-scope readiness proof.
Unresolved pins and incomplete producer integration block activation; initialization remains explicit.
Populations exceeding capacity require an authenticated migration before activation.

**Pin adoption.** Adoption turns one migration pin into Delivered evidence and never manufactures a missing proof.
The caller authenticates the approval identity, the full queue reference, the scope association, and the conservative deadline before it calls.
The pin whose digest equals the reference's full digest becomes a Delivered record with the reference's coordinates and the deadline, so occupancy stays the same.
A missing pin refuses with `missing migration pin`, and a deadline at or below the floor refuses with `expired reservation`.
An identity that holds other facts refuses with `conflicting reservation`, and an exact retry returns the same reservation.
At evidence generation `u64::MAX` an exact retry refuses with `evidence-generation overflow`, as every mutation does.
Adoption uses the evidence transaction below; it reads no approval storage, samples no clock, and drains nothing.
Reacquisition adopts each pin whose digest equals the queued reference of a live grant of an enforced kind in the verified window.
It uses that grant's identity and checked deadline, so a crash before the commit keeps the pin and the next admission retries.
Any other pin keeps refusing admission with `unresolved migration pin`, and no command clears it, so a migrated scope with an unmatched pin stays blocked.

**Binding and verification.** A carrier binding authenticates the source generation's evidence image with its queue before it stages anything.
A newer authenticated source image is committed to the source owner first, while the record names the source or a staged successor that retires it.
The successor then receives the complete source owner, so records, floor, slot paths, and scope carry over unchanged.
Ordinary evidence reads and mutations refuse with the detail sub-code `audit.carrier_binding_incomplete` while a stage exists or successor owner state waits.
`audit verify` authenticates both evidence files under the one stored key it reads and changes no file or protected item.
Verification reports a newer authenticated image of the owner's scope with `owner recommit required`; the next keyed evidence query or drain recommits it.
Neither binding nor verification uses the old-key exception of the rotation fence.
An uninitialized log refuses evidence mutations with `evidence not initialized`.

**Evidence transactions.** The active outbox carrier covers the owner reload, authenticated selection, transformation, candidate sync, owner store, and outcome reread.
The selected generation is checked before a successor write and before a mutation's recommit.
A read-only recommit is exempt from that overflow check.
Generation `u64::MAX` refuses with `evidence-generation overflow`, through `audit.outbox_evidence_unusable`, without writes.
A read at that generation remains valid.
The successor uses the other slot, generation plus one, and the selected head as its predecessor.
It preserves records and the floor unless the internal transformation changes them, and layout validation precedes every candidate write.
File and directory syncs precede the owner store, which commits evidence and queue fields together.
An uncertain store triggers a reread under the carrier, and both files remain until the actual owner is known.
A failed reread remains a storage error.
A complete recovered candidate receives both syncs before its recommit; a torn candidate never qualifies.

**Evidence rotation.** Key rotation validates the drained queue and checks evidence overflow before replacing the key.
It publishes the exact zero tag fence of the owner's queue generation, then copies and syncs the selected image into the other slot.
Only then does the command persist the new key.
Under that fence, a complete image matching the committed head, generation, scope, and layout authorizes recovery when its old tag fails.
Missing, torn, foreign, or wrong head bytes never authorize recovery.
The first new image advances evidence once and preserves every record and the floor.
Its predecessor is the old committed head, and its tag uses the stored key.
The owner commits this successor before the second copy is written and synced.
Both copies verify before the queue generation line is published under the stored key.
Rotation changes the head.

| Interrupted boundary | Recovery under the stored key |
| --- | --- |
| Candidate write or sync | Ignore torn bytes; sync a complete authenticated candidate before recommitting it. |
| Candidate durable, owner old | Recommit the newest authenticated image before returning facts. |
| Owner store reports failure | Reread under the carrier and preserve both files. |
| Fence durable, old image mirror incomplete | Preserve the selected source and finish the mirror before reopening. |
| Old image mirror durable, key write pending | Copy the current image as needed and reopen without an increment. |
| New key stored, no successor | Validate the committed source through the exact fence, then create one successor. |
| First new slot durable, owner old | Sync and recommit the successor once, then copy it. |
| New owner committed, second slot old | Copy the committed successor without another owner store or increment. |
| Both new slots durable, queue fenced | Sync and verify the copies, then reopen without another evidence write. |

A keyed acquisition completes this recovery before releasing the fence.
Rerun `stellar-agent profile rotate-audit-key --profile <NAME>` to finish chain root signing.
A new rotation advances evidence once more.

**Restore current owner entry.** Stop every process that holds the profile, and preserve both evidence files, the queue, and the keyring entries.
Restore the most recent trusted owner value at its `-owner` account with the platform keyring tool, then retry a keyed acquisition.
No command restores an owner value. Never fabricate an owner value or erase an evidence file.
`audit acknowledge-outbox-loss` handles a classified queue loss and cannot clear an evidence refusal.
`audit reanchor` repairs the log anchor, not the owner value.

**Consumer boundary.** The active trusted owner selects the authenticated evidence image; a unique newest authenticated image of the owner's scope can be recommitted across generation gaps.
Distinct images of the owner's scope at the highest newer generation refuse as `owner rollback`.
An absent owner or an editable inbox never proves delivery.
The authenticated window retains the full approval identity and explicit direct or queued provenance outside the releasable payload.
Classification binds these facts, signed clocks, subject convention, and receipt digest to an already verified witness.
Live consumed approvals retain their provenance for same-operation retries.
Ended classification requires authenticated expiry, revocation, or linked-operation termination and grants no authority.

Consumers hold one writer mutex through a fresh drain and the subsequent evidence query.
Queued consent requires a Delivered record with the exact identity, queue generation, sequence and full digest; queue coordinates alone never suffice.
Direct and ended classifications still require an initialized image and its floor.
A deferred zero drain does not bypass the explicit query's integrity refusal.
The consumer requires `consent_at <= max(wall_time, evidence_floor) < execution_expires_at` before readiness, mint, signing, or sending.
MCP verifies proof before reading delivery status and hides integrity refusals behind its uniform approval-required response.
Only proven missing membership exposes `approval.consent_undelivered` and its generation and row.
Witness-free Allow performs no delivery-status or evidence query.
All four production kind capabilities are enabled, and metadata never enables enforcement.
Activation requires every producer to reserve before ceremony and publish authenticated sink metadata before exposing a grant, plus complete lifecycle and inventory integration.
Recoverable storage and publication errors retry the existing grant without another ceremony.

For enforced kinds, the trust boundary is:

An actor with file access and without the MAC key cannot forge, reorder or replay a queued row unnoticed, and cannot drop a consent row without the consumption refusing.

An actor that holds the MAC key is inside the trust boundary of the audit log.

It can append authentic rows by design, and the protocol claims nothing against it.

A dropped tail of rows that carry no reference, such as halt and resume, is not detected before delivery.

The CLI reports such a row as `queued`, never as `written`.

## 9. Tip anchor unavailable

**Detail sub-code:** `audit.tip_anchor_unavailable`

**What it means.** The keyring-held tip anchor could not be read or written.
The audit verbs `profile rotate-audit-key`, `audit reanchor`,
`audit bind-carriers`, `audit acknowledge-outbox-loss`, and `audit verify`
report a keyring refusal on this state under the keyring's `auth.*` code, such
as `auth.keyring_platform_error`. Any other store failure keeps this sub-code.
A keyed append retries its anchor once immediately. Two failed writes leave
the row durable and the anchor behind. Plain appends continue best-effort, and
`require_anchor_current()` repairs or refuses without writing a row.
A submission recorded through the pending row, the window-state reset, and an
x402 payment require repair before and after their pre-action row.
The pending row maps the refusal to `submission.record_unavailable`; the reset
and x402 use `audit.chain_key_unavailable`. The detail names the sub-code.
For an unexposed submission, an anchor refusal before receipt claiming writes
no receipt and no row. After the row, cleanup attempts reservation release,
a `value_action_failed` row and receipt removal, each best-effort and logged.
For an exposed intent, receipt claiming precedes the first anchor check and
writes the receipt as submitted.
Refusal retains existing records and attempts reservation recording and
approval consumption. No send starts.
On the authorized path, an anchor that still does not cover the
pending row refuses with `network.protected_authorization_refused`, and the
closing row carries that code.
A resend that the reservation's duplicate check refuses after its row leaves
that row open for the original submission's settlement. The refusal prevents
a new transaction send. A signed simulation can precede the refusal.
On standard testnet, an x402 refusal keeps the admitted spend. For mainnet x402 payments, an anchor
refusal follows the signature and precedes intent consumption, so the claimed
intent keeps its capacity reserved until consumption records the debit or expiry converts the claim to spend.
Window charges then age out; total-budget debits remain charged. A refusal after the authorized row also records
`x402_authorization_withheld` with stage `anchor_unavailable`.
MPP's charge row keeps its existing flow.

**Recovery.** Restore keyring access and retry. A live writer retries the
anchor value it still owes; a keyed reopen absorbs an honest tail in the same
generation. Reopening still refuses while the keyring is unavailable. Use
`audit reanchor` only for an established mismatch, including the rotation
outage in section 2.5. On the five audit verbs above, this sub-code means a
value the keyring holds for the log, the anchor or a companion entry, is
unusable, not that the keyring is unreachable. The operator reports it.

**Unusable outbox commitment.** A detail that contains `outbox state is
unusable` names a different cause: the keyring holds a value at an outbox
commitment's account in the audit key's service that does not parse. The
active commitment uses `<tip-account>-outbox-g<G>`, where G is `generation`
in `<tip-account>-carriers`. Without a carrier record, generation 0 uses
`<tip-account>-outbox`. The retired watch reads the account selected by
`retired.generation` using the same rule. Identify the malformed generation
before removing an entry. The wallet never writes such a value, so it was
changed outside the wallet. Restoring keyring access does not clear it. Every
drain, every keyed acquisition, every unkeyed append, and
`audit acknowledge-outbox-loss` refuse with this sub-code, and nothing is
read as "nothing queued". A keyed append without a consent-evidence
reservation queues its tagged row without a read of the commitment, unless the
queue has no generation line and ends without a newline; the next drain
refuses.

1. Stop the processes that use the profile: the MCP server, `approve serve`,
   and any CLI verb.
2. Copy `<log>.outbox` out of the audit directory with the incident record.
   Its lines are the evidence of the queued operator rows; nothing appends
   them to the log from here on.
3. Back up and remove the malformed commitment at that generation's account
   with the platform keyring tool. An absent commitment reads as zero. When
   the malformed commitment is the retired generation's, the active queue is
   unaffected: unless the watch recorded no commitment at retirement, the next
   acquisition refuses as a retired-watch change, which section 8.3 describes;
   acknowledge it there and skip the steps below.
4. Under owner state, keep the outbox in place and follow section 8.6; steps 4
   and 5 apply to a queue without owner state. When the outbox holds complete
   lines, every one of them now lies past the commitment: keyed acquisitions and drains refuse with
   `audit.outbox_rows_missing`, and nothing is drained. Run
   `stellar-agent audit acknowledge-outbox-loss --profile <name> --reason
   <text>` (section 8.3). It records the loss, removes every decided approval
   from the approval inbox, revokes every toolset grant, appends no queued row,
   and empties the outbox. Approve
   the affected actions again.
5. When the outbox is empty or absent, the zero commitment matches it and no
   loss is detectable: `audit acknowledge-outbox-loss` refuses with
   `audit.outbox_loss_not_found`, writes nothing, and revokes nothing. Start
   the processes again; the next keyed acquisition finds nothing queued and
   proceeds.

Removing the entry gives up the check of the rows queued before it, as a
deletion of the entry outside the wallet does (section 8, "Committed queue").
The saved outbox is the only record of the operator actions its lines
record; keep it with the incident record.

## 10. Unreadable or undecodable audit key

**Wire codes:** `audit.chain_key_unavailable` from the value-moving verbs and tools; from `stellar-agent profile rotate-audit-key`, the keyring read failure's own code, `internal.unexpected_state` with the detail sub-code `audit.key_decode_failed` or `audit.key_length_error`, or, for a removed key on a log under entry tags, `audit.chain_key_unavailable`.

**What it means.** The profile's audit chain-root key entry exists, but it cannot be read, or its value is not base64 of exactly 32 bytes. `rotate-audit-key` mints a key only where no entry exists. It refuses an entry it cannot read or decode, before it records a binding, writes a key, or touches the log. The entry may hold the key the log's chain-root sidecars are signed under, and a read failure may be the keyring itself failing, which a new write would hide.

**A first mint applies only to a log without entry tags.** A log whose entry tags are in force, or whose active file holds a row that carries an entry tag, takes rows only from a writer that holds its key. With the key entry removed, `rotate-audit-key` opens such a log without a key and refuses with `audit.chain_key_unavailable` and the detail `audit.chain_key_unavailable: ... only a writer holding the profile's audit key appends to this log`, before it writes a key or a row. The log's entry tags authenticate its rows under that key only, so no other key continues it. A chain-root sidecar or an anchoring row alone does not refuse the rotation, which opens the log with the anchor store; a writer without the key and without the anchor store refuses those as well (section 5.1).

**Recovery.** Investigate first: a locked or failing keyring is fixed in the keyring, and the key comes back unchanged. If the stored audit key is corrupt:

1. Restore the trusted key from a copy of that keyring entry, such as a keychain backup, to the entry the profile's `audit_log_hash_chain_key_id` names. The log, its anchor, and its entry tags then verify as before, and `audit verify --profile <name> <log-path>` confirms it.
2. Without a copy, the existing log stays evidence that only its hash chain checks. Stop the processes that use the profile, then move every file of the log out of the audit directory with the incident record: the active file, its rotated files, their `.root_hmac` sidecars, `<log>.pruned` and its sidecar, and `<log>.outbox`. `stellar-agent audit verify <saved-log>` without `--profile` still walks the moved chain.
3. Remove the corrupt keyring entry with the platform keyring tool, such as Keychain Access on macOS, Seahorse on Linux, or Credential Manager on Windows. While it is there, `audit reanchor --acknowledge-rollback` refuses with the code of the key read.
4. Run `stellar-agent audit reanchor --profile <name> --acknowledge-rollback`. The stored anchor still names the moved log, so the new, empty log is refused with `audit.tip_anchor_mismatch` until this re-anchor acknowledges it. When the keyring still commits queued operator rows of the moved outbox, the repair stands and the envelope's `warnings` list `audit.outbox_rows_missing`; acknowledge that loss as in section 8.3 before the next step. That acknowledgement also applies under owner state (section 8.6).
5. Run `stellar-agent profile rotate-audit-key <name>` to mint a new key. Its first keyed acquisition puts entry tags in force on the new log.

On a log without entry tags, steps 3 and 5 alone apply: the rotation opens the log under its anchor, or adopts it as section 5 describes, mints the key, and re-signs the log's chain-root sidecars under it.

## 11. Retained history without an authenticated start

The retained history starts at the seed an authenticated `<log>.pruned`
records for its oldest file, or at the zero seed without a marker.
A missing archive, a missing or forged marker, or an edited or substituted
archive fails verification. A keyed writer refuses such a history at open
and at every keyed acquisition with the detail sub-code
`audit.history_unverified`. The envelope code is `audit.chain_key_unavailable`
on value verbs and `internal.unexpected_state` on the audit verbs and
`profile rotate-audit-key`.
Readers refuse a walk whose oldest file starts at another seed.
Every prune also stops and keeps the archives when the retained chain fails
verification. The writer never adopts a missing prefix on its own.

An archive an unkeyed writer rotates carries no chain-root tag. Keyed use
refuses it with `audit.history_unverified`. After checking the whole history,
the operator runs `stellar-agent profile rotate-audit-key <name>` to re-sign
every file. Adoption signs an untagged active root at byte zero; archives
require re-signing. The rotation's dedicated recovery open checks the anchor.
With an old key, the command verifies the chains, bridges, retained seed and
entry tags before replacing the key; a first mint has no old key and skips this check,
while its open still replays the active file.
It permits root and marker tags to be re-signed, including tags an interrupted
rotation leaves under the prior key.
If rotation refuses unbound carriers or missing outbox rows, first run
`audit bind-carriers` or `audit acknowledge-outbox-loss`, respectively.
For a queue under owner state, section 8.6 applies instead of the
acknowledgement.
Those recovery opens check chains and entry tags while root and marker tags
await re-signing.
Re-signing a forged marker authenticates the shortened history, so a marker
refusal takes `rotate-audit-key` only after the operator has established that
an interrupted rotation left that marker under the prior key.
A broken or shortened history needs the recovery below.

**Recovery.** Establish why the history is short, as for a mismatch (section
1). Then keep the old log as the record and start a new one at the path:

1. Stop every process that holds the profile's audit writer, such as a running
   `stellar-agent-mcp` server.
2. Copy the whole audit directory to a location outside it and keep the copy.
3. Move the active log, every archive `<log>.<timestamp>`, each one's
   `.root_hmac` sidecar, and `<log>.pruned` when present out of the audit
   directory. Leave the lock file and the audit outbox in place.
4. Run the repair against the now empty path:

```
stellar-agent audit reanchor --profile <name>               # writes nothing, exits 1
stellar-agent audit reanchor --profile <name> --acknowledge-rollback
```

The reporting form creates nothing at the path and prints the anchor in force
and `none` as the anchor it would write. The acknowledging form creates the log
and appends its first row, a `rollback_acknowledged` row naming the superseded
anchor. It anchors that row, bumps the re-anchor counter, and drains the audit
outbox. `audit verify <log-path>` then verifies the new log from the zero seed.
The moved files keep the earlier history.

The prune and `audit verify` pick the start of the retained history by one
rule: the zero seed without a marker, and otherwise the seed the marker records
for the oldest archive as either of its boundaries. A marker that names neither
boundary for the oldest archive stops every prune and fails `audit verify` with
`audit.chain_broken`, reason `prune_marker_names_neither_boundary`, at line 1
of that archive. When the full history from the zero seed sits beside such a
marker, for example after the whole directory was restored from a copy taken
before the first prune, move the marker out of the audit directory and keep it
with the copy: verification and the next prune then start from the zero seed,
and no reanchor is needed.

A prune that stops logs a warning naming the file it stopped at and the cause,
and the rotation still completes. A planted, edited, split, unreadable, or
oversized file from the oldest archive to the one just rotated, a malformed
handoff, an archive whose chain-root tag is missing or does not verify under
the writer's key, a marker that does not parse or authenticate, or a failed
marker write or removal keeps the excess archives and needs investigation. A
sibling placed under a name that sorts after every archive precedes the next
archive, which the writer names after it, and stops the prune the same way.
Pruning resumes once the offending file is removed or
restored; rotating cannot repair an interior edit. A keyed open writes a
missing tag for a file its anchor proves from byte 0 and for a file it
adopts. For any other file it cannot prove, `audit reanchor` writes
the tag after the operator acknowledges the file as it stands. Neither writes a
tag for a file whose first entry does not start at byte 0. An archive that
an unkeyed writer both started and rotated has no tag. After checking that it
is genuine, `profile rotate-audit-key` re-signs every file. Past 21 rotated
files, `audit verify` refuses with `audit.too_many_rotated_files`, and a writer
open carries that code as its detail sub-code.
