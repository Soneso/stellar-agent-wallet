# The MCP server

`stellar-agent-mcp` is a [Model Context Protocol](https://modelcontextprotocol.io)
server that exposes the Stellar Agent Wallet to an MCP client. It speaks
JSON-RPC over stdio and presents wallet capabilities as MCP tools, so an AI
assistant can read account state and submit Stellar transactions through the
same policy engine, operator-approval spine, and tamper-evident audit log that
back the `stellar-agent` CLI.

MCP and CLI handlers share policy primitives but determine their own gate
coverage. MCP balance reads evaluate policy; CLI balance reads do not.
The policy engine evaluates gated calls to `Allow`, `Deny`, or `RequireApproval`
before signing.
`stellar_dex_quote`, `stellar_x402_parse_receipt`, `stellar_mpp_record_receipt`,
`stellar_mpp_reconcile_transaction`, and `stellar_mpp_authorization_status`
run without a policy verdict. Tools with an approval flow wait for operator
consent. The SEP-43 auth-entry and message tools, `stellar_sep53_sign_message`,
the DeFi tools, and `stellar_sep24_interactive_url` refuse `RequireApproval` with
`policy.approval_required_unsupported`. The x402 payment tools queue an
approval. The two SEP-43 transaction tools
approve one payment, path payment, account creation or trustline change in two
calls.
Default builds enable the `mainnet-write` feature. Mainnet writes also require operator setup and per-action
authorization. The four classic commit tools use independent signing and
submission checks. See
[Concepts](./concepts.md) for the shared guardrail model.

## What it is

- One process: the `stellar-agent` executable of the `stellar-agent-cli`
  crate, started as `stellar-agent mcp serve` or under the file name
  `stellar-agent-mcp`. The server code is the `stellar-agent-mcp` library
  crate.
- Transport: MCP JSON-RPC over stdio. The client spawns the binary as a
  subprocess and exchanges newline-delimited JSON-RPC on the subprocess
  stdin/stdout.
- Protocol version: the server offers `2024-11-05`, `2025-03-26`, `2025-06-18`,
  `2025-11-25`, and `2026-07-28`, and `server/discover` lists them. It answers
  `initialize` with the requested version when it is one of the first four, and
  with `2024-11-05` otherwise. `2026-07-28` has no `initialize`: each request
  carries its version and client capabilities in `_meta`. Policy, the halt
  check, and the write checks apply to such a request as in a session. Declared
  capabilities: `tools` and `resources`.
- Server identity reported at initialize: name `stellar-agent-mcp`, version
  equal to the crate's package version.

`stdout` is reserved for the JSON-RPC wire. Structured logs go to `stderr`, and
they pass through a redaction layer before they are written, so a client that
captures `stderr` receives already-redacted output. Mixing log lines into
`stdout` would corrupt the protocol stream, which is why the split is strict.

The transport reads one line at a time and enforces a 1 MiB maximum length on
each line in both directions, without its newline. An empty line, or one that
holds only `\r`, is skipped. A line that is not a JSON-RPC message, or one over
the 1 MiB limit, is answered with a JSON-RPC `-32700` error without an `id`, and
the session continues. A line that is not a JSON-RPC message and holds a
`method` the server does not know and no `id` is skipped without an answer. The
session ends at end of input, on a read error, or when the `-32700` answer
cannot be written. Before the session starts, a reply that cannot be written
ends the server too. In a running session, a failed write of an ordinary reply
is logged, and the session continues.

A tool call without arguments omits `arguments` or sends an empty object,
because `null` is refused with `-32602`.

A reply over the 1 MiB limit is replaced with a JSON-RPC `-32603` error with the
same `id`. Its text says that the call may have taken effect: do not repeat the
call blindly. If the `id` is so long that this error exceeds the limit too, the
error has no `id`, and the client cannot match it to its call. A notification
over the limit is dropped, and the server logs that.

A client that cancels a request before its reply is ready gets no reply. The
cancel does not stop the call: a payment can still be signed and submitted.
Neither the end of the input nor a shutdown guarantees that a running call
finishes. After any of these, and after a reply over the limit, check the
outcome before you repeat a call. For a submission whose transaction hash or
business ID you know, use `stellar_transaction_status`.

This alpha does not offer an HTTP or SSE transport. stdio is the only transport.

### Availability

Install the one package with
`cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.2`
(prebuilt binary from the tagged GitHub release, resolved through crates.io),
with `cargo install --locked stellar-agent-cli@0.2.0-alpha.2` (built from the
published sources and their `Cargo.lock`), or build from source.
[Install](./getting-started.md#install) states when to spell out the version.

Each of these installs `stellar-agent` only, which also runs the server. The
stanzas below start
`stellar-agent-mcp`, so copy the executable to that name next to it:

```bash
cp ~/.cargo/bin/stellar-agent ~/.cargo/bin/stellar-agent-mcp
```

Repeat the copy after each upgrade. The direct release archives already hold
both names as byte-equal files. See [Install](./getting-started.md#install)
for the Windows command.

## Launching the server

The server is started by running the executable under its server name, or with
the `mcp serve` subcommand. Configuration comes from the selected profile.
The server name is the last component of the invoked path, and it must equal
`stellar-agent-mcp` exactly. On Windows the comparison ignores ASCII case and
also accepts `stellar-agent-mcp.exe`. Under any other file name the executable
runs the CLI, whose `mcp serve` subcommand starts the server.

```bash
stellar-agent-mcp                    # profile `default`
stellar-agent-mcp --profile alice    # profile `alice`
stellar-agent mcp serve --profile alice
```

The profile is selected by `--profile <NAME>` (also spelled
`--profile=<NAME>`), then by the `STELLAR_AGENT_PROFILE` environment variable,
then by the name `default`, the same order the CLI uses. The selected profile
binds at startup and stays bound for the life of the process; there is no
per-request profile switching. Any other argument is refused with exit 2
rather than ignored, so a mistyped flag cannot silently start the server on
a different profile than intended.

A mainnet profile or a protected testnet profile loads only through `--profile <name>`. `STELLAR_AGENT_PROFILE` never selects one, and a protected `default.toml` needs `--profile default`. Keep the filename: its identity is bound to its keyring entries.

Both builds verify protected version 2 policy minimums and selected installation
bindings. Enabled mainnet starts with read access when `mainnet-write` is off.
Its writes refuse with `network.mainnet_write_forbidden`.
Protected testnet applies mainnet checks to payments (including toolset
payments), direct claims, account creation, trustline changes, x402
and settlement in both builds. [Unsupported writes](profiles.md#unsupported-writes-on-protected-testnet)
return `profile.protected_writes_unavailable`. If a standard server finds that
the stored profile now has mainnet protections, it returns
`profile.protections_enablement_invalid`. Restart the server with the updated profile.
Protected testnet V1 initialization authors an actual-chain unsigned draft.
Enrollment and installation enablement work in both builds.

Implicit selection of a protected profile exits with `profile.protected_requires_explicit_profile`.
The message names the selection source and the recovery command:
`stellar-agent-mcp --profile NAME`.
The message leaves out the requested name, which may be a value typed into the
wrong place; the CLI message for this refusal names the profile. The server's
refusal of a named profile without a file leaves the name out too.
An environment or programmatic overlay may set only operational fields.
`submit_timeout_seconds` is overlayable on every chain, and `mcp_disabled`
accepts only `true`. [Loader source order](profiles.md#loader-source-order)
lists the keys that are overlayable on standard testnet profiles only. Every
other profile key, `chain_id`, `protections`, and every keyring coordinate
included, comes from the file only. A refused overlay
exits with `profile.non_overlayable_field` and asks the operator to remove the
field from the environment or the overlay. A variable that names no profile
key, such as `STELLAR_AGENT_HOME`, is ignored.

Unset the refused `STELLAR_AGENT_*` variable named in the message, remove the key from programmatic overlays too, and set the value in the profile file instead. Then run `stellar-agent profile show --profile <name>` to confirm the file's chain, protections, and endpoint. Correct the profile file if any value differs from the intended configuration.

The server resolves one `NetworkContext` at construction for tool network reads.
Profile resources keep their loader behavior: a profile under a refused overlay
reads as `profile_resource_unloadable`. The account resource names the signer of
the served profile only.

On startup the process, in order:

1. Applies process-isolation hardening on Linux (`PR_SET_DUMPABLE 0`,
   `PR_SET_NO_NEW_PRIVS 1`) on the initial thread before spawning any other
   thread, so every thread of the server process carries both. When it cannot
   make the process non-dumpable, the server does not start, not even for
   `--help`. It exits 1 with one `wallet.process_hardening_failed` line on
   stderr that names the `errno`. A sandbox that blocks `prctl` causes this
   refusal. A failed `PR_SET_NO_NEW_PRIVS` is a warning. On macOS and
   Windows it relies on the platform keyring's per-application access model
   and operator policy instead.
2. Parses the command line, resolves the profile name (`--profile`, then
   `STELLAR_AGENT_PROFILE`, then `default`), and validates that the name is
   usable as a path component. An unrecognized argument or an unusable name is
   refused here, before any of the steps below run.
3. Installs the redacting log subscriber on `stderr`.
4. Loads the selected profile. When no profile was named (neither `--profile`
   nor `STELLAR_AGENT_PROFILE`) and no profile file exists yet, it synthesizes
   a testnet fallback profile (the first-run case). A `default.toml` that exists
   but cannot be read, or a link without a target in its place, is refused and
   never replaced by the fallback. A profile that was named but
   has no file is refused: the fallback is a testnet, `noop`-engine
   configuration, so substituting it would answer on the wrong network and
   downgrade the profile's policy engine.
5. Refuses to start if the active profile sets `mcp_disabled = true` (the
   operator kill-switch), exiting 1 with `mcp.disabled_per_profile`.
6. Refuses to start if the profile file's `policy_owner_key_id.service` names a
   different profile than the one selected, the state a profile file renamed or
   copied from another profile is in. The server derives the name it uses for
   the signed policy file, the pending-approval store, and the policy-window
   state from that field, so a mismatch would read and write another profile's
   state.
7. Refuses a protected profile (mainnet or protected testnet) whose keyring entries
   conflict with another profile, with `profile.key_scope_conflict`. A standard
   testnet conflict logs a warning.
8. Initializes the platform keyring store. An unavailable backend logs a
   warning and leaves Noop read access available. Invalid headless settings
   report `auth.keyring_config_invalid` and register no store.
9. Builds the server and serves the MCP loop until the client disconnects.

Selected Noop construction tolerates an unavailable owner namespace when
unselected Noop does. V1 still requires namespace derivation and verification.
Halted profiles can start for inspection; startup does not admit writes.

You normally do not launch `stellar-agent-mcp` by hand. The MCP client spawns
it. The command above is what the client is configured to run.

**Windows deployment note:** Credential Manager requires an interactive logon
session. Running the server as a Windows service, over SSH, or from a
scheduled task prevents access to Credential Manager. At startup the server
reads the policy owner entry from the keyring, for every engine. When
Credential Manager refuses that read, the server exits 1 before serving, with
`auth.keyring_interactive_session_required`. The server starts only when that
read returns a key or no entry. A signing tool whose own keyring read is
refused then reports the refusal at call time. Most tools report
`auth.keyring_interactive_session_required`. `stellar_sep43_sign_message` and
`stellar_sep53_sign_message` report it too, because both read the signer
identity record before the signing key.
The other SEP-43 sign tools report `sep43.wallet_unlock_failed`, and
`stellar_mpp_charge_commit` reports `mpp.signing_failed`.
A host with no registered keyring backend starts unless the profile selects the
V1 engine. Tools that need no stored key work, such as `stellar_balances` without
an RPC credential. Signing tools refuse at call time. The previews `stellar_pay`,
`stellar_create_account`, `stellar_trustline`, and `stellar_claim` return
`nonce.mint_failed`, and `stellar_mpp_charge_prepare` refuses without its state key.
Launch it from an interactive desktop session (including Remote Desktop), or
run it inside a container / Linux VM where the platform keyring backend has
no such restriction. Alternatively, set
`STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi` on the process environment to
opt into the headless file-backed keyring store with DPAPI CurrentUser scope.
DPAPI needs access to the current user's master key and can fail in
key-authenticated SSH sessions. An interactive desktop logon may help.
A protect failure reports `auth.keyring_platform_error`, naming DPAPI and its
numeric error code when available. The `headless-env` backend avoids this DPAPI dependency
and requires `STELLAR_AGENT_HEADLESS_KEYRING_KEY`. The headless backends serve standard testnet.
Running `profile enable-mainnet` in any mode and signing transactions, payment authorizations, or SEP-10 challenges on a protected profile require the platform keyring.
Protected write readiness refuses headless backends with
`network.protected_keyring_backend_unsupported`. See
[security-internals.md's headless keyring section](maintainers/security-internals.md#headless-keyring-store)
for the trust model before enabling it.

### How a profile selects the signer and keys

The wallet holds no keys in its config, though an endpoint URL can embed a
credential. A [profile](./profiles.md) is a
per-environment TOML file (schema version 2, or version 3 for a protected
testnet profile) that binds a CAIP-2 chain id, a protection level, an
RPC endpoint, keyring entry references, thresholds, and the active policy
engine. Each keyring entry reference is a service-plus-account pair naming a
secret held in the platform keyring; it is never the secret itself.

The loaded profile therefore determines:

- which network the server operates on (`stellar:testnet` by default;
  `stellar:mainnet` supports reads and the admitted operations described above
  when their authorization requirements hold). The profile's declared network is
  what the server asks for, not what it trusts: the network layer establishes
  the endpoint's own identity before it sends and binds the submission to that.
  See
  [How gating applies to every tool call](#how-gating-applies-to-every-tool-call)
  for the refusal layers and their wire codes;
- which keyring entries the signing tools resolve their seed from;
- which policy engine evaluates each tool call.

The synthesized testnet fallback profile carries placeholder keyring
coordinates. Read-only tools work under it. The simulate steps of
`stellar_pay`, `stellar_create_account`, `stellar_trustline`, and
`stellar_claim` mint their nonce from the profile's nonce-key entry. They
report `nonce.mint_failed` until that entry holds a key. `stellar_rule_create`
mints no envelope nonce: it stores the proposal, and its commit requires that
proposal's `approval_nonce`. Signer keyring
access fails until the profile's signer is enrolled. The enrolled-signer loader
reports `auth.enrolled_identity_unusable` (`missing`) when the identity record
is absent. After the record passes validation, a missing seed reports
`auth.keyring_not_found` on most tools.
The SEP-43 sign tools report `sep43.wallet_unlock_failed`.
`stellar_sep53_sign_message` reports `sep53.keyring_load_failed`, and
`stellar_mpp_charge_commit` reports `mpp.signing_failed`.
This fallback applies only when no profile was named at all;
`--profile <NAME>` and `STELLAR_AGENT_PROFILE` always require a real profile
file.

The profile field `mcp_disabled` is a per-profile kill-switch. When `true`, the
server refuses to start, exiting 1 with `mcp.disabled_per_profile`. The
flag is also surfaced as non-secret metadata on the
`mcp-resource://profiles/<name>` resource so a client can read whether the MCP
surface is enabled for that profile.

### Emergency stop

`mcp_disabled` takes effect at the next start. To stop an agent on a running
server, the operator runs `stellar-agent profile halt <name>` (see
[`profile halt`](cli-reference/profile-and-governance.md#profile-halt-name---reason-reason)).
The server reads the profile's halt marker at the start of every tool call
that is not read-only, so the halt takes effect on the next call without a
restart. Existing freshness checkpoints recheck halt before reading owner,
policy, or enablement state. A call past its last check can finish.

After applicable build refusal, every halted tool whose descriptor is not read-only
refuses with `profile.halted` before any call-time keyring access, policy evaluation,
store reload, or network request. The refusal is a business error envelope; its
message names the halt time, the operator's reason, and the resume command.
An unresolved data root returns the business code `profile.halt_unreadable`
at admission, before approval-directory resolution.
Besides the signing and submitting tools, the refused set holds the simulate
steps (`stellar_pay`, `stellar_create_account`, `stellar_trustline`,
`stellar_claim`, `stellar_rule_create`), `stellar_mpp_charge_prepare`,
`stellar_mpp_record_receipt`, `stellar_mpp_reconcile_transaction`,
`stellar_transaction_status`, `stellar_friendbot`, and
`stellar_sep24_interactive_url`. `stellar_toolset_invoke` applies the check to
the tool its action routes to, so a signing action refuses and a read-only
action answers.

On actual mainnet without `mainnet-write`, the four classic prepare/commit
pairs, both x402 payment tools, and the two toolset payment actions refuse
before halt with `network.mainnet_write_forbidden`: `this mainnet write is structurally refused`.
Other toolset actions keep descriptor-based halt precedence. Feature-on
classic prepares need no enablement or write context at this entry check.

These tools keep answering: `stellar_balances`, `stellar_fee_stats`,
`stellar_dex_quote`, `stellar_approval_status`, `stellar_signed_intents_list`,
`stellar_rules_list`, `stellar_rules_get`,
`stellar_sep43_get_address`, `stellar_sep43_get_network`,
`stellar_sep47_discover`, `stellar_sep48_preview_invocation`,
`stellar_sep53_verify_message`, `stellar_sep6_deposit_info`,
`stellar_sep7_parse_uri`, `stellar_x402_parse_receipt`,
`stellar_mpp_authorization_status`, and `stellar_toolset_list`. The resources
stay readable, and `mcp-resource://profiles/<name>` reports `halted` and
`halted_at`.

A marker that exists but cannot be read refuses the same tools with
`profile.halt_unreadable`, so the stop fails closed. The resource then reports
`halted: true` with a null `halted_at`. `stellar-agent profile resume <name>`
refuses such a marker too, so the operator repairs the file or removes a
directory by hand. `stellar-agent profile halt <name>` replaces a link, a
special file, or a damaged file, and `profile resume` then lifts the halt. Once
the marker is gone, the next call is served normally.
On protected testnet, unsupported tools refuse after the halt check with
`profile.protected_writes_unavailable`. Read-only tools and resources keep answering.

## Configuring an MCP client

Most MCP clients are configured with a JSON stanza that names a command to spawn
and its arguments. Point the command at the `stellar-agent-mcp` copy of the
executable, or at `stellar-agent` with `"args": ["mcp", "serve"]`. A
generic stanza:

```json
{
  "mcpServers": {
    "stellar-agent": {
      "command": "/absolute/path/to/stellar-agent-mcp",
      "args": []
    }
  }
}
```

Notes:

- Use an absolute path to the binary, or ensure it is on the `PATH` the client
  uses to spawn subprocesses.
- No arguments are required. To bind the server to a profile other than
  `default`, pass `"args": ["--profile", "alice"]`, or set
  `STELLAR_AGENT_PROFILE` for a standard testnet profile (mainnet and protected
  testnet profiles require `--profile`).
  Arguments other than `--profile`, `--help` (`-h`), and `--version` (`-V`) are refused.
  On both routes the first line of `--version` and `--help` output is
  `stellar-agent-mcp <version>`, `stellar-agent mcp serve --version` included.
- Default builds enable the `mainnet-write` feature. The second line of `--version` and `-V` output,
  `STELLAR_AGENT_BUILD_MAINNET_WRITE=off` or `=on`, reports the compiled
  feature state.
- The exact location and schema of the configuration file depend on the MCP
  client. Consult that client's documentation for where to place the stanza.

After the client connects it issues an MCP `initialize` or `server/discover`,
then `tools/list` and `resources/list`. The tool catalog below is what `tools/list` returns.

### Manual JSON-RPC requests

Send newline-delimited JSON-RPC messages to the server's stdio input. MCP clients
usually initialize the connection automatically. For a manual session, send
`initialize` first, then the `notifications/initialized` notification. Replace
each placeholder with a value from the selected profile or an earlier response.
Use a funded testnet account for payment calls. The selected profile needs
populated signer, nonce-key and audit chain key entries in the keyring, and the
signer must match the payment source. Amounts are strings with a unit:
`"10 XLM"` for native, or the exact, case-sensitive asset code for an issued
asset, such as `"10.5 USDC"` with `USDC:<issuer>`.

Initialize the connection:

```json
{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "manual-client", "version": "1.0.0"}}}
```

After the initialize response, send this notification:

```json
{"jsonrpc": "2.0", "method": "notifications/initialized"}
```

A session starts with `initialize`. Before it, the server answers these messages
and keeps waiting:

- `ping` gets its answer.
- `server/discover` with its `_meta` gets the offered versions and capabilities.
- Any other request without a complete `_meta` gets a `-32602` error that names
  the missing fields.
- A request with a version the server does not offer gets a `-32022` error whose
  `data.supported` lists the offered versions.
- A line that is not a JSON-RPC message, or one over the line limit, gets its
  `-32700` answer.
- A notification gets no answer. Neither does a line that is not a JSON-RPC
  message and holds a `method` the server does not know and no `id`.

Without `initialize`, the first request with a complete `_meta` and an offered
version, other than `server/discover` and `ping`, starts requests without a
session. Each later request except `initialize` then needs its `_meta`, and
`ping` is refused with `-32601`:

```json
{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}}}
```

A JSON-RPC response or error as the first message ends the session without a
stdout answer. The server logs that the client must open the session with an
initialize request and exits 1. Restart the server and start again.

List the tools and the resources, and read one resource by a URI from the list:

```json
{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
{"jsonrpc": "2.0", "id": 8, "method": "resources/list"}
{"jsonrpc": "2.0", "id": 9, "method": "resources/read", "params": {"uri": "mcp-resource://profiles/<name>"}}
```

`resources/list` returns one `mcp-resource://profiles/<name>` entry per profile file, and one
`mcp-resource://accounts/<G-strkey>` entry for the enrolled signer account of the served profile,
if it has one.

Then send these five tool requests, one per line and one at a time:

```json
{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "stellar_balances", "arguments": {"chain_id": "stellar:testnet", "account_id": "<G-strkey-account>"}}}
{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "stellar_friendbot", "arguments": {"chain_id": "stellar:testnet", "account_id": "<testnet-account-to-fund>"}}}
{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "stellar_pay", "arguments": {"chain_id": "stellar:testnet", "source": "<funded-source-G-strkey>", "destination": "<destination-M-strkey-with-id>", "amount": "10 XLM", "asset": "native"}}}
{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "stellar_pay_commit", "arguments": {"chain_id": "stellar:testnet", "source": "<same-source>", "destination": "<same-destination>", "amount": "10 XLM", "asset": "native", "nonce": "<nonce-from-stellar_pay>", "expires_at_unix_ms": 1893456000000, "envelope_xdr": "<envelope_xdr-from-stellar_pay>"}}}
{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "stellar_transaction_status", "arguments": {"chain_id": "stellar:testnet", "tx_hash": "<64-lowercase-hex-transaction-hash>"}}}
```

No wallet tool or command builds the M address of the `stellar_pay` line:
encode it outside the wallet as a SEP-23 strkey of the G account and a 64-bit
id, or pay the G account itself.

The commit request needs values from the simulation response, and the status
request needs the transaction hash from the commit response. Use the same
payment arguments in `stellar_pay` and `stellar_pay_commit`. Copy
`nonce`, `expires_at_unix_ms`, and `envelope_xdr` unchanged from the simulation
response; replace the example expiry with its returned integer. The commit call
signs and submits the payment. Its result carries `destination`, the complete
G, M or C address the sent envelope pays, including the full muxed ID. When policy requires operator approval, the
simulation response carries `approval_nonce` in its `approval` object. The
operator runs `stellar-agent approve --id <approval_nonce> --profile <name>` as
the same local user as the server. The commit request then carries that nonce.

For payment approvals, `approval.summary` describes the exact retained envelope,
including its destination, asset, amount, fee, and sequence. Its additive
`memo_details` member is a tagged object: `{"kind":"none"}`, or a `kind` of
`text`, `id`, `hash`, or `return` with a `value`. Text preserves UTF-8, IDs use
decimal strings, and hash and return values are arrays of 32 bytes. The
`memo` member is null, text, a numeric ID, or hexadecimal bytes.

Approval creation and expiry retain the policy evaluation interval in Unix
milliseconds. Paired payment decisions and retained mainnet operation deadlines
can shorten that interval. Queueing delay never restarts it: a positive
subsecond remainder remains usable, and an expired interval refuses before
issuing a protocol nonce. Mainnet signing authority also ends at the earlier
of the captured decision end and the operator witness expiry.

On a protected profile, `stellar_pay`, `stellar_create_account`, `stellar_trustline` and
`stellar_claim` store the lasting intent under the business id. Their commits
rebuild the envelope from that intent with a fresh sequence and deadline, so
`nonce`, `expires_at_unix_ms` and `envelope_xdr` are optional there and a
commit after a server restart still proceeds. The rebuild pays the fee per
operation of the envelope the preparation returned; a fee above the current
caps refuses as it would on the presented envelope. For a C address, the commit
keeps the prepared transaction and changes only its sequence and deadline. The commit's other
arguments must name the stored intent, or it refuses with
`operation.business_id_conflict`, also after the operation ran. For a payment
these are the source, the destination as supplied (a G account, an M
address with its ID, or a C address), the asset, the amount and the memo. A payment through a
toolset, a commit of an operation recorded with its exact envelope, and every
commit on standard testnet require all three fields; an omitted one answers the
tool's fixed argument refusal.
Canonical toolset commits verify that triple against the original bytes, then
sign a fresh candidate from the stored intent under the exact grant.

A retried protected preparation, and a commit of an operation recorded with its
exact envelope, use the retained envelope, including the original sequence.
On resume, the four classic preparation tools use the stored fee for the cap, policy and balance checks.
Except for a payment to a C address, fee selection still runs, and a selection error still refuses the call.
It supplies the percentile label of every tool but `stellar_claim`.
A high automatic bid alone cannot block a lower stored fee.
After `auto`, an explicit fee equal to the effective cap resumes at the stored
fee with the label `explicit`. Any other explicit fee conflicts with that ID.
For a C address, every explicit fee after `auto` conflicts.
If the stored fee exceeds the cap, let the record's window end, then prepare
under a new `business_id` with a fee within the cap.
Before issuing approval or a nonce, the server checks the fee of the envelope
that won the operation record.
Repeated preparation of an eligible envelope under the same verified policy,
profile, chain, and retained operation returns the original approval nonce and
interval while the applicable approval interval is open. An attestation already
recorded on that approval stays unchanged.
A preparation retried before the retained approval interval starts leaves the inbox unchanged.
`stellar_create_account`, `stellar_claim`, `stellar_trustline`, and both x402 tools return `approval.expired`.
`stellar_pay` returns `policy.approval_required`.
For published Direct and Toolset payments, an interrupted preparation that
keeps the exact recovery binding reuses its original payload before opening
or reserving. An expired or inconsistent match refuses before either step.
Within the same invocation, only its original complete candidate may fill a
missing committed payload, and only when all its facts match the authenticated record.
The preparation may issue a new protocol nonce for committing that envelope.
A preparation tries the approval producer lock five times, with 20 milliseconds
between attempts. If it stays held, preparation refuses with
`approval.writer_locked`; retry with the same `business_id`.
On a later preparation, authenticated status and recovery identity checks precede payload lookup.
A missing or collected linked approval refuses with `approval.not_found`, including after its waiting expiry.
Except in the case below, the business id
ends; prepare the operation again under a new `business_id`.
A payment whose own rules allow it, and whose lost entry is the outer toolset
approval, still completes by a direct `stellar_pay_commit`. Its toolset
preparation of a live approval refuses
with `approval.not_found`, and its toolset commit too
while the running server holds its nonce; after a restart that commit refuses
with `nonce.expired` when queueing has not completed. After queueing, complete
approval proof can use the durable entry while the invocation proof remains live.
A legacy envelope-only record needs the stored
envelope, a live nonce and its expiry for the direct commit; a direct
`stellar_pay` preparation under the same `business_id` returns them if the fee still meets the cap. Commit
it, or let the record's window or, for such a record, its envelope's deadline
end, before preparing again under a new `business_id`.
Direct preparation needs a signed, verified policy to queue a new payment
approval. Without one, a policy-required toolset approval queues an entry with no
recovery binding.

For retained payloads, expired, rejected, or consumed approvals keep their
refusal while their recovery binding remains stored. A missing or collected
linked payload follows the `approval.not_found` rule above. On standard testnet, a
binding marked collected retains its expiry refusal. A recorded terminal state stays terminal
if the clock moves backward. Operation-linked bindings (required on protected
profiles on either chain) last through the operation's waiting window; completed
operations use their stored replay response. Unlinked bindings last through the
original approval interval. Once a binding's retention ends, the same request
receives new consent. A binding that
no longer matches its stored approval refuses only that payment, with
`approval.entry_inconsistent`. Legacy approvals remain usable by nonce and gain
no recovery binding.

## Resources

The server exposes two kinds of MCP resources. None contains a secret.

- `mcp-resource://profiles/<name>`: non-secret profile metadata (chain id, the RPC
  endpoint as scheme, host, and port, network passphrase, `mcp_disabled`,
  `halted` and `halted_at` from the [halt marker](#emergency-stop), and the
  cross-check threshold in stroops).
  `stellar_fee_stats` accepts this resource's `rpc_url`, because its scheme,
  host, and effective port match the profile's endpoint. The call reads that
  authority-only URL. It gets the primary credential only when that URL equals
  the profile's `rpc_url` byte for byte. Omit `rpc_url` to read the context's selected endpoint.
- `mcp-resource://accounts/<G>`: public account directory entry for the enrolled
  signer account of the served profile. An M address of that account reads too.
  Any other account returns `resource_not_found`, and a profile without an
  enrolled signer lists none.

## How gating applies to every tool call

Every tool call except three MPP tools, `stellar_x402_parse_receipt`, and `stellar_dex_quote` passes through
the same gate before the tool signs or submits. Reads the decision needs, such as the source account,
can run first. `stellar_mpp_record_receipt`,
`stellar_mpp_reconcile_transaction`, and `stellar_mpp_authorization_status`
check the profile and read the MPP store without a policy verdict.
`stellar_x402_parse_receipt` decodes caller-supplied text offline, with no policy verdict and no profile, keyring, or network access.
`stellar_dex_quote` passes no gate. It reads through the profile's RPC endpoint. The gate
looks up the tool's registry descriptor and calls
`policy_engine.evaluate(...)`. The verdict is one of:

- `Allow`: the tool proceeds.
- `Deny`: the call is refused with the denial's wire code, `policy.deny.<reason>`
  for a policy refusal or `account.unread`, `account.stale`, or
  `account.floor_refused` for a balance floor.
- `RequireApproval`: an out-of-band operator approval is required.

### Mainnet tool scope

See [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions. Per tool on
`stellar:mainnet`:

- The sign-only tools are `stellar_sep43_sign_transaction`,
  `stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_message`,
  `stellar_sep53_sign_message`, `stellar_x402_create_payment`, and
  `stellar_x402_authenticated_payment`.
- The tools that sign and submit are `stellar_sep43_sign_and_submit_transaction`
  and the DeFi tools `stellar_defindex_vault_deposit`,
  `stellar_defindex_vault_withdraw`, and `stellar_dex_trade`. The commit tools
  `stellar_pay_commit`, `stellar_claim_commit`, `stellar_create_account_commit`,
  `stellar_trustline_commit`, and `stellar_rule_create_commit` also sign and
  submit.
- Every tool named above refuses at handler entry with
  `network.mainnet_write_forbidden` in every build, except both x402 payment
  tools and the four classic commits. Both rule creation actions refuse mainnet
  before the toolset policy gate. On protected testnet, rule proposal and commit,
  all four SEP-43 signing tools, SEP-53 message signing, `stellar_dex_trade` and both vault tools return
  `profile.protected_writes_unavailable`.
  Default builds enable the `mainnet-write` feature. These builds admit the four classic commits and both x402
  payment tools after setup. With the feature off, these tools refuse mainnet
  at entry with the same code.
- In builds without `mainnet-write`, the four classic prepare tools also refuse
  a mainnet profile at entry with `network.mainnet_write_forbidden`, before
  endpoint requests, key access, or state writes.
- `stellar_toolset_invoke` admits only exact `stellar_pay` and
  `stellar_pay_commit` actions on enabled mainnet profiles. Its signed outer
  rule meets payment minimums and composes with the routed payment policy.
  Other mainnet actions remain excluded. On standard testnet the outer gate evaluates
  the payment action's effects provisionally before routing, and the routed
  preparation or envelope commit evaluates the same outer rule strictly.

### Classic mainnet authorization

Default builds enable the `mainnet-write` feature. The MCP server in these builds admits `stellar_pay_commit`,
`stellar_claim_commit`, `stellar_create_account_commit`, and
`stellar_trustline_commit` after setup.
Both prepare and commit policy names need matching rules. Under Allow, a
protected commit signs without an approval. Under RequireApproval, it needs a
verified approval. On a protected profile a commit evaluates both its own name and its
preparation's name, and the stricter decision governs.
For a direct standard testnet commit, its own rule decides, so a commit rule needs its own
`decision = "require_approval"` to require an approval.
On a protected profile a pending approval uses the shorter lifetime from the two evaluations. Allow
contributes 600 seconds; RequireApproval supplies its configured lifetime.
Authorization defaults to 120 seconds and cannot outlive the governing
decision.

Paired gates retain one private window image, one local counterparty-cache
image, and one policy instant. Each stage keeps its own validated argument
projection and reuses the handler's account observations. Concurrent requests
cannot clear or replace that image. A failed authenticated state load refuses
the call. The gate evaluates its captured frame, final resolution evaluates an
image of its own that it reads from the window file, and mint rechecks durable
headroom under the window lock.

Classic final resolution uses the shared hold-sizing adapter with one
evaluation. It sizes holds from that evaluation and keeps the existing lifetime
and authority checks. The mainnet toolset payment commit supplies a toolset
restriction to the network resolver. A restricted payment commit binds the
checked grant, installation, and exact invocation before any endpoint request.
It evaluates the routed rule and the `stellar_toolset_invoke` rule against one
private window image at one instant, and both must permit under the same
authority. Its holds keep each evaluation's repeated criteria; a shared key
takes the larger count and the tighter cap. The authorization expires no later
than the grant, and the grant's lease is held until submission returns, after
the send, any oracle reads and the outcome report. The lease neither extends
the authorization nor stops the clock, and recovery after the return holds no
lease.
On mainnet, the toolset dispatcher admits only the exact `stellar_pay` and
`stellar_pay_commit` actions.

On an admitted protected server, an x402 payment under Allow returns the payment
in one call. Under RequireApproval it takes two calls. [x402](#x402) describes
both.

Paired preparation refuses an undecodable envelope with `simulation.divergence`.
A denied rule retains `policy.deny.*` or the balance floor's `account.*` code; an unknown decision uses
`policy.unexpected_decision`. None of these refusals persists an approval.
On a protected profile, each commit evaluates both names before attestation validation. A
proof supplied there under Allow to a classic commit or an x402 payment tool verifies
against its approval's durable record and is spent like a required one. A proof
without a durable record refuses and stays unspent. On standard testnet, classic commits
for payments, claims, account creation and trustlines check the origin of any
approval nonce you supply. They refuse a nonce from a protected approval or one
whose history they cannot read, even under `Allow`. Under `Allow`, these commits
ignore ordinary proofs. On standard testnet, x402 and SEP-43 tools ignore any
proof under `Allow` and leave the approval unspent.
`stellar_rule_create_commit` always
requires approval, so it verifies and spends its approval under Allow too.
`stellar_mpp_charge_commit` takes no approval arguments.

Legacy mainnet and off-mainnet classic envelope commit rebuilds select deadline checks from the
security profile's effective protection, in both builds. Protected rebuilds
require zero-minimum Time bounds and copy the validated maximum unchanged.
They refuse missing bounds, elapsed deadlines, deadlines within 30 seconds,
and deadlines more than 120 seconds ahead. Shape decoding precedes the clock;
a clock failure keeps `wallet.clock_error` before bounds validation.
Standard rebuilds keep absent preconditions without reading this clock.
Presented Time or V2 preconditions therefore diverge on standard profiles.
Exact rebuilt-envelope equality still precedes the protocol nonce check, which
binds the original presented bytes, expiry, tool, and actual chain.
These library checks grant no signing or submission authority.

Classic previews on protected profiles carry an on-chain deadline 120 seconds after they are
built; a `stellar_pay` preview carries the earlier of that deadline and the
last whole second before the end of its preparation's decision.
A legacy envelope-only commit copies its bound and requires byte equality.
A protected commit of intent stored by `stellar_pay`, `stellar_create_account`,
`stellar_trustline` or `stellar_claim`, including a toolset payment commit,
sets a new deadline at the earlier of 120 seconds after the commit and the
last whole second strictly before the end of its authority: an approval's
execution end, or a policy decision's governing end. See [authority expiry and transaction inclusion](maintainers/security-internals.md#operation-records) for the deadline boundary and retry requirements. A successor attempt's deadline also stays before
the execution end the first attempt set, and the signing refuses a deadline
that does not lie before the end. A toolset grant also bounds the rebuilt
deadline and final resolution independently enforces that limit. An approved commit signs until just before
the consent's execution end, the consent time plus the shorter of the rule's
lifetime and 900 seconds, which can lie after the approval's
`expires_at_unix_ms`.
A protected envelope commit whose envelope carries no valid deadline refuses
with `simulation.deadline_invalid`; simulate again for a fresh envelope.
A commit within 30 seconds of the deadline refuses with the same code, so
commit within 90 seconds of the preview.

| Classic commit code | Meaning |
|---|---|
| `simulation.divergence` | An envelope-only rebuild differs from presented bytes, or canonical intent matching fails after the preceding restriction, source and fee checks pass. |
| `simulation.deadline_invalid` | The protected envelope rebuild requires a valid on-chain deadline. Simulate again for a fresh envelope. |
| `nonce.expired` | Nonce expiry, HMAC mismatch, or classic commit builder failure. Claim preparation retains its separate protocol-error contract. |

Both builds verify protected policies and installation records.
For an enabled protected testnet profile, both builds also check the stored
network settings and verify the enrolled signer at startup.
On mainnet, only builds with `mainnet-write` perform these extra checks.
If a required check fails, the server does not start.

On mainnet, the server returns `network.mainnet_write_forbidden` for unsupported
writes. On a protected profile, it returns `network.protected_write_refused` for
missing requirements. These include the V1 engine, verified policy,
enablement, checked profile and profiles directory. A stored
or merged `oracle_provider_url` that is absent or names another host than the
signed `oracle_host` fails enablement, so startup aborts with
`profile.protections_enablement_invalid` naming `on_disk_oracle_host` or
`merged_oracle_host`. Admission also refuses a context profile without
`oracle_provider_url` with `profile.protected_oracle_required`, before signing.
The server uses the endpoints it loaded at startup.
Before a protected commit or settlement, it checks the policy and enablement again.
Changing the stored RPC or oracle host makes that check fail with
`network.protected_write_refused`.
Without the required startup evidence, the server skips protected settlement.
A wallet-owned mainnet or protected testnet transaction stays `UNKNOWN` without a
checked decision. An ordinary testnet transaction, recorded or not, and an
unrecorded hash use the primary status answer.

After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.
Startup refuses a protected policy whose `[protections]` or `[mainnet]` table lists no approval
credentials, read-only use included, with `policy.protected_minimum_unmet` and
`requirement=approval_credentials`. On mainnet, a signed policy without either
table needs no approval credentials to start, and serves no mainnet write; see
[Approval credentials](profiles.md#approval-credentials).
Freshness compares current policy and enablement facts without advancing the pin.
Admission and each freshness check apply build and halt refusal before verification
reads. Settlement and current-policy queries preserve their missing-evidence fallbacks.
On protected profiles, the classic tools and toolset payments check freshness before validating transaction arguments, including during preparation.
An account creation parses its starting balance with the call. Freshness comes next, before the addresses, the minimum and the business id.
Mainnet classic commits check the chain before lookup or endpoint requests, even if the business id is missing or invalid.
Mainnet classic commits verify signer enrollment before spending a protocol nonce.
Empty memo text counts as absent for the destination memo check.
A compacted canonical trustline change requires the original envelope to compare
the holder, asset, limit and fee bound with the retained digest. A missing envelope
or a mismatch returns `operation.business_id_conflict`. Check `stellar_transaction_status`
before using another id.
A compacted payment retains a digest of its terms.
The original envelope can supply an explicit fee. A changed policy or fee cap can prevent a match even with the envelope.
A compacted payment that cannot be matched returns `operation.business_id_conflict` and may already have paid.
A compacted canonical claim has lost the asset and amount needed for comparison.
It returns `operation.business_id_conflict` and says the operation is already closed.
A compacted canonical account creation needs its original envelope and terms.
Otherwise it returns the same code and asks for the original envelope.
In each case, check `stellar_transaction_status` with that `business_id` before using a new one.
On a protected profile both x402 entries check freshness before opening an operation; their
later approval and authority checkpoints remain in place.
A changed binding reports `network.protected_write_refused` with
`enablement or policy changed, restart the server`. Missing startup authority
instead names the missing prerequisite.

Missing, invalid, expired, or unverifiable approvals use
`policy.approval_required`. On a protected profile that includes every approval without a
verified presence receipt: a version 4 approval, an assertion that does not
verify or comes from a credential the signed policy does not list, and a
receipt bound to a policy other than the current one. Protected consent
requires a verified passkey assertion from an approval credential in the
owner-signed policy, and the operator approves on the local passkey page or at the signed approval origin. The
approval hint names the same `stellar-agent approve --id <nonce> --profile <name>`
command on every network. A live rejection uses `policy.approval_rejected`. An
approval held by a submission receipt uses `policy.approval_consumed`. On
standard testnet a live consumed approval or a protected consumption marker
also uses that code.
The protected time floor refuses a restored payload whose expiry has lapsed with `policy.approval_required`.
It also refuses an approval that was never spent when its expiry lies at or below the floor, for example after the clock moves back. Profiles that share an attestation key share the floor.
Standard testnet x402, SEP-43 sign-only and rule approvals consult the spent record's markers.
Standard testnet x402 and SEP-43 sign-only approvals check a nonce's own marker after proof-field decoding and the receipt check, before the pending file is read.
A direct rule commit checks its marker after the policy gate and before it opens the pending file. It decodes the proof fields after the payload checks and has no receipt check.
It reads the attestation key after these checks, with both snapshot locks released.
Toolset invoke checks the rule approval's protected nonce marker before opening pending. For direct rule commits, x402 and SEP-43 sign-only approvals, payload expiry, including the protected floor, precedes rejection when no matching marker exists.
Toolset invoke checks only the protected floor before matching the entry kind.
Without a matching marker, a rejected entry above that floor returns JSON-RPC error `-32602` with `toolset.gated_missing_approval_nonce`, even if expired.
Standard testnet payment, account-creation and trustline commits, including SEP-43 sign-and-submit, read only the floor, after the rejection, consumption and subject checks. An unreadable or malformed record refuses them with `policy.approval_required`.
Receipt-backed classic commits and SEP-43 sign-and-submit use receipts.
Classic MCP commits decode arguments, check addresses, probe the endpoint and apply policy before checking consumption.
On standard testnet under `Allow`, classic commits ignore ordinary proofs.
They refuse a nonce from a protected approval or one whose history they cannot read.
Under the same policy, x402 and SEP-43 tools ignore any proof without spending it.
Expired tombstones without that evidence use `policy.approval_required`.
On a protected profile a repeated proof of a completed payment
answers `policy.approval_required`; only a submission receipt or a proof of
another operation answers `policy.approval_consumed`.

On a protected profile a commit verifies the consent of the wallet's durable
approval record, never of the approval inbox. An approval
without a record uses `policy.approval_required`, also when the inbox holds a
consent for it. Removing, locking or editing the inbox entry changes no
outcome, with one exception: a live rejection entry answers
`policy.approval_rejected` while the approval still waits for consent, or when
no durable record of it exists.
A revoked approval returns the wallet error `approval.revoked` with
`isError` set. A verified approval of another operation, such as a commit
under another `business_id`, uses `policy.approval_consumed`. The inbox is
read only to report that rejection.
If recording fails after authorization consumption, the wallet keeps the
receipt and reports an unknown outcome. The same `business_id` returns the
stored outcome. Reusing the approval under another `business_id` returns
`policy.approval_consumed`. Check the receipt before retrying.

The wallet's own signing paths sign mainnet payloads only under mainnet
authorization. The library signers enforce it too: every `Signer`, the public
keyring handle included, signs a mainnet transaction or Soroban authorization
payload only under a mainnet authorization. Code running as the same OS user
with access to a keyring entry can read its seed directly. The keyring entry
is the custody boundary.
Authorized signing and submission check sealed authority independently.
Durable consumption precedes sending.
Classic MCP authorization refusal renders
`the protected write was refused before submission; nothing was sent`.
Classic MCP uses this message at both signing and submission boundaries.
A signer may run before its result is rejected. An envelope may already carry
a signature.

Report authorization refusal to the operator. Fresh preparation and fresh
approval are required for a retry; do not switch networks. The operator reads
`path` and `precondition` in the warn-level `protected authorization refused` log.
A submission timeout has an unknown outcome and requires transaction
reconciliation.

DeFi, public SEP-43 signing, generic SEP-53 signing, and rule writes are
excluded on mainnet. On mainnet, `stellar_toolset_invoke` admits only its exact
`stellar_pay` and `stellar_pay_commit` actions; every other toolset action
refuses. See [protocol admission refusals](protocols.md) for wallet, library and MPP error codes. On every
protected profile, Noop allows non-destructive tools and refuses destructive ones
with `policy.engine_required`.

The network layer does not take the profile's declared network on trust either.
Before sending, it asks the endpoint which network it serves and which protocol
it runs (`getNetwork`), on the same client instance that sends. That answer is
authoritative. Ordinary submission refuses a mainnet endpoint with
`network.mainnet_write_forbidden`. Authorized submission verifies the bound
context on its checked chain. One reporting a different network than the profile declares
is refused with `network.endpoint_network_mismatch`. One whose
identity cannot be established is refused with
`network.endpoint_identity_unavailable`, and one that does not answer within
the 30-second pre-send budget with `network.pre_send_timeout`. On authorized
submission, an earlier signed send-by deadline ends that budget first
with `network.protected_authorization_refused`. One that answers
the identity request with HTTP 401 or 403 is refused with
`network.rpc_credential_refused`. The probe is retried with bounded exponential
backoff inside the pre-send budget and never falls back to the declaration. An
answer with broken JSON or wrong fields, and a 401 or 403 answer, is not retried.
A body that starts with neither `{` nor `[`, such as HTML or an empty body, is
retried like a transport failure.
In builds without `mainnet-write`, the four classic prepares, their commits, and
both x402 payment tools refuse mainnet at entry with
`network.mainnet_write_forbidden`, before any endpoint request.
On either testnet profile and on mainnet with `mainnet-write`, each classic prepare,
each classic commit (both supplied-envelope and stored canonical-intent routes),
and both x402 payment tools then enforce the shared operational readiness check
on the same client before reading operating accounts, running SEP-10, admitting
spending windows, or signing: the endpoint must report `healthy` and its latest
ledger must have closed within 60 seconds of the host clock; a failed check
refuses with `network.endpoint_not_ready` (or `wallet.clock_error` if the host
clock cannot be read).

Each classic prepare shares one fixed 30-second deadline between its identity
probe, readiness check, and source-account reads with sequence catch-up. Payment
starts that deadline at call entry; create-account, claim, and trustline start
it just before their probe. The following reads are outside that deadline:

| Prepare | Reads outside the shared deadline |
| --- | --- |
| `stellar_pay` | Destination account, fee selection, and SEP-29 memo requirement. For a C address: fee selection, the asset contract, and the simulation. |
| `stellar_create_account` | Fee selection. |
| `stellar_claim` | Claimable-balance entry, fee selection, and separate source trustline check. |
| `stellar_trustline` | Fee selection. The issuer and the requested trustline share the source-account deadline. |

Each classic commit runs its entry identity probe before operation lookup under
a fixed 30-second pre-send budget, independent of `submit_timeout_seconds`.
Operation lookup runs next (so retained replays answer after the identity probe
without needing operational readiness). Entry operational readiness runs after
operation lookup, and the source-account read with sequence catch-up (including
the requested trustline) shares that same
30-second entry deadline on both supplied-envelope and canonical routes.
The issuer read shares this deadline. Other ancillary reads remain outside it. Immediately before signing,
protected classic commits enforce a fresh operational readiness check and pass that
checked report to post-mint submission observation, whose optional oracle read
is bounded to the earlier of two seconds and half the remaining authority
lifetime. On standard testnet, the entry readiness check after operation lookup
is the last readiness check, and no submission observation runs. On testnet and mainnet, a matched balance-floor rule gets its own
deadline for readiness and its observed operating-account read with retained
reservations.
On standard testnet, direct pay, claim, trustline, and create-account commits select floors
from their own rule. A floor only on the preparation rule adds no floor read.
Toolset payment preparation and commit also select the outer invocation rule and
share one selected floor source across their evaluations.
On standard testnet, the early outer gate evaluates provisionally and defers
`balance_floor` and `minimum_reserve`. The routed preparation and envelope commit
then evaluate the same outer rule strictly, over the authoritative payment
facts, the same raw toolset and action names, and that shared source, in the
routed snapshot. A refusal precedes policy approval and nonce work. The early
outcome's approval requirement and absolute end still bound the result.
On a protected profile, the commit considers both preparation and commit rules.
The authorization resolver's probe gets another 30-second budget.
Submission then shares a fresh pre-send budget between identity and signer-set
reads, capped by any persisted per-attempt `send_by_ms` (`maxTime - 30s`, capped
by authority expiry and unchanged across restart). The profile's
`submit_timeout_seconds` bounds only classic send/confirmation, x402 signed
re-simulation, and each phase of vault calls and swaps.

A standalone prepare or commit probe timeout returns
`network.endpoint_identity_unavailable`. Before authorization resolution, a readiness
check or source-account read that exceeds its readiness deadline returns `network.endpoint_not_ready`.
The authorization resolver maps failed floor readiness or account reads
to `network.protected_authorization_refused`.
An authorization resolver probe timeout returns
`network.protected_authorization_refused`. These checks have no overall timer
covering every read before signing.
[Retries, deadlines, and failover](maintainers/security-internals.md#retries-deadlines-and-failover)
gives the numbers. The [supported-protocol rule](cli-reference/index.md#submit-layer-network-binding)
distinguishes profile-aware and compatibility probes.
Ordinary mainnet contexts
retain their endpoint refusal; endpoint evidence grants no write authority.
Endpoint checks use the caller's original deadline; an expired deadline grants no extra time.
The network layer reads the source accounts' authorized Ed25519 public keys and verifies every envelope signature using the endpoint's reported network passphrase.
An absent source returns `network.account_not_found`.
If an earlier operation creates that source in the same transaction, verification uses the public key encoded in its account address without a ledger lookup.
A signature valid only for mainnet returns `network.envelope_signed_for_mainnet`; one valid for neither network returns `network.envelope_signature_unverifiable`.
An envelope
carrying no signature is `network.envelope_unsigned`. For fee bumps, this code
also applies when either the outer or inner transaction has no signature.

On testnet and in builds with `mainnet-write`, the classic prepare tools
`stellar_pay`, `stellar_create_account`, `stellar_trustline`, and `stellar_claim`
run the same check on their client before its first read. Their commit tools do the same on the client they
submit with. The fee, the sequence, the claim entry, and the account views
these tools read feed the envelope that is signed or the policy gate. An
admitted mainnet prepare probes the mainnet endpoint before action reads.
In builds without `mainnet-write`, these prepares refuse a mainnet profile at
entry with `network.mainnet_write_forbidden`, before endpoint requests, key
access, or state writes.
On testnet and in builds with `mainnet-write`, a prepare refuses a mismatched
or unavailable endpoint with its network code. A
commit runs the check before any other
request and before the single-use nonce is burned, so a refusal there does not
consume the nonce. The submit layer's own check comes after the nonce is
consumed. A commit reads the clock for the nonce's expiry after its check, so
the check's time counts toward that expiry.

The classic prepare tools check the per-operation fee against the effective
signed/profile `classic_max_fee_per_op_stroops`. On protected profiles, commit
checks require a signed cap even when the profile sets one, using
the smaller value when both exist. Protected profiles require a verified policy
before preparation builds an envelope. Standard testnet uses the stored cap
if present. A higher profile value warns. The enabled-policy
minimum separately requires the signed field. The resolver independently
checks effective fees and thresholds when authorizing the action. The commit tools
`stellar_pay_commit`, `stellar_create_account_commit`,
`stellar_trustline_commit`, and `stellar_claim_commit` check the fee of the
presented envelope before anything is signed or sent; a
protected commit of a stored intent checks the fee of the envelope its
preparation returned. A fee
above the cap returns `fees.percentile_exceeds_cap`.
Trustline envelope commits check the fee cap after policy and attestation,
before rebuilding the envelope and checking the issuer.
Standard profiles also check the cap before reading the source account.
Pay, create-account and claim check the envelope fee before rebuilding.
Claim checks the cap after policy, claimant, predicate and trustline checks.
The message names where
the fee came from: an auto-selected fee and its percentile, an explicit
`fee` argument, the profile's `classic_fee_per_op_stroops`, the built-in default, or the envelope.
The total contract transfer cap replaces this cap for a payment to a C address.
On protected profiles, a missing required cap returns `validation.classic_fee_cap_required`.
Resolver fee failures become `network.protected_authorization_refused`.

An endpoint refusal precedes a missing account or claim entry, a policy
denial, an approval refusal, a rebuild divergence, the audit pre-flight, and a
malformed nonce. It also precedes validations that depend on a read.
Mainnet classic commits check the chain before the endpoint probe. Direct payment
commits check the asset, amount and contract restrictions before that chain check.
Toolset payment approval follows the composed policies and precedes nonce
consumption. On a protected profile a read-only lookup of the issued nonce supplies its
prepared operation identity before consent is queued. This lookup is process-local.
If its clock cannot be read, it returns `wallet.clock_error` without queueing or consuming the nonce.
The same business result answers an unreadable approval-insertion clock on any
chain, before any approval write.
That identity must equal the supplied operation target, even when two records store identical envelopes.
Canonical toolset commits select the route before the endpoint probe and check the stored intent after it.
A matching live preparation already consumed returns `nonce.replayed` when its canonical operation resumes, before envelope binding and queueing.
Queueing retains the record's full signed lifetime and original waiting end.
After queueing, complete approval proof can resolve the durable record after restart.

The two [policy engines](./concepts.md) are Noop and V1. Noop allows every tool on
a standard testnet profile. On a protected profile, it allows non-destructive tools
and refuses destructive ones. V1 evaluates signature-verified typed criteria,
first-match default-deny.

A tool that requires `chain_id` refuses any other chain with `invalid_params`
before policy evaluation. Policy rules match on the profile's chain for
evaluation and accounting, including gated tools without a `chain_id` argument.

How a `RequireApproval` verdict is satisfied depends on the tool shape:

- Two-phase signing verbs (`stellar_pay`, `stellar_create_account`,
  `stellar_trustline`, `stellar_claim`, each paired with a `*_commit`) split into a simulate step
  and a commit step. A matching retry can return status alone. A simulation builds
  or reuses an envelope and mints a single-use nonce. It records a pending approval when policy requires approval for either
  the simulate tool or its paired commit tool. On a protected profile the simulate step
  also opens a durable approval record linked to the operation of its
  `business_id`. The envelope commit verifies the
  [attestation](./concepts.md), byte-compares the envelope against a fresh rebuild,
  verifies the protocol nonce, signs from the keyring, and submits. On standard testnet
  it verifies the HMAC-SHA256 attestation minted at approve time. On a protected profile it
  verifies the approval witness against the current signed policy. It re-evaluates its own tool name against current
  state and can still deny an approved request. An exhausted cap returns
  `policy.deny.per_period_cap_exceeded`. The loaded policy document stays fixed
  for the server's lifetime. The wire error on any approval-path failure is the
  uniform `policy.approval_required`, with these exceptions. An explicit operator
  rejection recorded via the approval inbox is reported as
  `policy.approval_rejected`, so the agent stops retrying. An approval already
  spent on a submission is reported as `policy.approval_consumed`; reconcile
  that transaction instead of retrying. On a protected profile, a revoked approval
  is reported as `approval.revoked`. A verified approval whose queued consent
  row has no exact Delivered evidence is reported there as
  `approval.consent_undelivered`. On standard testnet, an entry whose stored
  payment destination is not a canonical G or M address (classic payment) or C
  address (contract payment), or whose payment recovery binding is inconsistent,
  is reported as `approval.entry_inconsistent`.
- One-shot signing verbs sign in a single call. If the policy returns
  `RequireApproval` for one of these tools, the call is refused fail-closed with
  `policy.approval_required_unsupported`; the wallet never signs without a
  verified approval. The SEP-43 transaction tools use the two-call flow of
  [SEP-43 transaction effects](#sep-43-transaction-effects) for a transaction
  an approval surface shows.
- `stellar_rule_create` / `stellar_rule_create_commit` is a two-phase pair with a different approval-block contract. Unlike the
  signing verbs above, there is no envelope fallback for the commit step to
  fall back on, so `stellar_rule_create` persists the pending approval
  unconditionally. The `approval_nonce` in its response is always present.
  A `requires_operator_approval` field reports the propose-time policy
  verdict, but this is informational only: `stellar_rule_create_commit`
  always requires operator attestation, regardless of this
  field's value or of the policy engine's verdict at commit time. An
  `Allow` verdict on a classic commit lets the call proceed without an
  attestation. An `Allow` verdict on rule creation would let the agent grant
  itself permanent, potentially account-wide authority, which this feature's
  contract forbids. The agent never holds rule-write authority at any point
  in this flow. `stellar_rule_create` only simulates and resolves the
  definition (no signing, no submission).
  `stellar_rule_create_commit` first reconstructs the stored definition and
  recomputes its digest, then verifies the operator's attestation through a dedicated gate
  (`PendingApprovalStore::verify_rule_proposal_gate`, distinct from the
  shared pay/claim attestation gate). A digest mismatch is
  `simulation.divergence` regardless of the policy verdict. Before spending,
  the commit takes no rule lock and runs these checks: audit outbox drain,
  enrolled signer load, manager construction, and the local install checks
  (mainnet-endpoint refusal, definition checks, witness configuration,
  smart-account validation, and stored non-zero auth-rule baselines); any
  refusal there leaves the approval unspent. The commit then spends the
  approval in the active keyring backend beside the attestation key before
  rule locks, deadline-bounded baseline reads, signing, and RPC calls start,
  and any refusal after the spend (such as a `rule_lock` timeout,
  `baseline_read` deadline, signer failure, or RPC failure) leaves the approval
  spent. Restoring the pending store or moving the clock back does
  not re-arm it. The protected set holds 16 records per attestation-key
  coordinate, shared with standard testnet x402 and SEP-43 sign-only; each new rule
  approval uses two records. A nonce marker keeps the consumed
  refusal available after payload collection until the marker expires and is
  pruned. A matching protected nonce marker returns `policy.approval_consumed`
  on both commit routes and toolset invoke, even while the winner holds the
  spent-record or pending-store lock. Without that evidence,
  an unavailable lock refuses with `approval.spent_record_unavailable`.
  When the record cannot be read
  or written, does not parse,
  or lacks room for both consumption markers, the commit refuses
  with `approval.spent_record_unavailable` and installs nothing. A marker-write
  error leaves the pending entry unconsumed but can leave the marker stored. A
  stored marker keeps the approval spent. A commit that stores the record and
  then cannot update the pending store refuses with `approval.record_failed` and
  installs nothing; the approval stays spent. While its nonce marker is held, a
  direct commit retry with the same spent approval returns
  `policy.approval_consumed` whether the install confirmed, failed, or lost its
  confirmation. A pruned marker leaves `policy.approval_required`. Toolset
  invoke checks protected evidence before pending and applies the protected
  clock floor to retained entries. Without a nonce marker, a collected entry
  returns `toolset.gated_missing_approval_nonce`. After a failed install, list the account's rules
  before proposing the rule again. Audit access, signer access, and local install
  checks run without approval store locks. The commit revalidates the current entry and protected floor
  under both locks, using the current entry's expiry and a fresh clock read.
  It holds both locks through marker publication and consume.
  A clock read failure returns JSON-RPC error -32603 with a `clock_error:` message
  and publishes no markers.
  Every approval
  surface renders the full resolved rule: context, every signer, every policy,
  and the override flags. This includes CLI `approve` and both approval inboxes.
  Operator consent binds to the resolved rule that the wallet installs, not to
  a name or a hash. On an unhalted mainnet server, proposal and commit
  return `network.mainnet_write_forbidden` before parsing or other effects.
  Protected testnet returns `profile.protected_writes_unavailable`.
  Both toolset actions refuse before the outer policy gate and approval lookup.
  On unhalted standard testnet, a direct call with `chain_id=stellar:mainnet`
  returns JSON-RPC error -32602 with a message starting with
  `network.mainnet_write_forbidden`. Without a nonce marker, only a live
  consumed rule proposal returns `policy.approval_consumed`; a consumed
  payment or other kind returns `policy.approval_required` at direct commit.
  The toolset resolver retains its earlier wrong-kind invalid-parameter error.

Raw argument values are never written to the [audit log](./concepts.md); only
key names and lifecycle metadata are recorded. Typed value events retain each leg's amount, asset, and redacted destination. Verify the chain with
`stellar-agent audit verify <LOG_PATH> --profile <NAME>`.

### Audit pre-flight (fail-closed)

Separately from the policy verdict above, every commit/submit tool that moves
value or signs (`stellar_pay_commit`, `stellar_claim_commit`,
`stellar_create_account_commit`, `stellar_trustline_commit`,
`stellar_sep43_sign_and_submit_transaction`, `stellar_x402_create_payment`,
`stellar_x402_authenticated_payment`, `stellar_dex_trade`,
`stellar_defindex_vault_deposit`,
`stellar_defindex_vault_withdraw`) proves the active profile's audit
chain-root key is acquirable before the signer is loaded or anything is
submitted. `profile init` creates that key. A profile without one refuses with
`audit.chain_key_unavailable` until the operator runs
`stellar-agent profile rotate-audit-key <name>`.
`stellar_sep43_sign_transaction`, `stellar_sep43_sign_auth_entry`,
`stellar_sep43_sign_message`, and `stellar_sep53_sign_message` run the same
pre-flight before signing. Read-only tools and the
simulate/build phases of the two-phase verbs above are unaffected. They
never sign or submit, so they never reach this pre-flight; the MCP server's
synthesized first-run fallback profile continues to serve them.
`stellar_mpp_charge_commit` runs the same acquisition after it reads its
approval and before it loads the signing key. Its delivery gate writes
`mpp_charge_authorized` before it releases the credential, and withholds the
credential when that row cannot be written (see
[Agent payments with MPP](agent-payments.md)). Every keyed acquisition also
drains the audit outbox. A queue without owner state commits its count and
chain head in the platform keyring. A missing, changed, or reordered committed
row refuses acquisition with `audit.outbox_rows_missing`, before a signing key
loads. The operator investigates and runs `audit acknowledge-outbox-loss`, which
records the loss, then removes decided, unexpired approvals from the approval
inbox and revokes toolset grants. A queue under owner state authenticates each
row by its tag and commits delivered batches. A dropped tail of queued rows that
carry no reference, such as halt and resume rows, is not detected before
delivery. A protected commit whose queued consent row was not delivered refuses
with `approval.consent_undelivered`. A consent row `stellar-agent approve` queued while this
server held the writer enters the log there. A commit that consumes an approval
therefore has its consent row in the log before the signing key loads, unless
the drain defers the batch; a protected commit then refuses.

Acquiring the writer also proves the audit log still contains the chain tip its
keyring-held anchor names. This check runs on every acquisition, including
writer open. The MCP server acquires its audit writer when an operation needs
it, such as a commit preflight before signing. MCP balance reads do not acquire
it. Under V1, payment simulations can reconcile overdue reservations, acquire
the writer, and deliver owed accounting events.

The registry normally caches the writer and holds its lock until process exit. A replaced-file refusal during acquisition marks the cached writer for eviction. After callers release it, the next acquisition drops it and checks the file at the path against the anchor. When the server exits, it drains the outbox of every cached keyed writer except those marked for eviction. It exits on client EOF, on SIGINT or SIGTERM on Unix, and on Ctrl-C, Ctrl-Break, or console close on Windows. A queued operator row then reaches the log at shutdown; a refused drain leaves it queued and is logged. The drain waits at most two seconds for each cached writer's mutex. The bound covers the mutex wait only, not the drain's filesystem and keyring work. A writer still held after two seconds is logged with its profile, and its rows stay queued for the next draining writer. A second shutdown signal or console event during the shutdown wait or the drain ends the process at once with exit code 3. Rows the drain did not deliver stay queued, as after a crash. The next draining writer appends them in order with their original timestamps.

A log restored from an older copy, truncated, or substituted refuses with
`audit.tip_anchor_mismatch`. Both in-place overwrites and replacements by
rename are checked. The file at the path is compared by identity against
the handle the server holds; its tip is also checked. Every row the server appends is checked
again, for identity and for the file still ending where the server left it, and
a refused row is anchored so the refusal survives a restart. A log that moved forward past its anchor
before the log's `audit_entry_tags_started` row is not a refusal: the next
acquisition absorbs the gap once, counts it in that row, and re-anchors. Once
entry tags are in force, growth past the anchor is accepted only when every
appended entry carries a valid entry tag; otherwise the server refuses with
`audit.tip_anchor_mismatch`, reason `unauthenticated_tail`, and a writer
without the audit key refuses the log with `audit.chain_key_unavailable`. A log with no anchor at all is
adopted on first use with no operator action when nothing shows it was anchored
before, such as a log written only by unkeyed writers. A log with keyed
history first needs `stellar-agent audit bind-carriers --profile <NAME>` with
every wallet process stopped. A recorded audit
binding, a chain-root sidecar, or an anchoring row or entry tag in the file
shows it was, and the server then refuses with `audit.tip_anchor_missing`. An
adoption writes its `audit_tip_anchored` row only for a non-empty file.
Recovery from a mismatch or a missing anchor is `stellar-agent audit reanchor
--profile <name> --acknowledge-rollback`, with
`--acknowledge-unauthenticated-tail` for an unauthenticated tail, which it keeps
and quarantines. Stop this server first if it holds that profile's
audit writer.

Acquiring the writer also checks the profile's audit binding: the keyring
records the log path digest and the audit-key coordinate the profile writes
under. A profile loaded from its file, the unnamed `default.toml` included,
records an absent binding; the synthesized first-run profile only compares. A
profile that names a different log path or audit key refuses every value tool
with `audit.log_binding_changed` before any key loads, and nothing is created at
the new path. Recovery is `stellar-agent audit reanchor --profile <name>
--acknowledge-binding-change`. The zero-config first-run profile has no profile
file, and `audit reanchor` loads only a profile file: restore the `default.toml`
that recorded the binding, or write one that names the log, then run the
reanchor. A binding change needs no server stop: a server running the edited
profile refuses before it opens the new path, so it holds no lock there, and
its next acquisition finds the accepted binding. A server still running the old
profile refuses after the acknowledgement until it restarts.

## Tool catalog

The server registers 45 tools. For each tool below: the exact registered name,
its purpose, and whether it is read-only, signs without submitting, or signs and
submits. Every tool except `stellar_x402_parse_receipt`, `stellar_toolset_list`,
`stellar_toolset_invoke`, `stellar_approval_status`, `stellar_signed_intents_list`,
and the five `stellar_mpp_*` tools requires a
`chain_id` argument carrying the CAIP-2 chain id, which must match the profile.
The MPP tools, `stellar_approval_status`, and `stellar_signed_intents_list` reject a `chain_id` field as
unknown and act on the server profile's chain. `stellar_toolset_invoke` accepts an optional `chain_id` and
forwards it to the routed tool. For `stellar_sep43_get_address` and
`stellar_sep43_get_network` the `chain_id` is optional and defaults to the
profile chain when omitted, but is still validated against the profile when
supplied.

The four classic MCP commits obtain a witness after their policy and fee checks
and before the audit pre-flight. They then find the submission record, check the
signer, consume the nonce, read the enrollment again and sign. On a protected
profile the endpoint's readiness, the enrollment, the receipts and the spending
window come before the nonce, and the key loads at the signature. On standard
testnet the key loads before the nonce.

Canonical direct and toolset commits obtain one witness over the final rebuilt
envelope after policy, fee and deadline selection, before the audit pre-flight. A toolset continuation authenticates its original
preparation proof; a direct canonical commit needs no nonce.
Results include `cross_check`; the pending row carries a passed witness.
Trustline and claim commits are unvalued. Standard testnet without an oracle reports
`skipped`; a configured but unavailable oracle refuses `network.witness_unavailable`.
Disagreements refuse `simulation.divergence`. Credential failures keep
`network.rpc_credential_refused` or the keyring code of the oracle credential
read (`auth.keyring_*`). A refusal before nonce consumption leaves the nonce
usable. A later refusal, such as one of the resolver or of the second enrollment
read, leaves it spent.
The nonce expiry is checked against a clock read after the audit pre-flight and the
signer check, before the wait for the replay window. A nonce that expires while the
oracle answers refuses `nonce.expired`.

### Cross-check status and reason

The `cross_check` result carries a `status` and an optional `reason`.
Only `passed` includes `provider`, the oracle endpoint with sensitive URL parts removed, and `ledger`, the ledger used for comparison.
`skipped` and `not_required` omit both fields; callers must not treat them as independent comparison evidence.

| Status | Reason | Meaning |
| --- | --- | --- |
| `passed` | Omitted | The required classic observation or Soroban simulation comparison succeeds. |
| `skipped` | `oracle_not_configured` | Standard testnet needs a comparison but has no oracle; configure one if independent verification is required. |
| `skipped` | `no_threshold_for_asset` | Standard testnet has no comparison threshold for the payment asset, and no destination memo check requires comparison. Protected profiles refuse missing thresholds. |
| `not_required` | `below_threshold` | The amount is below the threshold after applying profile and signed-policy limits; no memo check or operation without a valued asset requires comparison. See the [x402 oracle ledger requirement](protocols.md#x402-v2-exact-stellar-payer-side). |

### Payments and accounts

For `stellar_pay` and `stellar_pay_commit`:

| Field | Amount units |
| --- | --- |
| `amount` | Use `"10 XLM"` for native or the exact, case-sensitive asset code for issued assets, such as `"10.5 USDC"` with `USDC:<issuer>`. |
| `amount_in_stroops` | Raw base units without a unit label; mutually exclusive with `amount`. |

A C destination is paid through the asset's contract. An envelope with any
other contract call is refused with `validation.contract_payment_invalid`, a
memo with `validation.contract_payment_memo_unsupported`, and a W address with
`validation.contract_payment_unavailable`.
These refusals come before any account read, approval, or nonce. On mainnet,
direct and toolset payments check admission and freshness first.
Without `mainnet-write`, both steps return `network.mainnet_write_forbidden` at entry on mainnet.

For a C destination, `fee` is the inclusion bid, and the total contract
transfer cap limits the whole fee. The simulated fee is that total. The
approval summary also shows the bid, the resource fee and the cap. A commit
signs the prepared resource data. If a ledger entry it needs is archived or
restored in the meantime, the payment fails, and you prepare a new operation.
The SEP-43 transaction tools keep their own policy decision for such an
envelope.

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_pay` | Simulate a payment: build the payment envelope, run the SEP-29 memo-required check for a G address, mint a single-use nonce. The source needs spendable XLM for the fee and for an XLM amount. An issued asset needs a trustline that covers the amount. The issuer of the asset needs no trustline. | No signing; no submission. Not annotated read-only (mints the single-use nonce the commit step consumes). |
| `stellar_pay_commit` | Re-check the envelope, verify the nonce, sign from the keyring, submit. Protected commits of stored intent rebuild the signing envelope. Direct commits need no nonce; toolset commits verify the original invocation proof and retain the grant lease. | Signs and submits. Two-phase verb; approval spine. |
| `stellar_create_account` | Simulate account creation: build the CreateAccount envelope, mint a single-use nonce. | No signing; no submission. Not annotated read-only (mints the single-use nonce the commit step consumes). |
| `stellar_create_account_commit` | Re-check the envelope, verify the nonce, sign, submit. A protected commit of an intent stored under `business_id` rebuilds the envelope from that intent without the nonce. | Signs and submits. Two-phase verb; approval spine. |
| `stellar_claim` | Simulate claiming a claimable balance by ID: read the entry and source, preview, select the fee, check policy and claim eligibility, then mint a single-use nonce. | No signing; no submission. Not annotated read-only (mints the single-use nonce the commit step consumes). |
| `stellar_claim_commit` | Recheck record, witness, sign, submit. A protected commit of an intent stored under `business_id` rebuilds the envelope from that intent without the nonce. | Signs and submits. Two-phase verb; approval spine. |
| `stellar_balances` | Fetch native XLM balance and optional trustline balances for an account. | Read-only. |
| `stellar_friendbot` | Fund a testnet account via Friendbot. HTTP 400 containing `already funded` or `createAccountAlreadyExist`, ignoring ASCII case, returns `network.friendbot_account_already_funded`. Check the balance of an account created by an earlier attempt. | Mutating, testnet-only; gated. |
| `stellar_transaction_status` | Reconcile one submitted transaction against the chain and update the wallet's record of it, by its receipt or, when the receipt is missing, by its reservation. The way out of `submission.tx_timeout`. A reported failure or missing transaction alone does not release possible spending. Reports `record.release_code` for an accounting disposition such as `submission.accounting_expired`, `record.settlement_evidence: "unavailable"` with an optional `record.settlement_decision_id`, and `reservation` for a hold that remains. On a mainnet profile an authenticated classic attempt reports cached recovery evidence or `UNKNOWN` and sends no additional lookup. Every wallet-owned mainnet or protected testnet transaction without a checked decision reports `UNKNOWN`, including orphan receipts and claims without receipts. On mainnet only an unrecorded hash uses the primary status lookup. Protected testnet settlement and paired recovery require a currently protected profile and fresh write evidence. The legacy reconciliation pass keeps unexpired mainnet reservations pending without a chain request. On mainnet the call reconciles only with the startup mainnet write context, verified policy, enablement record, and explicit profiles directory. The operation also requires build support and successful halt and freshness checks. Without the startup prerequisites it uses checked stored evidence, or `UNKNOWN` for a wallet-owned mainnet subject; only an unrecorded hash uses the primary lookup. | Reads the chain and writes the wallet's record; moves no value and never sends. Not annotated read-only. |

`stellar_balances` accepts canonical G/M addresses, reads the G base, and echoes the full address.
At most 100 raw asset entries are accepted, including duplicates.
After admission, invalid accounts, excess entries, and invalid assets return protocol `invalid_params` in that order; fetch failures return tool-error envelopes. Account reads accept each requested ledger key at most once. Native trustline entries, substituted accounts or assets, and unrequested, duplicate, or conflicting entries return `network.rpc_response_malformed`.
Policy Deny can refuse a read. RequireApproval proceeds without publishing an approval.
Toolset balances uses the same handler on admitted testnet routes; mainnet toolset balances retains its read-route refusal.

`stellar_create_account` refuses a starting balance below two base reserves (1 XLM), with
`validation.starting_balance_below_reserve` before any request. The source must hold the
starting balance and the fee above its own reserve, or the call refuses with
`ledger.insufficient_balance`.

`stellar_claim` accepts the same optional `fee` as `stellar_pay` and defaults to the profile bid.
An envelope commit may omit `balance_id` and `source_account`. A supplied value
that differs from the envelope returns `simulation.divergence`.
A stored intent requires the balance ID even if the caller also passes the envelope and nonce.
For a closed claim whose terms cannot be compared, check `stellar_transaction_status` before choosing a new business ID.

`stellar_claim_commit` witnesses the source account and complete fresh
claimable-balance record and the current issued-asset trustline.
An issuer that claims its own asset needs no trustline, and none is read.
Both canonical and legacy commits check trustline existence, authorization and
headroom before signing and before legacy nonce consumption.
Claim preparation and commit subtract the balance and buying liabilities from
the trustline limit to find the available room.

Canonical claim preparation witnesses the complete record before storing or
offering approval. Repeated preparation witnesses a fresh candidate and retains
the original approval challenge. Every rebuild and final signing check compares
the stored intent with the witnessed facts.
Different facts refuse with `simulation.divergence`, preserving the original
operation and approval. Use a new business ID for changed facts.
The envelope identifies the balance; its asset and amount come from the ledger
entry. Standalone `approve --id` and inbox consent show stored ledger-entry facts
without a witness read. The wallet checks them against the second endpoint before
signing. A witness does not guarantee eventual ledger execution.

Wrong response keys, internal IDs, entry kinds, malformed XDR and extra entries
refuse with `protocol.xdr_codec_failed` on ordinary claim reads.
Asset codes require nonempty ASCII alphanumeric text with trailing zero padding:
1-4 characters in four bytes or 5-12 in twelve bytes.
This check precedes trustline lookup and witnessing.
Ordinary testnet keeps skipped comparisons; legacy preparation obtains no witness.

`stellar_pay` and `stellar_pay_commit` accept `memo_text`, `memo_id`, `memo_hash_hex`, or `memo_return_hex`.
Empty `memo_text` is omitted before checking that at most one memo field remains; it can accompany another variant.
See [common memo rules](cli-reference/stellar-ops.md#common-memo-rules) for text, ID and hash constraints.
For direct `tools/call` payment calls, invalid memo text fails argument validation before the payment handler runs, with `<tool>: the arguments have a missing field or a field of the wrong type or value`.
Through `stellar_toolset_invoke`, the same validation failure returns a JSON-RPC `invalid_params` error with a `toolset.args_deserialise: stellar_pay:` or `toolset.gated_args_deserialise: stellar_pay_commit:` prefix.
Length validation precedes character validation; the dispatched response does not expose the character-specific validation detail.
A signed version 2 policy can require an exact memo type and value for a destination and its muxed addresses; see [memo binding](concepts.md#v1-engine).
Preparation checks the memo argument; commit checks the memo inside the transaction envelope being signed.
Changing caller fields cannot change that envelope memo.
A missing or different memo refuses `policy.deny.memo_binding_mismatch`, naming only the required kind.

For an authenticated classic mainnet attempt, transaction status uses verified recovery evidence or `UNKNOWN`, without an extra primary transaction lookup.
Only a hash the wallet never recorded keeps the primary lookup on mainnet.
Protected testnet settlement and paired recovery require a currently protected profile and fresh write evidence.
With that evidence, `retry_recovery` can restart a stopped attempt.
A protected record without a checked decision reports `UNKNOWN` and
`NeedsEvidence`. A compacted record reports `UNKNOWN` without `recovery`.
Ordinary testnet hashes keep the primary lookup.

See the [CLI status reference](cli-reference/stellar-ops.md#stellar-agent-tx-status-hash-flags) for the shared recovery result schema and next steps.
A retained operation's attempt appears under `recovery.attempts`; a wallet-owned mainnet or testnet transaction without a reportable exposed attempt appears under `recovery.subject`.
Retry `class` distinguishes automatically recoverable stops from those requiring explicit intervention.
`earliest_retry_ms` is the earliest automatic retry time in Unix milliseconds; `next_action` advises how to resolve `NeedsEvidence`.
Decided attempts have null `class` and `earliest_retry_ms`.

The optional `retry_recovery` argument, default `false`, requests one bounded evidence run for a stopped protected attempt under the CLI's eligibility rules.
It never resubmits or authorizes another transaction attempt.
Shared unknown-submission errors carry [recovery guidance](agents.md): a validated retry time, or a reason why none is available.
DEX trade and vault deposit or withdrawal errors omit that guidance; rule-create commit manager errors omit `details` entirely.
SEP-43 submission timeouts return `ok: true` with `status: "pending"` and no retry guidance.

The classic envelopes the wallet builds on standard testnet carry no time bound, so the
hold of a standard-testnet commit that reserved spending has no accounting horizon.
After a reported `SUCCESS` the call answers `chain_status: SUCCESS` with
`record.reservation_open: true`. The hold stays open until the operator runs
`stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge --acknowledge-unbounded`.
A commit whose policy produced no window entries holds nothing and answers
`record.reservation_open: false`.

On mainnet only a checked recovery decision settles a managed attempt.
A first automatic run waits until six seconds past a finite, representable maxTime expiry.
Otherwise it waits until `send_by_ms` and uses hash-pair inclusion checks.
Recovery treats zero, `u64::MAX` and an overflowing expiry as untimed.
Untimed recovery cannot establish non-inclusion. It needs the oracle the enablement binds and identical
answers from the primary endpoint and the oracle. It also takes the profile's
audit writer. While this server holds that writer, a CLI `tx status` for the
profile answers `chain_status: UNKNOWN`, `record.reservation_open: true` and
`recovery.refusal.code: audit.chain_key_unavailable`. Run it again after the
server stops to settle the attempt.

`stellar_transaction_status` refuses with `submission.record_unavailable` when the spending-window file cannot be read.

`stellar_transaction_status` takes `tx_hash`, `business_id`, or both, beside the required `chain_id`.

| Argument | Type | Required | Meaning |
| --- | --- | --- | --- |
| `chain_id` | string | yes | CAIP-2 chain identifier; must match the profile. |
| `tx_hash` | string | one of `tx_hash` and `business_id` | Transaction hash, 64 lowercase hex characters: the `details.tx_hash` of an unknown-outcome error. |
| `business_id` | string | one of `tx_hash` and `business_id` | Business id of a retained operation, on either network. With `tx_hash`, both must name the same operation. |
| `retry_recovery` | bool | no, default `false` | Starts one new bounded evidence run for a stopped protected attempt. It never sends a transaction. |

The selectors follow `stellar-agent tx status --business-id` and resolve from the authenticated window before settlement readiness or any client: neither refuses with `validation.usage_error`, an unknown business id with `operation.unknown`, and two selectors naming different operations with `validation.usage_error`.
A business id alone targets the latest exposed classic hash; without one it reads no network and reports null hash keys.
Every success payload adds `operation`, the stored projection described for [`tx status`](cli-reference/stellar-ops.md), or `null` for a hash that no retained operation exposed.
This server has no operator clear; `stellar-agent tx receipt clear` is the only clear.

A v1 rule set that names tools explicitly must include `stellar_transaction_status` to reconcile timed-out submissions through that server; the server logs `policy.transaction_status_unmatched` at startup when neither that tool nor `*` appears.

#### Business ids

On a protected profile every value tool requires `business_id`: `stellar_pay`,
`stellar_create_account`, `stellar_claim`, `stellar_trustline`, their commit
tools, and both x402 payment tools. The id names one value operation and has
1 to 64 printable ASCII characters without a space. A missing id refuses with
`validation.business_id_required` and a malformed one with
`validation.business_id_invalid`, after the argument and endpoint refusals of
the call.

The preparation looks the id up once the endpoint is known to serve the
profile's network and before it builds anything. An unknown id builds the
envelope and opens the operation record. An eligible waiting record returns
the envelope it stores. A matching retained operation answers with its stored state
and does no new work: no signature, mint, send or audit row. The same id with
another intent refuses with `operation.business_id_conflict` and leaves the
record unchanged. A new record past the store's bounds refuses with
`operation.capacity`. The commit takes the preparation's id; another id
refuses with `operation.business_id_mismatch` before anything signs or sends.
The commit looks the id up before it verifies the approval, rebuilds the
envelope or consumes the nonce. A commit of an envelope that the id's record
does not bind refuses there with `operation.business_id_conflict`.
For resumed canonical toolset payments, a matching live consumed preparation first refuses with `nonce.replayed`.
A matching retry returns the stored state. For an older envelope record,
a payment, account creation, claim or trustline commit compares the supplied terms
with the envelope before replay. A difference returns `simulation.divergence`.
A retained claim names its balance ID and claimant. A matching retry can replay
even after the balance leaves the ledger or its predicate expires. A compacted
canonical claim lacks the asset and amount needed to match its digest.
An envelope commit of an account creation compares `source` with the envelope before any request, a retry included.
A difference returns `simulation.divergence`.

A replay is a success result:

```json
{
  "ok": true,
  "data": {
    "status": "replayed",
    "business_id": "invoice-42",
    "operation": {
      "id": "<32 hex characters>",
      "state": "sent_outcome_unknown",
      "tx_hash": "<64 hex characters>",
      "ledger": null,
      "error_code": null
    },
    "next": "wait",
    "destination": "<complete G, M or C destination>"
  }
}
```

A retained payment carries `destination` when its payment operations pay one
destination. A payment to several destinations carries `destinations` instead,
one `{"operation": n, "destination": "..."}` entry per payment operation. A
compacted retry carries neither, and other operations carry neither.

`next` is `none` once the operation ended and `wait` while it is prepared,
sending or of unknown outcome. It is `approve` while it awaits approval and
`retry` while it is authorized or not included. A sent attempt reads
`sent_outcome_unknown` with its transaction hash until checked recovery settles
it. An eligible operator receipt clear can instead cancel a classic unknown
operation; see [receipt clear](cli-reference/stellar-ops.md#stellar-agent-tx-receipt-clear-envelope_hash---acknowledge-flags).

Every success result of a call that names an id carries it in
`data.business_id`. On protected profiles this includes each preparation, commit and payment.
On standard testnet a supplied id is validated and echoed, and no record exists.
Without an id the result is unchanged.

### Trustline

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_trustline` | Simulate a trustline change: check issuer consent and available XLM, build the ChangeTrust envelope and mint a single-use nonce. | No signing; no submission. Not annotated read-only (mints a nonce for an envelope commit). |
| `stellar_trustline_commit` | Recheck issuer, witness, sign, submit. A protected commit of an intent stored under `business_id` rebuilds the envelope from that intent without the nonce. | Signs and submits. Two-phase verb; approval spine. |

Both trustline tools take `business_id` as described under
[Business ids](#business-ids).

`stellar_trustline_commit` reads the issuer again and verifies the stored
clawback opt-in for that trustline. An absent issuer refuses `trustline.gate_refused`.
A removal (limit 0) needs neither an existing issuer nor an opt-in.
Both tools read the issuer under the same deadline as the holder. A timeout
returns `network.endpoint_not_ready`. Other issuer read errors keep their own codes and scrubbed messages.
Clawback without a current, verified opt-in refuses
`trustline.clawback_opt_in_required`, including when the issuer enables clawback
after prepare. Nothing is signed and no new approval is minted.
Re-invoke `stellar_trustline` to obtain a new opt-in request.
A verified opt-in permits the commit to continue to its witness.

### Fees

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_fee_stats` | Fetch network fee statistics (classic and Soroban inclusion-fee distributions) for fee estimation. | Read-only. |

Arguments: `chain_id`, and an optional `rpc_url` override.
The tool accepts `rpc_url` only when its scheme, host, and effective port equal those of an endpoint the active security profile configures: `rpc_url`, `secondary_rpc_url`, or `oracle_provider_url`.
The path may differ.
Any other value, or one with embedded credentials, refuses with `invalid_params`, naming the rule and never the URL.
The primary credential goes only to a URL byte-identical to the stored primary `rpc_url`.
Same-origin path, query, port-spelling, or case changes receive no credential and open no provider keyring entry.
Secondary and oracle URLs do not acquire those roles' credentials.
Without `rpc_url`, the tool reads the context's selected endpoint with its existing primary binding.
An HTTP 401 or 403 answer returns `network.rpc_credential_refused`.

### Smart-account rules

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_rules_list` | Enumerate active context rules on a smart account: `rule_id`, `name`, `context_type_label`, `valid_until`, `signer_count`, `policy_count`, `baseline`, plus `as_of_ledger`. `baseline` is the rule's signer-set baseline in the profile's audit log: `none`, `v1`, `v2`, `unreadable` (an audit-log integrity error for that rule), or `unknown` when the tool cannot open the log, which leaves the listing working. An integrity error in the log refuses the listing with `sa.audit_log`. A rule reporting `none` refuses signing until its baseline is recorded. Scans the fixed range `[0, 50)`, ignoring the profile scan setting. A rule the shared context-rule decoder refuses fails the listing, and so `stellar_rules_get` for every rule of the account, with `sa.deployment_failed` naming the rule id. | Read-only. Requires `source_account` under protection. Fixed scan `[0, 50)`. |
| `stellar_signed_intents_list` | List the profile's signed smart-account intents from the verified window state, with status, legs and accounting horizon. The policy gate decides the call first. An unreadable window store refuses with `submission.record_unavailable`. | Read-only. |
| `stellar_approval_status` | Inspect retained consent by `approval_id`, the public approval nonce. The chain comes from the active profile; no `chain_id` argument is accepted. See [approval status](cli-reference/profile-and-governance.md#approve-status) for fields and refusals. | Read-only; no consumption, collection, repair, or retry authority. Policy evaluation uses the same verified window image as the view. The policy gate runs before the view. A V1 rule set without a rule for `stellar_approval_status` refuses it with `policy.deny.no_matching_rule`. |
| `stellar_rules_get` | Read one context rule's metadata and its signer-set `baseline` (as `stellar_rules_list` reports it) plus its attached policies (`address`, `identified_kind`: `threshold`, `spending-limit`, or `unknown`), and, when exactly one policy identifies as `spending-limit`, the budget snapshot (`spending_limit`, `period_ledgers`, `in_window_spent`, `remaining_budget`, `as_of_ledger`). `threshold` names the simple-threshold policy. Any other code hash, the weighted-threshold policy's included, reports `unknown`, and so does a missing hash. An RPC error during the classification fails the call with `sa.deployment_failed`, and a failed budget read leaves out the snapshot. An integrity error in the log refuses the call with `sa.audit_log`. | Read-only. Requires `source_account` under protection. Enumerates to the profile bound, default 50; incomplete scans refuse `sa.deployment_failed`. |
| `stellar_rule_create` | Testnet-only. Resolve and simulate an agent-proposed `add_context_rule` installation from its signers, policies, context, name, expiry, and `auth_rule_ids`. Mints a domain-separated digest over the resolved arguments and parks the full definition as a pending approval. See [Rule creation checks and refusals](#rule-creation-checks-and-refusals). | No signing; no submission. Mints the pending-approval nonce the commit step consumes. |
| `stellar_rule_create_commit` | Testnet-only. Recompute the digest from the stored snapshot, then verify the operator's attestation over the resolved definition through a dedicated gate. Operator attestation is always required, regardless of the policy verdict. See [Rule creation checks and refusals](#rule-creation-checks-and-refusals). | Signs and submits. Two-phase verb; approval spine. |

`spending_limit`, `in_window_spent`, and `remaining_budget` are decimal
strings (i128, stroops), not JSON numbers. A raw JSON number above `2^53`
cannot be represented exactly by an `f64`-backed parser. `in_window_spent`
and `remaining_budget` are exact only as of `as_of_ledger`: forward ledger
movement past that point only grows headroom (older spend entries fall out
of the rolling window), but an intervening spend shrinks it. The numbers are
a point-in-time estimate, not a guarantee for a future submission. A later
write can still fail with `SpendingLimitExceeded`.

Both tools accept optional `source_account`. Protected profiles, including protected testnet, require it at runtime.
Omission or JSON null uses the interop deployer only on standard testnet. Non-string values fail deserialization before handler entry. Direct transport reports a tool error; delegated calls return `INVALID_PARAMS` (-32602).
Every supplied string must be an exact G-strkey; empty, padded, malformed, C and M values refuse without echoing the input.
Missing protected sources and invalid strings refuse with `INVALID_PARAMS` before full handler dispatch, audit opening and RPC work.
The selected account supplies every simulation for the read. No signing or debit occurs.
MCP get enumerates to the profile's `smart_account_max_context_rule_scan_id`, default 50, and refuses incomplete enumeration with `sa.deployment_failed`.
A completed scan without the requested rule returns `sa.rule_not_found`.

`stellar_rules_list` and `stellar_rules_get` are grantable to a toolset via the `read-rules` capability token,
separately from `read-balance`. The outer toolset gate runs first; actual-mainnet toolsets still refuse these non-payment actions. See [Toolsets](./toolsets.md).

#### Rule creation checks and refusals

A signer is delegated (to a G-strkey account or a C-strkey contract), raw external, or a WebAuthn passkey by credential name, resolved to bytes at propose time; a policy is raw or typed spending-limit.

`stellar_rule_create` requires one to eight `auth_rule_ids`. Empty or oversized lists refuse as invalid parameters before audit and dispatch. These input validation answers for `stellar_rule_create` apply to a direct call on a server that is not mainnet and not halted and whose profile is not protected. On the toolset route and on a halted or protected profile, an earlier refusal can answer first. A rule with only contract delegates needs no fallback acknowledgement; an External or WebAuthn signer without an account delegate requires `accept_no_delegated_fallback`.

In both tools, install and simulation refuse an invalid simple-threshold parameter with `sa.simple_threshold_install_refused`. A duplicate policy address or two simple-threshold policies refuse with `sa.deployment_failed` at phase `build`.

`stellar_rule_create` refuses empty `external` key data, duplicate signers, and malformed passkey metadata as invalid parameters before audit and the policy gate. These input validation answers for `stellar_rule_create` apply to a direct call on a server that is not mainnet and not halted and whose profile is not protected. On the toolset route and on a halted or protected profile, an earlier refusal can answer first. Passkey metadata needs an unpadded base64url key of 65 bytes starting with `0x04` and a credential id of 1 to 191 bytes. The rebuilt commit definition is checked before attestation and spending; a malformed definition refuses with `simulation.divergence: snapshot reconstruction failed` and leaves the approval unspent.

In `stellar_rule_create`, a verifier or policy contract with no Wasm code returns `sa.contract_instance_unsupported` with reason `NoWasmCode` (displayed as `no Wasm code`). This covers an absent instance or a built-in executable such as the Stellar Asset Contract, neither of which has a Wasm hash to pin. Neither override flag admits it. The result carries the pins the install records: `pinned_verifier_wasm_hashes` and `pinned_policy_wasm_hashes` list each pinned contract's full code hash. When a pinned contract is an external reference, `pinned_verifier_executable_refs` / `pinned_policy_executable_refs` are aligned with those lists, an entry (`owner_redacted`, `tag`, `ref_key_hex`, `resolved_hash`) at a reference's position and `null` at a position pinned by its Wasm hash. Every hash, `resolved_hash` included, is a 64-character lowercase hex string.

`stellar_rule_create_commit` drains the audit outbox, loads the signer, builds the manager, and runs the local install checks before spending, without taking any rule lock; a refusal there leaves the approval unspent. It then spends the approval before rule locks, deadline-bounded baseline reads, signing, and RPC calls start. Any post-spend outcome (including a `rule_lock` timeout, `baseline_read` deadline, signer failure, or RPC failure) leaves the approval spent. While the nonce marker is held, a direct retry with the same approval returns `policy.approval_consumed`. An unusable spent record refuses with `approval.spent_record_unavailable` and installs nothing. Every non-zero `auth_rule_ids` entry first passes the pre-submission checks, and a refusal signs nothing. Baseline and comparison refusals are `sa.signer_set_missing_baseline`, `sa.signer_set_diverged`, `sa.audit_log`, and `network.rpc_divergence`. Lock timeout is `sa.auth_entry_construction_failed` at stage `rule_lock`. A deadline that elapses during the baseline read or the comparison uses that code at `baseline_read` or `signer_set_compare`.

Pin refusals are `sa.verifier_hash_drift`, `sa.policy_hash_drift`, `sa.pinned_policy_absent`, `sa.policy_pin_missing` (a live policy under a pin record that pins no policy), `sa.pinned_verifier_absent`, `sa.verifier_wasm_revoked`, `sa.verifier_wasm_retired`, `sa.wasm_pin_incomplete` (a pin record of eight-byte hash prefixes, which no flag bypasses; reinstall the rule through rule 0), and `sa.pin_check_unavailable`. Every pin comparison covers all 32 bytes of the code hash. A version 1 authorizing rule compares through its projection. Its own refusals are `sa.threshold_policy_not_installed`, `sa.threshold_policy_identification_failed`, and `sa.deployment_failed`.

After the install confirms, the observed rule's signer identities and simple threshold must equal the proposal's. That observation is recorded as the rule's signer-set baseline. The name, context, expiry, and other policy attachments are not compared. Otherwise the rule stays on chain without a baseline, and the tool returns `sa.install_state_mismatch` or `sa.baseline_write_failed` with the transaction hash.

When the audit log refuses the created row or an override row of a confirmed install, the tool returns `sa.pin_record_write_failed` with the transaction hash. The rule is on chain; do not install it again. The operator runs `stellar-agent smart-account rules verify-pins --account <C_STRKEY> --rule-id <ID>` with the profile and network of the call. If it reports `drift` or `no_pin`, the operator reviews the intended code and reinstalls the rule through another rule such as rule 0. If it reports `unavailable`, the operator removes the cause that `unavailable_wire_code` names and runs the check again. Without the created row, later signatures under the rule run without a code comparison.

#### Why there is no agent-facing execute tool

The CLI has `smart-account execute` (see [Agent delegation](./agent-delegation.md)
and [CLI reference: smart-account](./cli-reference/smart-account.md#smart-account-execute)):
an operator-run verb that submits one `CallContract` invocation signed by an
agent's External-Ed25519 rule key. There is deliberately no MCP equivalent.

Every value-moving MCP tool in this catalog is a typed verb whose rendered
preview is what the operator consents to. The three SEP-43 transaction and
auth-entry signing tools are the exception: they sign caller-supplied material
as `opaque_sign`. A value criterion of the tool's own rule, such as a
per-transaction or per-period cap, refuses them with
`policy.deny.unsizable_value_effect`. A matching rule that sets
`allow_opaque_signing = true` exempts them from that refusal. A matching rule
without criteria returns its own decision. The two transaction tools then
decide each payment in the transaction under its payment tool's rule; see
[SEP-43 transaction effects](#sep-43-transaction-effects). The auth-entry tool
decides each token transfer the signing account authorizes under the
`stellar_pay_commit` rule; see
[SEP-43 auth-entry effects](#sep-43-auth-entry-effects). `stellar_pay_commit` renders a
payment, `stellar_rule_create_commit` renders a full rule definition, and so
on. An arbitrary-invocation `execute` tool on the agent surface would have no
such preview: it would sign whatever contract, function, and `ScVal` arguments
the agent supplied, with nothing meaningful to show the operator before
consenting. That contradicts the typed-tool consent model this catalog is
built on. The CLI verb has no such conflict, because the CLI itself is
operator authority: there is no separate consent step to bypass.

This is a scope decision, not a permanent gap: a concrete agent use case that
needs a typed, previewable, approval-spine-backed shape (for example, a
narrowly-typed "agent-signed SEP-41 transfer" tool with a rendered preview,
rather than an arbitrary-invocation tool) would be evaluated on its own
terms.

### DeFi

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_defindex_vault_deposit` | Deposit into a DeFindex vault behind an ordered trust gate (vault WASM-hash pin, role and asset disclosure, upgradable-flag check), then a smart-account submit. | Signs via the smart account and submits; policy gate. |
| `stellar_defindex_vault_withdraw` | Withdraw from a DeFindex vault by redeeming shares, behind the same trust gate. | Signs via the smart account and submits; policy gate. |
| `stellar_dex_trade` | Soroswap router-direct swap, behind a venue allowlist, router WASM-hash pin, and on-chain slippage re-verify, then a smart-account submit. | Signs via the smart account and submits; policy gate. |
| `stellar_dex_quote` | On-chain Soroswap `router_get_amounts_out` quote for a token path. | Read-only. |

The signing tools require standard testnet. `stellar_dex_trade` checks the source, amounts, path, any supplied deadline, network and both RPC targets before policy evaluation or any request. Its success response reports the effective Unix timestamp in `preview.deadline`, including the default set 300 seconds ahead after settling open reservations and before checking the router pin. The pin, quote and authorization count share one profile timeout. The wallet caps this timeout and the submission timeout at 500 seconds and the time left to the swap deadline. The send and confirmation poll share a fresh budget of that same capped duration. Near the swap deadline, a sent swap can return `submission.tx_timeout` before the full profile timeout elapses. Check the transaction hash before retrying.

The three DeFi signing tools accept an optional `secondary_rpc_url`. On standard testnet, it overrides the secondary endpoint in the profile. If omitted, the tool uses the profile endpoint.
Signing requires a secondary endpoint on the same network and on a host other than the primary's. Without one the tools refuse with `smart_account.ledger_witness_unavailable`. Endpoint disagreement beyond two ledgers refuses with `simulation.divergence.ledger_skew`. The simulated ledger height must lie between the lower observation minus two and the higher observation plus two, inclusive. A height below this range permits one unsigned re-simulation against the same pair. A height above it, or a replacement outside it, refuses with `simulation.divergence.ledger_skew`. Recovery runs within the same pre-submit deadline.
Credentialed input URLs are refused. On a mainnet profile the three tools refuse at entry with `network.mainnet_write_forbidden`, before this input, the lookups, and the gates. On protected testnet they refuse at entry with `profile.protected_writes_unavailable`.

### SEP-43 (wallet interface)

All four signing tools require standard testnet. The two read-only tools remain available on protected profiles.

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_sep43_get_address` | Return the active wallet address. | Read-only. |
| `stellar_sep43_get_network` | Return the active network name and passphrase. | Read-only. |
| `stellar_sep43_sign_transaction` | Sign a `TransactionEnvelope` XDR; return `signedTxXdr` and `signerAddress`. | Signs; does not submit. Decides each payment under its payment tool's rule and charges the policy windows when it signs. Requires the audit chain key (refuses `audit.chain_key_unavailable` before signing) and records an `opaque_payload_signed` audit row with the allowed payment legs. An approval requirement returns `approval` first; the repeat with `approval_nonce` signs and spends the approval after the owner approves. |
| `stellar_sep43_sign_auth_entry` | Sign the base64 `HashIdPreimage` of a Soroban authorization entry (envelope type 9, or type 10 bound to the signing key's account); return the raw signature as `signedAuthEntry` and `signerAddress`. | Signs; does not submit. Decides each token transfer the signing account authorizes under the `stellar_pay_commit` rule and charges the policy windows when it signs. Requires the audit chain key (refuses `audit.chain_key_unavailable` before signing) and records an `opaque_payload_signed` audit row with the allowed legs. An approval requirement refuses with `policy.approval_required_unsupported`. |
| `stellar_sep43_sign_message` | Sign an arbitrary UTF-8 message via `SHA-256("Stellar Signed Message:\n" + message)` then ed25519; return `signedMessage` (base64) and `signerAddress`. | Signs; does not submit. Refuses an overlaid or out-of-scope signer. Requires the audit chain key (refuses `audit.chain_key_unavailable` before signing) and records an `opaque_payload_signed` audit row. |
| `stellar_sep43_sign_and_submit_transaction` | Sign a `TransactionEnvelope` XDR, submit it, and poll until confirmed; return `signedTxXdr`, `txHash`, and `status`. | Signs and submits; policy gate. Decides each payment under its payment tool's rule and charges the policy windows before it signs; the pending row carries the allowed legs. An approval requirement returns `approval` first; the repeat with `approval_nonce` submits after the owner approves, and the send spends the approval. |

These six tools use the standard `{ ok, data, request_id }` / `{ ok, error:
{ code, message }, request_id }` result envelope like every other tool. The
SEP-43 raw protocol payload (`signedTxXdr`, `signerAddress`, `network`, etc.)
is carried inside `data` on success. Protocol failures carry a `sep43.*` wire
code derived from the SEP-43 error taxonomy (e.g.
`sep43.wallet_unlock_failed`, `sep43.invalid_network_passphrase`); the
structural mainnet refusal shares the canonical `network.mainnet_write_forbidden`
code used by wallet entry guards, and all four SEP-43 signing tools
refuse a protected testnet profile at entry with
`profile.protected_writes_unavailable`. Ordinary library signing uses
`sep43.mainnet_signing_forbidden` on mainnet, and its transaction,
auth-entry, and message methods use `sep43.protected_signing_forbidden` on a
protected testnet profile. Authorized library signing uses
`sep43.protected_authorization_refused` when a check of its authorization fails,
except `sep43.invalid_address` for a type 10 entry bound to another address.
A policy `RequireApproval` verdict that a tool cannot carry to an approval
refuses fail-closed with `policy.approval_required_unsupported`. The SEP-43
auth-entry and message tools always refuse it; the transaction tools refuse it
for a transaction no approval surface shows.
The transaction and auth-entry tools refuse XDR containing a muxed contract
address (W) with `sep43.invalid_xdr` before key access or storing a request.
The transaction tools refuse an envelope that already holds 20 signatures the
same way.
SEP-53 and x402 use the same standard envelope for every business error.

#### SEP-43 transaction effects

After the tool's own rule allows, both transaction tools decode what the
signature authorizes. The order is: protected-profile refusal, address forms
and the free place for a signature, own rule, caller `address`, caller
`network_passphrase`, effects decision, RPC client of a submission, audit
pre-flight, admission, signer, signature. A wrong caller value charges nothing.
An `address` that is not the signer names the signer account only when that
account is a G-strkey.

- Each payment, path payment, claimable-balance claimant, account creation,
  trustline, claim and wallet-authorized token transfer is decided by the rule
  of its payment tool (`stellar_pay_commit`, `stellar_create_account_commit`,
  `stellar_trustline_commit` or `stellar_claim_commit`). Each decision uses
  the signed asset, amount, recipient and memo, inside the own rule's policy
  state and instant. A denial returns that rule's code; an approval
  escalation follows the two-call flow below.
- A wallet payment to the wallet itself is a payment. A claimable balance
  counts only claimants other than its source and the wallet, so a balance
  without such a claimant has no payment. Another account's payment or merge
  into the wallet has no value effect; a wallet merge refuses.
- An operation of another source account counts only when that account's
  signer set lists the wallet key, at any weight. Each call reads those signer
  sets once, before any classification, and a read failure refuses with its
  own code, such as `network.account_not_found`. The set is the one observed
  at signing time: a later signer change can make a retained signature
  relevant to a source this call excluded. Fees and fee bumps keep their rules.
- An offer, a liquidity pool deposit, reserve sponsorship, a wallet clawback
  or a contract call the wallet cannot value needs `allow_opaque_signing = true`
  on the tool's own rule. A contract call that also transfers tokens needs the
  flag, and each of its transfers is still decided as a payment.
- An account merge and a signer, master weight or threshold change refuse with
  `policy.deny.unsizable_value_effect` under every rule.
- A malformed or legacy envelope, a negative operation amount, a resource fee
  above the total fee, a malformed asset code in a payment, claimable
  balance or trustline that the policy decides, a trustline on XLM, and a text
  memo that is not UTF-8 on a valued transaction refuse with
  `sep43.invalid_xdr`. A wallet-sourced pool share
  `ChangeTrust` makes a transaction valued, as a credit `ChangeTrust` does, so
  that memo refuses both.
- A fee the wallet account pays passes the classic per-operation cap, rounded
  up. A transaction with a resource fee also passes its full total through the
  contract transfer fee cap, 1,000,000 stroops without a signed cap. A larger
  total refuses with `validation.contract_transfer_fee_exceeded`.
- A transaction with a payment reads the wallet account and each recipient
  account over RPC. Each muxed recipient is read once per call at its base
  account.

Admission records every allowed payment, and for the sign-only tool its own
rule's count, in one durable batch before the signer loads. A refused batch
records nothing. A signer, signing or send failure keeps the admitted usage,
and each new sign-only call charges again, identical bytes included. The
submitting tool's recorder charges only its own count, so value is charged
once.

An approval requirement of the tool's own rule or of a payment rule is met in
two calls. The transaction holds exactly one operation: a payment, a path
payment, an account creation or a trustline change. Every other shape refuses
with `policy.approval_required_unsupported`. An envelope that does not decode
refuses with `sep43.invalid_xdr` before any approval decision and stores no
pending approval.

1. The first call stores a pending approval over the exact `transaction_xdr`
   text and returns `{ "approval": { approval_nonce, profile, chain_id,
   expires_at_unix_ms, reason, instructions } }`. It signs nothing, reads no
   seed and admits no usage.
2. The operator runs `stellar-agent approve --id <approval_nonce> --profile
   <profile>`.
3. The repeat call passes the same `transaction_xdr` with `approval_nonce`. It
   runs admission, signs, and spends the approval. Whoever sends the nonce
   receives the signature, so it belongs to the agent alone.

The shorter lifetime of the two requirements governs the approval. A nonce that approves other envelope text
refuses with `policy.approval_required`.
A spent approval refuses with `policy.approval_consumed`. The submitting tool's
send spends the approval. The sign-only tool spends it before it returns the
signature: an unusable or full protected spent record refuses with
`approval.spent_record_unavailable`, an expired approval returns
`policy.approval_required`, a live rejection returns `policy.approval_rejected`,
an already-spent approval returns `policy.approval_consumed`, and a hash,
clock, store, or tombstone failure returns `submission.record_unavailable`; in
every refusal no signature is returned. Once the protected marker is written, a
later tombstone failure still leaves the approval spent. Its
`opaque_payload_signed` row records `require_approval`.

#### SEP-43 auth-entry effects

After the tool's own rule allows, `stellar_sep43_sign_auth_entry` decides the
invocation tree of the preimage. The order is: protected-profile refusal,
address forms, own rule, caller `address`, caller `network_passphrase`,
approval refusal, preimage checks, effects decision, audit pre-flight,
admission, signer, signature.

- A caller `address` that is not the profile signer answers first
  (`sep43.invalid_address`), then a wrong caller `network_passphrase`
  (`sep43.invalid_network_passphrase`), also for a malformed or foreign
  preimage.
- The address forms of the preimage are checked before the policy
  (`sep43.invalid_xdr`). The rest of the preimage is checked after it, for the
  profile signer's G-key and before any account read: base64 and bounded,
  canonical XDR (`sep43.invalid_xdr`), envelope type 9 or 10 (`sep43.malformed_auth_entry`),
  the profile network (`sep43.invalid_network_passphrase`) and a type 10
  binding to that account (`sep43.invalid_address`).
- A profile signer account that is not a G-strkey refuses with
  `sep43.invalid_address` only when the caller gives an `address`. Without one
  it refuses with `policy.engine_required`, since the debited account is
  unknown.
- Each `transfer`, `transfer_from`, `approve` and `burn` or `burn_from` call
  the signer's account authorizes, at any depth, is a payment of the contract
  asset decided by the `stellar_pay_commit` rule. Each decision uses the signed
  contract address, the exact `i128` quantity and the recipient, with no memo
  and no fee, inside the own rule's policy state and instant. A zero transfer
  is a payment; a zero allowance has no payment. A memo binding on the
  recipient refuses, since a preimage carries no memo.
- A call the wallet cannot value, a negative quantity or a call another
  account authorizes needs `allow_opaque_signing = true` on the tool's own
  rule, and the token transfers beside it are still decided. A contract
  creation has no payment.
- An approval requirement of the own rule or of the pay rule refuses with
  `policy.approval_required_unsupported`. No pending approval is stored.

Admission records every allowed payment and the tool's own count in one
durable batch before the signer loads. A refused batch records nothing. A
signer or signing failure keeps the admitted usage, and each call charges
again, identical bytes included. The `opaque_payload_signed` row records the
allowed legs with their contract asset and redacted recipients.

Both `stellar_sep43_sign_message` and `stellar_sep53_sign_message` use these
refusals before loading the signer:

| Code | Meaning |
| --- | --- |
| `network.mainnet_write_forbidden` | The selected profile is mainnet. |
| `profile.protected_writes_unavailable` | This action is unsupported on protected testnet. |
| `profile.protections_enablement_invalid` | Check the binding named in the message. If the stored profile gained mainnet protections, restart the command or server. |
| `profile.non_overlayable_field` | Message signing requires `mcp_signer_default` from the profile file. Unset `STELLAR_AGENT_MCP_SIGNER_DEFAULT`. |
| `profile.key_scope_conflict` | The signer entry or its enrolled-identity entry is out of scope, shared with a sibling, or collides with another entry of this profile, or the signer account is the signer account of a profile with mainnet protections in the same data root (`mainnet_signer_identity`). |
| `profile.key_scope_conflict` | A sibling, selected document, or profiles directory cannot be read for the scope check, or a sibling declares an invalid `protections` value. |
| `auth.enrolled_identity_unusable` | The signer identity record is missing, does not parse, or is bound to another profile or chain. On a protected profile, the record must also bind the established owner with a valid owner signature. A keyring failure while reading the record returns its keyring code instead. |
| `audit.chain_key_unavailable` | The audit writer cannot be acquired before signing. The error identifies the recovery. |

After the protected-profile check, the tool's own rule decides the call; a policy
denial or an approval requirement refuses before the checks below it in the
table.

Message scope checks apply on every chain within the selected data root.
Each successful signature writes one `opaque_payload_signed` audit row with
the redacted SEP-53 digest and signer. The row contains neither the message nor
the signature. A post-signature append failure warns and preserves the result.

### SEP-45, SEP-47, SEP-48, SEP-53

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_sep47_discover` | Read the `contractmetav0` `sep` meta entry of a contract and return the SEPs it claims to implement. | Read-only. |
| `stellar_sep48_preview_invocation` | Fetch the on-chain contract spec and render typed argument names and JSON values for an `InvokeHostFunction`, from a transaction XDR or a contract id plus function name. | Read-only. |
| `stellar_sep53_sign_message` | Sign a prefixed message: `SHA-256('Stellar Signed Message:\n' + message)` then ed25519; return the base64 signature and signer public key. Uses the same digest and signature bytes as SEP-43 `signMessage`. | Signs; does not submit. Refuses an overlaid or out-of-scope signer. Requires the audit chain key (refuses `audit.chain_key_unavailable` before signing) and records an `opaque_payload_signed` audit row. |
| `stellar_sep53_verify_message` | Verify a SEP-53 base64 signature against a G-strkey public key and message. | Read-only; no keyring. |

`stellar_sep47_discover` returns `sep47.discovery_failed` when it cannot read the contract Wasm. This covers an invalid address, a missing contract, a Stellar Asset Contract, an external reference without a live tag, a Wasm hash mismatch, or an RPC read error. A failed read in `stellar_sep48_preview_invocation` returns `sep48.spec_fetch_failed`.

`stellar_sep47_discover` and `stellar_sep48_preview_invocation` read with the RPC credential of the profile. A missing credential refuses with `auth.keyring_not_found`, and an unusable one with `network.rpc_credential_refused`. Both refuse before any request. An endpoint that answers HTTP 401 or 403 also refuses with `network.rpc_credential_refused`.

An empty `supported_seps` list is a successful result. It means the tool found no usable `sep` entries, for example when metadata is absent or parsing stops before any usable entry.

SEP-45 is the contract-account authentication scheme used by the SEP-10/45 JWT
that `stellar_sep24_interactive_url` consumes; it has no standalone tool. See
[Protocols](./protocols.md) for the SEP coverage in detail.

### SEP-6, SEP-7, SEP-24

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_sep6_deposit_info` | SEP-6 anchor capability discovery: `GET /info` only. Returns the decoded anchor capabilities, including `authentication_required` per asset, and `warnings`. Never calls `/deposit`, `/withdraw`, or any KYC endpoint. | Read-only. |
| `stellar_sep7_parse_uri` | Parse an inbound `web+stellar:tx?...` or `web+stellar:pay?...` URI into a structured preview, optionally fetching the `stellar.toml` and verifying the ed25519 origin signature. The preview names the origin domain only when that signature is verified. Never auto-signs or auto-POSTs. | Read-only. |
| `stellar_sep24_interactive_url` | SEP-24 interactive deposit/withdraw hand-off: resolve the SEP-24 transfer server, POST the interactive endpoint with a SEP-10/45 JWT, and return the interactive URL, transaction id, a hand-off note, and `warnings`. The URL is HTTPS; the note names a host outside the anchor domain. The wallet never opens or scrapes the URL and never transmits KYC fields. | This tool neither signs nor submits. It has no approval route: when the policy requires approval, it returns `policy.approval_required_unsupported` before any anchor request. It works only on standard testnet. There, under a last rule that requires approval for every tool, it needs an `allow` rule before that rule, because the first match wins. Mainnet and protected testnet profiles refuse it before any anchor request: with `network.protected_write_refused` without write evidence, as on mainnet in builds without `mainnet-write`, and with `policy.deny.no_matching_rule` otherwise, because no policy can enable this tool for them. |

Both anchor tools compare the `NETWORK_PASSPHRASE` of the anchor's stellar.toml with `chain_id`.
Another network refuses with `sep24.chain_anchor_network_mismatch`, before `GET /info` and before the interactive session.
`warnings` is an array of strings and is empty after a match.
A direct transfer-server URL or a stellar.toml without the field gives one warning: the network of the anchor was not checked.
Confirm the network with the anchor then. Show the `warnings` of `stellar_sep24_interactive_url` to the person before they open the URL.

### x402

Both x402 payment tools use the retained mainnet payment flow on protected testnet in either build.
On a protected profile, reuse the same `business_id` to resume a pending payment or retrieve its recorded outcome.

These approval steps apply to protected profiles and standard testnet.
Supply `approval_nonce` when the policy requires approval, on either network.
On standard testnet, a clock reading before approval creation refuses the approval without consuming it.

When the policy requires approval, the tool queues the payment and returns
`data.approval` with the approval nonce. Nothing is signed.
The owner approves with `stellar-agent approve`. The repeated call with `approval_nonce` pays.
Whoever sends that nonce receives the payment, so it belongs to the agent alone.
Queueing reads no signing seed and runs no SEP-10 exchange.

The approval binds the network, asset, payer, payee including its mux id, and amount.
The authenticated tool also binds the home domain.
On a protected profile, a call that reuses a retained business id for a different payment intent, x402 tool or home domain answers `operation.business_id_conflict`.
On a protected profile, reusing a completed payment's id and intent returns the recorded outcome before proof verification.
A proof that fails verification because its terms changed or it expired answers `policy.approval_required` and signs nothing. Final verification follows attestation and payer-key reads,
immediately before the signing primitive, with no intervening I/O or await.

An approval releases at most one signed authorization.
A failed or interrupted call can spend it without returning a payment payload.
On standard testnet a protected spent marker answers `policy.approval_consumed`, including after payload collection or restoration.
Expired markers can be pruned; the protected time floor refuses a restored expired payload with `policy.approval_required`.
On a protected profile, a submission receipt or a proof belonging to another operation can return `policy.approval_consumed`.
The authorization expires within 60 ledgers of the paying call's simulation ledger.
The protocol estimates five seconds per ledger.

On a protected profile, Allow without `approval_nonce` pays in one call under policy authority.
A supplied proof must verify, even under Allow.
On standard testnet, Allow pays without owner approval and ignores a supplied `approval_nonce` for valid terms.
Owner approval is required only when the policy requires it.

Before standard testnet dispatch, a call with `approval_nonce` answers `policy.approval_required` for invalid network,
asset, amount, or payee terms, including a W payee on an unsupported protocol.
A later protocol refusal keeps `x402.muxed_contract_protocol_unsupported`.
On standard testnet, without `approval_nonce`, an address mismatch under RequireApproval
answers `policy.approval_required_unsupported`. Nothing is queued or signed.
On a protected profile, an address mismatch refuses with `x402.invalid_payment_required`
before the policy decision.

Rejected consent respects the owner's refusal. Expiry bounds consent lifetime.
Store, clock, and audit failures withhold authority.
A crash after spending keeps the approval spent, even before transmission.
The store, audit log, and RPC share no atomic transaction.
A spent approval does not prove the RPC receives a signature.
The counterparty can stop honoring requirements while the owner waits.
Account-identity criteria lack account-view inputs and fail closed.
On a protected profile both payment tools read the enrolled payer for `minimum_reserve` and `balance_floor`. That read rests on the primary endpoint alone, because the x402 witness does not cover the payer's account. On standard testnet `minimum_reserve` fails closed and a matched `balance_floor` refuses with `account.unread`.
The SEP-43 auth-entry and message tools, SEP-53 signing, the DeFi tools, and `stellar_sep24_interactive_url` refuse an approval requirement with `policy.approval_required_unsupported`.


| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_x402_create_payment` | Construct and sign an x402 v2 Exact Stellar `PAYMENT-SIGNATURE` from a `PaymentRequirements` object; obtain the cross-check witness before signing; return the payment signature, its fields, and `cross_check`. The wallet does not submit. On an admitted protected server, Allow without proof pays in one call after the wallet records release. Under RequireApproval, call 1 returns approval instructions, and call 2 verifies approval and releases the payload. | Signs the payment authorization entry; does not submit. |
| `stellar_x402_parse_receipt` | Decode an x402 v2 `PAYMENT-RESPONSE` into a structured settlement receipt. Text fields are escaped and cut at 200 characters. | Read-only; no keyring, no network. No `chain_id`. |
| `stellar_x402_authenticated_payment` | Verify primary endpoint identity, payee protocol, and shared operational readiness before running the SEP-10 identity gate against a `home_domain` (stellar.toml, SSRF bind, ephemeral challenge/response, JWT), then construct the `PAYMENT-SIGNATURE` with the cross-check witness and bounded signed re-simulation. An initial readiness or identity failure stops payment before signing. On an admitted protected server, Allow without proof pays in one call after the wallet records release. Under RequireApproval, call 1 returns approval instructions, and call 2 verifies approval, checks readiness, runs SEP-10, and releases the payload. | Signs the payment authorization entry; does not submit. |

The `chain_id` argument of both payment tools takes the wallet's spelling,
`stellar:testnet` or `stellar:mainnet`. The x402 requirement `network` spells
mainnet `stellar:pubnet`; that spelling is not a valid `chain_id`.

Both payment tools take `business_id` as described under
[Business ids](#business-ids).

A protected profile refuses with `network.protected_write_refused` unless the
server admits its writes. On mainnet, two cases answer
`network.mainnet_write_forbidden` instead: both tools in a build without
`mainnet-write`, and `stellar_x402_authenticated_payment` on a server without a
write context. See [Mainnet x402 calls](#mainnet-x402-calls)
for the order on an admitted server.

Both tools follow these steps on standard testnet.

1. The `payment_required` input is decoded and validated in full. An invalid
   field answers its own `x402.*` code, such as `x402.invalid_recipient_address`
   or `x402.invalid_payment_required` for a `maxTimeoutSeconds` of zero. This
   step consumes no spending window. For a W payee, the tool then builds the
   primary RPC client and starts the early 30-second readiness deadline. It
   checks endpoint identity (`getNetwork`) and protocol 30 or later before
   step 2.
2. The dispatch gate checks `chain_id` and the policy. A `chain_id` mismatch
   is a JSON-RPC invalid-params error, which invalid requirements never reach.
   Audit pre-flight runs, then the cross-check rule prepares the oracle client
   (from `oracle_provider_url`, without a request) when a witness is required,
   and the signer is loaded.
3. One primary RPC client is built lazily from the profile's `rpc_url` (with
   the primary credential the profile names) and reused across the entire
   payment. Under the early 30-second readiness deadline, started at the first
   primary request (never `submit_timeout_seconds` or `maxTimeoutSeconds`), the
   tool checks primary
   endpoint identity (`getNetwork`), W-payee protocol eligibility (requiring
   protocol 30 or later, returning `x402.muxed_contract_protocol_unsupported`
   for supported protocols below 30), and shared operational readiness
   (`getHealth` healthy and latest ledger closed within 60 seconds of the host
   clock). For `stellar_x402_authenticated_payment`, the SEP-10 gate runs next.
   A W protocol refusal before SEP-10, an unready primary, an initial primary
   identity refusal, or failed SEP-10 consumes no spending window.
4. The payment is admitted against the spending window
   (`record_x402_authorization`). A failure after admission retains the admitted
   spend, including any later post-admission primary identity, readiness,
   witness, simulation, deadline, or margin refusal.
5. The payment is built on that same primary client. Preparation work
   (identity recheck, shared operational readiness, unsigned simulation,
   cross-check witness, later shared operational readiness replacing the legacy
   standalone health check, and pre-mint headroom/send-by check) shares one
   cumulative 30-second preparation budget independent of
   `submit_timeout_seconds`. The first simulation must hold exactly one result
   with the payer's unsigned authorization entry for the built transfer. When
   the witness is required, the oracle simulates the same unsigned transfer; its
   answer must hold the same authorization entries apart from the nonce and the
   expiration, its `minResourceFee` must lie between 1 and 10,000,000 stroops,
   and its ledger must trail the primary's by at most two and lie before the
   signature expiration (height agreement, not primary wall-clock freshness).
   Only then does the payer sign.
6. After signing, signed re-simulation (the first transmission of signed bytes)
   is bounded by the earlier of `signed_phase_start + submit_timeout_seconds`
   (default 60 seconds) and the fixed observation-time `send_by_ms`. Release
   checks only the wall clock against `send_by_ms` and runs no ledger read after
   exposure.

An identity refusal answers `network.endpoint_network_mismatch`,
`network.endpoint_identity_unavailable`, `network.unsupported_protocol_version`,
`network.rpc_credential_refused`, or `network.mainnet_write_forbidden` through
both tools. A readiness refusal answers `network.endpoint_not_ready`, a clock
error answers `wallet.clock_error`, and a deadline or margin refusal answers
`network.protected_authorization_refused` through both tools. A witness refusal
answers `simulation.divergence`, `network.witness_unavailable`,
`network.rpc_credential_refused`, or the oracle credential read's keyring code
(`auth.keyring_*`). Both tools refuse before the payer signs and without an
x402 row. The authenticated tool exempts those typed identity, readiness,
deadline, margin, clock, witness, protocol, policy, and audit refusals and
answers every other build failure with `x402.payment_build_failed`.

On standard testnet, initial endpoint and readiness failures precede window admission. Later failures keep the admitted spend.
On a protected profile, intent minting reserves capacity and intent consumption records the debit.
Only the authenticated tool runs SEP-10.

Results include `cross_check`, and the `x402_payment_authorized` row carries a
passed witness when the payment required one. The row also records
`signature_expiration_ledger`, the last ledger at which the signed
authorization is valid. Below the asset's threshold, the result reports
`not_required`. On a protected profile the oracle still bounds the ledger of such a
payment: it answers `getNetwork` and `getLatestLedger`, and its ledger must
trail the primary's simulation by at most two ledgers and lie before the
expiration ledger, or the payment refuses with `simulation.divergence`. A
protected profile without `oracle_provider_url` refuses both payment tools at write
admission with `profile.protected_oracle_required`. On standard testnet, a payment
below the threshold sends no oracle request, with or without an oracle, and a
payment at or above the threshold without an oracle reports `skipped`.
An asset without a threshold reports `skipped` on standard testnet, with or without
an oracle.

#### Mainnet x402 calls

On an admitted protected server, an x402 payment under Allow takes one call
without `approval_nonce`, and that call signs and pays. Under
RequireApproval it takes two calls: call 1 stores the pending approval, and
call 2 presents it and pays. On a protected profile, call 2 reuses call 1's `business_id`
for both tools, and a call 2 under another `business_id` refuses with
`policy.approval_consumed`. The call that pays is the signing
call. For the authenticated tool it also runs the SEP-10 exchange. Each
authorization the signing call mints lasts at most 120 seconds. Both tools
take the optional `approval_nonce` argument.

Each call opens the payment's operation record under its `business_id` once
the requirements and the payer are known, so a retained payment answers with
its stored state. The signing call commits the attempt as `sending` after the intent
mint and before the signature. The exposure commits after the intent
consumption and before the signed re-simulation, the first request that
carries the signed entries.

On the signing call, a failed exposure write leaves the signed request in the wallet.
The wallet tries to record `not_sent` and reports `response_processing` in the withheld row.
After exposure a failure normally leaves `sent_outcome_unknown`.
The wallet must confirm `payload_released` before returning a signature.
If that write fails, the wallet withholds the signature, reports `release_record` and keeps the debit, spent authorization and any used approval.
The record reads `sent_outcome_unknown` if the fallback write succeeds, `payload_released` if the release committed despite the error, or `sending` if neither write committed.
Once both endpoints report a ledger past the signature expiration ledger, recovery can move an exposed `sending` record through `sent_outcome_unknown` to `expired` in one commit.

`approval_nonce` is optional in the schema. Omit it for the queueing call.
Under RequireApproval, supply it for call 2.

Call 1 runs these checks. Under Allow it pays, and under RequireApproval it
stores the pending approval:

1. After build and halt admission, write authority checks refuse with
   `network.protected_write_refused`. On mainnet, the authenticated tool answers
   a missing enabled context with `network.mainnet_write_forbidden`.
   They require an admitted tool, the V1 engine,
   the verified policy and enablement, the enabled context, and the profiles
   directory.
2. The `payment_required` input is decoded and validated. An invalid field
   answers its own `x402.*` code.
3. `chain_id` must match the profile, or the call returns a JSON-RPC
   invalid-params error.
4. A call without `approval_nonce` is call 1.
5. The authenticated tool validates `home_domain` as a lowercase LDH name and
   refuses another with `identity.home_domain_invalid`. A malformed domain is
   never approved.
6. The enrolled signer is loaded, and an `address` that names another key
   refuses with `x402.invalid_payment_required`.
7. The payment root and its intent digest are computed.
8. Local policy evaluation reads the enrolled payer first when the matching
   rule carries `minimum_reserve` or `balance_floor` (building the single
   primary client lazily and running shared operational readiness first). A
   breach refuses with `policy.deny.minimum_reserve_breached` or
   `account.floor_refused` before approval is stored, and a floor without the
   native coverage marker refuses with `account.unread`.
9. An Allow verdict makes this call the signing call. It continues with
   the signing call's step 2 and skips the attestation step.
10. Under RequireApproval, the pending approval is stored and returned.

Under RequireApproval, local no-read approval preparation (when the matching
rule has no reserve/floor criterion and the payee is not W) builds zero RPC
clients, reads enrollment and local policy state, sends no simulation or SEP-10
request, and performs no signing. For W payees, it checks W eligibility with
`getNetwork` under the fixed 30-second readiness budget. It returns
`data.approval` without a payment payload. Its fields are `approval_nonce`, `profile`, `chain_id`,
`expires_at_unix_ms`, `reason`, `endpoint_host`, `signer`, `summary`, and
`instructions`. `summary` contains `payTo`, `amount`, and `asset`.

The operator approves the payment like every other payment.
On standard testnet, use `stellar-agent approve --id <nonce> --profile <name>`, the local inbox or the remote inbox.
On a protected profile, confirm in the local browser or at the signed-origin HTTPS listener.
There the local inbox also supports this approval kind when no signed origin is configured.
For an x402 payment, `stellar-agent approve` shows the payee, amount, and asset,
and a `Home domain:` line that reads `none` for the plain tool.
The authenticated approval subject binds the payment intent digest and home
domain. Changing the home domain requires a matching approval.

The signing call runs these steps. Under Allow it is call 1 without
`approval_nonce`. Under RequireApproval it is call 2, which repeats the request
with it:

1. The entry checks, the requirements, `chain_id` and the home domain run as
   in call 1.
2. Startup freshness compares the current policy and enablement with the
   startup binding. A changed binding returns `network.protected_write_refused`
   with `enablement or policy changed, restart the server`.
3. Enrollment and address and local policy evaluation run as in call 1.
4. With `approval_nonce`, the recorded attestation and its bound subject are
   verified, under Allow as under RequireApproval. A call without it skips
   this step under Allow. A missing, invalid, or mismatched approval returns
   `policy.approval_required`. A live rejection returns
   `policy.approval_rejected`.
5. One bound primary client and one lazily started early 30-second readiness
   deadline are shared across W-payee eligibility, payer preparation, and
   execution entry (one primary client per executing payment; local no-read
   approval preparation builds zero clients and starts no budget). Shared
   operational readiness runs on that primary client before SEP-10 and before
   payment construction.
6. The authenticated tool checks audit readiness, then runs the SEP-10 identity
   exchange (after primary readiness succeeds). It fetches `stellar.toml`,
   prepares and validates the SEP-10 challenge, consumes its message
   authorization, and signs and submits the challenge.
7. Payment audit readiness is acquired, and the signing handle is constructed.
   The seed is read only at signing.
8. On that same primary client, under one cumulative 30-second preparation
   budget (independent of `submit_timeout_seconds`), the library verifies
   the endpoint's network identity, runs shared operational readiness, unsigned
   simulation, the oracle height/witness check, later shared operational
   readiness, and a pre-mint `getLatestLedger` headroom check. Protected
   payments require at least 6 ledgers of headroom, counted from the highest
   ledger seen: that read, the unsigned simulation, both readiness checks, the
   oracle, and any earlier ledger the tool passes to the library (5
   ledgers refuses with `Margin` -> `network.protected_authorization_refused`; 6
   ledgers yields
   `send_by_ms == observed_at_ms` and refuses before mint with zero
   authorization or hold; 7 ledgers proceeds when wall-clock permits).
9. The preparation budget is checked before and after `resolve_soroban_intent`
   without cancelling or time-limiting the resolver's interior; on post-return
   budget expiry, the minted authorization is immediately guarded and
   invalidated unconsumed before signing. Otherwise, the fixed `send_by_ms`
   (capped by authorization expiry) is persisted on the operation attempt, the
   original preparation deadline and `send_by_ms` are rechecked after the
   persistence and pre-sign callbacks return (immediately before signing), and
   the payer signs the one authorization entry.
10. A post-sign `getLatestLedger` headroom check, counted from the highest
    of that read and the ledgers of step 8, and
    a wall-clock `send_by_ms` check run before `before_transmit` (unexposed
    cleanup on refusal). The
    `x402_payment_authorized` audit row is then written and anchored.
11. The payment intent is consumed, exposure is committed, and the bounded
    signed re-simulation (first transmission of signed bytes) runs under the
    earlier of `signed_phase_start + submit_timeout_seconds` and `send_by_ms`,
    rechecking the unchanged wall-clock `send_by_ms` immediately before the
    first transmission and before each busy retry. No ledger read runs after
    exposure.
12. The release authorization is minted for the final envelope, and the payload
    is encoded.
13. Release checks only the wall clock against the `AuthorizedPayment.send_by_ms`
    field before child consumption (cleaning up the unconsumed child on expiry
    while retaining exposed obligations) and again at final handoff after child
    and pending-approval consumption (retaining consumed records on expiry).
14. Record `payload_released` before handing out the payload. A failed write returns its error code and the ledger warning without a payment signature.

The signing call verifies any approval and checks primary endpoint readiness
before the SEP-10 identity exchange. The authenticated tool completes SEP-10
authentication before payment simulation, witness, and payer signature.

The plain tool's signing call returns `data` with `paymentSignature`, `payer`,
`asset`, `amount`, `payTo`, `network`, and `cross_check`. The authenticated
tool returns the plain fields plus `authorization`, `home_domain`, and
`payto_anchored`. `authorization` contains the Bearer JWT companion.

For the plain tool, authorization refusals use
`network.protected_authorization_refused`. Policy denials keep `policy.deny.*` or the balance floor's `account.*` code.
Other payment errors keep their own codes.

For the authenticated tool, authorization refusals identify the withheld payment
payload. Policy, endpoint, and witness errors keep their codes. Other
payment-build failures use `x402.payment_build_failed`. The tool maps the
identity library's `identity.mainnet_signing_forbidden` and
`identity.protected_authorization_refused` to `network.mainnet_write_forbidden`
and `network.protected_authorization_refused`, respectively. Its two withholding
messages are as follows; on protected testnet they omit the word `mainnet`:

```text
the mainnet authorization for this SEP-10 authentication was refused; no signed challenge was submitted
the mainnet authorization for this payment was refused; the payment payload was withheld
```

A withheld payment payload does not establish that no signature exists. The
configured RPC can already have received the signed authorization during
re-simulation. After the signed simulation starts, each protected x402 error reply
appends this sentence, where `<L>` is the `signature_expiration_ledger` of the
audit row of step 10. The row can precede a failed exposure write. Only the
error details identify a transmitted payment authorization. A signed sign-in
challenge alone triggers retry advice without a payment ledger.

```text
; the signed authorization may have reached the configured RPC and is valid through ledger <L>
```

The authorization can still settle until ledger `L`, so a new payment for the
same resource before then can pay twice. A consumed payment intent retains its
debit after a later failure. An intent can be invalidated before it is
signed. Once signed, it stays charged until it is consumed or leaves the
spending windows. A signer that refuses or fails after the claim leaves the
spend counted, and an identical retry waits for the record's expiry.

After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.

After a failed SEP-10 challenge submission, the Message record stays used and
the approval stays pending. A repeat of the same call 2 fetches and validates a
new challenge, then refuses with `network.protected_authorization_refused` at the
Message mint. It submits no second signed challenge. The remedy is a new call 1
and a fresh approval. A challenge that names another client account
refuses before the Message record is minted. The approval stays unspent, and the
same call 2 can be repeated.

[Mainnet refusal order](getting-started.md#mainnet-refusal-order) lists what
has been signed or sent when a mainnet check refuses.

### Machine Payments Protocol

MPP is testnet-only, sponsored-pull, and credential-only. The server refuses all
five tools on a mainnet profile before state, RPC, keyring, or signer access.
Prepare, commit, receipt recording and reconciliation return
`network.mainnet_write_forbidden` on mainnet and
`profile.protected_writes_unavailable` on protected testnet.
Status returns `mpp.network_forbidden` on mainnet and works on either testnet profile.
Every commit with an approval nonce requires a live, matching attestation.
A missing approval or a mismatch in the displayed context or simulated fee
returns `mpp.approval_invalid`, including on a retry.

| Tool | Arguments | Purpose |
| --- | --- | --- |
| `stellar_mpp_charge_prepare` | `profile`, tagged `challenge` | Strictly validate and context-bind an HTTP/native-MCP challenge, simulate, evaluate policy, and persist a preview plus nonce. Never signs. |
| `stellar_mpp_charge_commit` | `authorization_id`, `nonce`, `expires_at_unix_ms` (prepare's `nonce_expires_at_unix_ms`) | Load only stored exact terms, verify approval/policy, sign once, re-simulate, audit, and return one sensitive credential. |
| `stellar_mpp_record_receipt` | `authorization_id`, tagged `receipt` | Record a trusted-host receipt digest without claiming ledger settlement. An audit error with `state_stored` means that the receipt is stored. |
| `stellar_mpp_reconcile_transaction` | `authorization_id`, lowercase `transaction_hash` | Verify the exact final transaction, transfer, payer authorization and signature through RPC. An audit error with `state_stored` means that the outcome is stored. |
| `stellar_mpp_authorization_status` | `authorization_id` | Return redacted lifecycle, accounting, receipt, and ledger-outcome state. |

An audit error with `details.state_stored: true` means that the receipt or the
outcome is stored and only its audit row is not confirmed.
[Agent payments](agent-payments.md#failures-after-the-state-is-stored) describes the repeat.

Commit accepts no replacement payment terms. The trusted host must use the exact
bound request context over TLS, keep credentials and receipts out of logs, avoid
fallback payment after ambiguity, and never retry a consumed commit. The
configured RPC sees signed authorization during mandatory re-simulation. See
[Agent payments with MPP](agent-payments.md) for schemas and recovery behavior.

### Toolsets

| Tool | Purpose | Gating |
| --- | --- | --- |
| `stellar_toolset_list` | Enumerate installed toolsets and their invocable actions. | Read-only. No `chain_id`. |
| `stellar_toolset_invoke` | Invoke a named action of an installed toolset, routed to a registered tool through capability enforcement. | Destructive dispatcher: on a protected profile, the Noop engine refuses even a read action with `policy.engine_required`. Enabled mainnet setup admits exact `stellar_pay` and `stellar_pay_commit` actions. The outer and routed policies apply. Optional `chain_id`, forwarded to the routed tool. |

The toolsets dispatcher enforces a toolset's declared capabilities, read from its
pin record, which is authenticated by an HMAC under an installation key in the
platform keyring and carries the `TOOLSET.md` digest both resolvers check. Its
ungated routes never reach a signing tool regardless of those declarations; the
signing actions route to the commit tools only behind the first-invoke gate and
the payment policy or rule approval described in [Toolsets](./toolsets.md). A toolset narrows
what this dispatcher routes. It does not narrow the native tools this server
registers, the caller chooses the `toolset` argument, and the server binds no
session to a toolset; the operator policy and the approvals bound native and
routed calls alike. A record that does not verify refuses with
`toolset.pin_unverifiable`. The `toolset` and `action` arguments are compared
exactly as sent, at the halt check and in routing; a decorated or altered name
names no tool. A gated payment or rule-creation call that meets an install or
grant write in progress answers the business code `toolset.coordination_busy`.
Rule-creation grant lookups share a read lock, so concurrent lookups do not
block each other. A `stellar_pay_commit` action of `stellar_toolset_invoke` rechecks
its grant before it uses the nonce and holds the grant lease until submission
returns, after the send, any oracle reads and the outcome report. The resolution and the recheck run under the server profile's
protection requirements. That recheck answers its refusals as business codes:
`toolset.binding_mismatch`, `toolset.grant_invocation_mismatch`, `toolset.coordination_busy`,
`toolset.coordination_unavailable`, `toolset.grant_changed`,
`toolset.grant_expired`, and `wallet.clock_error` for either lease clock
failure. A clock failure returns no lease and consumes no nonce. See
[Grant and installation locks](./toolsets.md#grant-and-installation-locks).

## Output and exit behavior

Tool results are returned as MCP tool-call content; read-only tools return JSON
shaped like their CLI counterparts. The server runs until the MCP client closes
the connection. An unloadable profile or a duplicate tool registration makes
the process exit 1 before serving any request. A missing keyring backend
alone is not fatal: the server starts, and signing tools and the previews that
return a commit nonce fail closed at call time. A profile that selects the V1
engine still fails to start without one, because building the engine reads the
owner key. A registered backend that refuses the enrolled-owner read stops the
start for every engine with exit 1,
for example Credential Manager outside an interactive session with
`auth.keyring_interactive_session_required`.

Exit codes: 0 after the client closes the connection or after a shutdown
signal; 1 for a startup refusal, a failed initialization handshake, or a
server error; 2 for a refused argument or an unusable profile name; 3 when a
second shutdown event arrives during the shutdown wait or the drain.
At startup, an invalid V1 owner signature prompts policy review and re-signing, while a policy body error, such as an unknown key, gets no signing hint.

Business errors return `{ "ok": false, "error": { "code", "message" }, "request_id" }`
with `isError: true`; consumers branch on `error.code`. Every tool, including
the SEP-43 family, uses this same envelope for business errors. Success results
use `{ "ok": true, "data", "request_id" }` with five exceptions.
`stellar_toolset_list` returns a bare JSON array. `stellar_dex_trade`,
`stellar_dex_quote`, `stellar_defindex_vault_deposit`, and
`stellar_defindex_vault_withdraw` return a bare object carrying a `status`
field.
Arguments that do not match the tool's input schema return a tool result with
`isError: true`. For a missing field or a field of the wrong type, the text is
`<tool>: the arguments have a missing field or a field of the wrong type or value`.
An unknown argument name refuses before that check, with the text
`<tool>: unknown field "<name>"; allowed fields: <names>` or
`<tool>: unknown field "<name>"; takes no fields`. In the `args` of a toolset
call it refuses the same way, and `<tool>` is the routed tool.
An unknown field inside an entry of `stellar_balances.assets` answers with the
text for a wrong field.
Some refusals use the JSON-RPC error channel instead of the envelope.
Arguments that match the schema but fail a value check, and a `chain_id`
mismatch, return JSON-RPC error -32602. The toolset capability refusals are
JSON-RPC errors too.
`toolset.first_invoke_approval_required` is a JSON-RPC error too, and its error
data carries the `approval_nonce`. See
[The result envelope](agents.md#the-result-envelope).

`stellar_dex_trade`, `stellar_defindex_vault_deposit`, `stellar_defindex_vault_withdraw`, `stellar_x402_create_payment`, and `stellar_x402_authenticated_payment` preserve signer and keyring failures with their original `auth.*` codes and messages.

Three codes carry an additional `details` object on the error:
`submission.tx_timeout`, `submission.tx_already_submitted` and
`submission.hash_mismatch`. Each describes a submission whose outcome the
wallet cannot settle on its own, and resolving it needs the full transaction
hash, which the message redacts. A `submission.tx_timeout` submission may
still apply: the message says to settle it by its transaction hash and not to
resubmit. `details` carries that hash, `outcome: "unknown"`,
`reconcile_with: "stellar_transaction_status"`, and a `recovery` object
(`result: "NeedsEvidence"`, `reason: "RecoveryRequired"`,
`next_action: "TargetedStatus"`, and `earliest_retry_ms` or
`retry_time_unavailable`). Where the reporting tool holds signed bytes matching
`tx_hash`, `details` also carries the envelope hash naming the submission
record; sequence conflicts omit it.
DeFi submission errors carry both hashes, and `stellar_transaction_status`
also reports `record.envelope_hash`. No other code carries
`details`, and the field is absent from the serialized envelope when it is not
set. The description of
`stellar_transaction_status` in `tools/list` says when to wait, when to request
new checks and when to tell the owner.

### Mainnet receipt finality and sequence ownership

For `pay`, `claim`, `trustline` and sponsored `accounts create`, including their direct MCP commits and toolset payment commits, a primary SUCCESS is an observation. CLI exit 0 and MCP `ok:true`, transaction hash and ledger retain their transport meaning. The receipt stays Pending without a final ledger and the operation remains outcome unknown until checked paired evidence establishes the outcome. Preparation alone neither signs nor submits.

A new operation at an unresolved source and sequence refuses before signing with `submission.tx_already_submitted`. `error.details.tx_hash` names the blocking transaction, including an owner whose receipt was never written. The refusal supplies no losing envelope hash, retry hint or execution bound. Inspect that blocking hash with `stellar-agent tx status <HASH>` or `stellar_transaction_status`. Another source or sequence remains eligible under existing authorization and budget checks.

Status reports `UNKNOWN` for every wallet-owned mainnet subject without a checked decision, even without enablement or retained attempts. Recovery still requires verified enablement, its existing due time and matching paired evidence. Missing authenticated history retains the hold and requires recovery of that evidence. Operator clear permanently cancels its business operation; checked recovery of its unknown exposure remains available without permitting retry under that business ID. Neither clear nor accounting expiry proves sequence release. A sequence-only release creates no outcome or refund. Standard-testnet behavior and feature-off mainnet refusal are unchanged.
