# Dedicated wallet user

Run the wallet as the non-admin `stellar-agent` account to separate its files
and platform keyring from the operator's ordinary processes.
The operator delegates commands through three fixed wrappers.
Code running as the wallet user can read unlocked wallet keys.
The wrappers constrain delegated commands; the signed policy constrains wallet actions.

Deployment evidence lives in the [validation record](maintainers/dedicated-user-validation.md).
The record lists the observations that a validation run collects on each host.
No real-host run is recorded there yet.

## Account and bootstrap

Run the bootstrap as root with the production executable:

```bash
bash scripts/deploy/bootstrap.sh --operator <account> --project <name> --cli <binary>
```

The bootstrap stages and checks the `--cli` executable once, copies the staged
file, compares the two copies, and installs them as `stellar-agent` and
`stellar-agent-mcp`. An optional `--mcp <file>`, such as the second file of a
release archive, passes the same checks and must hold the bytes of `--cli`;
otherwise the bootstrap refuses with exit 65 before it changes the account or
any installed file. The invocation name grants no wrapper permission: the
wrappers allow the same forms whichever name runs.

On Linux, install the `acl` package first: the bootstrap and the wrappers read
access control lists with `/usr/bin/getfacl`, and the bootstrap refuses with
exit 65 before any account or install step when it is missing.
The validation scripts require Python 3 to parse JSON evidence.

The bootstrap takes no secret. It creates a non-admin account, disables password
login, and selects a non-login shell.
The macOS account is hidden.
Production binaries require mainnet writes and exclude test helpers.
The wallet cannot change its root-owned executables.
A repeated bootstrap installs upgrades and preserves files below the data root.
An existing account with another home or administrative membership refuses.

The fixed profile is `mainnet`. Home, `run`, `tmp`, and the data root are
wallet-owned, mode 0700. Profiles, policies, and PEM files are mode 0600.

No private path may carry an access control entry that grants access. On
Linux every entry beyond `user::`, `group::`, and `other::` refuses: a named
user or group, a mask, and any default entry. On macOS every allow entry
refuses, and deny entries alone are accepted, since they only remove rights.
A path whose access control list cannot be read refuses as well. The
bootstrap refuses a home, `run`, `tmp`, or data root with such an entry,
names the directory, and prints the repair, `setfacl -b -k <dir>` on Linux
or `chmod -N <dir>` on macOS. It removes no entry itself; rerun it after the
repair.
The profile lives at `<data-root>/profiles/mainnet.toml`.
The installed policy is `<data-root>/policies/mainnet.toml`.
Leave `audit_log_path` unset; the default is `<data-root>/audit/mainnet.jsonl`.

Linux uses home `/var/lib/stellar-agent` and data root
`<home>/.local/share/stellar-agent`.
macOS uses home `/Users/stellar-agent` and data root
`<home>/Library/Application Support/Soneso.stellar-agent`.
The wrappers and binaries live under `/usr/local/libexec/stellar-agent`, root-owned 0755.
The binaries occupy its `bin` directory.
The project file `/usr/local/etc/stellar-agent/project` is root-owned 0644
and contains one project-name line.

## Delegation and client command

The bootstrap validates and installs this sudoers grant, with the operator account substituted:

```sudoers
<operator> ALL=(stellar-agent) NOPASSWD: /usr/local/libexec/stellar-agent/mcp-launch, /usr/local/libexec/stellar-agent/cli-launch, /usr/local/libexec/stellar-agent/provision
Defaults!/usr/local/libexec/stellar-agent/mcp-launch !requiretty
Defaults!/usr/local/libexec/stellar-agent/cli-launch !requiretty
Defaults!/usr/local/libexec/stellar-agent/provision !requiretty
```

Keep `env_reset` enabled. Grant no shell or wildcard command.
Configure the MCP client to execute:

```bash
sudo -n -u stellar-agent /usr/local/libexec/stellar-agent/mcp-launch
```

Use the same `sudo -n -u stellar-agent` prefix for `cli-launch` and `provision`.
Each installed wrapper enforces its argument forms and supplies `--profile mainnet`
to every wallet command it runs. A form whose last step is a wallet command ends
in `exec` of that command. The `provision` forms that only apply a fragment or
install a staged file exit `0` when that step succeeds. The keychain forms run no
wallet command. MCP stdout remains protocol-only; CLI stdout carries JSON.

Wrappers construct a clean environment: `HOME`, `PATH`, `TMPDIR`, and the
root-owned project name in `STELLAR_AGENT_PROJECT`.
Linux also supplies its private D-Bus address and keyring control directory.
No caller profile overlay, display variable, alternate wallet home, or headless
keyring setting crosses the wrapper boundary.

## Exact wrapper forms

`mcp-launch` accepts no arguments.
The other wrappers accept exactly the following forms, with no extra suffix.
Caller `--profile`, `--audit-log`, and unknown tokens refuse.
An approval ID contains 1 to 64 ASCII letters, digits, underscores, or hyphens.
Provider roles are `primary`, `secondary`, and `oracle`.
`cli-launch` accepts `keychain-access-lists` on macOS only, in the bootstrap tier like `keychain-unlock`.
The bootstrap tier accepts an absent profile; a present profile must be private,
as for every other form: wallet-owned, mode 0600, no symlink, and no access
control entry that grants access.

| Wrapper | Caller arguments |
|---|---|
| `cli-launch` | `keychain-unlock` |
| `cli-launch` | `keychain-lock` |
| `cli-launch` | `keychain-access-lists` |
| `cli-launch` | `profile show` |
| `cli-launch` | `profile enable-mainnet --state` |
| `cli-launch` | `profile enable-mainnet --check` |
| `cli-launch` | `audit verify` |
| `cli-launch` | `approve credential enroll --open-by-operator` |
| `cli-launch` | `approve credential enroll --origin-from-installed` |
| `cli-launch` | `approve serve --open-by-operator` |
| `cli-launch` | `approve serve --remote --confirm-remote-exposure` |
| `cli-launch` | `approve --id <id> --open-by-operator` |
| `cli-launch` | `approve --id <id>` |
| `provision` | `profile init --network mainnet --rpc-url <https URL>` |
| `provision` | `profile rotate-audit-key` |
| `provision` | `profile enroll-owner-key` |
| `provision` | `profile enroll-signer` |
| `provision` | `profile bind-signer` |
| `provision` | `profile rotate-nonce-key` |
| `provision` | `profile rotate-attestation-key` |
| `provision` | `profile sign-policy` |
| `provision` | `profile enable-mainnet` |
| `provision` | `providers` |
| `provision` | `provider-credential --role <role>` |
| `provision` | `policy-install` |
| `provision` | `remote-config --bind <addr> --rp-id <host>` |
| `provision` | `remote-cert` |
| `provision` | `remote-key` |

Unlock, the macOS keychain access-list form, profile initialization, and the state diagnostic bypass the enablement predicate.
They still refuse an existing profile that is not private.
Other forms accept an absent or enabled nonce, except signer enrollment,
signer binding, providers, and enablement itself, which require an absent nonce.
An unreadable nonce refuses every non-exempt form.
Use the state diagnostic to inspect its classified error and keyring coordinates.
The final `--check` diagnostic does not decide wrapper eligibility.

## Secrets and stdin

Owner enrollment, signer enrollment, signer binding, and policy signing prompt
silently on the operator terminal. Only these forms receive the prompted seed
through `STELLAR_AGENT_PROVISION_SECRET`.
`profile init` asks for the signer's secret key at its own silent prompt.
Provider credentials reach native `profile enroll-rpc-credential --stdin --force`
on stdin, once per requested role. No seed or password becomes a command argument.

Feed policies, provider fragments, and certificates through stdin.
The wallet account needs no access to the operator's source files.
`remote-key` reads the private key from the operator's terminal, never from stdin:
paste the PEM block at its silent prompt, from the `-----BEGIN ... PRIVATE KEY-----`
line to the `END` line of the same label, at most 200 lines and 65,536 bytes.
No terminal, an empty answer, an end of input before the `END` line, another
label, a second `BEGIN` line, or a paste over the bounds refuses with exit 65
before any file changes. The terminal's echo returns when the form ends,
also on an interrupt.
`policy-install` validates the complete body with `profile policy-check` before
an atomic rename. Refusal preserves the installed bytes.
`providers` requires a top-level HTTPS `oracle_provider_url` and provider records.
It calls `profile apply-fragment`, then prompts for each reported credential role.
Each supplied table replaces the whole stored table, including omitted roles.
Unrelated fields and comments stay intact.

`remote-config` supplies `[remote_approval]` with `enabled = true`, `bind`, `rp_id`,
`cert_path = <data-root>/remote/cert.pem`, and `key_path = <data-root>/remote/key.pem`.
`remote-cert` installs the stdin PEM bytes and `remote-key` the pasted PEM at those
fixed paths, each through a private staged file and an atomic rename that keeps
the installed file on every refusal.
The private-key PEM is a secret file; its directory is mode 0700.
`remote-cert`, `remote-key`, and `policy-install` check an existing remote or
policy directory before the enablement predicate, and a directory they create
before they write into it.

## Provisioning orders

Both orders begin with `cli-launch keychain-unlock`.
Then use `provision` for these forms, in order:

1. `profile init --network mainnet --rpc-url <https URL>`.
2. `profile enroll-owner-key`.
3. `profile enroll-signer`, only if step 1 enrolled no signer.
4. `profile bind-signer`.
5. `providers`, with the complete provider fragment on stdin.

Step 1 creates the audit, nonce, and attestation keys. At a terminal it asks
for the signer's secret key; press Enter to leave the signer to step 3.
It runs `profile init` with `--unlisted-budget no`. It writes the policy
body of the default spending preset, `api-day`, without an unlisted budget.
To add one later, edit the body and install it with `provision policy-install`,
then sign it with `provision profile sign-policy`. The
[generated policy body](profiles.md#generated-policy-body) lists the presets
and the unlisted table.

For local approval, run `cli-launch approve credential enroll --open-by-operator`.
Add its exported entry to the complete policy body, then use `provision policy-install`.

For a signed origin, first use `provision remote-config`, `remote-cert`, and `remote-key`,
which prompts for the private key on the terminal.
Install the unsigned bootstrap policy with `approval_origin` and `approval_cert_spki_sha256` together.
Run `cli-launch approve credential enroll --origin-from-installed`.
The wrapper runs `approve credential enroll --origin-from <installed policy file>` in the provisioning tier.
The command reads the unsigned bootstrap body without a signature check and loads the explicit TLS paths before it binds.
The approving device must trust the certificate through a public CA or an installed private CA.
Open the printed URL there and type the enrollment code from the terminal.
Then type the page's confirmation code at the terminal before the timeout; only that exports the entry.
Add the exported entry and install the complete policy body again.

Finish either order with `provision profile sign-policy` for the binding-free body,
`provision profile enable-mainnet`, then `provision profile sign-policy` for the bound body.
Finally run `cli-launch profile enable-mainnet --check` before starting runtime services.
Binding-free signing, the state diagnostic, and signed-origin listeners and
enrollment are part of the wrappers and the CLI; the validation record collects
their host evidence in its `integrated-interfaces` row, which no real-host run
has recorded yet. The validation scripts follow these orders step by step, one
order per run on a freshly bootstrapped host.

## Operator-open and runtime

This deployment uses a mainnet profile and a local-only policy for all three `--open-by-operator` forms.
Local consent and credential enrollment also accept protected Stellar Testnet profiles in both builds.
Each prints its URL on exactly one stderr line:

```text
Open this URL in your browser: <url>
```

Open it in the operator's browser. It contains a single-use bootstrap token;
keep stderr private. The wallet launches no browser and creates no handoff file.
A remote operator must forward both loopback addresses to preserve the localhost origin.
Passkey verification, session limits, expiry, and cancellation still apply.
Enrollment also requires a terminal and the code from its page before export.
`--remote`, `--no-open`, and `--yes` conflict with operator-open where those flags exist.

An installed body that declares an origin counts as signed-origin before signing.
Each native operator-open verb refuses it with `approval.origin_signed_remote`
before acquiring ceremony resources. An invalid body refuses with its policy code.
A missing policy is local-only for this guard; runtime authority checks still apply.

Signed-origin wrappers use the remote serve form and bare `approve --id <id>`.
Bare approval refuses for a local-only wrapper profile and names the operator-open form.
Serve refuses while MCP runs. MCP refuses while any installed `stellar-agent` CLI process of the wallet account runs.
The native audit writer lock resolves races after those early checks.

## Refusals and keychain lifetime

| Exit | Wrapper meaning |
|---|---|
| 64 | Arguments do not match an allowed form. |
| 65 | Ownership, mode, symlink, ACL, ACL inspection, eligibility, origin, stdin, terminal input, or installed binary pair validation refuses. |
| 66 | The early process check fails or finds a conflicting wallet process, or a bootstrap run holds the installation lock. |

Wrapper refusal lines are `stellar-agent-wrapper: refused: <reason>` on stderr.
They contain a fixed reason and echo no rejected token.
Native failures otherwise retain their native exit codes and envelopes.
`apply-fragment` exits 65 with `refused: <code>` on stderr for a rejected candidate.
Success ends stderr with `credential-roles:` and roles in `primary secondary oracle` order.

Linux unlock starts private D-Bus and Secret Service daemons through `setsid`.
PID files live in `<home>/run`; repeated unlock reuses live daemons. Every unlock
checks `<home>/run` and an existing keyring control directory, `<home>/run/keyring`,
like the other private paths before it prompts, and a new control directory after
it creates it.
Lock stops those daemons through their PID files.
macOS unlock creates and selects the login keychain when needed.
It uses `security unlock-keychain` without a password argument.
`security set-keychain-settings` removes timeout and sleep locking for that keychain only.
Explicit lock uses `security lock-keychain`.
No password is stored. Unlock lasts until reboot or explicit lock.
After reboot, the operator unlocks again before starting the wallet.
