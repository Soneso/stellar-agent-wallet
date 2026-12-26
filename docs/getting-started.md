# Getting started

The Stellar Agent Wallet is a Stellar wallet built for AI agents. A policy
engine evaluates actions, and an operator-approval spine records out-of-band
approvals. A tamper-evident
[hash-chained audit log](concepts.md#the-hash-chained-audit-log) records
transaction submissions, signed authorizations, approvals, and explicit
key-management and lifecycle events.
The wallet ships two
surfaces over the same core: the `stellar-agent` command-line binary and the
`stellar-agent-mcp` MCP stdio server.

This guide walks a first-time user through install, profile setup, funding a
testnet account, checking a balance, and making a first payment.

Throughout, replace placeholder identifiers (`GABC...WXYZ`, `WALLET_SK`) with
your own values. Never paste a real secret seed into a shell history; the wallet
reads secret keys from a named environment variable, not from the command line.
[Pass a secret seed](#pass-a-secret-seed) shows how to set that variable.

## Network and safety defaults

- `stellar:testnet` is the default network.
  `accounts create --fund-with-friendbot` funds testnet accounts.
  `stellar-agent friendbot --account GABC...WXYZ --network futurenet`
  funds a futurenet account. Friendbot funding on mainnet is refused.
- `stellar:mainnet` is accepted for read-only commands. Select it with a
  mainnet profile (`--profile <NAME>`). `balances` without a profile also
  reads a mainnet endpoint given with `--rpc-url`. `--network` asserts the
  profile's chain and never selects one.
  See [Mainnet configurations and scope](#mainnet-configurations-and-scope)
  for signing and write admission. `tx` signs nothing.
  `pool init` is the only `pool` command that signs.
- CLI commands print a JSON envelope on stdout by default. Exit code is `0` on
  success and `1` on an error; the envelope's `error.code` carries the
  diagnostic. Four commands use more exit codes; see
  [Output envelope and exit codes](cli-reference/index.md#output-envelope-and-exit-codes).

## Prerequisites

- A prebuilt binary needs no build tools. On Linux it loads `libudev.so.1`,
  which the system's udev or systemd package provides, and the system glibc.
  The `x86_64-unknown-linux-gnu` archive is built on Ubuntu 24.04, so it needs
  glibc 2.39 or later.
- A build from this repository uses Rust 1.100.0, which `rustup` installs on
  first use from `rust-toolchain.toml`.
- `cargo install` from crates.io uses your own toolchain, which needs Rust
  edition 2024 support. The crates declare no `rust-version`.
- A source build needs a C compiler for dependencies that build C code.
- On Linux, a source build also needs `libudev-dev` and `pkg-config` for the
  hardware-wallet USB transport.
- Some commands need only a classic keyring key, and others require a deployed
  smart-account contract. See
  [the two account models](concepts.md#two-account-models) for the split and a
  prerequisite map.

## Install

### Prebuilt binaries (cargo binstall)

The declared install path is [`cargo binstall`](https://github.com/cargo-bins/cargo-binstall)
from GitHub release archives. `cargo binstall` resolves the crate on crates.io
and downloads the prebuilt archive from the tagged release assets. One
executable, `stellar-agent`, holds the CLI and the MCP server. A release
archive carries it under two names:

- Archive name: `stellar-agent-<version>-<target>.tar.xz` (`.zip` on Windows).
- Top-level folder on every platform: `stellar-agent-<version>-<target>/`.
- Files inside that folder: `stellar-agent` and `stellar-agent-mcp`, byte-equal
  copies of one executable (`.exe` on Windows), plus `README.md` and `LICENSE`.

```bash
cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.2
```

`cargo binstall` installs the canonical name `stellar-agent` only. The
executable runs the MCP server as `stellar-agent mcp serve`, and also when it
runs under the file name `stellar-agent-mcp`. Only the last component of the
invoked path counts, and it must equal `stellar-agent-mcp` exactly. On Windows
the comparison ignores ASCII case and also accepts `stellar-agent-mcp.exe`.
Any other name, such as `stellar-agent-mcp-old`, runs the CLI. For MCP clients configured with
`stellar-agent-mcp`,
copy the installed executable:

```bash
cp ~/.cargo/bin/stellar-agent ~/.cargo/bin/stellar-agent-mcp
```

On Windows, in PowerShell:

```powershell
Copy-Item "$env:USERPROFILE\.cargo\bin\stellar-agent.exe" "$env:USERPROFILE\.cargo\bin\stellar-agent-mcp.exe"
```

Repeat the copy after each upgrade, so both names keep equal bytes.

While crates.io holds only prerelease (alpha) versions, spell out the version.
A bare crate name matches stable versions only. Each tagged release publishes
the archives this command fetches on the repository's
[releases page](https://github.com/Soneso/stellar-agent-wallet/releases).

Release archives exist for five targets: `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, and
`x86_64-pc-windows-msvc`. `cargo binstall` installs the archive for the host's
target, or for a compatible target the host runs, such as the x86_64 Windows
archive under emulation. With `--disable-strategies quick-install,compile`, it
fails when no such archive exists; on other hosts, use
[`cargo install --locked`](#cargo-install-from-cratesio) or
[build from source](#build-from-source). `cargo binstall` checks the download
over TLS only, with no signature. `--locked` applies when binstall builds from
source, which the strategy flag turns off. The manifest's
`disabled-strategies` key, which blocks the third-party host and source builds,
needs cargo-binstall 1.8.0 or later.

#### Download an archive directly

You can download and extract the archive without any Rust tooling. Substitute
your target in the commands.

Linux or macOS (this example selects Apple Silicon):

```bash
curl -fsSLO https://github.com/Soneso/stellar-agent-wallet/releases/download/v0.2.0-alpha.2/stellar-agent-0.2.0-alpha.2-aarch64-apple-darwin.tar.xz
curl -fsSLO https://github.com/Soneso/stellar-agent-wallet/releases/download/v0.2.0-alpha.2/SHA256SUMS
```

On Linux, check the checksum with `sha256sum --ignore-missing --check SHA256SUMS`.
On macOS, use `shasum -a 256 --ignore-missing --check SHA256SUMS`.
When the checksum matches, extract the archive. Then add its folder to this
shell's `PATH`:

```bash
tar -xJf stellar-agent-0.2.0-alpha.2-aarch64-apple-darwin.tar.xz
export PATH="$PWD/stellar-agent-0.2.0-alpha.2-aarch64-apple-darwin:$PATH"
```

Windows PowerShell:

```powershell
$release = 'https://github.com/Soneso/stellar-agent-wallet/releases/download/v0.2.0-alpha.2'
$folder = 'stellar-agent-0.2.0-alpha.2-x86_64-pc-windows-msvc'
$archive = "$folder.zip"
curl.exe -fsSLO "$release/$archive"
curl.exe -fsSLO "$release/SHA256SUMS"
$line = Get-Content SHA256SUMS | Where-Object { ($_ -split '\s+')[1] -eq $archive }
if (@($line).Count -ne 1) { throw 'Expected one archive entry in SHA256SUMS' }
$expected = ($line -split '\s+')[0]
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash
if ($actual -ne $expected) { throw 'Archive checksum mismatch' }
Expand-Archive -LiteralPath $archive -DestinationPath .
$env:PATH = "$((Resolve-Path -LiteralPath $folder).Path);$env:PATH"
```

Use `curl.exe`: Windows PowerShell's `curl` alias runs `Invoke-WebRequest`.
The `PATH` commands apply to the current shell. For future sessions, add the
folder to your shell configuration or Windows user `Path` environment variable.

Every release also ships a `SHA256SUMS` file, a Sigstore bundle per archive,
and in-toto build provenance. Check a download against them before you run it,
as [Verifying releases](verifying-releases.md) shows.

#### macOS Gatekeeper note

The release signs the macOS binaries with a Developer ID and notarizes them. A
bare executable carries no stapled ticket, so Gatekeeper checks notarization
online. From the extracted versioned folder, check a binary yourself:

```bash
codesign -dvv ./stellar-agent
spctl -a -vv -t install ./stellar-agent
```

`codesign` prints `Authority=Developer ID Application` with the signing team,
and `spctl` prints `accepted` and `source=Notarized Developer ID`. Run both
commands on `./stellar-agent-mcp` too.

When `spctl` answers `internal error in Code Signing subsystem`, that Mac's
assessment service could not complete the check, and the message says nothing
about the binary. The checksum step and the `codesign` output still verify the
download, and you can repeat the `spctl` check on another Mac.

### cargo install (from crates.io)

Builds the executable from the sources published on crates.io and places it on
your `PATH`; the `stellar-agent-cli` crate installs the executable named
`stellar-agent`:

```bash
cargo install --locked stellar-agent-cli@0.2.0-alpha.2
```

`--locked` makes cargo build with the `Cargo.lock` published in the crate.
`stellar-agent-mcp` on crates.io is the server library this executable links;
it installs nothing. Copy the executable to `stellar-agent-mcp` as in
[the binstall section](#prebuilt-binaries-cargo-binstall) when an MCP client
starts that name. On macOS, read the keychain note at the end of
[Build from source](#build-from-source) after each update.

### Build from source

Clone the release tag and build with its committed `Cargo.lock`:

```bash
git clone --branch v0.2.0-alpha.2 https://github.com/Soneso/stellar-agent-wallet
cd stellar-agent-wallet
cargo build --release --locked
cp target/release/stellar-agent target/release/stellar-agent-mcp
```

The build writes the executable to `target/release/stellar-agent`, and the
copy places the same bytes at `target/release/stellar-agent-mcp`.

On macOS, after updating a binary built with `cargo install` or from source,
the first command can raise one keychain dialog per stored item.
Choose "Always Allow" to answer each item once for that binary.
"Allow" asks again on every access.

Default builds enable the `mainnet-write` feature, and builds with
`--no-default-features` omit it. A prebuilt archive carries the state of its release, which
`--version` reports.

When `stellar-agent` is on your `PATH`, the incumbent `stellar-cli` discovers it
as an external subcommand: `stellar agent ...` and `stellar-agent ...` invoke the
same binary.

Confirm the install:

```bash
stellar-agent --help
```

## Create and fund a testnet account

If you hold no account yet, `accounts create` generates one and funds it in a
single step. `--generate` mints a fresh ed25519 keypair in-process and returns
both the G-strkey and the secret in the JSON envelope (the secret in
`data.secret_key`, never logged). `--generate` refuses `--output table`,
because the table does not show the secret.
`--fund-with-friendbot` funds it from Friendbot (standard testnet only):

```bash
stellar-agent accounts create --generate --fund-with-friendbot
```

If the command fails after it sent the Friendbot request, the account can still
exist. The error then holds the secret in `error.details.secret_key`.

Save the printed secret; the [enroll](#enroll-the-mcp-signer) and
[payment](#make-a-first-payment-on-testnet) steps read it. The command output
holds the seed, so do not write it to a log or a shared terminal.

To fund an account you already hold, call Friendbot directly. The Friendbot
server decides whether it pays an existing account, and it pays only below its
starting balance. HTTP 400 with `already funded` or `createAccountAlreadyExist`,
ignoring ASCII case, exits `1` with `network.friendbot_account_already_funded`.
An earlier attempt may have created the account. Check its balance before
continuing. Mainnet is structurally refused
(`network.friendbot_mainnet_forbidden`) before any HTTP call.

```bash
stellar-agent friendbot --account GABC...WXYZ --network testnet
```

Flags:

- `--account <G_STRKEY>`: the account to fund (required).
- `--network <NETWORK>`: `testnet` (default) or `futurenet`. The command
  rejects `mainnet` at dispatch.
- `--friendbot-url <URL>`: override the Friendbot endpoint, which follows
  `--network` by default; the URL is validated
  against an allow-list unless `--friendbot-url-unchecked` is set.
- `--output <FORMAT>`: `json` (default) or `table`.

## Pass a secret seed

Signing commands, and `profile init` with `--secret-env`, read a secret seed from
the environment variable that `--secret-env` names. Read the seed without echo,
export it only for the commands that need it, and unset it afterward. A seed
typed into a command line lands in the shell history file. `profile policy
add-counterparty` prompts for the owner seed on the terminal without echo. It
does not read the owner seed from an environment variable.

In bash or zsh, run this line on its own, paste the seed when prompted, and
press Enter. It prints nothing while you paste:

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

Run the commands that use the seed, then remove it from the shell:

```bash
unset WALLET_SK
```

Every program the shell starts while the variable is set inherits it, so unset
it before you start anything else from that shell, such as an MCP client.

Runtime signing on protected profiles (mainnet and protected testnet) never reads
an exported seed and refuses environment-seed flags with
`validation.protected_secret_env_refused`. On a protected profile, `pay`, `claim`,
and `accounts create` sign with the enrolled seed in the keyring when no signer
flag is given. Export a seed only for `profile enroll-signer` and the owner
ceremonies, such as `profile sign-policy` and `profile bind-signer`, and unset it
when the ceremony is done.

In PowerShell 7.1 and later:

```powershell
$env:WALLET_SK = Read-Host -MaskInput 'WALLET_SK seed'
```

In Windows PowerShell 5.1 and later:

```powershell
$env:WALLET_SK = [System.Net.NetworkCredential]::new('', (Read-Host -AsSecureString 'WALLET_SK seed')).Password
```

In both, remove the seed when you are done:

```powershell
Remove-Item Env:WALLET_SK
```

`cmd.exe` has no input that hides typing, so use PowerShell on Windows.

### Remove a seed from shell history

A seed typed into a command line earlier, for example in an `export` line, is
in the shell history. To remove it:

1. Close every shell that typed the seed, or clear its in-memory history first.
   An open shell writes its history to the file when it exits.
2. Delete the lines that hold the seed from `~/.bash_history` and
   `~/.zsh_history`. On macOS, also delete them from the files in
   `~/.zsh_sessions/` and `~/.bash_sessions/` whose names end in `.history`
   or `.historynew`.
3. If the account holds value, move it to a new key and enroll that key.

## Set up a profile

A profile is a per-environment TOML config (schema version 2, or version 3 for a
protected testnet profile) that binds a CAIP-2 chain id, a protection level, an
RPC endpoint, keyring entry references, thresholds, and the active policy
engine. A profile names keyring entries instead of holding keys. The
signer seed, nonce key, and HMAC keys live in the selected keyring backend.
See [key and signing custody](architecture.md#key-and-signing-custody) for storage
and in-memory lifetimes. An endpoint URL can
embed a credential in its path or query on any network. Protected profiles refuse a
username or password in the URL. The profile TOML is safe to back up only when no
endpoint URL embeds a credential.

**Windows: Credential Manager requires an interactive logon session.** A
non-interactive process, such as a Windows service, an SSH session, or a scheduled
task, cannot access Credential Manager and every keyring operation fails with
`auth.keyring_interactive_session_required`. Run the wallet from an interactive
desktop session, where Remote Desktop counts. Alternatively, deploy it inside a
container / Linux VM where the platform keyring backend does not have this
restriction, or opt into the file-backed headless keyring store.

**Headless deployments (Windows service/SSH/CI, Linux services): the opt-in
file-backed keyring store.** Set `STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi`
for Windows DPAPI CurrentUser protection, or `STELLAR_AGENT_KEYRING_BACKEND=headless-env`
on any platform. The `headless-dpapi` backend depends on access to the current
user's DPAPI master key and can fail in key-authenticated SSH sessions.
An interactive desktop logon may help. Such a failure reports
`auth.keyring_platform_error` naming DPAPI and the numeric `CryptProtectData`
error code when available. The `headless-env` backend has no such dependency and requires
`STELLAR_AGENT_HEADLESS_KEYRING_KEY`, a 32-byte URL-safe-base64 key without padding.
The CLI refuses a padded or standard-alphabet key with
`auth.keyring_config_invalid`, and the message names the cause.
The MCP server logs the cause, then attempts to load the profile's policy.
A V1 policy needs the keyring owner key and fails startup; a Noop profile can start without a store.
Signing tools and the previews that return a commit nonce, such as `stellar_pay`, then refuse at call time.
Set these variables in the process environment before running any
`stellar-agent` or `stellar-agent-mcp` command. The platform keyring remains
the default when this variable is unset. See [security-internals.md's headless
keyring section](maintainers/security-internals.md#headless-keyring-store)
for the trust model and protection-mode details before enabling it.

Headless backends serve standard testnet profiles.
Enabling protections with `profile enable-protections` or `profile enable-mainnet`,
and protected write readiness, require the platform keyring and refuse other active
backends with `network.protected_keyring_backend_unsupported`.
See the [readiness contract](maintainers/security-internals.md#mainnet) for
backend detection and the audit rollback limit.

### Generate a headless keyring key

Generate the key once and store it in your secret manager. Reuse it for every
process that opens the same keyring store.

POSIX shell:

```sh
export STELLAR_AGENT_HEADLESS_KEYRING_KEY="$(openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n')"
```

PowerShell:

```powershell
$keyBytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $rng.GetBytes($keyBytes)
    $env:STELLAR_AGENT_HEADLESS_KEYRING_KEY = [Convert]::ToBase64String($keyBytes).Replace('+', '-').Replace('/', '_').TrimEnd('=')
} finally {
    $rng.Dispose()
    [Array]::Clear($keyBytes, 0, $keyBytes.Length)
}
```

### Profile locations

Profiles live in the OS-conventional directory, one TOML file per profile name:

| Platform | Path |
|----------|------|
| Linux    | `${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/profiles/<name>.toml` |
| macOS    | `~/Library/Application Support/Soneso.stellar-agent/profiles/<name>.toml` |
| Windows  | `%LOCALAPPDATA%\Soneso\stellar-agent\data\profiles\<name>.toml` |

The default profile name is `default`. The `balances` command reads the
testnet RPC when neither `--profile`, `STELLAR_AGENT_PROFILE` nor `--rpc-url`
is given, so it works without authoring a profile file. When no profile is *named* and no `default.toml` exists,
`stellar-agent-mcp` startup and commands such as `pay`, `claim`, and
`accounts create` use an in-memory testnet profile. `profile show` never uses
that fallback: it reads the profile file, so it exits `1` on a clean install.
The fallback never replaces a profile you name with `--profile` or
`STELLAR_AGENT_PROFILE`. If the named profile's file does not exist, the
command refuses.

To create a persistent profile, run `profile init`:

```bash
stellar-agent profile init
```

This writes `<profile_dir>/default.toml` with `engine = "v1"` (the default).
It also creates the keys that only the wallet uses: the audit key, the nonce
key, and the attestation key. At a terminal it asks for the secret key of the
account that signs payments and does not show what you type. Enter the key to
enroll the signer, or press Enter to enroll it later. `--secret-env <VAR>` reads
the key from an environment variable instead.

If the command stops after it wrote the profile, its message says what to do.
The same command keeps the profile file and every key that exists, and creates
the missing keys.

These steps are left:

1. If you skipped the signer, [create or select a testnet account](#create-and-fund-a-testnet-account), [set its seed](#pass-a-secret-seed), then [enroll the MCP signer](#enroll-the-mcp-signer).
2. For `v1`, run `profile enroll-owner-key`.
3. For `v1`, [create the V1 policy file](#create-the-v1-policy-file), then run
   `profile sign-policy`. See [Opt in to V1](profiles.md#opt-in-to-v1).

Pass `--profile <NAME>` for a non-default profile, `--rpc-url <URL>` to
override the testnet default. Protected testnet initialization uses
`--protections mainnet-equivalent` and authors schema version 3.
Protected testnet V1 initialization authors an actual-chain unsigned draft.
Enrollment and installation enablement work in both builds. Pass `--network mainnet
--rpc-url <URL>` for a mainnet profile. Mainnet has no default endpoint, so it
requires an explicit `https://` `--rpc-url` with no username or password. Pass
`--engine noop` to skip the V1 owner-key ceremony for now. See [`profile
init`](cli-reference/profile-and-governance.md#profile-init) for the full
flag reference.

Every profile-aware command takes the same `--profile <NAME>`, and so does the
MCP server (`stellar-agent-mcp --profile <NAME>`). Without the flag,
`STELLAR_AGENT_PROFILE` in the environment selects a standard testnet profile
for both. A mainnet profile or a protected testnet profile always needs
`--profile <NAME>`. A profile file belongs to its name: back it up freely, but
restoring it under a different file name does not create a second profile. Run
`profile init` for that.

On a `v1` profile, the MCP server starts once the owner key is enrolled and
the owner-signed policy loads; until then it refuses and names what is
missing. A testnet profile created with `--engine noop` supports server
startup, read access, and payment simulation at once. It signs once its signer
is enrolled.

For reference, here is the shape a testnet profile takes after enrolling a
signer (a minimal version-2 profile). It is shown here with `engine = "noop"` for a
permissive testnet start. `profile init`'s default is `engine = "v1"`:

```toml
version = 2
chain_id = "stellar:testnet"
rpc_url = "https://soroban-testnet.stellar.org"

[mcp_signer_default]
service = "stellar-agent-signer-default"
account = "GABC...WXYZ"

[mcp_nonce_key_alias]
service = "stellar-agent-nonce-default"
account = "default"

[audit_log_hash_chain_key_id]
service = "stellar-agent-audit-default"
account = "default"

[policy_owner_key_id]
service = "stellar-agent-owner-default"
account = "default"

[attestation_key_id]
service = "stellar-agent-attestation-default"
account = "default"

[counterparty_cache_key_id]
service = "stellar-agent-counterparty-default"
account = "default"

[policy]
engine = "noop"
```

In `[mcp_signer_default]`, `account` is the signer's identity: it must be the
G-strkey (public address) that the enrolled signer seed derives to. The MCP tools
and the keyring-signing CLI verbs verify the loaded seed against this value, so a
placeholder such as `"default"` never signs. A profile without an enrolled
signer holds that placeholder. `profile init` and
[`profile enroll-signer`](#enroll-the-mcp-signer) replace it with the derived
address of the seed they enroll.
[Enroll the MCP signer](#enroll-the-mcp-signer) shows how to pin the signer
identity to an address in advance. The `account` field on the other entries is
only a keyring coordinate label and may stay `"default"`.

The `[policy] engine` value is `noop` or `v1`. On both engines every signing
verb requires the audit key that `profile init` creates.

- `noop`: on a standard testnet profile, the Noop engine allows every tool except
  `smart-account multicall`, which requires `v1` and refuses with `policy.engine_required`.
  On a mainnet or protected testnet profile, it allows non-destructive tools only.
  Destructive tools refuse there with `policy.engine_required`.
  On mainnet, multicall refuses earlier with `network.mainnet_write_forbidden`.
- `v1`: the V1 engine: a signature-verified, typed-criteria, first-match
  default-deny engine. Beyond the keys that `profile init` creates, the V1
  engine requires the owner public key enrolled (`profile enroll-owner-key`) and
  a policy file signed with `profile sign-policy`. Enable it only after that
  setup.

A version 2 or version 3 profile must declare a `[policy]` block explicitly.
There is no silent default: the loader refuses a file without one. The example
profile chooses `noop` for a permissive testnet start. When the wallet mints a
profile for you it writes `engine = "v1"`, and a profile migrated from an older
schema is set to `noop`.

The CLI reads and manages existing profiles:

```bash
# List known profile names.
stellar-agent profile list

# Print a profile's resolved configuration (no secrets are printed).
stellar-agent profile show default

# Migrate an older profile file to the current schema version.
stellar-agent profile migrate default
```

For the full profile schema, every field, and the key-rotation ceremony, see
[Profiles](profiles.md).

### Create the V1 policy file

This testnet example is a version 1 document for a standard testnet profile.
Unlisted budgets, total budgets, balance floors, and memo bindings need
`version = 2`; see [V1 engine](concepts.md#v1-engine). A protected testnet
profile requires `version = 2` with a `[protections]` table carrying
`chain = "stellar:testnet"`. Authoring this body does not provision an installation.
Protected testnet V1 initialization authors that unsigned draft. Follow the
[protected bootstrap sequence](profiles.md#provision-a-protected-testnet-profile)
to enroll a credential, bind the installation and sign the policy.

Before `profile sign-policy`, create `policies/<name>.toml` in the wallet's
state directory. The default paths are:

| Platform | Policy file for `default` |
|----------|---------------------------|
| Linux | `${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/policies/default.toml` |
| macOS | `~/Library/Application Support/Soneso.stellar-agent/policies/default.toml` |
| Windows | `%LOCALAPPDATA%\Soneso\stellar-agent\data\policies\default.toml` |

Create the parent directory first. On Linux or macOS:

```sh
case "$(uname -s)" in
  Linux) policy_dir="${XDG_DATA_HOME:-$HOME/.local/share}/stellar-agent/policies" ;;
  Darwin) policy_dir="$HOME/Library/Application Support/Soneso.stellar-agent/policies" ;;
esac
mkdir -p "$policy_dir"
```

On Windows PowerShell:

```powershell
$policyDir = Join-Path $env:LOCALAPPDATA 'Soneso\stellar-agent\data\policies'
New-Item -ItemType Directory -Force -Path $policyDir | Out-Null
```

Save this minimal policy as `default.toml` in that directory, using UTF-8:

```toml
version = 1
scope = "profile:default"

[[rules]]
match = { tool = "stellar_balances", chain = "*" }
criteria = []
decision = "allow"

[[rules]]
match = { tool = "stellar_pay", chain = "stellar:testnet" }
criteria = [{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 1000000000 }]
decision = "allow"

[[rules]]
match = { tool = "stellar_pay_commit", chain = "stellar:testnet" }
criteria = [{ kind = "per_period_cap", asset = "native", window = "1d", max_stroops = 1000000000 }]
decision = "allow"

[[rules]]
match = { tool = "*", chain = "*" }
criteria = []
decision = "require_approval"
```

For another profile, replace `default` in the filename and `scope`.
Policy versions 1 and 2 also accept the optional root
`contract_transfer_max_fee_stroops`. Generated mainnet presets set it to
1,000,000 stroops. Enablement and rotation preserve explicit values and insert
the default when absent. Sign the rewritten policy to establish consent.
This cap limits the total fee of a payment to a contract address. Protected
profiles require it in the signed policy. On a standard profile, the profile
file also decides whether a second endpoint is compared.
See [contract fee bounds](maintainers/contract-payment-fees.md).
The SEP-43 transaction tools apply it to the full fee of a transaction that carries a resource fee.

Balance reads are allowed, and testnet payments are allowed up to 100 XLM per day.
An MCP payment needs both payment rules: `stellar_pay` builds and simulates it,
`stellar_pay_commit` signs and submits it, and each phase matches rules under
its own tool name.
Other gated actions wait for operator approval in MCP tools with an approval
workflow and the CLI `stellar-agent mpp charge authorize` flow. On mainnet, full-mode `pay`, `claim`,
sponsored `accounts create`, and `trustline` ask for passkey confirmation for
`RequireApproval`. On testnet these four commands,
`trade`, and the vault commands refuse `RequireApproval` with
`policy.approval_required`. `smart-account multicall` refuses it with
`sa.multicall_failed`, and its denied audit row records
`multicall.approval_required`. MCP signing tools without an approval flow
and `stellar_sep24_interactive_url` refuse with `policy.approval_required_unsupported`.

To open SEP-24 anchor sessions under this policy, add an `allow` rule for that
tool before the last rule, because the first matching rule wins:

```toml
[[rules]]
match = { tool = "stellar_sep24_interactive_url", chain = "stellar:testnet" }
criteria = []
decision = "allow"
```

This rule lets the caller choose the anchor and the token. The policy sees
neither value, only which anchor field is present.

Review the rules before signing. See [policy rules](concepts.md#the-policy-engine)
for additional restrictions.

Then run `stellar-agent profile sign-policy --profile default --secret-env WALLET_OWNER_SK`
with the enrolled owner's seed in `WALLET_OWNER_SK`.
[Pass a secret seed](#pass-a-secret-seed) covers setting and
clearing that variable. The command adds the signature table; it refuses a
missing file with `sign_policy.policy_file_unreadable`.

### Set up mainnet writes

Use a build whose version marker is `STELLAR_AGENT_BUILD_MAINNET_WRITE=on`.
Create a dedicated mainnet profile with its HTTPS endpoint stored in the file.
`profile init` creates its audit, nonce, and attestation keys. It enrolls the
signer from the secret key that you enter at its prompt, or from the variable
that `--secret-env` names; unset that variable afterward. If you skip the signer,
enroll it later with `profile enroll-signer --secret-env`. Then enroll the policy
owner key with `profile enroll-owner-key`.

Protected profiles refuse runtime environment seeds. Mainnet `pay`,
`claim`, and `accounts create` take no signer flag, which signs with the enrolled
seed in the keyring, or `--sign-with-ledger`. Mainnet `pay`, `claim`, `trustline`,
and sponsored
`accounts create` require `--business-id`. A retry with the same id prints the
stored operation.

`profile init --network mainnet` writes the v2 policy body of a spending
preset to `policies/<NAME>.toml`, after it previews the bounds on stderr.
`--preset` picks the preset (default `api-day`), and `--asset` picks USDC
(default) or XLM. The body has `version = 2` and no `[mainnet]` table.
Review it before you sign it with `profile sign-policy`:

- Recipients: each payment rule lists G, M, and C recipients in one
  `allowlist`, which starts empty. Before signing, run
  `profile policy add-counterparty --profile <NAME> --recipient <ADDRESS>`
  on the draft for each recipient; it edits every payment rule's list. On a
  signed policy, the same command adds a recipient later and signs the change
  after a seed prompt. CLI `pay` and MCP `stellar_pay` accept G, M,
  and C destinations and refuse a `W...` recipient.
- Unlisted recipients: with `--unlisted-budget yes`, an api preset pays
  recipients outside the list from one budget per rolling day, shared by
  CLI `pay` and the MCP payment tools. Beyond the budget, mainnet CLI `pay`
  runs the passkey ceremony. An MCP payment waits for
  `stellar-agent approve --id <nonce> --profile <NAME>`. The approved
  payment counts in full, and every cap still applies. Unattended payments
  resume once the rolling day frees budget.
- Caps: every payment rule allows the preset's asset alone, with a
  per-payment cap, 1d and 1w caps, and rate limits. A chosen
  `total_budget` bounds all spending under the signed policy's digest.
  `profile sign-policy` gives the version 2 body the next sequence, so each
  signing starts another allocation. Version 1 policies refuse `total_budget`, so a version 1 policy has no `total_budget` allocation.
- Floor: `stellar_pay` and `stellar_pay_commit` carry a native balance floor.
  Mainnet `stellar-agent pay` reads the operating account for it.
  See [balance-floor coverage](concepts.md#balance-floor-coverage) for the
  store marker, required observations and retained obligations that permit floor use.
- Approval: shop and business presets request approval for a payment above
  their threshold.

Use a separate operating account for the agent. Fund it with the plan's
operating balance in the asset and the recommended XLM balance, both shown in
the preview. [Mainnet policy body](profiles.md#generated-policy-body) lists
the presets. The enablement ceremony refuses a v1 or unsigned policy, because
it pins the signed policy before it stores the installation nonce.

Run `profile bind-signer --profile <NAME> --owner-secret-env <VAR>` with the
policy owner's seed to bind the enrolled signer to this profile and owner.
Then run `profile enable-mainnet --profile <NAME>` to bind this installation.
Complete the [v2 policy body](profiles.md#mainnet-policy-body), including rules
for each prepare and commit name. Run `profile sign-policy`, restart the MCP
server, and then run `profile enable-mainnet --check`. Signing advances the
installation pin to the signed sequence and digest before it writes the file,
so the check reads total-budget use under the signed body right away. A
restored earlier policy file then refuses with `policy.sequence_rollback`.
[The command reference](cli-reference/profile-and-governance.md#profile-enable-mainnet)
owns ceremony flags and recovery.

Engine `v1` evaluates the signed policy body. Policy-body version 2 carries
mainnet bindings and a sequence. Profile-schema versions 2 and 3 describe the
configuration file. These versions are independent.

## Enroll the MCP signer

The MCP fund-movement tools and the keyring-signing CLI verbs (`trustline`,
`trade`, `vault`, `pool init`) resolve their signer from the profile's
`mcp_signer_default` keyring entry. Those paths fail until you enroll a seed.
Skip this section if `profile init` enrolled the signer. The enrolled-signer loader reports
`auth.enrolled_identity_unusable` (`missing`) when the identity record is
absent. After the record passes validation, a missing seed reports
`auth.keyring_not_found`. Enrollment
reads the `S...` secret from a named environment variable, derives its public
address, and stores it in the platform keyring. The secret is never printed.
These same verbs also require the profile's audit chain-root key, which
`profile init` creates. On a profile without one they refuse
`audit.chain_key_unavailable`; `profile rotate-audit-key <name>` creates it.

On a profile without an enrolled signer, `mcp_signer_default.account` is
the placeholder `"default"`; enrollment populates it automatically with the
enrolled seed's derived address. It writes the profile file before the
keyring entry and changes only that value. If
the keyring refuses the write, `account` already holds the new address: run
the same command with the same seed again once the keyring is reachable. Run
this line on its own, paste the seed when prompted, and press Enter:

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

Enroll the seed, then remove it from the shell:

```bash
stellar-agent profile enroll-signer --profile default --secret-env WALLET_SK
unset WALLET_SK
```

To pin the signer identity to a specific address in advance, refusing any
other seed, set `account` to that G-strkey yourself before enrolling.
Enrollment then refuses a seed that derives to another address and leaves
`account` unchanged.

Flags:

- `--secret-env <VAR>`: name of the environment variable holding the signer's
  S-strkey. The flag takes the variable name, never the secret.
- `--profile <NAME>`: profile whose `mcp_signer_default` entry is written
  (default `default`).
- `--expected-address <G_STRKEY>`: optional guard; enrollment refuses unless the
  seed derives to this address.
- `--force`: replace an already-enrolled entry.

The JSON envelope reports the derived `public_address`, the keyring coordinate
written, and `account_populated` (`true` when enrollment filled in a
placeholder, `false` when the account already pinned an identity). If the
profile's `account` already pins a *different* G-strkey than the derived
address, enrollment refuses. The command prints the address to set `account`
to.

## Check a balance

`balances` shows the XLM balance and the trustline balances of an account. It
is read-only: it signs nothing and reads no signing key. With a profile it can
read the key of the endpoint. It queries the Stellar RPC endpoint (not Horizon).

```bash
stellar-agent balances --account GABC...WXYZ
```

Without a profile name, `balances` reads public testnet. To read the network of a profile, name it:

```bash
stellar-agent balances --account GABC...WXYZ --profile <NAME>
```

Flags:

- `--account <G_OR_M_STRKEY>`: the account to query (required). M addresses read their G base; JSON echoes the full canonical address.
- `--profile <NAME>`: the profile whose endpoint is read; defaults to
  `STELLAR_AGENT_PROFILE`, else no profile. A protected profile needs the flag.
- `--rpc-url <URL>`: Stellar RPC endpoint; defaults to that of the profile, else
  `https://soroban-testnet.stellar.org`. A protected profile refuses it.
- `--asset <CODE:ISSUER>`: a trustline asset to query alongside XLM;
  repeat up to 100 raw entries, including duplicates and case-insensitive `native`/`XLM` aliases.
  Native aliases use the account entry's balance. The output omits credit assets the account does not trust.
- `--output <FORMAT>`: `json` (default) or `table`.

```bash
stellar-agent balances \
  --account GABC...WXYZ \
  --asset USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5
```

The example names the testnet USDC issuer, and mainnet USDC has a different one.

## Make a first payment on testnet

`pay` sends a payment. By default it builds, signs, and submits the transaction
atomically, then polls until confirmation. It enforces SEP-29 memo-required
destinations before signing. The sample policy allows this payment within its
daily cap of 100 XLM.

Provide the secret key through an environment variable named with `--secret-env`;
the wallet reads the variable, never the literal key on the command line. Amounts
carry explicit units. Run this line on its own, paste the seed when prompted,
and press Enter:

```bash
printf 'WALLET_SK seed: ' && read -rs WALLET_SK && echo && export WALLET_SK
```

Send the payment, then remove the seed from the shell:

```bash
stellar-agent pay GDEST...WXYZ "10 XLM" \
  --source GABC...WXYZ \
  --secret-env WALLET_SK \
  --memo-text "invoice-42"
unset WALLET_SK
```

Signer source (one of the following, mutually exclusive):

- `--secret-env <VAR>`: name of the environment variable holding the source
  account's S-strkey.
- `--sign-with-ledger`: sign with a connected Ledger; the seed never enters
  process memory. Pair with `--account-index <INDEX>` (default `0`).

Other common flags:

- `<DESTINATION>` (positional), destination G, M or C address (required).
- `<AMOUNT>` (positional), `"10 XLM"` for native or the exact, case-sensitive
  asset code for issued assets, such as `"10.5 USDC"` with `USDC:<issuer>`.
- `[ASSET]` (positional), `native`, `XLM`, or `CODE:ISSUER_GSTRKEY`; defaults to
  `native`.
- `--source <G_STRKEY>`: source account; required for signing.
- `--memo-text <STRING>` / `--memo-id <U64>` / `--memo-hash <64_HEX>` /
  `--memo-return <64_HEX>`: mutually exclusive memo options.
- `--fee <STROOPS|auto[:pNN]>`: classic fee per operation; for a C address, the
  inclusion bid.
- `--timeout-seconds <SECONDS>`: the send and confirmation timeout; defaults
  to the profile's `submit_timeout_seconds`, then 60 seconds.
- `--rpc-url <URL>`: overrides a standard-testnet profile's endpoint; refused on
  a protected profile. The endpoint comes from the profile when absent.
- `--output <FORMAT>`: `json` (default) or `table`.

### The unlock window

The `--secret-env` path opens a wallet unlock window. Its clock permits seed
access and transfer for `wallet.unlock_ttl_seconds`, default 30 seconds, in the
range 1 to 600. The wallet refuses other values. The wallet copies the borrowed
seed into an isolated home after the configured memory-lock attempt. The
profile's `mlock_required = true` posture fails closed if locking fails.

The seed and its signing key stay in one zeroize-on-drop page, locked when the
lock succeeds, until their wallet or signer drops them.
[Memory protection limits](concepts.md#key-custody-and-the-unlock-window) apply.
Testnet environment signers keep them for the command, which can outlast the TTL.
Drop zeroizes before unlocking and freeing. The `--sign-with-ledger` path holds no seed in process memory.

The window covers the wallet's own copies only. The exported variable stays in
the environment of the process and of every process the shell starts, for
their whole life. Runtime signing on protected profiles therefore refuses
environment seeds; mainnet signs with the enrolled seed in the keyring or with a
Ledger that holds the enrolled key. On Linux the CLI marks
itself non-dumpable before it starts any thread, so other processes of the same
user cannot read its memory or environment; the exporting shell is not
protected. On macOS and Windows the CLI sets no such flag.

### Staged pipeline

On standard testnet you can run the stages independently. The flags are mutually exclusive:

- `--build-only`: emit the unsigned envelope XDR and exit (no signing).
- `--sign-only <BASE64_XDR>`: sign a built envelope and emit signed
  XDR.
- `--submit-only <BASE64_XDR>`: submit a signed envelope.

Under a V1 policy, `--sign-only` and `--submit-only` match rules under the
`stellar_pay_commit` tool name, the same name the MCP commit phase matches. The
[sample policy](#create-the-v1-policy-file) names it. A ruleset that names only
`stellar_pay` refuses the staged flows, as the policy entry of
[`stellar-agent pay`](cli-reference/stellar-ops.md#stellar-agent-pay-destination-amount-asset-flags)
in the CLI reference states.

`--use-oz-relayer` is an opt-in that is not implemented in this build: it prints
an AGPL-3.0 disclosure to stderr and declines with
`validation.relayer_not_implemented`. See the [CLI reference](cli-reference/index.md)
for the full flag set.

## Mainnet configurations and scope

Default builds enable the `mainnet-write` feature. These builds admit only the operations listed below, after
operator setup. CLI value operations follow the governing decision: `allow`
grants policy authority without a ceremony; `require_approval` requires passkey
consent. MCP mainnet writes also follow the governing decision: `allow` signs
without an approval; `require_approval` requires a verified approval.
A `--no-default-features` build has the feature off. The version marker
reports the build configuration.

Mainnet writes move real funds. The wallet is alpha software and comes without
warranty under the Apache-2.0 license. Use mainnet at your own risk. Test each
flow on testnet first, and start with small amounts and tight policy limits.

Guard against address poisoning: an attacker can send a small payment from a
look-alike address so it appears in your account history. Select the destination
from a trusted record. Never copy destinations from recent account history.
Compare the whole address with the trusted record before sending.

With the feature on, only a typed authorization issued for the action can
satisfy the mainnet-write guard, and the binary attests its feature state. With
the feature off, no code path in the binary can satisfy the guard.

The guarantee has one precondition: the claim holds only under the dependency
set pinned and verified by the release.

| Configuration | Behavior | Admitted operations | Exclusions | Preconditions and outcomes |
|---|---|---|---|---|
| `mainnet-write` off | Refuses mainnet signing and transaction writes. Reports `STELLAR_AGENT_BUILD_MAINNET_WRITE=off`. | None. | Every mainnet signing and transaction-write surface. | Setup cannot change the compiled feature state. Wallet guards report `network.mainnet_write_forbidden`. Excluded protocols retain their documented codes. |
| `mainnet-write` on, classic CLI | Authorizes each supported action before signing and submission. Reports `STELLAR_AGENT_BUILD_MAINNET_WRITE=on`. | Full-mode `pay`, `claim`, sponsored `accounts create`, and `trustline`. | Build-only, sign-only, submit-only, Friendbot creation, `accounts create --generate`, relayer paths, and the excluded surfaces below. | Requires an explicit nondefault mainnet profile, matching stored configuration, enrolled identities, enablement, an owner-signed v2 policy with approval credentials, valid pin and audit state, and required witness. Allow signs without a passkey ceremony; RequireApproval runs one. Sealed authorization remains required. |
| `mainnet-write` on, classic MCP | Authorizes each supported commit before signing and submission. | `stellar_pay_commit`, `stellar_claim_commit`, `stellar_create_account_commit`, and `stellar_trustline_commit`. `stellar_toolset_invoke` admits only its exact `stellar_pay` and `stellar_pay_commit` actions. | Other generic signing tools, every other `stellar_toolset_invoke` action, and the excluded surfaces below. | Requires the same installation and policy checks. Allow signs without an approval; RequireApproval needs a verified approval bound to the action. Both prepare and commit policy names need matching rules. |
| Classic failure classification | Reports the boundary that refused the action. | No admission follows from an error code. | A policy decision alone does not authorize signing. | Structural and mainnet context refusals use `network.mainnet_write_forbidden`. A missing or changed engine, policy or enablement uses `network.protected_write_refused`. CLI engine construction preserves enablement errors and wraps other failures as `policy.engine_unavailable` or `trustline.policy_engine_unavailable`. Resolver setup gaps use `network.protected_authorization_refused`. Policy evaluation denials retain `policy.deny.*` or the balance floor's `account.*` code. Resolver denials by a balance floor (`account.*`) and by the minimum reserve (`policy.deny.minimum_reserve_breached`) keep their codes under approval and policy authority. Other CLI resolver denials under approval retain `policy.deny.*`; under policy authority, they use `network.protected_authorization_refused` and log the refused precondition. |
| `mainnet-write` on, x402 | Releases an authorized payment payload through the supported flow. | `stellar_x402_create_payment`; `stellar_x402_authenticated_payment`, including its bound SEP-10 identity operation. | Generic SEP-10 signing, generic message signing, and unrelated Soroban operations. | Requires installation binding, signed policy, policy or approval authority, required witness, authorized signing, and authorized payload release. Authenticated payments also bind the identity operation. |
| `mainnet-write` on, excluded operation | Refuses the operation on mainnet. | None. | Smart-account deployment and writes; rules, signers, policies, execute, multicall, migration-submit, and timelock writes; DeFi; pool submission; MPP; public SEP-43 signing; generic SEP-45/53 signing; fee bumps; idempotent mainnet submission. | Ceremony, policy, and approval do not admit these operations. On mainnet, `mpp charge authorize` and the four MPP write tools refuse with `network.mainnet_write_forbidden`. The MPP library function `commit_with_audit` refuses with the same code. Other `mpp` commands, the status tool and the other MPP library functions return `mpp.network_forbidden`. |
| Either build, read or local operation | Applies the operation's profile, policy, audit, and protocol requirements. | No transaction-write admission follows from a read or local operation. | Read-only classification does not override a protocol refusal. | Mainnet selection and key-scope checks apply. On a protected profile, Noop allows non-destructive tools and refuses destructive ones with `policy.engine_required`. |

On an admitted mainnet MCP server, a classic commit signs without an approval
when the rules of both the commit and its preparation allow the action, and
needs a verified approval under RequireApproval. Both x402
payment tools pay in one call under Allow without proof. RequireApproval queues the payment.
A supplied proof verifies under either decision.
Supply `approval_nonce` when the policy requires approval, on either network.
[x402](mcp.md#x402) describes the approval calls. For an enabled profile, the server checks the stored network settings and verifies
the enrolled signer at startup. Both builds run these checks on protected testnet.
On mainnet, only builds with `mainnet-write` run them.
If a required check fails, the server does not start. Both builds verify protected policies and installation records.
Mainnet without the feature allows reads only.

After `profile enable-mainnet` or `profile sign-policy`, restart the MCP server.
A changed startup binding refuses with `network.protected_write_refused` and
`enablement or policy changed, restart the server`. Missing startup authority
instead names the missing prerequisite.

Report an authorization refusal to the operator. The operator reads the failed
check in the `precondition` field of the warn-level log entry
`protected authorization refused`. For missing enablement, sign a v2 policy,
run `profile enable-mainnet`, which adds the missing cross-check thresholds,
complete the policy, then run `profile sign-policy`.
Then restart the MCP server. CLI entry checks can refuse missing engine,
verified policy, or enablement before the resolver runs.

Runtime signing on protected profiles refuses environment seeds with
`validation.protected_secret_env_refused`. Without a signer flag, `pay`, `claim` and sponsored
`accounts create` use the enrolled seed in the keyring on those profiles. A Ledger signer must satisfy the enrolled-identity
requirement. `profile enroll-signer` accepts `--secret-env` only and cannot
enroll a Ledger key. It derives the public address and stores the seed from one
zeroizing environment snapshot; unset the variable afterward. Whatever the signer,
every mainnet consent also needs a passkey listed in
the owner-signed policy as an approval credential:

1. Run `stellar-agent approve credential enroll --profile <NAME>`, create the
   passkey in the local browser, and type the code the page shows.
2. Review the printed `policy_entry_toml` and add it to
   `[protections].approval_credentials` in the policy file (legacy
   `[mainnet].approval_credentials` is also accepted).
3. Sign the policy with `profile sign-policy`, which assigns a higher sequence.
4. Restart the MCP server and every `approve serve` inbox of the profile.

Without a signed approval origin, mainnet consent uses the localhost passkey page.
Headless consent, `--yes`, `--no-open` on the local inbox, and remote mainnet approval then refuse.
Without a display, mainnet consent needs `--open-by-operator`, which prints the localhost URL for the operator to open.
With a signed approval origin, the HTTPS listener serves consent using an owner-pinned credential.
The CLI prints the signed approval link without opening a browser or requiring a display.
Ledger signing also requires this passkey ceremony when the CLI policy requires approval.

See [Mainnet write behavior](cli-reference/index.md#mainnet-write-behavior),
[Mainnet policy body](profiles.md#mainnet-policy-body), and
[the enablement ceremony](cli-reference/profile-and-governance.md#profile-enable-mainnet).
See [Authorized signing and submission](maintainers/security-internals.md#authorized-signing-and-submission) for mainnet signing authority and the keyring custody boundary.

### Mainnet refusal order

The four states below describe the transaction or payment signature.
Authenticated x402 also sends a signed SEP-10 challenge during the second state.
Once that happens, the server holds a signed object even if the payment stays local.
Check the challenge expiration before repeating authentication. Each
item names the checks that can refuse in that state, grouped by class, and the
codes they report. Inside an item, the order of the checks differs by command and
tool.

1. Nothing sent or signed.
   - Entry: the compiled feature, an explicit nondefault mainnet profile with matching stored configuration and an oracle, full mode and keyring access (CLI), the asset and amount (CLI, classic MCP), envelope and address decoding (classic MCP).
   - Policy: the V1 engine; the CLI, classic MCP, and x402 also check the verified policy and enablement here.
   - URL: client construction and its credential (CLI, classic MCP, plain x402).
   - x402 reads: Each call of both x402 tools can leave this state before policy evaluation through two unsigned reads. A W payee triggers the endpoint identity request. A first matching rule with `balance_floor` or `minimum_reserve` triggers the payer account read.
   - x402 under RequireApproval: call 1 sends nothing else and ends here. Under Allow, call 1 is the signing call.
   - Plain x402 call 2 sends nothing else before the payment build. Its checks up to there: requirements, `chain_id`, enrollment and address, local policy evaluation, forced approval, the recorded attestation, audit readiness, the signing handle.
   - Authenticated x402 call 2 runs the same checks through the attestation, plus the home domain, the audit pre-flight, and identity audit readiness. It leaves this state at primary entry readiness before the identity exchange.
   - Codes: `network.mainnet_write_forbidden`, `network.protected_write_refused`, profile and validation codes, `policy.engine_unavailable` and `trustline.policy_engine_unavailable` (CLI), keyring codes, `network.rpc_unreachable`, `network.rpc_credential_refused`, `simulation.divergence` (classic MCP), JSON-RPC invalid params, `x402.*` requirement codes, `identity.home_domain_invalid`, `policy.approval_required`, `policy.approval_rejected`, `policy.approval_consumed`, `policy.deny.*`, `policy.engine_required`, `policy.unexpected_decision`, `auth.enrolled_*`, `audit.*`, approval-store codes.
2. Unsigned requests sent: the endpoint identity probe, the endpoint readiness reads, account and chain reads, the oracle simulation or latest-ledger read, the unsigned payment simulation (x402).
   - URL: endpoint identity, protocol version.
   - Entry: the remaining input decoding (CLI, classic MCP).
   - Policy: the engine rebuilt after the reconcile pass (CLI), the rebuilt envelope (classic MCP), the policy evaluation, and the fee cap and the operation conditions (CLI, classic MCP). Policy also checks the required witness, the oracle's ledger bound below the threshold on mainnet, and the health read (x402).
   - Pair admission: classic mainnet mint atomically owns the final source and sequence before signing. An unresolved owner refuses with `submission.tx_already_submitted` and only its blocking `details.tx_hash`.
   - Authorization: the attestation or the browser confirmation, audit readiness, the nonce, signer enrollment, the resolver's sealed checks (CLI, classic MCP); the payment intent authorization (x402).
   - Authenticated x402: primary endpoint readiness runs before the bound SEP-10 authentication on the lazily built primary client. The SEP-10 signed challenge then reaches the web-auth server before payment simulation. Payment audit readiness, the signing handle, and payment construction reuse that same primary client.
   - Codes: `network.endpoint_network_mismatch`, `network.endpoint_identity_unavailable`, `network.unsupported_protocol_version`, `network.endpoint_not_ready` (CLI, classic MCP prepares/commits, x402), `wallet.clock_error`, `network.rpc_credential_refused`, `network.rpc_unreachable` (authenticated x402), read codes, keyring codes, `simulation.divergence`, `network.mainnet_write_forbidden` (CLI), `network.protected_write_refused` (CLI, x402), `profile.protections_enablement_invalid`, `policy.engine_unavailable`, `trustline.policy_engine_unavailable`, `policy.deny.*`, `account.*`, `policy.engine_required`, `policy.unexpected_decision`, fee-cap codes, `trustline.*`, `network.witness_unavailable`, `approval.presence_*`, `policy.approval_required`, `policy.approval_rejected`, `policy.approval_consumed`, `audit.*`, `nonce.*`, `auth.enrolled_*`, `identity.*`, `x402.rpc_simulate_failed`, `x402.unexpected_auth_entries`, `x402.invalid_asset_address` (authenticated x402), `x402.payment_build_failed` (authenticated), `submission.tx_already_submitted`, `network.protected_authorization_refused`.
3. The transaction or payment is signed locally and remains in the wallet.
   - Authorization: the signer and the signature check.
   - Submission (CLI, classic MCP): the shared checks before the send: authorization, envelope shape, endpoint identity recheck, signature network binding, transaction hash, pre-send record, consumption proof.
   - x402: the entry signature, the post-sign `getLatestLedger` headroom check, the audit row, intent consumption, and the exposure write before signed re-simulation.
   - Codes: `network.protected_authorization_refused`, `network.endpoint_not_ready` (x402 post-sign headroom read), `wallet.clock_error`, keyring and signer codes, `audit.*`, `protocol.xdr_codec_failed`, endpoint and protocol codes, `submission.record_unavailable`, `submission.tx_already_submitted`, `policy.deny.*`, `x402.transaction_build_failed`, `x402.payment_build_failed` (authenticated).
4. Signed material sent.
   - Submission (CLI, classic MCP): the send and the confirmation; reconcile an unknown outcome.
   - x402: the signed re-simulation sends the signed authorization to the configured RPC. The wallet checks the answer, obtains the release authorization and encodes the payload. It checks the wall-clock `send_by_ms` bound before consuming the release authorization and again after consuming any pending approval. It reads no ledger after exposure. The release write must succeed before the caller receives the payload.
   - Codes: `submission.*`, `x402.rpc_simulate_failed`, `x402.transaction_build_failed`, `x402.unexpected_auth_entries`, `x402.payment_build_failed` (authenticated), encoding codes, approval-store codes, `network.protected_authorization_refused` (payload withheld).

In builds without `mainnet-write`, the four classic MCP preparations, their
commits, and both x402 payment tools refuse a mainnet profile at entry with
`network.mainnet_write_forbidden`, before any endpoint request.
On standard testnet and in builds with `mainnet-write`, classic MCP
preparations, classic MCP commits, CLI value verbs, and both x402 payment tools
check endpoint health and a ledger close time within 60 seconds of the host
clock before operating reads, SEP-10/admission, and signing. A failed pre-signing
check refuses with `network.endpoint_not_ready` (or `wallet.clock_error` on clock
failure) in the state of unsigned requests; on protected/mainnet x402, an
in-budget endpoint failure on the post-sign headroom check can also return
`network.endpoint_not_ready` in state 3 (signed locally, before transmission or
exposure).

A code can appear in more than one state. For the plain x402 tool, the message
prefix names the stage: `payment withheld before signed transmission`,
`at intent transmit gate`, `after intent authorization`, `at payload encoding`,
`at payload release`, `at terminal approval`, or `while recording release`.
A withheld payment payload
does not mean the configured RPC saw no signed authorization. For authenticated
x402, a refusal after the identity exchange does not mean the web-auth server
saw nothing: the wallet can already have submitted the signed SEP-10 challenge.

After the signed simulation starts, each protected x402 error reply appends
`; the signed authorization may have reached the configured RPC and is valid
through ledger <L>`. The error details name `signature_expiration_ledger`.
The `x402_payment_authorized` row alone proves only that the gate recorded the authorization. The authorization can still settle until ledger
`L`, so a new payment for the same resource before then can pay twice. Wait
until the network passes ledger `L`, or ask the resource server whether the
payment settled, before paying again.

## Next steps

- [Concepts](concepts.md): the profile, the unlock window, the policy engine
  with its criteria, the approval spine with its attestation, the audit log,
  and smart-account context rules.
- [CLI reference](cli-reference/index.md): every subcommand, flag, and default.
- [MCP server](mcp.md): running `stellar-agent-mcp` as an MCP stdio server.
- [Profiles](profiles.md): the full profile schema and the key-rotation
  ceremony.
