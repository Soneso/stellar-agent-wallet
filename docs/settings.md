# Settings

After this page, you can change how a profile works. `profile init` sets good values.

## Where the files are

Each profile has a settings file, `profiles/<profile>.toml`, and a rules file,
`policies/<profile>.toml`. Both are in the wallet folder:

| System | Wallet folder |
|---|---|
| Mac | `~/Library/Application Support/Soneso.stellar-agent/` |
| Linux | `~/.local/share/stellar-agent/`, or `stellar-agent/` in `$XDG_DATA_HOME` |
| Windows | `%LOCALAPPDATA%\Soneso\stellar-agent\data\` |

Restart the agent program after a change. Settings without a section must stand
above the first `[section]` in the file. The rules file also needs a
[new signature](rules.md#change-a-limit).

## Settings file

| Setting | What it changes | Default |
|---|---|---|
| `rpc_url` | The provider through which the wallet reads and sends. On mainnet, also change `host` under `[providers.primary]`, and `endpoint_host` under `[protections]` in the rules file. | The public testnet server; none on mainnet |
| `oracle_provider_url` | The second provider, which confirms what the first one says. Mainnet needs it. Its host stands in the rules file as `oracle_host`. | None |
| `cross_check_threshold_stroops` | From which XLM amount the second provider must confirm a payment, in units of 0.0000001 XLM. You can only raise it. On mainnet, also write the higher amount as `native` into `cross_check_thresholds` in the rules file. | `10000000000`, which is 1,000 XLM |
| `classic_fee_per_op_stroops` | The network fee that the wallet offers, in units of 0.0000001 XLM. Raise it when payments time out because the network is busy. | `100` |
| `classic_max_fee_per_op_stroops` | The highest fee. The wallet refuses more. | `10000`; none on a normal testnet profile |
| `submit_timeout_seconds` | How long the wallet waits until a payment is confirmed | `60` |
| `mcp_disabled` | `true` keeps the server for your agent from starting. | `false` |
| `audit_log_path` | Where the log is. Each profile needs its own file. | `audit/<profile>.jsonl` in the wallet folder |
| `engine` in `[policy]` | `"v1"` applies your rules. `"noop"` checks none, and works on testnet only. | `"v1"` |
| `display_name` in `[served_pages]` | A name at the top of the approval page, up to 64 characters. | None |
| `[remote_approval]` | Approving from another device. See [Daily use](daily-use.md#approve-from-another-device). | Off |

## Providers

A mainnet profile names the companies behind its two endpoints. The example stands
in [Getting started](getting-started.md#3-enter-the-providers).

| Setting | What it says |
|---|---|
| `operator` | The company that runs the endpoint |
| `host` | The server name in the address of the endpoint |
| `independent_of_primary` | `true`: you know that the second company does not belong to the first |

This command asks for the access key of a provider, without showing it, and stores it.
The provider names the header:

```bash
stellar-agent profile enroll-rpc-credential --profile main --role primary --header X-Api-Key
```

`--role oracle` is the second provider. For a key that belongs in the address, use
`--query NAME` or `--path` in place of `--header`. Never write the key into
`rpc_url`.

In the terminal, a Ledger hardware wallet can sign `pay`, `claim`, and `accounts create`
with `--sign-with-ledger`. On mainnet, it must hold the payment key. The agent cannot use
it.

## A testnet wallet on a server

A server without a desktop has no keyring. A normal testnet wallet can keep its keys in
an encrypted file there. Mainnet and rehearsal profiles refuse this file; on a server,
mainnet needs a [dedicated user](dedicated-user.md).

Before you create the profile, write the two settings into a file and load it:

```bash
(umask 077; cat > ~/.stellar-agent-env <<END
export STELLAR_AGENT_KEYRING_BACKEND=headless-env
export STELLAR_AGENT_HEADLESS_KEYRING_KEY=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
END
)
. ~/.stellar-agent-env
```

Run the last line again in every new terminal, before you start the wallet or the agent
program. Codex CLI needs both variables in its entry as well. Write the name of your
profile in place of `NAME`:

```bash
codex mcp add stellar-agent --env STELLAR_AGENT_KEYRING_BACKEND="$STELLAR_AGENT_KEYRING_BACKEND" --env STELLAR_AGENT_HEADLESS_KEYRING_KEY="$STELLAR_AGENT_HEADLESS_KEYRING_KEY" -- /full/path/to/stellar-agent mcp serve --profile NAME
```

Keep `~/.stellar-agent-env`: without it, the wallet cannot open its keys. Every program
that can read this file or the entry of Codex can read the keys.

To approve a payment, run this on your own computer, and open the address that it prints
there:

```bash
ssh -t -L 8420:127.0.0.1:8420 YOUR_USER@SERVER '. ~/.stellar-agent-env; /full/path/to/stellar-agent approve serve --profile NAME --port 8420'
```

## Protections in the rules file

`approve credential enroll` edits the installed rules. With `--origin-from PATH`,
it uses that file for the approval address and adds the passkey there. The answer
names the command that signs the file.
Editing installed rules blocks payments that need them until you sign again.

These stand under `[protections]`, and only a mainnet or
rehearsal profile has them. See [Getting started](getting-started.md#6-create-your-passkey).

| Setting | What it changes | Default |
|---|---|---|
| `approval_credentials` | The passkeys that can approve. Run `approve credential enroll` again for a spare, then sign. | None: nothing can be approved |
| `authorization_ttl_seconds` | How long a protected authorization can be used, in seconds. Choose a value from 1 to 120. | 120 |
| `cross_check_thresholds` | From which amount the second provider must confirm a payment, for each asset. `"1"` means every payment. For `native`, which is XLM, the smallest value is `"10000000000"`. | 1,000 XLM for XLM; `"1"` for other assets, set when you switch the protections on |
| `classic_max_fee_per_op_stroops` | The highest fee, protected by your signature. The lower one of this and the one in the settings file counts. | Enrollment sets `10000` if absent. |
| `approval_origin`, `approval_cert_spki_sha256` | The only address where you approve. See [Daily use](daily-use.md#on-a-mainnet-profile). | None: only on this computer |
