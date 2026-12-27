# Run the wallet as its own user

After this page, the wallet runs under a separate system user on Linux or a Mac.
An agent with a terminal can then no longer read the wallet's keyring or
files, or change its limits without your signature. Without this, such an agent can
do everything that you can do.

**What was tried:** the scripts have automated tests. Nobody has recorded a
complete run on a real Linux computer or Mac. Rehearse on a computer without money
first. There is no version for Windows.

**What it does not do:** an agent that can use `sudo` freely, or administrator
rights, can still take over the wallet. The agent can also still pay within your
rules.

## Before you start

- You need administrator rights.
- The setup is for mainnet only, with one profile named `mainnet`. Read
  [Set up mainnet writes](getting-started.md#set-up-mainnet-writes) first: the
  steps are the same.
- You need a copy of the [source code](https://github.com/Soneso/stellar-agent-wallet)
  for the scripts, and the program from a release.
- Linux needs the packages `acl`, `dbus`, and `gnome-keyring`.

## 1. Create the user

**Owner.** In the folder with the source code, with your user name and the
path of the program:

```bash
sudo bash scripts/deploy/bootstrap.sh --operator YOUR_USER --project my-agent --cli /full/path/to/stellar-agent
```

This creates the user `stellar-agent` and three small programs that let you control
the wallet. They accept only fixed commands. For an update, run the same command
again with the new program.

## 2. Set up the profile

**Close the agent program first, and keep it closed until the last signature.** An
agent with a terminal runs as your user, so it can use the commands below too. It
could swap the rules just before you sign them.

**Owner.** Two abbreviations for the terminal. Put them into the settings file of
your shell to have them in every new window:

```bash
provision() { sudo -n -u stellar-agent /usr/local/libexec/stellar-agent/provision "$@"; }
wallet() { sudo -n -u stellar-agent /usr/local/libexec/stellar-agent/cli-launch "$@"; }
```

Then these steps, in this order. The commands ask for each secret key and do not
show it:

```bash
wallet keychain-unlock
provision profile init --network mainnet --rpc-url https://rpc.example.com
provision profile enroll-owner-key
provision profile bind-signer
provision providers < providers.toml
wallet approve credential enroll --open-by-operator
```

`providers.toml` is the file from
[Enter the providers](getting-started.md#3-enter-the-providers). The rules are those
of the preset `api-day`, without a budget for unlisted addresses. Type the browser
code in the terminal. The wallet adds the passkey to these rules. Save the fingerprint,
then copy the updated rules to your own file. On Linux:

```bash
sudo cat /var/lib/stellar-agent/.local/share/stellar-agent/policies/mainnet.toml > rules.toml
```

On a Mac:

```bash
sudo cat "/Users/stellar-agent/Library/Application Support/Soneso.stellar-agent/policies/mainnet.toml" > rules.toml
```

In `rules.toml`, write your recipients into every `allowlist`, as `["G..."]`.
Keep the passkey entry. Run one block at a time. Before each signature, check the
network, limits, recipients, and protections. Compare all passkey fingerprints with
your enrollment answers. Type `yes` only if you agree.

```bash
provision policy-install < rules.toml
provision profile sign-policy
```

```bash
provision profile enable-mainnet
provision profile sign-policy
```

```bash
wallet profile enable-mainnet --check
```

The last command also shows the limits and recipients that you signed. Compare them
with your file.

## 3. Connect your agent

Give your agent program this command as the server:

```bash
sudo -n -u stellar-agent /usr/local/libexec/stellar-agent/mcp-launch
```

Send XLM to the account. For USDC, ask your agent to open the trustline, which is the
consent of the account to hold it, and then send USDC.

## Every day

| What you want | Command |
|---|---|
| Unlock the keyring after each restart of the computer | `wallet keychain-unlock` |
| Lock the keys before leaving your computer | `wallet keychain-lock` |
| Approve one payment, with the approval ID from your agent | `wallet approve --id APPROVAL_ID --open-by-operator` |
| Check the log | `wallet audit verify` |
| Stop immediately, even with a locked keyring | `wallet profile halt` |
| Resume as administrator | `sudo sudo -u stellar-agent /usr/local/libexec/stellar-agent/cli-launch profile resume` |
| List waiting requests | `wallet approve list` |
| Show the signed rules | `wallet profile enable-mainnet --check` |
| Keep the approval page open | `wallet approve serve --open-by-operator` |

Open the printed address in your browser. The page works alongside the agent.
Before restarting the agent server, press Ctrl+C in the terminal running
`wallet approve serve`.

To resume, use your computer password when prompted. After a restart, run
`wallet keychain-unlock` first because resuming writes to the audit log.

To change the rules, close the agent program. Copy the rules to `rules.toml` again, as
in step 2, because the file has changed since. Change it, then run
`provision policy-install < rules.toml` and `provision profile sign-policy`.
