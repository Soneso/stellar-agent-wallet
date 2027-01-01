# A server, or the wallet under its own user

Read when the wallet runs on a computer without a desktop, or when an agent with a terminal
should not be able to reach the wallet's keys.

## A practice wallet on a server

A server without a desktop has no keyring. A normal testnet profile can keep its keys in an
encrypted file. Create the two settings for it as in
[A testnet wallet on a server](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md#a-testnet-wallet-on-a-server),
and load them at the start of every shell call. The owner loads them in their own terminal too,
before a command of the wallet and before they start the agent program. Then follow
[SKILL.md](../SKILL.md#set-up-on-testnet), with two commands from the settings page: the entry for
Codex CLI in step 4, and in step 5 the command with which the owner approves from their own
computer. Mainnet and rehearsal profiles refuse this file.

## The wallet under its own user

The scripts create a separate system user for the wallet, on Linux or a Mac. Tell the owner
before they start:

- The setup is for mainnet only, with one profile named `mainnet`.
- Nobody has recorded a complete run on a real computer. Rehearse on one without money.
- An agent that can use `sudo` freely can still take over the wallet.

You only prepare files here. The owner runs every command, because each one needs
administrator rights or a key. The page for the owner is
[Run the wallet as its own user](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/dedicated-user.md).

## Set up

1. **Agent.** Get the [source code](https://github.com/Soneso/stellar-agent-wallet) for the
   scripts, and install the program as in [SKILL.md](../SKILL.md#set-up-on-testnet). On
   Linux, the packages `acl`, `dbus`, and `gnome-keyring` must be there. The owner prepares
   endpoints and keys as in [mainnet.md](mainnet.md#1-prepare-owner), and creates the two keys
   on their own computer, not on the server. They send at least 2 XLM to the payment key.
2. **Agent.** Write `providers.toml` as in
   [mainnet.md](mainnet.md#3-enter-the-providers-agent-then-owner). If a provider needs an access key,
   add two lines to its table, or the wallet asks for no key in step 4 and the provider
   refuses it. `account` is `primary` or `oracle`, like the table. The name of the header
   comes from the provider:

   ```toml
   credential = { service = "stellar-agent-rpc-mainnet", account = "primary" }
   placement = { kind = "header", name = "X-Api-Key" }
   ```

   The key itself does not belong in this file.
3. **Owner.** In the folder with the source code:

   ```bash
   sudo bash scripts/deploy/bootstrap.sh --operator YOUR_USER --project my-agent --cli /full/path/to/stellar-agent
   ```

4. **Owner.** Close the agent program until step 7 is done, because an agent with a terminal
   could use the same commands. So give the owner all remaining steps before they close it.
   These two lines make the commands shorter:

   ```bash
   provision() { sudo -n -u stellar-agent /usr/local/libexec/stellar-agent/provision "$@"; }
   wallet() { sudo -n -u stellar-agent /usr/local/libexec/stellar-agent/cli-launch "$@"; }
   ```

   Then one command after the other. Each asks for the key that it needs:

   ```bash
   wallet keychain-unlock
   provision profile init --network mainnet --rpc-url https://rpc.example.com
   provision profile enroll-owner-key
   provision profile bind-signer
   provision providers < providers.toml
   ```

   The last command also asks for each access key from step 2.

5. **Owner.** Create the passkey:

   ```bash
   wallet approve credential enroll --open-by-operator
   ```

   It prints an address that starts with `http://localhost:` and a port. On a server, the
   browser is on another computer. There, the owner opens a tunnel with this port and then
   the address, within five minutes:

   ```bash
   ssh -L PORT:localhost:PORT YOUR_USER@SERVER
   ```

   The owner types the browser code at the terminal and saves the fingerprint.
   The wallet adds the passkey to the installed rules.

6. **Owner.** Copy the updated rules out. They use `api-day` without a budget for
   addresses that are not listed. On Linux:

   ```bash
   sudo cat /var/lib/stellar-agent/.local/share/stellar-agent/policies/mainnet.toml > rules.toml
   ```

   On a Mac:

   ```bash
   sudo cat "/Users/stellar-agent/Library/Application Support/Soneso.stellar-agent/policies/mainnet.toml" > rules.toml
   ```

   In `rules.toml`, write the recipients into every `allowlist`, as `["G..."]`. Keep
   the passkey entry. Compare all fingerprints with the enrollment answers before
   signing.
7. **Owner.** Install the draft. Check the final rules and type `yes` only if you agree.

   ```bash
   provision policy-install < rules.toml
   ```

   ```bash
   provision profile enable-mainnet
   ```

   ```bash
   wallet profile enable-mainnet --check
   ```

   The last command shows the limits and recipients that are signed, and what is missing.
8. **Agent.** Use this command for the MCP server in place of the usual one. It has no
   `--profile`:

   ```bash
   sudo -n -u stellar-agent /usr/local/libexec/stellar-agent/mcp-launch
   ```

9. **Agent.** For USDC, open the trustline with `stellar_trustline`, once the owner agrees.
   Then the owner sends a small amount of USDC to the account. Make a small test payment.

## What differs every day

- Before leaving the computer, the owner can lock the keys with `wallet keychain-lock`.
- Stop immediately with `wallet profile halt`, even with the keyring locked.
- Only the owner resumes, with the computer password. After a restart, they run
  `wallet keychain-unlock` first because resuming writes to the audit log.

  ```bash
  sudo sudo -u stellar-agent /usr/local/libexec/stellar-agent/cli-launch profile resume
  ```

- Show waiting requests with `wallet approve list` and rules with
  `wallet profile enable-mainnet --check`.
- The owner can run `wallet approve --id APPROVAL_ID --open-by-operator` for one request or keep
  `wallet approve serve --open-by-operator` open alongside the agent. They open the printed
  address through the tunnel from step 5 with the new port. Close the page process before
  restarting the agent server.
- To change the rules, the owner closes the agent program and copies the current file out
  with the `sudo cat` command of step 6, because the file has changed since. They change
  only the limit or the recipient. Then they run `provision policy-install < rules.toml`
  and `provision profile sign-policy`.
- For an update, they run step 3 again with the new program.
