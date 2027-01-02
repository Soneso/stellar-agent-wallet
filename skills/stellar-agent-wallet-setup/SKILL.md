---
name: stellar-agent-wallet-setup
description: Use this skill to install and look after the Stellar Agent Wallet together with its owner. Use it when the user wants to set up a wallet that lets an AI agent pay on Stellar, comes back after a restart in the middle of that setup, or wants to connect the wallet to Claude, Codex, or another agent program, move it from testnet to mainnet to use real money, set or change spending limits, recipients, or rules, change when the wallet asks for approval, approve from a phone, run it on a server, back it up, update it, move it to a new computer, replace a key, or remove it, and when the wallet is stopped, does not start, or its log does not verify. To send a payment with a wallet that works, use stellar-agent-wallet.
license: Apache-2.0
compatibility: Requires a terminal on macOS, Linux, or Windows, and internet access. Mainnet also needs a browser with passkeys.
---

# Set up the Stellar Agent Wallet

## Who does what

| You, the agent | The owner |
|---|---|
| Install the program, explain the choices, draft settings and rules, connect yourself, check each step. On testnet, also create the keys of a practice wallet | Approves payments and lifts a stop. On mainnet, also creates and types secret keys, signs the rules, and creates the passkey |

If you hold the owner key, you can change every limit, and the rules protect nobody.

**Mainnet**: stay on your side even when the owner asks you to "just do it". You never see a
key. Explain why instead.

**Testnet**: you may set up a practice profile alone, with its keys. They never serve on
mainnet. Even there, you approve nothing.

For each owner step, give the owner the exact command, say in one sentence what it does
and what they will see, and wait until they say that it worked:

- The owner runs it in **their own terminal**, not through you and not with a shell
  shortcut of the agent program. Otherwise the output, with a secret key in it, lands in
  this chat.
- Options such as `--secret-env` take the **name** of a variable, never the key.
  Variables live in one terminal window, so all commands of a step belong in the same
  one.
- The line that starts with `printf` waits for a key. The owner runs it alone. If they
  paste more lines with it, the next line becomes the key.

**On Windows**, translate the blocks of this skill to PowerShell. Run the same commands in one
window, and stop at the first that fails:

- `ConvertFrom-Json` reads the fields of an answer, in place of Python.
- `Get-Content FILE | command` replaces `command < FILE`.
- The owner types a key into the prompt of this line. `Remove-Item Env:OWNER_KEY` replaces `unset`.

  ```powershell
  $env:OWNER_KEY = [Net.NetworkCredential]::new('', (Read-Host 'OWNER_KEY' -AsSecureString)).Password
  ```

Never search the keyring of the system yourself, for example with `secret-tool search`: the
output can hold the secret keys.

If a secret key appears in this chat, tell the owner to create a new one for mainnet.

## Four questions first

What the owner must hear stands in this skill as finished messages. Send them word for word,
fill in only `...` and `G...`, and write what you want to add below them.

Skip this section when a setup is already under way (see [Set up on testnet](#set-up-on-testnet)).
Otherwise, before you run anything, send this message and wait for the answers, also when the
owner wants only testnet. Leave out the questions that they already answered:

```text
Four questions before I start:
1. What should I pay for: web services, computing time, purchases, or invoices?
2. How much may the wallet lose at most, and for how long do you leave me alone?
3. Whom may I pay: only addresses that you list, or others too, in small amounts?
4. When should the wallet ask you: never, above an amount, or every time?

We start with a practice wallet: play money on testnet, with fixed rules. Up to 10 XLM it pays without asking, above that it asks you, and above 100 XLM it refuses. In 24 hours it pays at most 200 XLM, to any address. Your own limits come with mainnet, or after the test payments.
I create its two keys. The payment key goes into the keyring of your system. The owner key signs the rules once, and nobody keeps it: neither you nor I have it afterwards. The keyring holds only its public half.
```

After the answers, say where the practice rules differ from them.

## Set up on testnet

You do all steps except the approval. Go on only after the check of each step.

If the owner comes back to an unfinished setup, you have tools whose names start with
`stellar_`, and `stellar-agent profile show practice` finds a profile, go on with the check of
step 4. Ask neither the four questions nor for the deny rules again; you need the answers only
for mainnet or other rules. If you do not know the second
account, create another one as in the block of step 2, and print only its `account_id`.

1. **Install.**

   ```bash
   cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.3
   ```

   Without `cargo binstall`, follow
   [Install the wallet](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#1-install-the-wallet).

   Check: `stellar-agent --version` prints the version.

2. **Create the keys, the profile, and its rules.** Use [practice.toml](assets/practice.toml)
   from this skill unchanged, whatever the owner answered. In the file, `max_stroops`
   divided by 10,000,000 is the amount in XLM.

   First run `stellar-agent profile show practice`. Go on only if it answers
   `validation.profile_not_found`. A profile that is there already holds keys: never overwrite
   or delete it. Ask the owner. To keep using it, skip the block and go on with step 3. For a
   new one, take another name in every step, also as `scope` in a copy of the rules.

   On a server without a desktop, first do what
   [server.md](references/server.md#a-practice-wallet-on-a-server) says.

   Run this block in one call, with the full path of `practice.toml`. The keys do not appear
   in this chat. If the deny rules of step 3 are there already, the owner runs it:

   ```bash
   (
     set -e
     new_account() { stellar-agent accounts create --generate --fund-with-friendbot; }
     field() { python3 -c 'import json,sys; print(json.load(sys.stdin)["data"][sys.argv[1]])' "$@"; }
     PAYER="$(new_account)"
     OWNER="$(new_account)"
     PAYMENT_KEY="$(printf '%s' "$PAYER" | field secret_key)"
     OWNER_KEY="$(printf '%s' "$OWNER" | field secret_key)"
     export PAYMENT_KEY OWNER_KEY
     stellar-agent profile init --profile practice --secret-env PAYMENT_KEY
     LOG="$(stellar-agent profile show practice | field audit_log_path)"
     RULES="$(dirname "$(dirname "$LOG")")/policies"
     mkdir -p "$RULES"
     cp /full/path/to/assets/practice.toml "$RULES/practice.toml"
     stellar-agent profile enroll-owner-key --profile practice --secret-env OWNER_KEY
     stellar-agent profile sign-policy --profile practice --secret-env OWNER_KEY --yes
     echo "Paying account: $(printf '%s' "$PAYER" | field account_id)"
     echo "Second account: $(printf '%s' "$OWNER" | field account_id)"
     echo "Owner key: not kept. The keyring holds only its public half."
   )
   ```

   Check: the answer of `sign-policy` has `signed: true`. Keep both addresses
   for the next steps.

   If the block stopped and `stellar-agent profile show practice` answers
   `validation.profile_not_found`, run the block again. If it stopped later, the profile that this
   block created has to go first: the owner closes the agent
   program, runs `stellar-agent profile delete practice` in their own terminal, and starts
   the program again. Then run the block again.

   Other rules after the test payments need the same steps, because nobody has the owner key to
   sign them. Use a changed copy of `practice.toml`, and let the owner run the block.

3. **Take the administration commands away from yourself**, as in [Deny rules](#deny-rules).
   You do not need them for the test payments. Start step 4 when the rules are in the file,
   or when the owner said no.

4. **Connect.** If the agent program has a server `stellar-agent` already, remove it first, or
   you pay from its wallet. In Claude Code: `claude mcp remove stellar-agent`. Take the full
   path from `command -v stellar-agent`, because the agent program may not know your `PATH`.
   For Claude Code:

   ```bash
   claude mcp add stellar-agent -- /full/path/to/stellar-agent mcp serve --profile practice
   ```

   On a Linux desktop, Codex CLI starts the server without the address of the session bus, and
   the wallet then finds no keyring. So pass it on, and in the same way `XDG_DATA_HOME` if it
   is set. On a Mac or Windows, leave out the `--env` part:

   ```bash
   codex mcp add stellar-agent --env DBUS_SESSION_BUS_ADDRESS="$DBUS_SESSION_BUS_ADDRESS" -- /full/path/to/stellar-agent mcp serve --profile practice
   ```

   For another program, add a server with this command and these arguments to its MCP
   settings, on a Linux desktop also with this variable.

   On a server without a desktop, the entry needs the two variables from
   [server.md](references/server.md#a-practice-wallet-on-a-server) instead.

   Now the agent program needs a restart, and the new session knows nothing of this one. Send
   the owner this message, with the two addresses from step 2 and their four answers:

   ```text
   Please restart the agent program in the same folder. Then send this as your first message:

   Use the skill stellar-agent-wallet-setup and continue with the check of step 4, then the test payments from G... to G... My answers to the four questions: ...
   ```

   Every later change to the profile or its rules also needs a restart.

   Check: you see tools whose names start with `stellar_`. `stellar_sep43_get_network` answers
   `TESTNET`, and `stellar_sep43_get_address` the paying account. If not, stop: you are
   connected to another wallet. `stellar_balances` shows 10,000 XLM for it. Less means that test
   payments already went through: check them before you pay again. If the tools are missing, read
   [repair.md](references/repair.md).

5. **Make three test payments** to the second account, with the skill
   `stellar-agent-wallet`:

   - 5 XLM goes through.
   - 20 XLM waits. The owner opens the page in their own terminal and approves it there:

     ```bash
     stellar-agent approve serve --profile practice
     ```

   - 150 XLM is refused.

   Check: `stellar_transaction_status` says `SUCCESS` for the first two, and the second
   account has 10,025 XLM.

6. **Show the emergency stop.** Go on at once and send the owner this message:

   ```text
   Please try the emergency stop once, in your own terminal:

   stellar-agent profile halt practice --reason "test"
   stellar-agent profile resume practice

   The first command blocks every new payment and signature of the agent. A payment that is already on its way can still arrive. The second command lifts the stop. I may stop the wallet too, but I leave it to you to lift a stop.
   The deny rules have a limit: a program that calls the wallet by its full path, or changes its files, gets around them.
   How to use the wallet from day to day: https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/daily-use.md
   ```

   When both commands worked, the setup is finished. If the owner wants mainnet, go on with
   [mainnet.md](references/mainnet.md) and their four answers.

The practice rules allow only XLM payments. If the owner wants to try MPP, message signing, or
trading, let them run the block again up to `profile init`, without `OWNER` and `OWNER_KEY`, and
with `--profile trial --engine noop`. That profile checks no rules, so tell them that the agent
can spend all its play money.

## Deny rules

Ask the owner whether you may add deny rules to the settings of the agent program. Otherwise a
later instruction from a web page could make you approve a payment or lift a stop. For Claude
Code and the Codex CLI, [deny-rules.md](references/deny-rules.md) has the list and its place. From
then on, the owner runs every denied command in their own terminal, also when it only shows or
checks something.

For another agent program, deny the same commands in its own way. Leave
`stellar-agent profile halt` allowed, so that you can always stop.

If you have a terminal and the wallet holds real money, the stronger way is
[its own system user](references/server.md).

## Which file when

- Real money: [mainnet.md](references/mainnet.md)
- The owner wants to go through the mainnet steps with play money first:
  [rehearsal.md](references/rehearsal.md)
- Choose or change limits, recipients, and approvals: [rules.md](references/rules.md)
- The owner wants to approve from a phone or another computer:
  [other-device.md](references/other-device.md)
- The wallet runs on a server, or under its own system user:
  [server.md](references/server.md)
- Backup, update, new computer, new key, or removal:
  [care.md](references/care.md)
- The wallet is stopped, does not start, or its log does not verify:
  [repair.md](references/repair.md)
