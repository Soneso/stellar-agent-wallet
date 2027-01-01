# When something goes wrong

The examples use the profile `main`.

If somebody may be stealing from you, first
[stop everything](daily-use.md#stop-everything).

## Make a backup

Store outside the computer:

| What | Why |
|---|---|
| Payment key | Without it, the money in the account is lost. |
| Owner key | Without it, you cannot change the rules of the profile again. |
| `profiles/main.toml` and `policies/main.toml` from the [wallet folder](settings.md#where-the-files-are) | To set up the same profile and rules again |
| The whole folder `audit` beside them, if you need the history | The log: its older entries are in files of their own. Only this computer, with its keyring, can prove that a copy is unchanged. |

The wallet cannot show you a stored secret key. If you have no copy of the payment
key, move the money to a new account while the wallet still works.

Your passkey is stored where you created it, for example in your password manager.

## A payment is refused

You see: your agent reports an error code and a message:

| Code | What it means, and what you do |
|---|---|
| `policy.deny.no_matching_rule`, `policy.deny.counterparty_denied`, or another code with `policy.deny` | The rules did their work: the end of the code names the reason. [Change the rule](rules.md#change-a-limit), or leave the payment. |
| `profile.halted` | The emergency stop is on. [Lift it](daily-use.md#stop-everything) or follow the [separate system user instructions](dedicated-user.md#every-day). |
| `policy.approval_required` | The payment waits for you. [Approve it](daily-use.md#approve-a-payment). |
| `network.witness_unavailable` | The second provider did not answer or is not set up, or the rules have no entry for this asset. The message then names the entry: add it under [`cross_check_thresholds`](settings.md#protections-in-the-rules-file), and sign. |
| `approval.presence_policy_busy` | The wallet was busy with another command. If the payment still waits for you, approve it again. If not, ask the agent for its status. |
| `simulation.divergence` | The message says which of two cases it is. The two providers say different things: wait and try again, and replace one of them if it stays. Or the payment no longer matches its preparation: the agent checks whether it was sent. If it cannot tell, look at the account yourself. The agent prepares it again only if nothing was sent. |
| `account.unread` | The wallet does not know the balance of the account yet. Try again after the time in the message, or after five minutes if it names none. |
| `account.floor_refused` | Too little XLM would stay in the account. Send some. |
| `network.protected_keyring_backend_unsupported` | A mainnet profile needs the keyring of the system. See [The keyring is locked](#the-keyring-is-locked-or-missing). |

## Nobody knows whether a payment arrived

You see: the agent reports a timeout or an unknown outcome. Do not pay again. Ask the
agent for the transaction hash. If it has none, ask for the `business_id`, the name
that it gave the payment. Look the payment up with one of them:

```bash
stellar-agent tx status --profile main TRANSACTION_HASH
stellar-agent tx status --profile main --business-id NAME
```

The wallet forgets a name after about 30 days, sometimes sooner, and another profile
or computer does not know it.

## The agent does not see the wallet

You see: no Stellar tools in the agent program, or the server ends at once. Start
the server by hand; the error names the cause:

```bash
stellar-agent mcp serve --profile main
```

If it keeps running, press Ctrl-C and check the path and the
profile name in the settings of the agent program. On a Linux desktop, these settings
must also [pass on the address of your session bus](getting-started.md#4-connect-your-agent).
"owner key not found in keyring" means that the keyring is locked, or that you did not
[register the owner](getting-started.md#4-register-the-owner).

## The keyring is locked or missing

You see: an error about the keyring, or a dialog that asks for your permission. If
no dialog waits, run the command again first: on a busy computer, the keyring can
answer too late.

- **Mac**: allow the access. The dialog can come again after an update, once for
  each stored key.
- **Linux**: log in to the desktop, or unlock the keyring. If the wallet works in your
  terminal but not for the agent, check that the agent program
  [passes on the address of your session bus](getting-started.md#4-connect-your-agent). On a
  server without a desktop, set up a [dedicated user](dedicated-user.md), or for a normal
  testnet profile [a file for the keys](settings.md#a-testnet-wallet-on-a-server).
- **Windows**: run the wallet in a normal login session, not as a service.

Your agent must not search the keyring itself. Commands such as
`secret-tool search` can show the secret keys.

## The log does not verify

You see: `audit verify` ends with an error, or a command refuses with a code that
starts with `audit.`.

For a profile, `audit.log_not_found` means the file is missing at the path the
profile names in `audit_log_path`.

A restored backup or a full disk can explain it. If nothing does, somebody may have
changed the log: stop the profile, and compare the payments of the account in a public
Stellar explorer with what you expect.

Then close the agent program, the approval page, and every other command of the
wallet. Copy the whole `audit` folder from the
[wallet folder](settings.md#where-the-files-are) to a safe place. Before the copy
exists, delete, edit, and accept nothing. The rest depends on the code:

| Code | What you do |
|---|---|
| `audit.tip_anchor_mismatch`, `audit.tip_anchor_missing` | The file is shorter, longer, or older than the wallet remembers. Accept the file with the command below. |
| `audit.carriers_unbound`, `audit.carrier_replaced` | `stellar-agent audit bind-carriers --profile main` |
| `audit.entry_tag_invalid` | Nothing proves who wrote the last entries. Find out, then accept them as below, with `--acknowledge-unauthenticated-tail` added. |
| `audit.chain_broken`, `audit.parse_error`, `audit.partial_rotation`, `audit.chain_key_unavailable`, and every other code | Let your agent follow the [repair steps](../skills/stellar-agent-wallet-setup/references/repair.md#the-log-does-not-verify) of its setup skill. |

```bash
stellar-agent audit reanchor --profile main
stellar-agent audit reanchor --profile main --acknowledge-rollback
```

The first command only shows what would change. The second is final, so run it only
when you know why the file changed. Afterward, [check the log](daily-use.md#check-the-log)
again.

## You want to replace a key

You see: a key may have leaked. Close the agent program first, or the log misses the
new key. Start it again at the end, and restart the page if you approve from another
device.

**Payment key.** Whoever has it can take the money, so
[stop the profile](daily-use.md#stop-everything) first. With another wallet, open an
account with a new key, let it accept USDC if you use it, and move the money there.
Then change `account` under `[mcp_signer_default]` in `profiles/main.toml` to the
new address. With both keys in variables, typed as in
[Register the owner](getting-started.md#4-register-the-owner):

```bash
stellar-agent profile enroll-signer --profile main --secret-env PAYMENT_KEY --force
stellar-agent profile bind-signer --profile main --owner-secret-env OWNER_KEY
unset PAYMENT_KEY OWNER_KEY
stellar-agent profile resume main
```

The old key stays in the keyring of your system, so send no more money to the old
address. Delete its entry in the keyring app when you no longer need the key.

**Owner key.** Put the new one into `OWNER_KEY` and the old one into
`PREVIOUS_OWNER_KEY`. Check the rules in the preview before you type `yes`.

```bash
stellar-agent profile sign-policy --profile main --secret-env OWNER_KEY --previous-owner-secret-env PREVIOUS_OWNER_KEY
```

```bash
stellar-agent profile enroll-owner-key --profile main --secret-env OWNER_KEY --force
stellar-agent profile bind-signer --profile main --owner-secret-env OWNER_KEY
unset OWNER_KEY PREVIOUS_OWNER_KEY
```

If the old one is lost, set up a new profile. The payment key can stay the same.

**Passkey.** Create a new one as in
[Create your passkey](getting-started.md#6-create-your-passkey), or with the command
for [another device](daily-use.md#on-a-mainnet-profile) if you approve there.
Enrollment adds the new passkey. Remove the old entry from `approval_credentials`
before you [sign](rules.md#change-a-limit). Check every fingerprint against your
enrollment answers.

## You have a new computer

You see: the old computer is gone or will be. Copied files alone do not work,
because the keys are not in them and the rules hold for one computer.

1. If you still have the old computer, [stop the profile](daily-use.md#stop-everything)
   there and close the agent program, so that only one computer can spend. Use the keys
   from your backup. If the computer is stolen or lost, first move the money to an account
   with a new key, with another wallet, and go on with this key and a new owner key.
2. Follow [Set up mainnet writes](getting-started.md#set-up-mainnet-writes) up to
   step 6, with what you saved:
   - After step 2, replace all `[[rules]]` in the new rules file with the saved ones.
     They hold limits and recipients, so skip step 5.
   - In step 3, use the providers from the saved `profiles/main.toml`.
   - Do not copy the old `[protections]` or `[signature]`.
3. In step 7, check the final rules and passkey fingerprints. Sign once with
   `profile enable-protections`, clear the owner key, and run `--check`.

If a write fails before the wallet stores the installation key, fix the reported
error and repeat the same command. To replace an existing installation key, use
`profile enable-protections --profile main --rotate --secret-env OWNER_KEY`.
Check any warning about older rules against your saved limits and recipients.

The limits count from zero on the new computer. When it works,
[delete the profile](#you-want-to-remove-the-wallet) on the old one.

## You want to update the wallet

You see: a new release on the
[releases page](https://github.com/Soneso/stellar-agent-wallet/releases). Install
it as in [Getting started](getting-started.md#1-install-the-wallet), with the new
version number. Then restart the agent program and the approval page. Profiles,
keys, and rules stay.

If the wallet says that a profile has an old format, run
`stellar-agent profile migrate main`.

## You want to remove the wallet

This deletes the payment key, so check your backup or move the money first. A
payment key that you replaced earlier stays in the keyring of your system.

1. Remove the wallet from the settings of the agent program. Close this program, and
   stop `approve serve` with Ctrl-C, or the next step can refuse with
   `profile.delete_locked`.
2. Delete each profile. The wallet lists what goes and asks you to type the name:

   ```bash
   stellar-agent profile delete main --protected
   ```

   Leave out `--protected` for a normal testnet profile.
3. Delete the program. If cargo installed it, use
   `cargo uninstall stellar-agent-cli`.

## Nothing here fits

Run `stellar-agent profile show --profile main`, which shows no secret keys. Ask in the
[Discussions](https://github.com/Soneso/stellar-agent-wallet/discussions), without
addresses that you want to keep private. Report a security problem as
[SECURITY.md](../SECURITY.md) says, not in public.
