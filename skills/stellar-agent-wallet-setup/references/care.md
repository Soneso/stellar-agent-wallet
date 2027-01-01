# Backup, update, new computer, new key, removal

Read when the owner wants to secure, update, move, or remove the wallet, or replace a key.

The examples use the profile `main`. The page for the owner is
[When something goes wrong](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/when-something-goes-wrong.md).

## Backup

Ask the owner whether both secret keys are in their password manager. Do not ask to see
them. The wallet cannot show a stored key, and without the payment key the money is lost if
the computer breaks. If a copy is missing, they move the money to a new account while the
wallet still works.

You can copy `profiles/main.toml` and `policies/main.toml` from the
[wallet folder](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md#where-the-files-are)
to a place that the owner names. They hold no secret keys. The copy is for reading
limits, recipients, and providers later. Copied back, it does not work.

## Update

1. Look up the new version on the
   [releases page](https://github.com/Soneso/stellar-agent-wallet/releases), and tell the
   owner what its notes ask them to do.
2. Install it with the command from [SKILL.md](../SKILL.md#set-up-on-testnet) and the new
   version number.
3. Ask the owner to restart the agent program and the approval page. On a Mac, the system can
   ask once more for access to each stored key.

If the wallet says that a profile has an old format, run
`stellar-agent profile migrate main`.

Check: `stellar-agent --version` shows the new version, and `stellar_sep43_get_address`
answers.

## New computer

Copied files alone do not work, because the keys are not in them and the signed rules hold for
one computer. Both computers use the same account, but each counts the limits for itself. So
the old wallet stops before the new one pays.

If the old computer was stolen or is lost, nobody can stop it. The owner then first moves the
money to an account with a new key, with another wallet. They use this key and a new owner key
below, not the ones from the backup, and leave out steps 1 and 7.

1. **Owner, on the old computer.** Stop the profile, close the agent program, and copy
   `profiles/main.toml` and `policies/main.toml` to the new computer if the backup is older:

   ```bash
   stellar-agent profile halt main --reason "new computer"
   ```

2. **Agent, on the new computer.** Install the program with step 1 of
   [SKILL.md](../SKILL.md#set-up-on-testnet).
3. **Owner.** Create the profile with the payment key from the backup, and with `rpc_url` from
   the saved `profiles/main.toml`. The preset does not matter, because the next step replaces
   its rules:

   ```bash
   stellar-agent profile init --profile main --network mainnet --rpc-url https://rpc.example.com --preset api-day --unlisted-budget no --total-budget yes
   ```

4. **Agent.** In the new `policies/main.toml`, replace all `[[rules]]` tables with those of the
   saved file. This brings back the limits and the recipients. Leave the lines above them as
   they are, and do not copy `[protections]` or `[signature]`, which hold only on the old
   computer.
5. **Agent.** Write `providers.toml` with `oracle_provider_url` and the `[providers]` tables of
   the saved `profiles/main.toml`, but without `credential` and `placement`. The owner
   adds it as in step 3 of [mainnet.md](mainnet.md#3-enter-the-providers-agent-then-owner), and
   stores access keys again.
6. Go on with steps 4, 6, and 7 of [mainnet.md](mainnet.md#4-register-the-owner-owner). Step 5
   is not needed, because the recipients are in the rules. Step 8 is needed only if the money
   moved to a new account.
7. **Owner, on the old computer.** Delete the profile there. The wallet asks them to type the
   name:

   ```bash
   stellar-agent profile delete main --protected
   ```

8. Connect and make the test payment with step 9 of
   [mainnet.md](mainnet.md#9-connect-and-test). The limits count from zero on this computer.

## New payment key

If the key may have leaked, whoever has it can take the money at any time. So act in this
order:

1. Stop the profile. You may do this at once:

   ```bash
   stellar-agent profile halt main --reason "new payment key"
   ```

2. **Owner.** With another wallet, open an account with a new key, let it accept USDC if
   needed, and move all the money there.
3. **Agent.** In `profiles/main.toml`, change `account` under `[mcp_signer_default]` to the
   new address. Without this, the wallet refuses the new key.
4. **Owner.** Close the agent program, or the log misses the new key. Run the first line
   alone and paste the new payment key. Run the second alone and paste the owner key:

   ```bash
   printf 'PAYMENT_KEY: ' && read -rs PAYMENT_KEY && echo && export PAYMENT_KEY
   ```

   ```bash
   printf 'OWNER_KEY: ' && read -rs OWNER_KEY && echo && export OWNER_KEY
   ```

   ```bash
   stellar-agent profile enroll-signer --profile main --secret-env PAYMENT_KEY --force
   stellar-agent profile bind-signer --profile main --owner-secret-env OWNER_KEY
   unset PAYMENT_KEY OWNER_KEY
   stellar-agent profile resume main
   ```

5. **Owner.** Start the agent program again, and the approval page if it was open. Nobody pays
   to the old address any more.

Check: `stellar_sep43_get_address` returns the new address.

## New owner key

**Owner.** Close the agent program. Run the first line alone and paste the new owner key. Run the
second alone and paste the old one:

```bash
printf 'OWNER_KEY: ' && read -rs OWNER_KEY && echo && export OWNER_KEY
```

```bash
printf 'PREVIOUS_OWNER_KEY: ' && read -rs PREVIOUS_OWNER_KEY && echo && export PREVIOUS_OWNER_KEY
```

Then sign. Check the rules in the preview before typing `yes`:

```bash
stellar-agent profile sign-policy --profile main --secret-env OWNER_KEY --previous-owner-secret-env PREVIOUS_OWNER_KEY
```

```bash
stellar-agent profile enroll-owner-key --profile main --secret-env OWNER_KEY --force
stellar-agent profile bind-signer --profile main --owner-secret-env OWNER_KEY
unset OWNER_KEY PREVIOUS_OWNER_KEY
```

Then they start the agent program again, and the approval page if it was open. If the old
owner key is lost, set up a new profile with [mainnet.md](mainnet.md); the payment key can stay the same.

## New passkey

The owner creates one as in step 6 of
[mainnet.md](mainnet.md#6-create-the-passkey-owner), or as in
[other-device.md](other-device.md#mainnet-profile) if they approve on another device.
Enrollment adds the new passkey. Have the owner remove the old entry from
`approval_credentials` and compare all remaining fingerprints with their enrollment
answers before they [sign](rules.md#change-rules-later).

## Remove

`profile delete` removes the profile, its payment key, its other keys, and its files, including
the default audit log. It keeps a log outside the wallet's data folder, keys and files that another
profile uses too, and a payment key that was replaced earlier.
First ask whether the owner has backed up the payment key or moved the money.

Log copies, deny rules, the MCP server entry, the skills, your own copy of `providers.toml`,
empty folders, and your notes about the wallet stay in place unless removed separately.

1. **Agent.** Remove the wallet from the MCP settings. For Claude Code, run
   `claude mcp remove stellar-agent`.
2. **Owner.** Close the agent program, and stop `approve serve` with Ctrl-C, or the wallet can
   refuse with `profile.delete_locked`. Then delete each profile. The wallet asks for the name:

   ```bash
   stellar-agent profile delete main --protected
   ```

   Leave out `--protected` only for a normal testnet profile. A rehearsal needs it.
3. **Agent**, after a restart. Delete the program. If cargo installed it, run
   `cargo uninstall stellar-agent-cli`. For an archive install, remove whichever programs you
   copied to a folder on `PATH`: `stellar-agent` and, if installed, `stellar-agent-mcp`
   (both end in `.exe` on Windows).
