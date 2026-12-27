# Set up mainnet

Read when the owner wants to use real money.

Each step names who does it. The examples use the profile `main`. Keep the order. The page
for the owner is
[Set up mainnet writes](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#set-up-mainnet-writes).

If the owner is not sure, go through [rehearsal.md](rehearsal.md) first. It has the same
steps with play money.

## 1. Prepare (owner)

- **Two RPC endpoints for mainnet**, from two companies that do not belong together. The
  second one confirms what the first one says. An access key of a provider must not stand
  in an address, a file, or this chat; step 3 says where it goes.
- **Two new keys**, one that pays and one that signs the rules. They must differ. The
  owner runs this twice in their own terminal and stores both secret keys in their
  password manager:

  ```bash
  stellar-agent accounts generate-key
  ```

  A key is valid on every network. Never run it for the owner here: the answer shows the
  secret key.

Ask the owner for the address of the payment key. You need it in step 8.

## 2. Create the profile (owner)

Choose the preset with [rules.md](rules.md) first. A mainnet profile must have a name
other than `default`.

```bash
stellar-agent profile init --profile main --network mainnet --rpc-url https://rpc.example.com --preset api-day --output table
```

The owner sees questions for the budget for addresses that are not listed (only with an
`api` preset), for a total budget, and then for the payment key.

Go through the [preview](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/rules.md#read-the-preview)
with the owner. Review the limits, the notes, `tolerated_loss`, and `Recommended balance R`.
A limit of `none` means there is no such limit. Explain each difference between tools.

The command ends with a list of next steps. The sections below cover them, so stay with this page.

Then the owner sends the XLM that the line "Recommended balance" names from their usual
wallet to the address of the payment key. This opens the account on mainnet. If you pay in
XLM, they add what you may spend, at most what they can afford to lose.

Check: `stellar-agent profile show main` shows `stellar:mainnet` and the right account.

## 3. Enter the providers (agent, then owner)

Write `providers.toml` with the endpoints. Ask the owner whether the two companies are
independent, because `independent_of_primary` is their statement and the wallet cannot
check it.

```toml
oracle_provider_url = "https://stellar.second.example"

[providers.primary]
operator = "First Provider Inc."
host = "rpc.example.com"

[providers.oracle]
operator = "Second Provider Ltd."
host = "stellar.second.example"
independent_of_primary = true
```

Then the owner adds the file to the profile, with its full path:

```bash
stellar-agent profile apply-fragment --profile main < "/full/path/to/providers.toml"
```

Check: `ok: true`.

If a provider gave the owner an access key, they store it now, as
[Providers](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md#providers)
says. The command asks for the key and does not show it.

## 4. Register the owner (owner)

First this line alone. The owner pastes the owner key, not the payment key, and sees
nothing while they do:

```bash
printf 'OWNER_KEY: ' && read -rs OWNER_KEY && echo && export OWNER_KEY
```

Then, in the same window:

```bash
stellar-agent profile enroll-owner-key --profile main --secret-env OWNER_KEY
stellar-agent profile bind-signer --profile main --owner-secret-env OWNER_KEY
unset OWNER_KEY
```

Both answer with `ok: true`. The code `profile.bind_signer_owner_is_signer` means that
the owner used the payment key here.

## 5. Allow recipients (owner)

The list is empty at first. For each address:

```bash
stellar-agent profile policy add-counterparty --profile main --recipient G...
```

The owner compares the whole address with one that they got from the recipient, not from
you. For the test payment, add an account of their own that is already open on mainnet.

## 6. Create the passkey (owner), then add the protections (agent)

```bash
stellar-agent approve credential enroll --profile main
```

The browser creates the passkey, and the page shows a code. The owner types it into the
terminal within five minutes. The command prints an entry with `credential_id_b64url` and
`public_key_sec1_b64url`. Both are public, so the owner can give them to you.

Add this at the end of `policies/main.toml` in the
[wallet folder](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md#where-the-files-are):

```toml
[protections]
classic_max_fee_per_op_stroops = 10000
approval_credentials = [
    { credential_id_b64url = "...", public_key_sec1_b64url = "..." },
]
```

Keep the line with the fee, because the owner cannot sign without it. Check the file before
they sign. If something is wrong, the answer says what:

```bash
stellar-agent profile policy-check --profile main < "/full/path/to/policies/main.toml"
```

Go on when the answer has `valid: true`.

## 7. Sign and switch on (owner)

Ask the owner to check the network, limits, recipients, protections, and passkey
fingerprints in each preview before typing `yes`. Do not touch the file from here on.
Run one block at a time. If they cancel, they run `unset OWNER_KEY` and stop.
The first line of step 4 comes first, alone. Then:

```bash
stellar-agent profile sign-policy --profile main --secret-env OWNER_KEY
```

```bash
stellar-agent profile enable-protections --profile main
stellar-agent profile sign-policy --profile main --secret-env OWNER_KEY
```

```bash
unset OWNER_KEY
stellar-agent profile enable-protections --profile main --check
```

The owner signs twice, because switching on changes the file. It ties the rules to this
computer and adds what the second provider must confirm, listed as
`cross_check_thresholds_added`. The last command lists what is still missing. `ok: true`
alone is not enough: every check in the answer must pass.

## 8. Accept USDC (owner)

Only for USDC. The account must agree to hold it before anybody can send it:

```bash
stellar-agent trustline --profile main --from G... --asset USDC --business-id open-usdc
```

`--from` is the address of the payment key. Then the owner sends a small amount of USDC
to it.

## 9. Connect and test

**Agent.** Connect with `--profile main`, as in steps 3 and 4 of
[SKILL.md](../SKILL.md#set-up-on-testnet). Then send the owner this
message, with the address of the payment key and their own address from step 5:

```text
Please restart the agent program in the same folder. Then send this as your first message:

Use the skill stellar-agent-wallet-setup and continue in mainnet.md, step 9, after the restart: the test payment from G... to G...
```

**Owner.** Open the approval page and leave it open while the agent works:

```bash
stellar-agent approve serve --profile main
```

**Agent.** After the restart, check that `stellar_sep43_get_network` answers `PUBLIC` and
`stellar_sep43_get_address` the first address of the message. If not, stop: you are connected to
another wallet. Then pay the smallest useful
amount to the owner's own address, with the skill `stellar-agent-wallet`. Check that `stellar_transaction_status` says
`SUCCESS`.

If the wallet answers `account.unread`, wait as long as the message says, or five minutes
if it names no time, and try again. If it answers
`network.witness_unavailable`, the second provider does not answer: check step 3.

Then send the message on the emergency stop from step 6 of
[SKILL.md](../SKILL.md#set-up-on-testnet), with `main` in place of `practice`, and make the
backup in [care.md](care.md#backup).
