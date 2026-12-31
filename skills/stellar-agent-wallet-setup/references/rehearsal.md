# Rehearse mainnet with play money

Read when the owner wants to go through the mainnet steps on testnet first.

The profile `rehearsal` has every protection of a mainnet profile: two providers, signed
rules, and a passkey. The owner does the owner steps here too. It pays in XLM,
so nobody needs test USDC.

## 1. Prepare (owner)

- **Two RPC endpoints for testnet**, from two providers. The example takes the public one as
  the first. The Stellar documentation
  [lists others](https://developers.stellar.org/docs/data/apis/rpc/providers).
- **Two test keys.** The owner runs this twice in their own terminal, and keeps both
  addresses and secret keys. The first account pays, and the key of the second signs the
  rules:

  ```bash
  stellar-agent accounts generate-key
  ```

  The owner runs this once for each address so both the payment account and the
  recipient in step 7 exist on testnet. Never use these keys on mainnet.

  ```bash
  stellar-agent friendbot --account G...
  ```

## 2. Create the profile (owner)

```bash
stellar-agent profile init --profile rehearsal --network testnet --protections mainnet-equivalent --rpc-url https://soroban-testnet.stellar.org --preset shop-day --asset XLM --tolerated-loss 100 --typical-payment 10 --total-budget yes --output table
```

The owner pastes the key of the first account, and then sees a preview of the rules. The agent
may pay up to 100 XLM in total, and the wallet asks above 50 XLM.

Check: `stellar-agent profile show rehearsal` shows `stellar:testnet` and the address of the
first account.

## 3. Enter the providers (agent, then owner)

Write `providers.toml`, with the second endpoint of the owner:

```toml
oracle_provider_url = "https://stellar.second.example"

[providers.primary]
operator = "Stellar Development Foundation"
host = "soroban-testnet.stellar.org"

[providers.oracle]
operator = "Second Provider Ltd."
host = "stellar.second.example"
independent_of_primary = true
```

Then the owner adds the file to the profile, with its full path:

```bash
stellar-agent profile apply-fragment --profile rehearsal < "/full/path/to/providers.toml"
```

If the second provider needs an access key, the owner stores it now. The command asks for it,
and the provider names the header:

```bash
stellar-agent profile enroll-rpc-credential --profile rehearsal --role oracle --header X-Api-Key
```

## 4. Register the owner, and allow a recipient (owner)

This line alone, with the key of the second account:

```bash
printf 'OWNER_KEY: ' && read -rs OWNER_KEY && echo && export OWNER_KEY
```

Then, with the address of the second account as the recipient:

```bash
stellar-agent profile enroll-owner-key --profile rehearsal --secret-env OWNER_KEY
stellar-agent profile bind-signer --profile rehearsal --owner-secret-env OWNER_KEY
unset OWNER_KEY
stellar-agent profile policy add-counterparty --profile rehearsal --recipient G...
```

## 5. Create the passkey (owner)

```bash
stellar-agent approve credential enroll --profile rehearsal
```

The owner creates the passkey in the browser, types the code from the page into the terminal
within five minutes, and saves `credential_fingerprint`. The wallet adds the passkey
to `policies/rehearsal.toml` and keeps the testnet chain. Ask the owner to compare all
fingerprints with their enrollment answers before signing.

Check the file. If something is wrong, the answer says what:

```bash
stellar-agent profile policy-check --profile rehearsal < "/full/path/to/policies/rehearsal.toml"
```

## 6. Sign and switch on (owner)

Set any custom thresholds in the draft first. The owner runs the line with `printf`
from step 4 alone. Check the testnet chain, hosts, limits, recipients, and passkey
fingerprints in the preview. Type `yes` only if they match.

```bash
stellar-agent profile enable-protections --profile rehearsal --secret-env OWNER_KEY
```

```bash
unset OWNER_KEY
stellar-agent profile enable-protections --profile rehearsal --check
```

`valid` must be `true` in the last answer.

## 7. Connect and pay

**Agent.** Connect with `--profile rehearsal`, as in step 4 of
[SKILL.md](../SKILL.md#set-up-on-testnet). Then send the owner this message, with the addresses of
the payment key and the second account:

```text
Please restart the agent program in the same folder. Then send this as your first message:

Use the skill stellar-agent-wallet-setup and continue in rehearsal.md, step 7, after the restart: the test payments from G... to G...
```

**Owner.** Open the approval page and leave it open:

```bash
stellar-agent approve serve --profile rehearsal
```

**Agent.** After the restart, check that `stellar_sep43_get_network` answers `TESTNET` and
`stellar_sep43_get_address` the first address of the message. If not, stop: you are connected to
another wallet.

Warn the owner that the first payment may return `account.unread`. If it does, wait as long as
the message says, or about five minutes if it gives no time, and try again.

Pay the second account 5 XLM, which goes through, and then
60 XLM, which waits for the passkey. After a payment,
`stellar_transaction_status` can answer `UNKNOWN` for up to about two minutes. That is normal: ask
again after the `earliest_retry_ms` in its `recovery`. While the outcome is open, never pay again,
and do what `next_action` says.

When both have arrived, ask the owner which of the two they want:

- Keep the rehearsal.
- Delete it: they close the agent program and run
  `stellar-agent profile delete rehearsal --protected`.

Then offer [mainnet.md](mainnet.md) as the next part, with new keys and a new passkey.
