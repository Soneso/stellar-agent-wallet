# Live runs

Read when a change needs the testnet suites, or when a maintainer asks for the keychain measurement or the validation of the dedicated user.

## Testnet suites

Use the driver, never `cargo test` on a live target. Without the driver, a test can reach the real key store, and a suite that runs no test passes.

```bash
env -i PATH="$PATH" HOME="$HOME" STELLAR_AGENT_TEST_KEYRING=headless \
  FILTER=<part of crate/target> bash .github/scripts/run-testnet-acceptance.sh
```

Keep `env -i`. The driver obeys an inherited key store, key, or permit, and would then use the real keychain. Add a variable that a suite needs, such as `CHROME`, before `FILTER`.

- `MAINNET_WRITE` is off by default in the driver and on by default in the workflow. Test a change to signing in both.
- Without a filter, a local run refuses before the first suite, because the protected suites need the key store of the system.
- A suite that signs for a smart account needs a second RPC provider in `STELLAR_AGENT_ACCEPTANCE_PROVIDERS`. The value is the TOML text itself, not a path. It has at least `schema = 1` and a `[secondary]` table whose `url` is on another host than the primary one. The URL can contain an access key, so a person starts these suites.
- Browser suites need Chromium. Those with HTTPS run on Linux only.

The driver repeats a failed test once, and a browser suite up to twice. The first failure still counts. Read every log in `target/tmp/testnet-attempts/`. Status 2 (no test ran) and status 3 are not repeated. Status 3 can mean a payment that was sent and not proven: never repeat it.

### The workflow

```bash
gh workflow run testnet.yml --ref <branch> -f filter=<part of crate/target> -f mainnet_write=true
```

You may start and repeat it while the run receives no secret; otherwise a person does. `full_run=true` with an empty filter is the acceptance of a release.

When many suites fail on missing accounts at once, testnet may have been reset.

A green run does not prove mainnet.

## Keychain measurement

It counts the dialogs that macOS shows when the CLI and the MCP server use the same keys. Repeat it when the signing of the executables, their identity, or the storage of keys changes.

A person does it. Never answer a dialog yourself.

**Setup.** Apple silicon, and a new macOS account that is deleted afterward. `STELLAR_AGENT_KEYRING_BACKEND` stays unset. Measure two installations, each in its own new account:

- The signed archive: a person starts `gh workflow run notarize-smoke.yml --ref main -f export_archive=true` and downloads the artifact `signed-aarch64-apple-darwin-smoke`.
- The cargo installation from [Getting started](../../../../docs/getting-started.md), with `stellar-agent` copied to `stellar-agent-mcp`.

**Steps.** Use a standard testnet profile with the name `default`. The person puts the secret keys into `WALLET_SK` and `OWNER_KEY` as [Register the owner](../../../../docs/getting-started.md#pass-a-secret-seed) shows.

1. Create the payer, the recipient, and the owner: three times `stellar-agent accounts create --generate --fund-with-friendbot`. The output contains the secret key, so it stays in the person's terminal.
2. `stellar-agent profile init --profile default --network testnet --secret-env WALLET_SK`
3. `stellar-agent profile enroll-owner-key --profile default --secret-env OWNER_KEY`
4. Write the policy from [Practice on testnet](../../../../docs/rules.md#practice-on-testnet), with `profile:default` as its scope and 50 XLM for `approval_above`. Then run `stellar-agent profile sign-policy --profile default --secret-env OWNER_KEY`.
5. Start `stellar-agent-mcp --profile default` from an MCP client, and read `stellar_balances`.
6. Call `stellar_pay` for 60 XLM. Approve it with `stellar-agent approve --id APPROVAL_ID --profile default` while the server runs, then call `stellar_pay_commit`.
7. Stop the server, and wait until its process is gone. Then pay from the CLI: `stellar-agent pay <recipient> "10 XLM" --source <payer> --secret-env WALLET_SK --profile default`.
8. Start the server again, read the balance, and pay 10 XLM through it.
9. Stop it, and pay from the CLI again.

Before each CLI payment the server must be stopped, because it holds the lock of the audit log. After a refusal, start again in a new account, because answered dialogs change the count.

**Record** after each step, also when nothing appeared: the step, the installation, the result, the number of dialogs that ask for access to an item, the number that ask for the password, the item, and its partition list. The person always chooses "Always Allow". Read the access lists with:

```bash
security dump-keychain -a login.keychain-db
```

Never add `-d`, and never use `find-generic-password -g`. Both print secrets.

**Result.** The signed archive passes with at most one access dialog for each item and version, and with no password dialog when the CLI and the server take turns. The cargo installation has no limit.

## Validation of the dedicated user

It proves on a real machine that [Run the wallet as its own user](../../../../docs/dedicated-user.md) separates the wallet from the agent. No such run is recorded yet, so do not write that the separation is validated.

`scripts/deploy/validate-linux.sh` and `scripts/deploy/validate-macos.sh` guide the run and write the record. A person runs them, because they need root and secrets at the prompt.

The scripts cannot enforce this:

- Use a machine that can be erased. The setup creates a user and changes `sudo` rules.
- Each platform needs two runs, `--phase local` and `--phase signed-origin`. Copy the record to another machine after the first run, then reset the machine.
- Run macOS over `ssh`. A desktop session could hide that the wallet needs one.
- Keep a second terminal with root rights open.
- For the approval round trip, the person creates a mainnet payment with a new `business_id` through the MCP client. This spends real XLM. Agree on the amount first.

Exit code 2 means incomplete. It is not a pass. Before the record leaves the machine, check that it holds no secret key, provider address, password, or one-time link.
