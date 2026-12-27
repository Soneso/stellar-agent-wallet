# Getting started

After this page, your agent can pay on testnet, and you know how to move to
mainnet. Testnet takes minutes. Mainnet needs preparation: two network
providers, two keys, and a passkey.

Each step says who does it. **Agent** steps are safe for an agent with a
terminal. **Owner** steps are yours, in your own terminal, because they create or
need a secret key, or decide about money.

Words used on all pages:

- **Profile**: a named setup with one network, one paying account, and its rules.
- **Payment key**: the secret key of the account that pays. The commands call it
  the signer. It is stored in the keyring of your system.
- **Owner key**: a second secret key, which makes your rules valid. The wallet
  does not store it. Whoever has it can change the rules.
- **Rules**: what the agent may do. The commands call them the policy.

<a id="install"></a>

## 1. Install the wallet

**Agent.** With [cargo-binstall](https://github.com/cargo-bins/cargo-binstall):

```bash
cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.2
```

With a Rust toolchain only, `cargo install --locked stellar-agent-cli@0.2.0-alpha.2`
builds the same version from source.

Without either, download an archive. This is the one for a Mac with an Apple
chip:

```bash
curl -fLO https://github.com/Soneso/stellar-agent-wallet/releases/download/v0.2.0-alpha.2/stellar-agent-0.2.0-alpha.2-aarch64-apple-darwin.tar.xz
curl -fLO https://github.com/Soneso/stellar-agent-wallet/releases/download/v0.2.0-alpha.2/SHA256SUMS
shasum -a 256 --ignore-missing --check SHA256SUMS
tar -xJf stellar-agent-0.2.0-alpha.2-aarch64-apple-darwin.tar.xz
```

For another system, replace `aarch64-apple-darwin`:

| System | Name in the file |
|---|---|
| Mac with an Intel chip | `x86_64-apple-darwin` |
| Linux | `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`; check with `sha256sum` in place of `shasum -a 256` |
| Windows | `x86_64-pc-windows-msvc`, a `.zip` file; see [Verifying releases](verifying-releases.md#on-windows) |

Move `stellar-agent` from the unpacked folder to a folder in your `PATH`. Linux
also needs the system library `libudev.so.1`.

Check the result with `stellar-agent --version`.

## 2. Create a test account

**Owner.**

```bash
stellar-agent accounts create --generate --fund-with-friendbot
```

The answer holds the address of the account, which starts with `G`, and under
`secret_key` its secret key, which starts with `S`. The wallet shows the secret
key only this once. Store it in your password manager.

Friendbot, the service that hands out test money, puts 10,000 XLM into the account.
Run the command a second time to get an account that can receive the first
payment. You need only the address of that one.

## 3. Create a test profile

**Owner.**

```bash
stellar-agent profile init --profile trial --engine noop
```

The wallet asks for the secret key from step 2. What you paste is not shown.

`--engine noop` means that this profile checks no rules: the agent can spend all
the play money in the account. To try rules on testnet first, follow
[Practice on testnet](rules.md#practice-on-testnet).

## 4. Connect your agent

**Agent.** The wallet talks to the agent as an MCP server, the common way to give
an agent tools. For Claude Code, with the full path that `command -v stellar-agent`
prints:

```bash
claude mcp add stellar-agent -- /full/path/to/stellar-agent mcp serve --profile trial
```

Other programs take this entry in their MCP settings:

```json
{
  "mcpServers": {
    "stellar-agent": {
      "command": "/full/path/to/stellar-agent",
      "args": ["mcp", "serve", "--profile", "trial"]
    }
  }
}
```

Then install the two [agent skills](../skills/README.md#install). They teach your
agent how to pay, how to check a payment, and how to help you later.

Restart the agent program. One server serves one profile, and it reads the rules
when it starts. Restart it after every change to the profile or its rules.

**Agent.** Check that you now have tools whose names start with `stellar_`. If not,
stop here and see
[The agent does not see the wallet](when-something-goes-wrong.md#the-agent-does-not-see-the-wallet).
Do not start the server from a script to pay.

## 5. Make the first payment

**Owner.** Ask your agent, with the second address from step 2:

```text
Send 10 XLM on testnet to G... with the Stellar wallet, and tell me the
transaction hash.
```

Then look at the account that received the payment:

```bash
stellar-agent balances --account G...
```

The balance is 10,010 XLM.

<a id="mainnet-configurations-and-scope"></a>

## Set up mainnet writes

A mainnet profile moves real money. It always has rules, a second provider that
confirms what the first one says, and your passkey for approvals. Not everything
[works on mainnet](how-it-works.md#what-works-on-mainnet).

To rehearse with play money, write `rehearsal` in place of `main` in every step, use
testnet providers, and change these steps:

- After step 1, run `stellar-agent friendbot --account G...` twice. Use the payment
  address first, then the second address as the recipient for your test payment.
- In step 2, skip sending real money. Replace
  `--network mainnet` with `--network testnet --protections mainnet-equivalent`, and add `--asset XLM`.
- Step 6: the file already ends with the table `[protections]`. Add the lines below its
  `chain` line, without a second `[protections]`.
- Step 8: skip it.
- Approval page: check for `stellar:testnet`.

### 1. Prepare

**Owner.** You need:

- Two RPC endpoints for mainnet, from two providers that do not belong together.
  An RPC endpoint is the server through which the wallet reads and sends. The
  Stellar documentation
  [lists providers](https://developers.stellar.org/docs/data/apis/rpc/providers).
- Two fresh keys, a payment key and an owner key for signing the rules. Run this
  twice in your own private terminal. The wallet saves neither key.

  ```bash
  stellar-agent accounts generate-key
  ```

Save each secret in your password manager as soon as it appears. Label the keys
so you can tell them apart. Never give the owner key to an agent or reuse test keys
on mainnet.

### 2. Create the profile

**Owner.** Choose what your agent pays for and for how long you leave it alone, in
[Rules](rules.md#choose-a-preset). `api-day` is the smallest choice:

```bash
stellar-agent profile init --profile main --network mainnet --rpc-url https://rpc.example.com --preset api-day --output table
```

The wallet asks what the preset leaves open, and then for the payment key. It shows
a preview and writes the rules to a file, not signed yet.
[Read the preview](rules.md#read-the-preview) before you go on. The command ends with
a list of next steps. This page takes you through them.

From your usual wallet, send the XLM that the line "Recommended balance" names to the
address of the payment key. This opens the account on mainnet. If the agent pays in
XLM, add what it may spend. Send only what you can afford to lose.

### 3. Enter the providers

**Agent.** Write this to a file `providers.toml`, with your endpoints. `host` is
the server name in the address, and `operator` is the name of the company.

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

**Owner.** Read the file, then add it to the profile:

```bash
stellar-agent profile apply-fragment --profile main < providers.toml
```

In PowerShell, use `Get-Content providers.toml | stellar-agent profile apply-fragment --profile main`.

With `independent_of_primary`, you state that the two do not belong together. The
wallet cannot check that. If a provider needs an access key,
see [Settings](settings.md#providers).

### 4. Register the owner

<a id="pass-a-secret-seed"></a>

**Owner.** Type the owner key once, without showing it:

```bash
printf 'OWNER_KEY: ' && read -rs OWNER_KEY && echo && export OWNER_KEY
```

```bash
stellar-agent profile enroll-owner-key --profile main --secret-env OWNER_KEY
stellar-agent profile bind-signer --profile main --owner-secret-env OWNER_KEY
unset OWNER_KEY
```

The second command confirms that the payment key works for you. In PowerShell 7,
type the key with `$env:OWNER_KEY = Read-Host -MaskInput 'OWNER_KEY'` and remove it
with `Remove-Item Env:OWNER_KEY`.

### 5. Allow recipients

**Owner.** The list of recipients is empty at first. Add each address that the
agent may pay. On mainnet, choose recipients whose accounts are already open.

```bash
stellar-agent profile policy add-counterparty --profile main --recipient G...
```

### 6. Create your passkey

**Owner.**

```bash
stellar-agent approve credential enroll --profile main
```

Your browser creates the passkey. Type the code from the page into the terminal.
The command prints an entry with `credential_id_b64url` and
`public_key_sec1_b64url`.

Open the rules file, `policies/main.toml` in the [wallet folder](settings.md#where-the-files-are).
Add this at the end, with the two values from the command:

```toml
[protections]
classic_max_fee_per_op_stroops = 10000
approval_credentials = [
    { credential_id_b64url = "...", public_key_sec1_b64url = "..." },
]
```

### 7. Sign and switch on

**Owner.** Signing makes the rules valid. Switching on ties them to this computer,
which changes them, so you sign twice. Each time, check the network, limits,
recipients, protections, and passkey fingerprints before typing `yes`. Run one block
at a time. If you cancel, run `unset OWNER_KEY` and stop. Type the owner key as in
step 4, then:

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

The second command also adds `"1"` under `cross_check_thresholds` for each asset beside
XLM that the rules allow: the second provider confirms all its payments. With XLM alone,
it adds nothing. To exempt small payments, raise the number before you sign again.
The last command lists what is still missing.

### 8. Accept USDC

**Owner.** An account must agree to hold USDC before it can receive any. Skip this
for XLM.

```bash
stellar-agent trustline --profile main --from G... --asset USDC --business-id open-usdc
```

`--from` is the address of the payment key. `--business-id` is a name of your
choice: when you repeat the command with the same name soon after, it does not run
twice.
Then send USDC to the account.

### 9. Start

**Agent.** Remove the server of the practice profile, for example with
`claude mcp remove stellar-agent`. Then connect with `--profile main`, as in
[step 4 above](#4-connect-your-agent).

**Owner.** Open the approval page and keep it open while the agent works:

```bash
stellar-agent approve serve --profile main
```

Let the agent make one small payment to an address of your own first. If the
wallet refuses it, see
[When something goes wrong](when-something-goes-wrong.md#a-payment-is-refused).
Then go on with [Daily use](daily-use.md), and make a
[backup](when-something-goes-wrong.md#make-a-backup).
