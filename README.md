<p align="center">
  <img src="docs/assets/banner.svg" alt="Stellar Agent Wallet banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Soneso/stellar-agent-wallet/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Soneso/stellar-agent-wallet/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI status"></a>
  <a href="https://crates.io/crates/stellar-agent-cli"><img src="https://img.shields.io/crates/v/stellar-agent-cli?style=for-the-badge&label=crates.io" alt="crates.io version"></a>
  <a href="https://github.com/Soneso/stellar-agent-wallet/releases"><img src="https://img.shields.io/github/v/release/Soneso/stellar-agent-wallet?include_prereleases&style=for-the-badge&label=release" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Soneso/stellar-agent-wallet?style=for-the-badge" alt="License"></a>
  <a href="https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md"><img src="https://img.shields.io/badge/docs-getting_started-4cc9f0?style=for-the-badge" alt="Getting started"></a>
  <a href="https://github.com/Soneso/stellar-agent-wallet/issues?q=is%3Aissue+is%3Aopen+label%3Aagent-ready"><img src="https://img.shields.io/github/issues/Soneso/stellar-agent-wallet/agent-ready?style=for-the-badge&label=agent-ready%20issues" alt="Open agent-ready issues"></a>
  <a href="https://soneso.com"><img src="https://img.shields.io/badge/maintained_by-Soneso-243b5c?style=for-the-badge" alt="Maintained by Soneso"></a>
</p>

# Stellar Agent Wallet

Stellar Agent Wallet lets an AI agent pay on the Stellar network without
getting your secret key. You sign rules that say what the agent may spend and
to whom. The wallet refuses what the rules do not allow, asks you where they
say so, and keeps a log.

This is alpha software without warranty. Start on testnet, where the money is
play money. On mainnet, use an account that holds only what you can afford to
lose.

## What it protects you from, and what not

The wallet stops:

- payments above your limits, and payments to recipients you did not allow
- an agent that asks for your key: no tool of the wallet hands it out
- a payment that differs from the one you approved
- most hidden changes to the log

The wallet does not stop:

- An agent that wastes money within your limits. The limit is the loss you
  accept.
- A program that runs under your system user, which includes an agent with a
  terminal. On testnet, it can approve its own payments. On mainnet, approvals
  need your passkey, which your device releases only with your fingerprint,
  face, or PIN. The program can still lift an emergency stop and try to reach
  the stored payment key. If your agent has a terminal, run the wallet
  [under its own system user](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/dedicated-user.md).
- A payment to the wrong address that you approved. Nobody can reverse a
  payment on Stellar.

[How it works](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/how-it-works.md) shows what stands behind each point.

## What an agent can do with it

- Send XLM, USDC, and other Stellar assets, read balances, and create accounts
- [Pay for web services](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/paid-services.md) that charge per request
- On testnet only: trade tokens, use yield vaults, and work with smart accounts

## Start with your agent

Copy this text to an agent that can run commands on your computer:

```text
Set up the Stellar Agent Wallet for me on testnet. Follow this guide:
https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md
Do the steps marked "agent" yourself. For each step marked "owner", show me the
command, explain it in one sentence, and wait until I ran it in my own terminal.
Never ask me for a secret key, and never run a command that shows or needs one.
```

<a id="install"></a>

## Start by hand

You need [cargo-binstall](https://github.com/cargo-bins/cargo-binstall), or
[download an archive](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#1-install-the-wallet) instead.

```bash
cargo binstall --locked --disable-strategies quick-install,compile stellar-agent-cli@0.2.0-alpha.3
stellar-agent accounts create --generate --fund-with-friendbot
stellar-agent profile init --profile trial --engine noop
```

The second command prints a test account and its secret key. The third asks for
that key and stores it in the keyring, where your system keeps passwords. This setup
checks no rules. Run the second command again for an account that receives the test
payment, and go on with [Connect your agent](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/getting-started.md#4-connect-your-agent).

## What only you decide

| Decision | Where you make it |
|---|---|
| How much the agent may spend, and on whom | In the [rules](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/rules.md). The wallet shows a [preview](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/rules.md#read-the-preview) when it creates them, and they count only after you sign. |
| Whether a single payment goes out | On the [approval page](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/daily-use.md#approve-a-payment), with your passkey on mainnet |
| When everything stops | With the [emergency stop](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/daily-use.md#stop-everything) |

Create and type secret keys only in your own terminal, never in a chat with an
agent.

## Find more

- [Daily use](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/daily-use.md): approve, read the log, stop the agent
- [When something goes wrong](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/when-something-goes-wrong.md): backup, new
  computer, errors, removal
- [Settings](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/settings.md): what you can change in a profile
- [Security model](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/security-model.md): what the wallet guarantees, against
  whom, and where each guarantee ends
- [Toolsets](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/toolsets.md), [output for scripts](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/output.md), and
  [checking a download](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/verifying-releases.md)
- `stellar-agent --help`: every command and option
- [Discussions](https://github.com/Soneso/stellar-agent-wallet/discussions) for
  questions, [SUPPORT.md](https://github.com/Soneso/stellar-agent-wallet/blob/main/SUPPORT.md) for help, and [SECURITY.md](https://github.com/Soneso/stellar-agent-wallet/blob/main/SECURITY.md)
  to report a vulnerability

## The project

The wallet is a community experiment that [Soneso](https://soneso.com)
maintains. AI agents write most of the code, and a maintainer reviews every
change. To take part, read [CONTRIBUTING.md](https://github.com/Soneso/stellar-agent-wallet/blob/main/CONTRIBUTING.md). The license is
[Apache-2.0](LICENSE).

"Stellar" is a trademark of the Stellar Development Foundation.
This is an independent project, not affiliated with, sponsored, or endorsed by the Stellar Development Foundation.
