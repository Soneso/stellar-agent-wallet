# Agent skills for the Stellar Agent Wallet

Two [Agent Skills](https://agentskills.io) teach an AI agent how to work with the
wallet. They work with every agent program that supports the open standard, such as
Claude Code, Codex CLI, Cursor, and Gemini CLI.

| Skill | What the agent does with it |
|---|---|
| [stellar-agent-wallet](stellar-agent-wallet/SKILL.md) | Pays, checks payments, and knows what to do when a payment waits for you, is refused, or has an unclear outcome |
| [stellar-agent-wallet-setup](stellar-agent-wallet-setup/SKILL.md) | Installs the wallet, sets it up with you, changes rules, and helps with a new computer, a new key, or a problem |

The skills only explain. What the agent may do stands in your signed
[rules](../docs/rules.md). A [toolset](../docs/toolsets.md) is something else: it limits
which tools of the wallet an agent can use.

## Install

In Claude Code, the plugin brings both skills:

```text
/plugin marketplace add Soneso/stellar-agent-wallet
/plugin install stellar-agent-wallet@soneso-stellar-agent-wallet
```

For a manual install, run
`git clone https://github.com/Soneso/stellar-agent-wallet.git`, and copy the two folders
from it into the skills folder of the program, for example:

```bash
mkdir -p ~/.codex/skills
cp -R stellar-agent-wallet/skills/stellar-agent-wallet stellar-agent-wallet/skills/stellar-agent-wallet-setup ~/.codex/skills/
```

For Claude Code without the plugin, use `~/.claude/skills/` as the destination.
If the agent program refuses to write there, the owner runs the copy command.

## Status

This is a public alpha. The skills do not install the wallet by themselves; see
[Getting started](../docs/getting-started.md#1-install-the-wallet).
