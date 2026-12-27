---
name: Contribution task
about: Describe a scoped task that an outside contributor can pick up.
---

## How to contribute

To work on this issue, let your coding agent claim and solve it with this prompt:

<details>
<summary>Prompt for your coding agent</summary>

```text
Solve issue #NNN of https://github.com/Soneso/stellar-agent-wallet for me, with
my GitHub account through `gh`.

1. Read the issue with
`gh issue view NNN --repo Soneso/stellar-agent-wallet --json title,body,labels,assignees,comments`.
If someone else is assigned, stop and tell me. If nobody is, comment exactly
"I'll take this". A workflow assigns me. Continue only when I am in `assignees`.
If it replies instead, or nothing happens within five minutes, stop and tell me.
2. Run `gh repo fork Soneso/stellar-agent-wallet --clone` and
`cd stellar-agent-wallet`, or go to the clone of my fork that I already have.
If it has no remote `upstream`, run
`git remote add upstream https://github.com/Soneso/stellar-agent-wallet.git`.
Then run `git fetch upstream` and
`git switch -c <branch> upstream/next`, with a branch name that describes the
change.
3. Read `AGENTS.md` and follow it.
4. Show me the diff, the results of the checks, the commit message, and the
text of the pull request, and wait. After my yes, push and open the pull
request.
5. Show me each review comment with your answer or change, and wait for my yes
before you reply or push.
```

</details>

[Contributing](https://github.com/Soneso/stellar-agent-wallet/blob/next/CONTRIBUTING.md) says what happens after the pull request, and how to work without an agent.
The maintainer filing this issue replaces NNN in the prompt once the issue number exists.
A maintainer adds `agent-ready` when Where and Acceptance contain commands.

## Problem

Describe what is wrong or missing and why it matters.

## Where

Name the file, function or heading, and commit.
Include commands that locate the relevant code or text.

## Current behavior

State the current result.

## Expected behavior

State the required result.

## Acceptance

Give commands with their current and expected results.

- [ ]

## Tools

List the tools that the change and its checks need, such as Rust, Node, or `shellcheck`.

## Gates

List checks beyond `bash .github/scripts/preflight.sh`; remove this section when none apply.

## Hints

Link related code, documentation, or a similar change.
