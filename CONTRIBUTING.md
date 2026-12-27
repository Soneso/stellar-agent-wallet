# Contributing

You choose an issue, your coding agent does the work, and you confirm what it shows you. You answer the reviewers, so make sure you understand it.

## Your first pull request

Choose an open issue without an assignee:

- [`good first issue`](https://github.com/Soneso/stellar-agent-wallet/issues?q=is%3Aissue+is%3Aopen+no%3Aassignee+label%3A%22good+first+issue%22): docs, scripts, or checks; a few hours.
- [`help wanted`](https://github.com/Soneso/stellar-agent-wallet/issues?q=is%3Aissue+is%3Aopen+no%3Aassignee+label%3A%22help+wanted%22): Rust code or tests.

`agent-ready` means that the issue has exact commands. Leave `security-sensitive` for later: it touches signing, keys, or stored state.

You can hold one issue at a time. After 14 days without a pull request or a comment, a maintainer releases it.

A typo or a broken link needs no issue. For other ideas, open one first.

## Contributing with a coding agent

You need Git and the [GitHub CLI](https://cli.github.com), signed in with `gh auth login`. Replace NNN with the issue number and give your agent this prompt:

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

## Review process

| Step | Time |
| --- | --- |
| A maintainer replies to your pull request | 1 working day |
| Review of docs, scripts, or workflows | 3 working days |
| Review of Rust code | 5 working days |
| Answer to a question in the review | 2 working days |

Working days are Monday to Friday, Central European time. If one passes, mention a [maintainer](MAINTAINERS.md).

On your first pull request, a maintainer has to start the checks. Changes to signing, keys, or stored state get a second full review and testnet runs.

A label says whose turn it is:

- `waiting on maintainer`: ours.
- `waiting on author`: yours. Push, or comment on the pull request, to hand it back. A reply to a line of code does not count.
- `stale`: it waited on you for 14 days and closes after 7 more. A push or a comment keeps it open. Drafts are exempt.

After approval, a maintainer merges it as one commit with you as the author, and closes the issue.

## Without an agent

Comment "I'll take this" on the issue, wait for the assignment, and follow [AGENTS.md](AGENTS.md).

### Getting set up

See [Set up](AGENTS.md#set-up).

### Gate suite

See [Verify](AGENTS.md#verify). CI runs these checks and [more](.agents/skills/maintaining/references/testing.md#preflight).

### Changelog entries

See [Changelog entry](AGENTS.md#changelog-entry).

### Commit and pull request conventions

See [Commit and pull request](AGENTS.md#commit-and-pull-request).

### Writing style

See [Writing style](AGENTS.md#writing-style).

## Questions, bugs, and vulnerabilities

- Questions and bug reports: [SUPPORT.md](SUPPORT.md).
- Vulnerabilities: [SECURITY.md](SECURITY.md), never in public.

The [Code of Conduct](CODE_OF_CONDUCT.md) applies. Contributions are licensed under [Apache-2.0](LICENSE).
