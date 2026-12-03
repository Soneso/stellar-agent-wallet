---
name: Contribution task
about: Describe a scoped task that an outside contributor can pick up.
---

## How to contribute

To work on this issue, let your coding agent claim and solve it with this prompt:

<details>
<summary>Prompt for your coding agent</summary>

```text
You are contributing to https://github.com/Soneso/stellar-agent-wallet for me,
as an outside contributor, with my GitHub account through the `gh` CLI. The
issue is #NNN.

1. Read the issue with `gh issue view NNN --repo Soneso/stellar-agent-wallet`.
If nobody is assigned, ask me, then comment exactly "I'll take this" on it. A
workflow assigns the issue to me. Confirm the assignment before you continue.
If nothing assigns it within a few minutes, stop and tell me.
2. Fork and clone with `gh repo fork Soneso/stellar-agent-wallet --clone`
and `cd stellar-agent-wallet`, or `cd` into the clone you already have. Then
start a branch named for the change from the current upstream `next`:
`git fetch upstream` and `git switch -c <branch> upstream/next`.
3. Read `AGENTS.md`, the sections "Contributing with a coding agent",
"Changelog entries", "Commit and pull request conventions", and "Writing
style" in `CONTRIBUTING.md`, and
the section "Self-review before you open a pull request" in
`docs/maintainers/review-checklist.md`. Follow them.
4. Make exactly the changes the issue describes, nothing more. A test asserts
the correct behavior. If a test passes only by accepting something wrong, the
code is wrong, not the test. If you add or change a test, revert the behavior
it pins and confirm the test fails, then restore it and note how you checked.
5. Verify the result: every acceptance command in the issue gives the value
the issue states, and `bash .github/scripts/preflight.sh` passes.
6. Show me the diff, the gate results, a commit message, and a pull request
description. The commit message has one imperative subject line and a short
body that states what was wrong and what the change does. The pull request
description fills in `.github/PULL_REQUEST_TEMPLATE.md` with the preflight
table and "Closes #NNN". After I confirm, commit with that message, push to
my fork, and open the pull request against `next` with
`gh pr create --base next` and that description.
Keep "Allow edits by maintainers" enabled.
7. When a review comment arrives, show it to me with your proposed answer or
change before you reply or push.
```

</details>

Without an agent, follow [Your first pull request](https://github.com/Soneso/stellar-agent-wallet/blob/next/CONTRIBUTING.md#your-first-pull-request).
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

List the required tools from `bash .github/scripts/preflight.sh --list` when filing this issue.

## Gates

List checks beyond `bash .github/scripts/preflight.sh`; remove this section when none apply.

## Hints

Link related code, documentation, or a similar change.
