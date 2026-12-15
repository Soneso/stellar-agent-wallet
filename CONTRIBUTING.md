# Contributing

Start with [Your first pull request](#your-first-pull-request), or copy the [agent prompt](#start-here-with-your-agent).
Contributions target `next`, the integration branch; `main` holds the released state. A typo or broken link needs no issue; every other change starts from an issue.

## Your first pull request

1. Choose an unassigned [`good first issue`](https://github.com/Soneso/stellar-agent-wallet/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/Soneso/stellar-agent-wallet/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22).
   Avoid `security-sensitive` issues for your first contribution; they affect signing, key handling, or serialized state.
2. Hold one open assignment at a time. Comment "I'll take this" and confirm your assignment before starting; stop if assignment takes more than a few minutes.
   After 14 days without a pull request or comment, a maintainer releases the claim and comments on the issue.
   For an unassigned issue, maintainers review the first pull request that fills the template and close later competing requests.
3. Run `gh repo fork Soneso/stellar-agent-wallet --clone`, then `cd stellar-agent-wallet`, or enter your existing clone.
   Run `git fetch upstream`, then `git switch -c <branch> upstream/next`, using a branch name that describes the change.
4. Implement the issue's scope as one focused change to [The bar for changes](#the-bar-for-changes), then follow [Writing style](#writing-style), [Gate suite](#gate-suite), and [Changelog entries](#changelog-entries).
5. Complete [Self-review before you open a pull request](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/maintainers/review-checklist.md#self-review-before-you-open-a-pull-request).
6. Follow [Commit and pull request conventions](#commit-and-pull-request-conventions), commit, then push with `git push -u origin <branch>`.
   Fill in the [pull request template](.github/PULL_REQUEST_TEMPLATE.md) and open with `gh pr create --base next`.
   Keep "Allow edits by maintainers" enabled, or state that you prefer to make every change yourself. Maintainers may push small fixes; you author the squash commit, which combines the pull request's commits into one.
   An HTTPS push carrying workflow changes needs `gh auth refresh -s workflow` when the token lacks that scope.
   First-time CI runs need maintainer approval.
   An approved pull request with passing required checks needs no rebase solely because `next` moves.

## Contributing with a coding agent

You own the change, understand it, answer review questions, and make revisions.
Issue fields describe the problem, location (Where), current and expected behavior, acceptance commands, required tools, extra gates, and hints.
`agent-ready` means Where and Acceptance contain commands; Gates lists checks beyond preflight, the script that runs the applicable local CI checks.

### Start here with your agent

Replace NNN with the issue number and give your agent this prompt:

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

## Getting set up

Install Git, GitHub CLI (`gh`), Bash 3.2 or later, and Python 3.11 or later; run `gh auth login` before forking.
Each issue names its gate tools from `bash .github/scripts/preflight.sh --list`; `--full` selects the complete registry except the two doctest rows. `--no-suites` runs the doctests in place of the test suites and skips coverage. [Preflight](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/maintainers/building.md#preflight) describes Python and PyYAML; the script prints installation hints for missing tools, including `actionlint`, `shellcheck`, and `jq`.
[Prerequisites](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/maintainers/building.md#prerequisites) describes Rust, `cargo-llvm-cov`, `cargo-machete`, `cargo-deny`, and `cargo-nextest`; the checkout's `rust-toolchain.toml` selects Rust.

## The bar for changes

Every change meets the [production-readiness checklist](https://github.com/Soneso/stellar-agent-wallet/blob/next/docs/maintainers/review-checklist.md).
Add no new unsafe code; existing production exceptions scope an allow around an operating system call.

## Gate suite

Run `bash .github/scripts/preflight.sh` and every issue acceptance command; all must pass.
Paste the preflight results and acceptance exit codes into the pull request.

## Changelog entries

Add a fragment when a change affects CLI, MCP, library API, configuration,
or wallet-user documentation: `README.md`, `SECURITY.md`, `docs/` outside
`docs/maintainers/`, and `skills/stellar-agent-wallet/`.
Tests, CI, `.github/`, maintainer docs, or contributor guidance alone need none.
For docs, use `added` for additions, `fixed` for corrections, else `changed`.
Name it `changelog.d/<slug>.<category>.md`, using a descriptive branch name.
Lowercase it and replace every character outside `a-z`, `0-9`, and `-` with `-`.
For example, `fix/Login_v2.1` becomes `fix-login-v2-1`.
Use a topic slug for generic branches; omit the pull request number.
Categories: `added`, `changed`, `deprecated`, `removed`, `fixed`, `security`.
For example, `changelog.d/account-timeouts.fixed.md` contains:

```markdown
- Retry an account lookup after a network timeout.
```

End the entry with `Thanks to @<your-login>.` unless you are a maintainer.
Keep `CHANGELOG.md` and `changelog.d/README.md` unchanged in branch history.
Never edit an existing fragment. Add a new file for a further entry.
Each fragment file belongs to one pull request and is never reused.
A sync merge brings released history from `main` into `next`.
A sync merge deletes fragments that `main` folds and deletes.
It never deletes a fragment that holds an unreleased entry under this rule.
An eligible sync merge has exactly two parents and brings new ancestry from
`main` through its second parent.
Its `CHANGELOG.md` equals the clean three-way merge over the parents' merge
base, preserving both sides' lines.
The result includes any deletions from that clean merge.
The guard refuses conflicts; a maintainer resolves and merges them.
The guard never accepts hand-resolved changelog bytes.
Move branch-authored changelog entries into new fragments and remove direct
edits from branch history; a later revert is insufficient.
If resolution is necessary, ask a maintainer to resolve the conflict on
`main` before a two-parent sync merge into `next` with a clean changelog result.
When merging updates from `next`, use a two-parent merge with the exact clean
`CHANGELOG.md` result.
Leave `changelog.d/README.md` unchanged on your branch and take its incoming
version in the merge.
Deleting that README fails the guard.
See the [release guide](docs/maintainers/releasing.md#cut-a-release-tag) for the
guard's checks.
Run `python3 .github/scripts/changelog.py check`; reviewers enforce scope.
See [fragment format][fragments] for syntax and guard details.

## Writing style

[fragments]: https://github.com/Soneso/stellar-agent-wallet/blob/next/changelog.d/README.md
Use present tense except for past-tense motivation in commit messages or pull request descriptions. Use American spelling, straight quotes, and sentences under 35 words; aim for 20.
Use no emoji or em dash; en dashes appear only in numeric ranges.
Docs and comments state current behavior and reasons, without history or contrasts with imagined behavior. Cut filler; give the number or measure.
Run `python3 .github/scripts/check-docs-style.py <file>` for the mechanical subset of these rules.

## Commit and pull request conventions

Use an imperative, capitalized subject without a type prefix or final period. Aim for 50 characters; allow at most 72 including the squash merge's `(#N)`.
State the motivation first, in past tense and anchored in time. For a defect, describe the incorrect behavior and its consequence; for a capability, name the task that requires it.
For an upstream change, name the upstream fact and starting state; for an improvement, give the goal, starting state, and available measurement and source.
For a default, deprecation, or removal, state the requirement and intended transition; for CI, tooling, or configuration, state the operational reason.
Follow with "This change:", verb-led bullets, and verification scoped to what ran; name the new or changed tests you probe.
Add `Closes #N` on its own line for each resolved issue; maintainers close issues merged into `next` manually.
Maintainers use the pull request title and description for the squash commit.

## Review process

Working days are Monday through Friday, Central European time (CET/CEST).
A maintainer acknowledges a new issue or pull request within one working day.
Review follows within three working days for documentation, scripts, or workflows, and five for Rust code.
Review questions receive an answer within two working days; @mention a [maintainer](MAINTAINERS.md) on the issue or pull request if a target passes.
Documentation, scripts, and workflows receive diff and CI review without testnet runs.
Signing paths, key handling, and serialized state receive a second full checklist review and affected testnet acceptance suites.
`waiting on maintainer` means the maintainer acts next; `waiting on author` means you do.
An idle pull request waiting on its author gets a reminder after 14 days and closes after 21. Drafts are exempt; you can reopen it.
[Governance](GOVERNANCE.md) explains merge authority and the triage role.

## Reporting bugs and requesting features

Use [Support](SUPPORT.md) for questions and bug reports; feature issues describe the use case and desired behavior.
Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Code of conduct

Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Contributions use the repository's [Apache-2.0 license](LICENSE).
