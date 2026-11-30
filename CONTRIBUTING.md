# Contributing

Thanks for your interest in Stellar Agent Wallet. Contributions are welcome.
Questions and ideas go to
[Discussions](https://github.com/Soneso/stellar-agent-wallet/discussions); bugs
and feature requests are issues.

This is a public alpha under active development. Interfaces, output schemas, and
internal structure can change between commits. Expect change, and check the current
source before relying on a behavior.

## Getting set up

Stellar Agent Wallet is a Cargo workspace of `stellar-agent-*` crates that builds
one executable, `stellar-agent`, from crate `stellar-agent-cli`. It runs the CLI,
and it runs the MCP stdio server of the `stellar-agent-mcp` library crate as
`stellar-agent mcp serve` or under the file name `stellar-agent-mcp`. The MCP
integration tests start that server child, so build both packages first:
`cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-run`.

The repository pins Rust 1.100.0 in `rust-toolchain.toml`. On first use, `rustup`
installs it with the `rustfmt` and `clippy` components.
The workspace targets Rust edition 2024. A `cargo install` from crates.io uses
your own toolchain, which needs edition 2024 support; the crates declare no
`rust-version`. See
[docs/maintainers/building.md](docs/maintainers/building.md) for the prerequisites,
the gate-tool installation, the build commands, and the test tiers.

## The bar for changes

Every change must be production-ready. There is no separate "good enough for alpha"
standard.

The workspace lints are declared in the root `Cargo.toml`. Every crate except
`stellar-agent-sep7` inherits them. In particular:

- No `unsafe` code (`unsafe_code` is denied).
- No `unwrap`, `expect`, or `panic` in library code unless a path is provably
  infallible with an inline justification (`unwrap_used`, `expect_used`, and `panic`
  are denied).
- No `print_stdout`, `print_stderr`, or `dbg_macro` in library code.
- Every public item carries rustdoc (`missing_docs` is denied), with `# Errors`,
  `# Panics`, and `# Examples` where applicable.

Beyond the lints, a change is expected to:

- Fail closed. A check that runs before signing or submission refuses on error
  rather than proceeds. The behaviors that deliberately differ are documented: the
  audit chain-key pre-flight on the synthesized zero-config profile in
  [concepts](docs/concepts.md#fail-closed-on-an-unminted-audit-key) and the audit rows written
  after the chain action in [concepts](docs/concepts.md#the-hash-chained-audit-log). A
  change adds no new one without a security review.
- Keep secrets out of logs, `Debug` output, and error messages. Account identifiers
  and transaction hashes are redacted at info level. Secret material zeroizes on
  drop.
- Reuse the maintained Stellar crates (`stellar-xdr`, `stellar-strkey`,
  `stellar-rpc-client`, `stellar-baselib`) and existing repository code rather than
  hand-rolling equivalents. A decision not to reuse is documented.
- Ship tests that assert correct behavior. A test must fail if the behavior it
  covers regresses. A test that only raises the coverage number by exercising or
  asserting wrong behavior, or that would still pass if the code were broken, is a
  blocking finding. The fix is to correct the code or the expected value, never to
  keep a test that pins a defect.
- Document user-facing behavior (CLI commands, MCP tools) under `docs/`, and
  architecture and subsystem internals under `docs/maintainers/`.

The full production-readiness bar is the
[review checklist](docs/maintainers/review-checklist.md).

## Gate suite

Start local verification with `bash .github/scripts/preflight.sh`. It selects
checks for the files your branch changes and prints their results for the pull
request description. Issue-specific acceptance commands still apply.

`bash .github/scripts/preflight.sh --full` runs the complete local registry,
including coverage. Local coverage, `cargo machete`, and `cargo deny check` are
optional reproductions of CI checks.

CI classifies changes as documentation-only, no Rust input, or full.
Pull requests and unforced pushes into `next` can use either reduced class.
Both reduced classes run documentation tests and skip the twelve Rust jobs.
Other events and uncertain diffs run the full set.
The `ci-result` check validates each class as
[docs/maintainers/building.md](docs/maintainers/building.md) describes.
Opening, pushing to, or reopening a pull request evaluates coverage.
The required `coverage` check stays on both branches and runs on every triggered event.
An unlabeled pull request into `next` defers measurement to the push after merge.
Deferral requires successful classification and both measurement jobs skipped.
The `coverage` label requires both measurements and floors, including for docs-only pull requests.
Adding or removing a label takes effect on the next push or reopen.
Editing or labeling a pull request starts no Coverage run.
Pull requests into `main` always require both floors.
Pushes to `main`, schedules, and `workflow_dispatch` measure as well.
Pushes to `next` measure unless classification proves the change is docs-only.
A known red coverage floor on a push to `next` stops further merges into `next`.
The corrective fix may merge to restore the floors.
Ordinary integration resumes when that fix's push coverage is green.
Merges need not wait for every pending coverage push; the stop applies when a failure is known.
Self-tests run when their inputs change, and always on
`main`; live acceptance uses its separate workflow. The exact commands, gate-tool installation, and test tiers are in
[docs/maintainers/building.md](docs/maintainers/building.md).

See [Disk use](docs/maintainers/building.md#disk-use) for the disk space a preflight
retains and for cleanup guidance.

## Review process

An approved pull request whose current head passed every required check is not
updated only because `next` moved.
Before merging, a maintainer checks its merge with the latest locally available `next`.
The maintainer runs local preflight on that candidate and the applicable changed-crate
checks in both feature states, then records the result.
A clean text merge alone does not prove compatibility.

A full CI round on the updated head is required for merge conflicts, changes
to the same dependency on both sides, or changes to the same source file under
`crates/` on both sides.
Full rounds retain every applicable named check and the coverage policy above.
The `coverage` label remains the opt-in for measurement before merge.
The second review for signing paths, key handling, or serialized state still applies.
This policy requires no repository setting changes.

Your first contribution, whether an issue or a pull request, gets an automatic welcome comment that names the next step.

A maintainer acknowledges a new pull request within one working day (Monday to
Friday, Central European Time). The review follows within three working days for
a change to documentation, scripts, or workflows, and within five working days
for a change to Rust code. Questions in the review thread get an answer within
two working days. [GOVERNANCE.md](GOVERNANCE.md) states who merges and how a
contributor gains the triage role. The depth of the review follows what the pull
request changes:

- A maintainer reviews a pull request that changes only documentation, scripts,
  or workflows from the diff and the repository's CI checks, with no testnet
  run.
- Every other pull request, such as a change to Rust code, also runs the
  [gate suite](#gate-suite).
- A pull request that changes signing paths, key handling, or serialized state
  also gets a second review pass.

The second review pass checks the change against the full
[review checklist](docs/maintainers/review-checklist.md) before merge, and the
testnet acceptance suites of the crates it touches run. Expect that review to
take longer and to ask for tests that prove the refusal paths.

A maintainer pushes small fixes, such as wording, a test case, or a rebase,
onto your branch so that the pull request can land the same day. You stay the
author of the squash commit. This needs "Allow edits by maintainers" on the pull
request. If you prefer to make every change yourself, say so in the pull
request.

A `waiting on maintainer` label means the next step is ours; `waiting on author`
means it is yours. Comments and pushes move the labels at once. A review that
asks for changes or comments moves them through a sweep that starts after the
review, with a schedule as the fallback; an approval leaves them because the
maintainer merges next. An issue or pull request loses both labels when a person
closes it.

A pull request that waits on its author for 14 days gets a reminder, and it
closes after 21 days. Draft pull requests are exempt. You can reopen it at any time.

## Contributing with a coding agent

Coding agents start at [AGENTS.md](AGENTS.md) and can install
[skills/contributing](skills/README.md#contributing-skill).
The `agent-ready` label marks issues whose Where and Acceptance are stated as
commands. Such an issue states Gates only when it needs a check beyond
`bash .github/scripts/preflight.sh`.

### Start here with your agent

Pick an unassigned issue labeled `agent-ready`, note its number, and give your
coding agent this prompt with the number in place of NNN:

> You are contributing to https://github.com/Soneso/stellar-agent-wallet for me,
> as an outside contributor, with my GitHub account through the `gh` CLI. The
> issue is #NNN.
>
> 1. Read the issue with `gh issue view NNN --repo Soneso/stellar-agent-wallet`.
> If nobody is assigned, ask me, then comment exactly "I'll take this" on it. A
> workflow assigns the issue to me. Confirm the assignment before you continue.
> If nothing assigns it within a few minutes, stop and tell me.
> 2. Fork and clone with `gh repo fork Soneso/stellar-agent-wallet --clone`,
> then start a branch named for the change from the current upstream `next`:
> `git fetch upstream` and `git switch -c <branch> upstream/next`.
> 3. Read `AGENTS.md`, the sections "Contributing with a coding agent", "Commit
> and pull request conventions", and "Writing style" in `CONTRIBUTING.md`, and
> the section "Self-review before you open a pull request" in
> `docs/maintainers/review-checklist.md`. Follow them.
> 4. Make exactly the changes the issue describes, nothing more. A test asserts
> the correct behavior. If a test passes only by accepting something wrong, the
> code is wrong, not the test. If you add or change a test, revert the behavior
> it pins and confirm the test fails, then restore it and note how you checked.
> 5. Verify the result: every acceptance command in the issue gives the value
> the issue states, and `bash .github/scripts/preflight.sh` passes.
> 6. Show me the diff, the gate results, a commit message, and a pull request
> description. The commit message has one imperative subject line and a short
> body that states what was wrong and what the change does. The pull request
> description fills in `.github/PULL_REQUEST_TEMPLATE.md` with the preflight
> table and "Closes #NNN". After I confirm, commit with that message, push to
> my fork, and open the pull request against `next` with
> `gh pr create --base next` and that description.
> Keep "Allow edits by maintainers" enabled.
> 7. When a review comment arrives, show it to me with your proposed answer or
> change before you reply or push.

The agent stops three times: before it claims the issue, before it opens the
pull request, and before it answers a review comment. Read the diff before you
confirm the pull request. You own it and answer the review questions.

This is a wallet built for AI agents, and contributions built with AI agents are
welcome. Three things make that work:

- You own the pull request. The quality bar in
  [The bar for changes](#the-bar-for-changes) does not move, and the checks that
  apply to the change must pass. You, the human contributor, need to understand
  the change, answer review questions, and make requested revisions. A pull
  request whose author cannot explain it does not clear review, whatever tool
  wrote it.
- Teach your agent the wallet first. The repository ships an
  [agent knowledge skill](skills/) that teaches a coding agent the CLI surface,
  the MCP tools, the error-code families, and the security model. Install it
  before you start so your agent works from the project's conventions; see
  [skills/README.md](skills/README.md) for setup.
- Before the pull request, your agent runs `bash .github/scripts/preflight.sh`
  and the self-review section of the
  [review checklist](docs/maintainers/review-checklist.md). The pull request
  description carries the preflight table and names the tests it probed.

Good entry points are the issues labeled
[`help wanted`](https://github.com/Soneso/stellar-agent-wallet/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
and
[`good first issue`](https://github.com/Soneso/stellar-agent-wallet/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
Issues labeled `good first issue` need no Rust toolchain beyond what the issue
names; `help wanted` issues change Rust code and run the gate suite.

Issues touching signing paths, key handling, or serialized state get the second
review pass and are better second contributions than first ones.

To claim an issue that carries `good first issue` or `help wanted` and has no
assignee, comment "I'll take this" on it, and the repository usually assigns it
to you within a few minutes. Hold one open assignment at a time. After 14 days
with no pull request and no comment, a maintainer releases the assignment and
says so on the issue.

If an issue is unassigned when you open a pull request for it, the first pull
request that fills in the template is the one reviewed. A maintainer closes a
later pull request for the same issue, with thanks and a pointer to another open
issue.

Work on a branch named for the change, for example `docs/exit-code-2` or
`fix/claim-refusal-codes`. Changes land through pull requests from a fork. In a
clone made with `gh repo fork --clone`, start the branch from the current
upstream `next` with `git fetch upstream` and
`git switch -c <branch> upstream/next`. Pull requests target `next`, the
integration branch; `main` receives `next` for each release.
Push it to your fork with `git push -u origin <branch>`.
A push over HTTPS that carries upstream changes
to workflow files needs a token with the `workflow` scope. Run
`gh auth refresh -s workflow` to add the scope to your gh login. CI runs on
every pull request. On your first contribution, the run starts after a
maintainer approves it. Every required check must pass before merge.

## Writing style

Documentation and code comments follow these rules:

- Sentences under 35 words, in present tense.
- No em dash or en dash. Use a comma, a period, or a colon.
- American spelling.
- No emojis.
- A comment states what holds and why. It does not tell the history of the code,
  and it does not describe behavior by contrast with something the code does not
  do.
- No filler words that only praise or soften. Give the number or the measure,
  or cut the word.

`python3 .github/scripts/check-docs-style.py <file>` checks the mechanical rules.
The file may live outside the checkout.

Commit messages and pull request descriptions follow the same rules except for
tense, which the next section sets.

## Changelog entries

A pull request adds a fragment when it changes what a wallet user sees.
That covers the behavior of a CLI command, an MCP tool, or a library API.
It also covers configuration and the user documentation: `README.md`,
`SECURITY.md`, `docs/` outside `docs/maintainers/`, and
`skills/stellar-agent-wallet/`.
A pull request into `next` validates skill source with
`bash .github/scripts/package-skill.sh --check-source` and does not rebuild
`skills/stellar-agent-wallet.zip`.
The release pull request into `main` rebuilds it with
`bash .github/scripts/package-skill.sh`.
It verifies the archive with `bash .github/scripts/package-skill.sh --check`
and runs `bash .github/scripts/preflight.sh --full`.
The script refuses source files containing CR bytes.
`.gitattributes` makes a checkout of the skill folder use LF line endings on
every platform.
For an existing CRLF checkout, commit or stash any changes in the skill folder
first.
Then run this command to rewrite only that folder with LF line endings:

```bash
git -c core.autocrlf=false archive HEAD skills/stellar-agent-wallet/ | tar -xf -
```

A change to tests, CI, `.github/`, maintainer documentation, or contributor
guidance alone adds no fragment.
A documentation change picks its category like a code change.
Use `added` for a new guide or section.
Use `fixed` for a correction of wrong guidance.
Use `changed` for every other documentation change.
`changelog.py check` validates fragments but does not require one.
Reviewers apply this rule.

A fragment is a pending changelog entry under `changelog.d/`.
It supplies the entry that source compatibility policies require.
Add one `<slug>.<category>.md` file for each category your change needs.
Use a descriptive branch name as the slug.
Lowercase it and replace every character outside `a-z`, `0-9`, and `-` with `-`.
For example, `fix/Login_v2.1` becomes `fix-login-v2-1`.
Use a topic slug for generic branch names such as `main` or `patch-1`.
Use lowercase letters, digits, and hyphens; omit the pull request number.
Categories are `added`, `changed`, `deprecated`, `removed`, `fixed`, and
`security`.
Each top-level entry starts with `- ` and contains text.
Indented continuations and nested lists follow an entry; headings and metadata
are invalid.

For example, `changelog.d/account-timeouts.fixed.md` contains:

```markdown
- Retry an account lookup after a network timeout.
```

A documentation fix on the branch `docs/policy-check-exit-codes` adds
`changelog.d/docs-policy-check-exit-codes.fixed.md`, which contains:

```markdown
- Correct the `profile policy-check` exit codes in the troubleshooting guide.
```

Keep `CHANGELOG.md` and the fragment README unchanged in contributing pull
requests. Move any direct changelog entries into fragments.
Remove the `CHANGELOG.md` edits from the branch history; a later revert commit
still fails the integration guard.
An eligible sync merge has exactly two parents and brings new ancestry from
`main` through its second parent.
Its `CHANGELOG.md` equals the clean three-way merge over the parents' merge
base, preserving both sides' lines.
The guard refuses conflicts; a maintainer resolves and merges them.
The guard never accepts hand-resolved changelog bytes.
Existing fragments here are paths present at the PR merge base or imported
from `main`. Imported paths are protected in descendants of their sync merge.
A PR may revise a fragment it adds itself before such an import.
An update merge may take its second parent from the ancestry of the PR base
on `next`; every changelog path must equal the clean three-way result.
Never edit an existing fragment. Add a new file for a further entry.
Each fragment file belongs to one pull request and is never reused.
A sync merge deletes fragments that `main` folds and deletes.
It never deletes a fragment that holds an unreleased entry under this rule.
The fragment README states the rules the guard applies to branch history and
filename conflicts.

Run `python3 .github/scripts/changelog.py check` to validate your fragments.
Run `python3 .github/scripts/changelog.py preview` to read the folded
Unreleased section without changing files.
See [Fragment format](changelog.d/README.md) and
[Release preparation](docs/maintainers/releasing.md#cut-a-release-tag).

## Commit and pull request conventions

- The subject line of a commit and the title of a pull request are one imperative
  sentence that completes "If applied, this change will ...".
  For example: `Report keyring write failures with their cause`.
  Capitalize the subject and title, and omit the period. Aim for about 50
  characters, with at most 72 including the `(#N)` that the squash merge appends.
  Use no type prefix such as `fix:` or `docs:`: the CHANGELOG carries the category.
- The body of a commit and the description of a pull request state the motivation
  first. Write the motivation in the past tense, because the log is read long
  after the merge. Anchor it in time. A change with several purposes leads with
  the main one. The opening depends on the kind of change:
  - A defect: what the code did before and why that was wrong, for example
    "Before this change, ...".
  - A new capability: the task that prompted it. What the capability enables
    goes under "This change:".
  - An upstream change, such as a protocol version, a specification revision, a
    dependency, or generated code: the upstream fact with its identifier, then
    where the code stood.
  - An improvement, such as refactoring, simplification, performance, or
    hardening: the goal and the starting state. Add a measurement and its source
    where one exists.
  - A changed default, a deprecation, or a removal: the requirement and the
    intended transition.
  - CI, tooling, and configuration: the requirement or the operational reason.
- After the motivation, describe what the change does with "This change:"
  followed by bullets that start with a verb, or with imperative sentences.
  Then state the verification: the gates that ran and their results, scoped to
  what ran. Name the CI job that proves what the local machine cannot.
  Add `Closes #N` on its own line only when the pull request resolves that issue.
  Use one issue per line.
- Keep one focused change per pull request. Split unrelated work into separate
  pull requests.
- Fill in every part of the
  [pull request template](.github/PULL_REQUEST_TEMPLATE.md), which GitHub places
  in the description when you open a pull request.
- The maintainer sets the squash commit's subject to the pull request title and
  its body to the description. The maintainer adjusts a title in another form
  at merge.

## Reporting bugs and requesting features

Open a GitHub issue at
[github.com/Soneso/stellar-agent-wallet](https://github.com/Soneso/stellar-agent-wallet/issues).

For a bug, include:

- What you did and what you expected.
- The output you got, with secrets removed.
- The version (`stellar-agent --version`) or the commit you built from, and your platform and target.
- A minimal reproduction where possible.

For a feature request, describe the use case and the behavior you want.

Do not report security vulnerabilities in a public issue. Follow
[SECURITY.md](SECURITY.md) instead.

## Code of conduct

Participation in this project is governed by the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

Stellar Agent Wallet is licensed under Apache-2.0. By contributing, you agree that
your contributions are licensed under Apache-2.0.
