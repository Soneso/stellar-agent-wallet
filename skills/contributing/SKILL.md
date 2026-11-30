---
name: stellar-agent-wallet-contributing
description: Use when a coding agent chooses, implements, or prepares a pull request for a Stellar Agent Wallet contribution from a repository checkout.
license: Apache-2.0
metadata:
  version: "0.1.0"
---

# Contributing to Stellar Agent Wallet

Use this procedure from the repository checkout. Resolve the repository paths
in these steps from the checkout root.

1. Choose an unassigned issue labeled `good first issue` or `help wanted`,
   prioritizing `agent-ready` tasks. Read its Where, Acceptance, and Gates fields
   in [.github/ISSUE_TEMPLATE/contribution_task.md](../../.github/ISSUE_TEMPLATE/contribution_task.md).
   An issue states Gates only when it needs a check beyond
   `bash .github/scripts/preflight.sh`. When the issue has no Gates section,
   its Acceptance section holds the gate commands.
   See [CONTRIBUTING.md](../../CONTRIBUTING.md#contributing-with-a-coding-agent)
   for the labels and suitable first changes.
2. Claim the issue by commenting "I'll take this". Hold one open assignment at a
   time, following [CONTRIBUTING.md](../../CONTRIBUTING.md#contributing-with-a-coding-agent).
3. Fork the repository and create a branch whose name says what the change
   does, such as `fix/claim-refusal-codes`. Start it from the current upstream
   `next` with `git fetch upstream` and `git switch -c <branch> upstream/next`,
   following [CONTRIBUTING.md](../../CONTRIBUTING.md#contributing-with-a-coding-agent).
4. Implement the acceptance criteria to
   [The bar for changes in CONTRIBUTING.md](../../CONTRIBUTING.md#the-bar-for-changes).
   Apply [Writing style](../../CONTRIBUTING.md#writing-style) to the edits.
5. Start local verification with `bash .github/scripts/preflight.sh`, then run
   the issue's Acceptance and Gates commands.
   Use `bash .github/scripts/preflight.sh --list` to inspect the selection.
   `bash .github/scripts/preflight.sh --full` runs the complete local registry,
   including coverage. Local coverage, machete, and deny are optional reproductions.
   CI classifies changes as documentation-only, no Rust input, or full.
   Pull requests and unforced pushes into `next` can use either reduced class.
   Both reduced classes run documentation tests, as
   [docs/maintainers/building.md](../../docs/maintainers/building.md) describes.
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
   Pull requests into `next` use `bash .github/scripts/package-skill.sh --check-source` for skill source.
   The release pull request into `main` rebuilds the archive, verifies it with `--check`, and runs `preflight.sh --full`.
   Self-tests run when their inputs change, and always on `main`.
   Live acceptance uses its separate workflow.
   Follow [docs/maintainers/building.md](../../docs/maintainers/building.md#preflight)
   for the gates, and record each exit code and unavailable gate.
6. Complete the self-review in
   [docs/maintainers/review-checklist.md](../../docs/maintainers/review-checklist.md#self-review-before-you-open-a-pull-request).
   Confirm each new test fails when you revert the behavior it checks, and name
   the tests you probe in the pull request.
7. Fill in [.github/PULL_REQUEST_TEMPLATE.md](../../.github/PULL_REQUEST_TEMPLATE.md),
   including the preflight table and the issue it closes. Open the pull request
   with `gh pr create --base next`. Follow the commit and
   pull request conventions in
   [CONTRIBUTING.md](../../CONTRIBUTING.md#commit-and-pull-request-conventions).
8. Answer review questions and make requested revisions when the pull request
   carries `waiting on author`; `waiting on maintainer` means the maintainer acts
   next. Follow the response expectations in
   [CONTRIBUTING.md](../../CONTRIBUTING.md#review-process).
