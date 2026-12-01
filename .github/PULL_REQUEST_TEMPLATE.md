<!-- Open this pull request against `next`, the integration branch; `main` receives `next` for each release. -->

## What this changes

<!--
State the motivation first, in the past tense and anchored in time. The opening
depends on the kind of change:
- A defect: what the code did before and why that was wrong, for example
  "Before this change, ...".
- A new capability: the task that prompted it. What the capability enables
  goes under "This change:".
- An upstream change: the upstream fact with its identifier, then where the
  code stood.
- An improvement: the goal and the starting state. Add a measurement and its
  source where one exists.
- A changed default, a deprecation, or a removal: the requirement and the
  intended transition.
- CI, tooling, and configuration: the requirement or the operational reason.
A change with several purposes leads with the main one. Then "This change:"
with bullets that start with a verb. Then the verification, scoped to what ran.
-->

Closes #N

<!-- Replace N with the number of the issue this pull request resolves. -->

## Gates run

<!--
Start local verification with `bash .github/scripts/preflight.sh` and paste its
table here. Also list issue-specific acceptance commands and their exit codes.
`bash .github/scripts/preflight.sh --full` runs the complete local registry,
including coverage. Local coverage, machete, and deny are optional reproductions.
CI classifies changes as documentation-only, no Rust input, or full.
Pull requests and unforced pushes into `next` can use either reduced class.
Both reduced classes run documentation tests, as `docs/maintainers/building.md` describes.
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
Skill changes into `next` run `package-skill.sh --check-source`.
The release pull request into `main` rebuilds the archive, runs `--check`, and runs `preflight.sh --full`.
Live acceptance uses its separate workflow.
-->

-

## Checklist

Confirm each item for this description, the documentation, and the code comments in the change. The rules are in the [Writing style](https://github.com/Soneso/stellar-agent-wallet/blob/main/CONTRIBUTING.md#writing-style) section of the contributing guide.

- [ ] "Allow edits by maintainers" is enabled, so a maintainer can push small fixes to the branch.
- [ ] The title is one imperative sentence without a type prefix.
- [ ] Every sentence is under 35 words.
- [ ] No em dash.
- [ ] No filler adjectives.
- [ ] No history of how the code got there.
- [ ] No contrast with imagined wrong behavior.
- [ ] Comments state invariants.
- [ ] A change a wallet user sees adds a fragment under `changelog.d/`, as [Changelog entries](https://github.com/Soneso/stellar-agent-wallet/blob/main/CONTRIBUTING.md#changelog-entries) states.
- [ ] I understand every line of the change and can answer questions about it.
- [ ] Every new test fails when the behavior it pins is reverted (the self-review section of the review checklist).
