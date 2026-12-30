# Release

Read when you prepare, rehearse, tag, publish, or repair a release.

`<version>` has no `v`. The tag is `v<version>`.

## What cannot be undone

- **A crate version on crates.io.** It can be yanked, never replaced or deleted.
- **A pushed tag.** It starts the release, and the published GitHub release is public at once. Never move or reuse a tag: signatures and provenance name its commit.

## What a person does

A person pushes the tag, starts the runs marked below and their reruns, and approves the environments `release-signing` and `crates-io`. They also upload new crates and assign the two reviews.

## 1. Freeze and accept

Choose the commit on `next` that becomes the release, and stop merging. Before it goes to `main`, exactly this commit gets:

1. The full testnet acceptance, with the build that users get. [live-runs.md](live-runs.md) says who starts it:

   ```bash
   gh workflow run testnet.yml --ref next -f full_run=true -f mainnet_write=true
   ```

   Leave `filter` empty. The run must use the frozen commit.
2. The two reviews below, when the release can write to mainnet.

### Reviews of a mainnet release

Two reviewers who did not write the code do each review.

| | Signing authority | Approval |
| --- | --- | --- |
| Scope | The path from the policy decision to the signature, the witness, the operation record, recovery, and the audit log | The approval record, its use, revocation, the page, the remote listener, and enrollment |
| Attackers | An agent with MCP access, another process of the same user, a lying or silent endpoint, a copied approval, a restored old state file | The same, and a device on the approving network |
| Named tests must show | Every claimed invariant | Single use, digest binding, revocation, invalidation after the policy is signed again, and origin binding |

The browser suites must pass at the configured origin. Every blocking finding is closed with a regression test. The result is a written verdict with the invariants, the probes, and the findings.

What changes between the frozen commit and the tag is reviewed before the tag. A change of code in it repeats the acceptance.

## 2. Prepare the version

Work on a branch that goes to `main` and contains the frozen commit. It needs a merge commit, not a squash, so that `main` can return to `next` cleanly. When `CHANGELOG.md` conflicts between the branches, resolve it on `main` first. The guard on `next` accepts only a clean merge.

1. Set the version in the root `Cargo.toml`: once under `[workspace.package]`, and in every internal entry of `[workspace.dependencies]`. Then let cargo update `Cargo.lock`.
2. Set it in the pages with install commands. `check-install-surface.py` finds only the usual forms, so search for the old version as well.
3. When a skill under `skills/` changed, raise the plugin version in `.claude-plugin/marketplace.json` and in `skills/.claude-plugin/plugin.json`. Installed plugins update only when the number rises.
4. In `CHANGELOG.md`, put the Unreleased body under `## [<version>] - YYYY-MM-DD`, leave an empty `## [Unreleased]` above it, and update the comparison links at the end. Then fold in the fragments:

   ```bash
   python3 .github/scripts/changelog.py check
   python3 .github/scripts/changelog.py release --version <version>
   ```

   The script needs the heading and does not create it. Run it again when a fragment arrives later.
5. Write `.github/release-notes/<version>.md` for users: what they get, what they must do when they upgrade, how to install, who contributed, and a link to the changelog section.
6. Pack both wallet skills, and check the archives:

   ```bash
   bash .github/scripts/package-skill.sh
   bash .github/scripts/package-skill.sh --check
   ```

   The check fails whenever an archive differs from its source. Between releases that is normal on `next`.
7. Run `bash .github/scripts/preflight.sh --full --base origin/main`.

## 3. Rehearse

```bash
gh workflow run release-rehearsal.yml --ref <branch>
```

It builds all five targets and packs all crates, and it signs and publishes nothing. Do it before the merge, because a build error after the tag costs a version number.

Each archive includes `THIRD-PARTY-LICENSES` with the license texts of the bundled code. When the run stops because a text is missing, or because a crate or a vendored file changed, its message names what to correct in `about.hbs` and `licenses.py` in `.github/scripts/release/`. Check the license first.

After a new Apple certificate or API key, a person starts `gh workflow run notarize-smoke.yml --ref main`.

Run `bash .github/scripts/check-crates-exist.sh`. It names every crate that crates.io does not have. The publish run stops at each, so a crate owner must be available.

## 4. Tag

After the merge, list what changed since the frozen commit, and show it for the review:

```bash
git fetch origin
git diff <frozen-commit> origin/main
```

Expect only the changelog, versions, notes, and archives. Then a person runs:

```bash
git tag v<version> <reviewed-commit>
git push origin v<version>
```

The release waits for the push runs of that commit. When one is not successful:

| Run | Repair |
| --- | --- |
| `ci.yml`, failed or cancelled for an outside reason | `gh workflow run ci.yml --ref main`, or `--ref v<version>` once `main` has moved |
| Another required workflow, failed | Run that push run again |
| Another required workflow, missing | A new commit on `main` and a new version |

Then a person runs the failed jobs of the release again.

The release stops at `sign-macos` until a person approves `release-signing`. Afterward, check a downloaded archive as [Verifying releases](../../../../docs/verifying-releases.md) describes.

## 5. Publish the crates

A person starts both runs, after the whole release run succeeded. The first one only checks:

```bash
gh workflow run publish.yml --ref main -f tag=v<version> -f verify_only=true
```

Wait until it succeeds, and show its result. The second one publishes:

```bash
gh workflow run publish.yml --ref main -f tag=v<version>
```

The run takes the sources from the tag, and its scripts and toolchain from `main`. Keep `main` still until all crates are published.

After an interruption, a person starts the same tag again. Crates that are already there pass when their checksum matches. When one differs, stop and find out why.

### A new crate

The run stops with "Trusted Publishing tokens do not support creating new crates". A crate owner then does this once:

1. Clone the tag with Unix line endings, on Linux or macOS, since other line endings change the archive. Run every later command in this clone:

   ```bash
   git clone -c core.autocrlf=false --branch v<version> https://github.com/Soneso/stellar-agent-wallet.git
   cd stellar-agent-wallet
   git rev-parse HEAD
   ```

   The commit must be that of the release run.
2. Package with the toolchain that `publish.yml` on `main` names as `RELEASE_TOOLCHAIN`:

   ```bash
   cargo +<RELEASE_TOOLCHAIN> package -p <crate> --no-verify --locked
   ```

3. Compare the SHA-256 of `target/package/<crate>-<version>.crate` with its line in the artifact of the stopped run. Stop when they differ:

   ```bash
   gh run download <run-id> -n verify-sums -D ../verify-sums
   ```

   The artifact lasts seven days. A run with `verify_only=true` creates it again.
4. Create a token on crates.io that is limited to `publish-new` and this crate, log in with `cargo login`, and upload:

   ```bash
   cargo +<RELEASE_TOOLCHAIN> publish -p <crate> --no-verify --locked
   ```

5. On crates.io, add the owners `soneso-crates` and `github:soneso:crates-owners`. Add the trusted publisher with the workflow `publish.yml` and the environment `crates-io`, then turn on "Require trusted publishing".
6. Revoke the token, and run `cargo logout`.
7. Start the publish run for the same tag again.

## 6. Bring `main` back into `next`

After a release, `next` needs the folded `CHANGELOG.md`, and the released fragments must go. Do this with a merge from `main`:

```bash
git fetch origin
git switch -c <branch> origin/next
git merge --no-ff origin/main
python3 .github/scripts/changelog.py guard --base origin/next --head HEAD --main-ref origin/main
```

A person merges this pull request with a merge commit. A squash drops the link to `main`, so the next merge would meet the same changes again.

On pull requests into `next`, the guard checks every commit that `main` does not contain. It accepts a change of `CHANGELOG.md` only in a merge of two parents whose second parent brings new commits from `main`, or from the `next` that the pull request targets. For such a merge:

- The two parents have exactly one merge base.
- `CHANGELOG.md` equals the clean three-way merge, byte for byte. When it conflicts, stop the merge, resolve it on `main`, and merge again. The guard refuses a conflict resolved on the branch.
- Every fragment equals the clean three-way result too. A fragment disappears only when `main` no longer has it and `next` has not changed it since the merge base.
- `changelog.d/README.md` equals the version of the second parent, and the first parent has not changed it since the merge base. A change of this file therefore goes to `main` first and reaches `next` with this merge.

Outside such a merge, a commit may change or delete only fragments that its own pull request added.

## Settings the release relies on

Ask before you add or rename an environment, because GitHub creates a missing one without protection.

- Only release maintainers can create, change, or delete tags `v*`.
- `release-signing` needs an approval and accepts only `v*` tags and `main`. The Apple secrets exist only there, because a repository secret reaches every job.
- `crates-io` needs an approval and accepts only `main`.
- No job with a credential compiles code, because a build runs the code of every dependency.
