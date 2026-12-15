# Releasing

Workflow details below describe the `next` tree being prepared for release.
Release preparation and tags use `main`; its released workflow definitions can differ.

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

This page covers cutting a release tag, the checks the release and publish
workflows run, the GitHub settings they rely on, and the crates.io publish
dispatch.

## Contributor documentation

After contributor-facing files change, copy the same files to `main` in a separate pull request.
Inspect the difference with `git diff --stat origin/main origin/next -- <files>`, replacing `<files>` with their paths.
Keep `.github/labels.yml`, `preflight.sh`, check scripts, and their tests specific to each branch.

## Cut a release tag

The release rehearsal runs the optimized Wasm identity and deployment security
probes after building the Linux x86_64 binaries. A failed probe fails that job.
See [What the workflow proves](building.md#what-the-workflow-proves)
for the local reproduction command.

1. Prepare the release in a pull request to `main`.
   Bump the workspace version, every internal dependency pin, and documentation
   pins as [Building and testing](building.md) describes.
   Put the existing Unreleased body under a dated
   `## [<version>] - YYYY-MM-DD` heading.
   Leave a fresh `## [Unreleased]` heading above it and update the comparison
   definitions separately.
   Keep existing entries in place within the new version section.
   Run the fragment fold with the version string without `v`:

   ```bash
   python3 .github/scripts/changelog.py check
   python3 .github/scripts/changelog.py release --version VERSION
   ```

   Write the release notes for the users of the release in `.github/release-notes/<version>.md`.
   They say what the release gives its users, what they must do when they upgrade, and how to install it.
   They name the contributors and link to the version's CHANGELOG section.
   The release workflow publishes the file as the release body, after the alpha preface for a prerelease.

   Rebuild `skills/stellar-agent-wallet.zip` with `bash .github/scripts/package-skill.sh`.
   Verify it with `bash .github/scripts/package-skill.sh --check`.
   Run `bash .github/scripts/preflight.sh --full` on the release candidate.
   Pull requests into `next` validate source with `--check-source` and leave the archive for release preparation.

   Review the compiled entries and fragment deletions, then merge the
   preparation pull request.
   Rerun release mode when pending fragments remain, including fragments that
   arrive during preparation.
   Never edit an existing fragment. Add a new file for a further entry.
   Each fragment file belongs to one pull request and is never reused.
   A sync merge deletes fragments that `main` folds and deletes.
   It never deletes a fragment that holds an unreleased entry under this rule.
   If a fragment violates this rule, preserve every unreleased item in a new
   file before accepting deletion.
2. The tag needs no manual wait for CI. The release preflight requires the
   push CI of that `main` commit and waits up to 80 minutes for a required run
   that has not finished, as
   [What the release preflight refuses](#what-the-release-preflight-refuses)
   describes.
3. From a checkout of that commit, check the workspace members on crates.io:

   ```bash
   .github/scripts/check-crates-exist.sh
   ```

   The script exits 1 when a publishable member is missing on crates.io or
   its existence is not confirmed, and prints one line per crate. The publish
   run halts at each missing member, so have the crates.io token for each
   first upload ready, as
   [Publish a new crate for the first time](#publish-a-new-crate-for-the-first-time)
   describes.
4. Tag that commit and push the tag:

   ```bash
   git fetch origin
   git tag v<version> origin/main
   git push origin v<version>
   ```

The tag push starts `.github/workflows/release.yml`. Tag only a commit on
`main`: the preflight refuses any other commit. The `preflight` job runs the
same script with `--warn`, annotates the run with one warning per missing
member, and the release proceeds.

The changelog guard checks pull requests into `next`.
Move branch-authored changelog entries into new fragments and remove direct
`CHANGELOG.md` edits from branch history; a later revert still fails the guard.
An eligible sync merge there has exactly two parents and brings new ancestry
from `main` through its second parent.
Its `CHANGELOG.md` equals the clean three-way merge over the parents' merge
base, preserving both sides' lines.
The result includes any deletions from that clean merge.
The guard refuses conflicts; a maintainer resolves and merges them.
The guard never accepts hand-resolved changelog bytes.
The merge must have one merge base.
Keep `CHANGELOG.md` at mode `100644` in both parents, the merge base, and the result.
If resolution is necessary, land the resolved commit on `main` before
importing it into `next` through a two-parent sync merge with a clean changelog result.
Commits already reachable from `main` are outside the inspected range.
The guard protects every `changelog.d/` path present at the PR merge base and paths
imported from `main` by eligible sync merges, in descendants of those merges.
A PR may revise a fragment it adds itself before such an import.
In sync and update merges, the fragment README must equal the incoming
version, and its first-parent version must equal the merge base.
The guard refuses two-sided README changes and deletions on either side.
An update merge may take its second parent from the ancestry of the PR base
on `next`; its changelog paths must equal the clean three-way result,
including fragments deleted on `next`.
Every sync result matches the clean three-way result for every fragment path.
A deletion requires unchanged bytes and mode on `next` since the merge base
and absence on `main`; keeping that released fragment also fails.
The workflow loads the guard from the PR base. These rules apply to every PR
whose base contains them, including open PRs after their next run.

## What the release preflight refuses

The `preflight` job runs before any build. It stops the release when any of
these holds:

- The tag name does not match `v<major>.<minor>.<patch>`, with an optional
  `-<prerelease>` suffix of letters, digits, and dots.
- The tagged commit is not an ancestor of `origin/main`
  (`.github/scripts/check-ref-on-main.sh`).
- The tagged commit lacks a successful push run on `main` of any of these
  workflows: `ci.yml`, `coverage.yml`, `install-surface.yml`,
  `vendored-wasm.yml`, and `changelog.yml`
  (`.github/scripts/check-run-evidence.py`). The latest attempt of each run
  counts, and the `ci.yml` run needs a completed, successful
  `ci-result (main)` job of that run and attempt. A required run that is
  requested, waiting, pending, queued, or in progress is waited for up to 80
  minutes.
- A workspace member's version differs from the tag.
- A workspace member's `repository` differs from this repository's URL.
- `CHANGELOG.md` has no heading for the version.
- `.github/release-notes/<version>.md` is missing or blank, or the release body built from it exceeds 125,000 bytes.
- `changelog.d/` contains any entry other than `README.md`, including hidden
  files or directories.
- The documented install surface fails
  `.github/scripts/check-install-surface.py`.
- `cargo deny check` fails.
- The checkout has uncommitted or untracked files.

`Verify no pending changelog fragments` reads the tagged tree right after
the release notes check.
When it fails, rerun release mode during preparation, review the fold, and
merge the prepared version before tagging.
Only release preparation pull requests to `main` change the compiled
changelog; reviewers enforce this policy on `main`.
The release workflow leaves the tagged tree unchanged.

Only `ci.yml` accepts a dispatched run in place of its push run. When the
`ci.yml` push run of the tagged commit was cancelled or failed for a reason
outside the commit, start a full run while `main` still points at the commit:

```bash
gh workflow run ci.yml --ref main
```

Once `main` has moved on, dispatch the run on the tag instead:

```bash
gh workflow run ci.yml --ref v<version>
```

The check accepts the dispatched run when it succeeds with
`ci-result (main)` or `ci-result (v<version>)`. Then rerun the failed jobs of
the Release workflow run. A failed push run of another required workflow
fails the check; rerun that push run, then the failed Release jobs. A missing
push run of another required workflow cannot be rerun, and the check accepts
no dispatched run of that workflow, so the release needs a new commit on
`main` and a new tag.
The preflight job holds `actions: read` to list the runs; the workflow token
reaches only the evidence step.

A tag push runs the `release.yml` of the tagged commit. These checks therefore
bind only tags whose commit carries them. The settings in
[GitHub settings](#github-settings) bind the rest.

## Jobs and credentials

No job that holds a credential compiles code or runs dependency code.

The `signing-env` check confines `APPLE_` secrets to the two signing jobs.
A non-signing job may read `secrets[vars.NAME]` with an eligible environment name.
The environment must be a string or a mapping whose `name` is a string, non-empty after stripping whitespace.
After stripping, only a literal without `${{`, or exactly `${{ vars.NAME }}` or `${{ needs.JOB.outputs.NAME }}` gives the allowance.
Every other value gives no allowance, including other contexts, functions, quoted strings, bracket reads, and mixed templates; a `secrets[vars.NAME]` read in such a job counts as an unrestricted secret read.
Expression identifiers are ASCII; job and output names may contain hyphens.
Context keywords ignore case; whitespace is allowed inside delimiters and around dots.
The whole index must be one ASCII dot-form variable property read; context names are case-insensitive.
A repository variable names the secret, and only maintainers set it in repository settings.
Pull requests and dispatch inputs cannot change that variable.
Other dynamic indices, wildcards, and whole-context secret reads require a signing job.
References to `release-signing` are forbidden outside signing jobs regardless of case,
except for the single pinned guard comparison in the `config` job of `testnet.yml`.
An expression the parser refuses counts as an unrestricted secret read.
Job and step `if` values without `${{` are implicit expressions.
A value containing `${{` anywhere is a template, and every `${{ }}` in it is evaluated, including after quoted prefixes.
Other `if` keys hold plain values unless they contain `${{ }}`.
The `workflow-mapping` rule rejects a workflow whose `env`, or a job or step whose `with` or `env`, is not a mapping and reports its location.

| Workflow | Job | Credential | Compiles code |
|---|---|---|---|
| `release.yml` | `preflight` | none | no |
| `release.yml` | `vendored-wasm` | none | yes |
| `release.yml` | `build` | none | yes |
| `release.yml` | `sign-macos` | Apple secrets of `release-signing` | no |
| `release.yml` | `verify-packaged` | none | no |
| `release.yml` | `verify-provenance` | none | no |
| `release.yml` | `hashes` | none | no |
| `release.yml` | `sign` | OIDC token for cosign | no |
| `release.yml` | `provenance` | OIDC token, `contents: write` | no |
| `release.yml` | `publish` | `contents: write` | no |
| `publish.yml` | `verify` | none | yes |
| `publish.yml` | `release-evidence` | `contents: read`, `actions: read` | no |
| `publish.yml` | `publish` | OIDC token for crates.io, in `crates-io` | no |
| `publish.yml` | `verify-install` | none | yes |
| `notarize-smoke.yml` | `build` | none | yes |
| `notarize-smoke.yml` | `sign` | Apple secrets of `release-signing` | no |
| `release-rehearsal.yml` | `build` | none | yes |
| `release-rehearsal.yml` | `verify-packaged` | none | no |
| `release-rehearsal.yml` | `verify-crates` | none | yes |

A credentialed job downloads artifacts of other jobs under the runner's temp
directory and reads them as data. It reads outputs of other jobs only through
environment variables that it validates against a fixed pattern. The
`provenance` job is the exception. It calls the reusable SLSA generator
workflow, which has no step to validate its inputs, and passes it the
subjects that the `hashes` job computes and the version that the preflight
validates.

In CI, `.github/scripts/check-workflow-invariants.py` checks where these jobs
download artifacts and where they read outputs of other jobs. It requires a
step that reads such an output to hold a regular-expression test. It also
finds the following checks by their command text. The signing jobs must
check the checkout after the download, validate the unsigned binaries, and
check the checkout again before they sign. The publish job must check the
checkout after the download and run the ancestry, checksum, and toolchain
checks. It must check the checkout again after the checksum comparison and
before it mints the registry token. None of these steps may be conditional,
turn off errexit, or chain a check with a shell operator, and a line before a
check that ends in `&&`, `||`, `|`, or `|&` fails the check. An inline comment
after the operator, as in `false && # note`, hides the operator from that
test, so the check on the next line is counted although the shell may skip it
or pipe into it. A function defined earlier in the step that shadows the
checked command, such as `bash() { return 0; }`, makes the check count a call
that runs the function.

The same check holds every job of `release-rehearsal.yml` to a token that
reads the repository contents and nothing else, with no environment, no
secret, and no expression that reads the workflow token. Both build jobs must
call the shared build, Perl, and libsodium scripts under `.github/scripts/release/`.
The build immediately follows the environment setup, and its first action
checks compiler overrides and cargo configuration files.
The rehearsal then runs the optimized Wasm identity and deployment security
probes on the x86_64 Linux leg. A failed probe fails that build job.

Each release verification step must run its check as an unconditional
command: the archive check, the provenance content, signature, and source
discipline checks, the packaged marker check, and the install check. A comment, an
operator that ignores the status, or a condition fails the check. The
verification jobs hold no publishing or signing credential, their token has
`contents: read`, and they download the run's artifacts and the registry
dependencies. The archive checks run on a runner of each release target, and
the rehearsal packages with the toolchain that `publish.yml` packages with.
In `ci.yml`, `feature-discipline` runs unless cancelled. The other feature jobs
also skip documentation-only pull requests and unforced pushes into `next`, where
`docs-tests` runs instead. Each job runs its defining commands unconditionally.
CI distinguishes documentation-only, no Rust input, and full changes.
Pull requests and unforced pushes into `next` with known paths outside Rust inputs also skip the Rust feature jobs.
The no-Rust class keeps `feature-discipline` and `release-shape` and runs `docs-tests`.
Other events and uncertain diffs run the full set.

The `release-cache` rule refuses cache actions in the release and rehearsal.
Both build cold from locked sources. The `release-toolchain` rule requires
both builds to install `RELEASE_TOOLCHAIN` and pin `RUSTUP_TOOLCHAIN` before
compilation, with the same value as `publish.yml`.

The `release-wasm-gate` rule requires `sign-macos`, `hashes`, and `publish` to
depend on the unconditional local vendored Wasm workflow call without inputs or
secrets. It also forbids job-level `if` and `continue-on-error` on `sign-macos`.
Apple signing and notarization, hashing, cosign signing, provenance, and
publication therefore wait for rebuild and macOS portability success. The called
workflow declares `workflow_call`; every cache step starts its condition with
`github.ref_type != 'tag'`, so tag runs
use no cache. Its rebuild runs exactly when the tree check asks
for one, reads both stellar-cli artifacts of its own run, uses no cache, and
rebuilds and compares unconditionally. When a rebuild is needed,
`macos-portability` runs after `check`, in parallel with the stellar-cli jobs
and `rebuild`. The rebuild waits for both CLI jobs.
Portability runs on `macos-26` with a 60-minute timeout and uses no cache.
It runs the rebuild script's self-test with `/bin/bash` for Bash 3.2 and BSD tools,
using the default shell and no workflow, job, or step environment overrides.
No job or step continues on an error. No step of the tree check, portability,
rebuild, or gate suppresses a failure.
The gate job runs on `always()`, needs the five other jobs, and passes
each job result and the run's ref type to one gate command.
Rebuild, portability, and both CLI jobs must succeed when a rebuild is needed
and must be skipped otherwise. A tag requires a rebuild.

The `publish-release-evidence` rule makes crate publication depend on
`release-evidence`. This job holds only `contents: read` and `actions: read`.
It has no environment, toolchain installation, Cargo command, or compile step.
It checks the Release run, signatures, provenance with run binding, and tree.
Its steps must match a pinned template in count, order, keys, and values.
Run blocks split on newline characters, trim spaces and tabs, and drop empty
lines; comments remain part of the comparison. Any other step, key, environment
entry, comment, or run line fails. The report names the first differing step and
field. Change the job and its template in the same commit.
Job settings and credential expressions have separate checks. Only the API steps
receive `GH_TOKEN: ${{ github.token }}`; every other expression reads no secret or
token. The job times out after 15 minutes.
The template does not judge scripts, actions, downloaded artifacts, or runtime
GitHub evidence. See [the template limits](building.md#vendored-wasm-rebuild)
for the settings and shell behavior it does not pin.

The `release-publish-sums` rule requires an unconditional checksum check before
publication. The archives under `all-artifacts` must equal `SHA256SUMS` by
name, count, and digest: exactly five archives must be present. `all-signatures`
must hold six regular, non-symlink bundles: `<archive>.sigstore.json` for each
archive and `SHA256SUMS.sigstore.json`. Missing, duplicate, or extra bundles fail publication.
The signing job requires all five manifest-listed archives and `SHA256SUMS`,
then signs all six files with cosign v3.1.6. Its upload fails on missing files.
The uncredentialed `verify-provenance` job waits for signing and verifies every
bundle with the same cosign version, identity, issuer, and workflow SHA.

The build copies `stellar-agent` to `stellar-agent-mcp` and compares the
bytes, so the `sign-macos` job receives one executable under two names as a
tar. `.github/scripts/validate-unsigned-archive.py` refuses the tar unless it
holds exactly those two names as regular files with equal bytes, each a thin
Mach-O executable for the target. The job then signs `stellar-agent`, copies
the signed file to `stellar-agent-mcp` with `derive-alias.sh`, notarizes both,
verifies both signatures, and packs the archive through the composite action
in `.github/actions/macos-sign-notarize/`.

The Windows build leg links libsodium from `libsodium-1.0.22-stable-msvc.zip`.
The build script of `libsodium-sys-stable` verifies it with the minisign key
embedded in that pinned dependency and fails the build on an invalid signature.
Upstream replaces stable archives in place, so
`.github/scripts/release/sodium.sh` logs the fetched archive's SHA-256 and
pins no digest. An update of `libsodium-sys-stable` that changes the libsodium
version changes the file names in `sodium.sh`, and one that changes the
minisign key changes the key in the command below.
Verify a downloaded archive by hand with:

```sh
minisign -Vm libsodium-1.0.22-stable-msvc.zip -P RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3
```

## GitHub settings

The repository owner applies these settings. A workflow that references a
missing environment makes GitHub create it without protection rules, so apply
them before the next release.

- A tag ruleset on `refs/tags/v*` that restricts creations, updates, and
  deletions, with a bypass list of release maintainers only.
- The rulesets for `main` and `next` require the `changelog` check.
- The `release-signing` environment:
  - The five secrets `APPLE_DEVELOPER_ID_P12`,
    `APPLE_DEVELOPER_ID_P12_PASSWORD`, `APPLE_ASC_API_KEY_P8`,
    `APPLE_ASC_KEY_ID`, and `APPLE_ASC_ISSUER_ID` as environment secrets.
  - The repository copies of those secrets deleted. A repository secret
    reaches every job in the repository.
  - Required reviewers.
  - Deployment refs limited to tags `v*` and the branch `main`.
- The `crates-io` environment: deployment branches limited to `main`, and
  required reviewers.

On crates.io, the trusted publisher of every crate must name `publish.yml`
and the `crates-io` environment. A run outside that environment then cannot
mint a registry token.

When more than one maintainer can approve, also enable "Prevent self-review"
on both environments.

Apply the `release-signing` settings in this order:

1. Create the environment and add the five secrets.
2. Set the required reviewers and the deployment refs.
3. Delete the repository copies of the secrets.
4. Run the notarization smoke from `main`.

## Bump the wallet toolchain

`publish.yml` sets `RELEASE_TOOLCHAIN` to an exact Rust release. The `verify`,
`publish`, and `verify-install` jobs install that release and set
`RUSTUP_TOOLCHAIN` to it. The publish job
refuses any other `cargo` or `rustc` version, since the archive bytes can
depend on the cargo version.

To bump it, change `rust-toolchain.toml`, every workflow `toolchain:` input,
and the three `RELEASE_TOOLCHAIN` lines in one pull request. Release inputs
keep `${{ env.RELEASE_TOOLCHAIN }}` and read the updated value.
`check-workflow-invariants.py` enforces these matching versions.
The vendored Wasm recipe keeps its separate compiler pins.
Merge the pull request before the dispatch.
`rustup check` and `https://static.rust-lang.org/dist/channel-rust-stable.toml`
show the current stable release.

## Publish to crates.io

Dispatch the publish workflow from `main` after the release workflow
succeeded:

```bash
gh workflow run publish.yml --ref main -f tag=v<version>
```

- `verify` checks out the tag and runs `cargo package --workspace --locked`,
  which builds and packages every workspace member, the unpublished
  acceptance member included. It uploads the archive checksums as
  `SHA256SUMS` and holds no credential.
- `release-evidence` requires exactly one Release push run for the tag and
  verified commit. Its latest attempt, every reusable Wasm job, and
  `verify-provenance` must succeed. It verifies the published release's six
  cosign bundles and the SLSA signatures for all five archives.
  The Wasm jobs must include the tree check, both stellar-cli builds, rebuild,
  macOS portability, and gate.
  Each checked job belongs to that run and an attempt no later than its latest.
  The release must be published, with exactly the five manifest archives,
  `SHA256SUMS`, six bundles, and the named provenance file. Any other asset fails.
  The provenance must name that run, an attempt no later than its latest,
  and the tag's commit. The job also checks the tagged Wasm tree offline.
- `publish` starts only after verification, Release evidence, and the `crates-io` approval.
  It refuses a tag that moves after verification. It regenerates the archives
  without building and requires them to equal `SHA256SUMS`. It then mints a
  short-lived token through Trusted Publishing and uploads each crate with
  `cargo publish --no-verify`.
- After each upload, and for each crate crates.io already holds, the publish
  job requires crates.io to serve the checksum that `SHA256SUMS` records. A
  different checksum halts the run and prints both values.
- After a partial run, dispatch the same tag again. A crate already on
  crates.io passes when its checksum matches.

`-f verify_only=true` runs `verify` and `release-evidence`, for example to
rehearse a tag before the approval.

The `verify` and `publish` jobs package the tag's tree and run the scripts of
the commit the dispatch runs on, which is `main` for a publish.
`release-evidence` checks out the verified tag commit, which defines the rebuild
recipe. The Release head SHA, provenance source commit, checkout, and tag
commit must agree. It uses published GitHub Release assets, which outlive
the seven-day Actions artifacts. Draft releases and missing or extra archives
or bundles fail the check.
The tier lists in `publish-crates.sh` must match the tag's publishable
workspace members, so a tag with another member set stops before any upload.
Every tag up to `v0.1.0-alpha.9` has another member set, so none of them can be
published again through this workflow.

## Publish a new crate for the first time

Trusted Publishing updates crates that exist on crates.io, and it cannot
create a crate. The `publish` job therefore halts at every new publishable
workspace member, with the crates.io answer "Trusted Publishing tokens do not
support creating new crates". A maintainer then uploads that crate once by
hand:

1. On Linux or macOS, clone the tagged commit with LF line endings. The `-c`
   option sets `core.autocrlf` to `false` before the checkout:

   ```bash
   git clone -c core.autocrlf=false --branch v<version> https://github.com/Soneso/stellar-agent-wallet.git
   cd stellar-agent-wallet
   ```

2. Package the crate with the toolchain that `publish.yml` on `main` pins as
   `RELEASE_TOOLCHAIN`, since the publish run uses the workflow and scripts of
   `main`:

   ```bash
   cargo +<RELEASE_TOOLCHAIN> package -p <crate> --no-verify --locked
   ```

3. Download the `verify-sums` artifact of the halted run and compare the
   archive with its line in `SHA256SUMS`. `<run-id>` is the number at the end
   of the run's URL:

   ```bash
   gh run download <run-id> -n verify-sums -D ../verify-sums
   expected=$(awk '$2 == "<crate>-<version>.crate" { print $1 }' ../verify-sums/SHA256SUMS)
   actual=$(sha256sum target/package/<crate>-<version>.crate | cut -d ' ' -f 1)
   if [ -n "$expected" ] && [ "$actual" = "$expected" ]; then echo match; else echo MISMATCH; fi
   ```

   On a mismatch, stop. A published version is immutable, so fix the checkout
   or the toolchain first. The artifact expires after seven days. A dispatch
   of the same tag with `-f verify_only=true` records it again.
4. A maintainer who owns the crates creates a crates.io API token scoped to
   `publish-new` and the crate name. They log in with `cargo login` in a
   terminal of their own and upload the crate from the same checkout:

   ```bash
   cargo +<RELEASE_TOOLCHAIN> publish -p <crate> --no-verify --locked
   ```

5. On crates.io, add the owners `soneso-crates` and
   `github:soneso:crates-owners` to the crate.
6. Add the trusted publisher: repository `Soneso/stellar-agent-wallet`,
   workflow `publish.yml`, environment `crates-io`.
7. Turn on "Require trusted publishing" for the crate.
8. Revoke the token on crates.io and run `cargo logout`.
9. Confirm the upload. The script exits 0:

   ```bash
   .github/scripts/check-crates-exist.sh <crate>
   ```

10. Dispatch the same tag again. The run resumes at that crate: every crate
    already on crates.io passes when its checksum matches.

## Rehearse the release build

```bash
gh workflow run release-rehearsal.yml --ref <branch>
```

The rehearsal builds the five release targets of `release.yml` from the head
of `<branch>`, with no tag. Each target builds on the runner the release uses,
with the release's setup steps and its build command. The version is the
`stellar-agent-cli` version of that checkout. The run packs one archive per
target as the release does and uploads each as the artifact
`rehearsal-<target>`, kept for 7 days. The macOS archives are unsigned and not
notarized, and the run hashes, attests, and publishes nothing.
After building the x86_64 Linux binaries, the rehearsal runs the optimized
Wasm identity and deployment security probes. A failed probe fails the job.
The [local reproduction command](building.md#what-the-workflow-proves)
runs these probes with `cargo test --release`.

The workflow holds no credential: its token reads the repository contents and
nothing else. The release and rehearsal restore and save no cache, so both
build cold from locked sources.

GitHub runs a `workflow_dispatch` workflow only once its file exists on the
default branch. From then on, `--ref` selects any branch that holds the file,
and the run uses that branch's workflow file and tree.

## Run the notarization smoke

```bash
gh workflow run notarize-smoke.yml --ref main
```

Run it from `main` after rotating the Developer ID certificate or the App
Store Connect API key, and before the first release that relies on either.
The build job builds `aarch64-apple-darwin` with no secrets. The sign job runs
in `release-signing`, signs and notarizes the binaries with the version
`0.0.0-smoke`, and checks the archive layout and the signature authority.

To export the signed archive for the
[keychain measurement](keychain-measurement.md), set the `export_archive`
input:

```bash
gh workflow run notarize-smoke.yml --ref main -f export_archive=true
```

After its checks pass, the sign job uploads the signed archive as the
workflow artifact `signed-aarch64-apple-darwin-smoke`, kept for 7 days. The
archive carries the version `0.0.0-smoke`: it is a smoke build, never a
release, and it serves only the keychain measurement. Without the input the
run uploads no signed archive.

### Feature-state checks

Release, publish, and rehearsal expect `mainnet-write` to be on.
Release acceptance is a dispatch on the frozen `next` commit with
`full_run=true`, an empty filter, and `mainnet_write=true`.
Run acceptance before integrating `next` into `main`.
The shared build script runs the environment guard immediately before the
release recipe. Archive verification executes both packaged binaries and checks
their name and version lines and embedded markers. Archive and host checks also
refuse three test-override literals:
`STELLAR_AGENT_HOME`, `STELLAR_AGENT_TEST_`, and `.stellar-agent-test-sandbox`.
Apple signing and notarization (`sign-macos`) depend on the vendored Wasm
rebuild of the tagged commit. Hashing depends on archive verification and on
that rebuild. Apple signing and notarization, hashing, cosign signing,
provenance, and publication therefore wait for that rebuild. Publication depends
on the provenance content check, signature verification, the source discipline
check, and the rebuild.
Crate publication proves that the Release run rebuilt and gated the vendored
Wasm of the verified tag commit. Failed, canceled, or skipped Release jobs
stop publication before the registry credential is requested.

The generic SLSA generator records source identity and checksum subjects.
It records the `vars` context, which holds the repository, organization, and
environment variables, as its only parameter. It records no Cargo command.
The content checker requires a parameters mapping whose only key is `vars`,
a mapping of string names to string values. The environment must be an object
with exactly the 15 keys in `ENVIRONMENT_KEYS` in
[check-provenance.py](../../.github/scripts/check-provenance.py).
Its `github_sha1`, `github_ref` and `github_repository_owner` values must match
the commit, ref and repository owner arguments. Its `github_ref_type` must be
`tag`, and its `github_event_name` must be `push`.
For crate publication, `github_run_id` must equal the selected Release run ID.
Its positive `github_run_attempt` must not exceed that run's latest attempt.
Other environment values vary per run and are not compared.
The checker also pins the generic build type, the builder, the source,
and the exact subjects. The release workflow, the reusable workflows it calls,
and its local actions never read the `vars` context, and the `release-vars`
rule of the workflow invariants check refuses a reference to it, so a
repository or organization variable cannot reach the build.
The workflow guards and feature graph checks constrain compiler flags.

The provenance boundary combines three checks: statement content, workflow
guards and resolved feature graphs, and markers from packaged executables.
The graph checker resolves each invocation for its explicit target or the
reviewed [runner triple](building.md#feature-discipline-and-release-markers).
Release and rehearsal cover all five archive targets in the Linux checker job.
CLI and MCP root views share workspace feature unification; isolated package
commands keep their own selection. Unknown runners, missing binary roots, and
unexpected graph output fail.

These checks detect configuration drift and feature-state mismatches.
They do not establish compiler execution against a compromised build job.
[Signature verification](../verifying-releases.md) establishes authenticity;
the content checker validates the statement's fields.

The publish verification job checks the binaries produced from unpacked crate
sources, including their freshness, names, and validated tag version. The install check runs only after a real
publish, retries index propagation a bounded number of times, and verifies both
installed binaries against the validated tag version and their names.
It holds no publishing credential.
Package and install inventory rows use these marker checks as their evidence.
They require no graph claim about registry sources.

For full changes, the `ci-result` aggregate requires `feature-on-clippy`, `feature-on-doc`,
`feature-discipline`, and `release-shape`, along with both test matrices:
the `test` and `feature-on-test` shards, `test-extra`, and `feature-on-test-extra`.
For reduced classes, it requires the skips and successes specified in [Building](building.md#gate-suite).
The `coverage` check
needs both coverage measurement jobs and enforces the floors of both feature
configurations when measurement is required.
Each measurement job runs instrumented nextest over the whole workspace,
unpartitioned under the CI profile, and uploads a summary report of per-file
line counts.
Opening, pushing to, or reopening a pull request evaluates coverage.
The Coverage workflow emits the `coverage` result on every triggered event on both branches.
Branch protection requires `coverage` on `main` only; on `next` it requires
`ci-result (next)`, `changelog`, `install surface`, and `vendored-wasm`, and a
red push coverage floor binds through the merge stop below.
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

Two review-ready pull requests may share one combined branch and one full CI round.
Validate the final combined candidate and merge only that validated content.
Any change to the candidate requires fresh validation.
Record the combined round's run link in both pull requests, preserving review and attribution.
If the combined round fails, split the changes and validate them one by one.
This is a manual bundle policy.
