# Stability tiers

See [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope)
for build configuration, admitted operations, and exclusions.

What each workspace crate is for, how settled its API is, and what a
deployer can rely on. Tiers express support intent and relative maturity.
They are not SemVer guarantees. Every crate is pre-1.0: any surface may
change between alpha releases. `CHANGELOG.md` and the pending fragments in
`changelog.d/` record every change that a wallet user sees, as
[Changelog entries](../../CONTRIBUTING.md#changelog-entries) defines.
Release preparation folds them into the versioned CHANGELOG.
What the tiers add is where change is likely, where it is avoided,
and where a report of breakage is treated as a bug rather than as expected
churn.

Facts that apply to every crate:

- Of the 37 workspace members, 36 are published on crates.io at the shared
  workspace version. Cargo requires every dependency of a published crate to
  be published, so internal crates are published too; their tier and
  description say what that does and does not mean.
- The unpublished `stellar-agent-smart-account-acceptance` member holds live
  acceptance suites only. It has no tier and no row in the Crates table.
- Default builds of `stellar-agent` and `stellar-agent-mcp` from this repository
  carry `mainnet-write`. Release v0.1.0-alpha.13 and earlier releases do not have
  the feature. The CLI crate and
  the `stellar-agent-mcp` library enable it by default. The other library
  crates leave it off. The mainnet column describes the scope of builds
  with the feature on. See
  [Mainnet configurations and scope](../getting-started.md#mainnet-configurations-and-scope).
- The `stellar-agent` executable, which holds the CLI and the MCP server, bundles every surface
  during alpha. Cargo feature groups (`payments`, `smart-account`,
  `anchors`, `wallet-protocols`, `high-throughput`, `claimable-balances`)
  are intended for later; they are not implemented yet.

## Tier definitions

- Level 1, stable core: the agent-payment runtime. Strongest
  compatibility intent: breaking changes are avoided where possible, always
  called out with migration notes, and breakage reports are treated as
  bugs. Covered by the full acceptance gates on every release.
- Level 2, supported optional: maintained and tested with the same
  gates, but the API may evolve before 1.0 with less ceremony. Protocol
  surfaces (SEPs), operational tooling, and the approval interfaces live
  here.
- Level 3, experimental: best effort, testnet-first. APIs and formats
  may change without migration notes. Guaranteed maintenance of a Level 3
  surface requires sponsorship.
- Internal: workspace machinery published only because crates.io
  requires it. No API stability promise of any kind; do not depend on these
  directly. Each carries this language in its crate description.
- Removed: a removed crate is not part of the wallet. Its published
  versions remain installable on crates.io, and no new version is published.

## Crates

| Crate | Tier | Surface | Mainnet posture |
|---|---|---|---|
| `stellar-agent-core` | 1 | profile, policy engine, audit chain, envelopes | supports admitted beta operations through policy and authorization proofs |
| `stellar-agent-network` | 1 | RPC client, submit, retry, keyring stores | supports admitted beta operations through authorized signing and submission |
| `stellar-agent-nonce` | 1 | replay protection for MCP tools | supports admitted beta operations through MCP replay protection |
| `stellar-agent-smart-account` | 1 | C-account deploy, rules, signers, submit | excluded from beta for writes; read or local only |
| `stellar-agent-cli` | 1 | the `stellar-agent` executable, also delivered as `stellar-agent-mcp` | supports admitted beta operations through the listed full-mode verbs |
| `stellar-agent-mcp` | 1 | the MCP server library the executable runs | supports admitted beta operations through the listed tools |
| `stellar-agent-x402` | 1 | x402 exact-payment scheme | supports admitted beta operations through authorized x402 payments |
| `stellar-agent-mpp` | 1 | Machine Payments Protocol charge lifecycle | excluded from beta |
| `stellar-agent-x402-identity` | 2 | SEP-10 gate for authenticated x402 | supports admitted beta operations through authenticated x402 payments |
| `stellar-agent-stablecoin` | 2 | issuer registry, trustline verb (payments support) | supports admitted beta operations through trustline actions; issuer queries are read-only |
| `stellar-agent-pool` | 2 | channel-account pool | excluded from beta for submission; read or local only |
| `stellar-agent-claimable` | 2 | claimable balances | supports admitted beta operations through claim actions |
| `stellar-agent-anchor` | 2 | SEP-6 / SEP-24 anchor flows | read or local only; anchor flows grant no mainnet signing authority |
| `stellar-agent-sep5` | 2 | key derivation vectors | read or local only; key derivation grants no mainnet signing authority |
| `stellar-agent-sep7` | 2 | URI parsing | read or local only; URI parsing grants no mainnet signing authority |
| `stellar-agent-sep10` | 2 | web authentication | supports admitted beta operations only through bound x402 identity authentication |
| `stellar-agent-sep43` | 2 | wallet-interface signing | excluded from beta for public signing tools; its authorized primitive supports admitted x402 payments |
| `stellar-agent-sep45` | 2 | contract-account authentication | excluded from beta |
| `stellar-agent-sep48` | 2 | invocation preview | read or local only; invocation preview grants no signing authority |
| `stellar-agent-sep53` | 2 | message signing | excluded from beta for message signing; verification is read-only |
| `stellar-agent-approval-ui` | 2 | loopback approval pages and decision spine | supports admitted beta operations through supported classic and x402 approval attestations |
| `stellar-agent-approval-remote` | 2 | network-reachable approval listener | supports admitted beta operations through supported classic and x402 approval attestations |
| `stellar-agent-loopback-http` | 2 | loopback HTTP substrate for served pages | read or local only; HTTP transport grants no signing authority |
| `stellar-agent-webauthn-bridge` | 2 | local WebAuthn registration bridge | read or local only; registration grants no transaction authority |
| `stellar-agent-headless-keyring` | 2 | file-backed keyring backend for headless hosts (env key or Windows DPAPI) | excluded from beta; protected write readiness refuses it with `network.protected_keyring_backend_unsupported` |
| `stellar-agent-defi` | 3 | DeFi adapter substrate (pins, preview, dispatch) | excluded from beta |
| `stellar-agent-defindex` | 3 | DeFindex vault adapter | excluded from beta |
| `stellar-agent-dex` | 3 | Soroswap swap adapter | excluded from beta |
| `stellar-agent-toolsets` | 3 | toolset package format (no format-stability promise) | read or local only; toolset packages admit no mainnet signing |
| `stellar-agent-toolsets-install` | 3 | toolset install and attestation | read or local only; installation admits no mainnet signing |
| `stellar-agent-toolsets-runtime` | 3 | toolset invocation runtime | supports admitted beta operations through exact toolset payment actions; other signing actions refuse mainnet |
| `stellar-agent-mcp-macros` | internal | proc-macros for the MCP registry | supports admitted beta operations through its MCP registry consumers |
| `stellar-agent-soroban-auth` | internal | Soroban authorization preimages and signature payloads | supports admitted beta operations through its authorized Soroban consumers |
| `stellar-agent-test-support` | internal | test harness and fixtures | supports tests of admitted beta operations; grants no production authority |
| `stellar-agent-windows-identity` | internal | Win32 SID / DPAPI wrappers | supports admitted beta operations through its Windows identity consumers |
| `stellar-agent-xdr-limits` | internal | XDR decode bounds | supports admitted beta operations through its bounded XDR decoders |

"Supports admitted beta operations" limits support to the operations and
consumers listed in the scope table. Supporting infrastructure does not grant
authority by itself. "Excluded from beta" means the capability does not admit
that signing or write surface. "Read or local only" grants no transaction-write
authority. These descriptions do not change maturity tiers.

## Removed

- `stellar-agent-blend` (Blend lending), removed in the v0.1.0-alpha.7
  cycle: the lending verb depended on Blend's backstop for depositor
  protection; the August 2026 Comet pool exploit drained that backstop and
  the protocol's pools are winding down. Re-integration would require a
  published post-mortem, a backstop rebuilt on an audited AMM, and a fresh
  integration review of the rebuilt protocol. DeFindex's Blend-strategy
  disclosure is unrelated to the removed adapter and remains.

## External dependents

On 2026-09-02, the crates.io reverse-dependency listing showed no external
dependent for any crate in this workspace. Its only registered dependents
were workspace siblings. No repository check repeats this query. In
particular `stellar-agent-approval-remote`, the crate most likely to attract external integration, has none. Its API
may evolve under Level 2 rules without external coordination.

## Intent, not yet implemented

- Cargo feature groups for the binaries (see above).
- Facade crates: one public approval API over the approval crates, a
  toolsets umbrella, a SEP umbrella. Recorded here so the current many-crate
  surface is understood as layout, not as 36 independent commitments.
