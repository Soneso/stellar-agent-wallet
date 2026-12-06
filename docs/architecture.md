# Architecture

## What the wallet is

Stellar Agent Wallet is a self-custodial Stellar wallet for AI agents, with keys and permissions under the operator's control.
An agent uses the `stellar-agent` command-line interface or `stellar-agent-mcp`, which speaks the Model Context Protocol (MCP), a tool-call protocol, over standard input and output.
The operator configures policy and approves requests, while the host's keyring stores enrolled signing keys and integrity keys, secrets that authenticate records.
Payment handlers connect policy checks, required approvals, signing, and audit records to Stellar RPC, the network's remote request interface.
Testnet is the default. Default builds enable the `mainnet-write` feature. These builds admit only the mainnet operations in [Mainnet configurations and scope](getting-started.md#mainnet-configurations-and-scope), after operator setup.
CLI mainnet value operations follow the governing decision: `allow` grants policy authority without a ceremony; `require_approval` requires passkey consent.
MCP mainnet writes sign under an `allow` decision and need a verified operator approval under `require_approval`. A build with the feature off refuses every mainnet write.

## Actors and trust boundaries

The wallet checks agent input, operator consent, stored state, and network responses at separate boundaries.

```mermaid
flowchart LR
  subgraph AGENTHOST[Agent side]
    AGENT[AI agent]
  end
  subgraph OPERATOR[Operator]
    TTY[Terminal]
    BROWSER[Local browser]
    DEVICE[Device with passkey]
  end
  subgraph HOST[Wallet host]
    MCP[stellar-agent-mcp]
    CLI[stellar-agent CLI]
    subgraph LIBS[Shared libraries]
      POLICY[Policy engine]
      APPROVAL[Approval store and consent checks]
      AUDIT[Audit log and anchors]
      NONCE[Single-use token checks]
      SUBMIT[Submit checks and recorder]
      TOOLSETS[Extension routing]
    end
    INBOX[Local approval inbox]
    REMOTE[Remote approval inbox]
    BRIDGE[WebAuthn bridge]
    STATE[(Profile files and durable records)]
  end
  subgraph SECRETS[Key custody]
    KEYRING[(Platform keyring or headless store)]
    LEDGER[Ledger device]
  end
  subgraph NET[External services]
    RPC[Primary Stellar RPC]
    WITNESS[Oracle RPC]
    EXT[Anchor and payment hosts]
  end
  AGENT -->|Bounded stdio| MCP
  AGENT -->|Command arguments| CLI
  MCP --> LIBS
  CLI --> LIBS
  TTY --> CLI
  BROWSER -->|Host and Origin checks| INBOX
  BROWSER -->|WebAuthn ceremony| BRIDGE
  DEVICE -->|TLS and passkey| REMOTE
  INBOX --> APPROVAL
  REMOTE --> APPROVAL
  BRIDGE -->|Passkey results| APPROVAL
  APPROVAL --- STATE
  AUDIT --- STATE
  POLICY --- STATE
  MCP -->|Signer and integrity keys| KEYRING
  CLI -->|Key access and enrollment| KEYRING
  CLI -->|Hardware signing| LEDGER
  MCP -->|Reads and simulation| RPC
  CLI -->|Reads| RPC
  SUBMIT -->|Identify then send| RPC
  MCP -->|Compare before signing| WITNESS
  CLI -->|Compare before signing| WITNESS
  MCP -->|Protocol requests| EXT
```

A profile groups settings, key references, and records; each MCP process binds one profile at startup.
The diagram shows selected relationships, including shared library calls within each binary.
CLI `approve serve` runs the local inbox, or the remote inbox with `--remote`; `credentials add-passkey` starts the WebAuthn bridge.

| Boundary | What crosses it | Component that checks it |
| --- | --- | --- |
| Agent to wallet | Tool names and arguments | MCP transport limits each line to 1 MiB; handlers validate arguments and invoke policy gates. |
| Agent running CLI commands as the operator's OS user | Command arguments and approval requests | On standard testnet, `approve --yes` checks only the OS user, so such an agent can approve its own requests. Mainnet refuses `--yes` with `approve.yes_refused_on_mainnet`; protected testnet refuses with `approval.presence_required`. |
| Terminal to wallet | Approval identifier and confirmation | CLI renders the stored request and checks the operating-system user identity. |
| Local browser to wallet | Approval decisions and WebAuthn, the browser passkey protocol | Listeners bound to the host check Host and Origin headers; approval and passkey handlers validate the request. |
| Remote device to wallet | Encrypted requests and passkey assertions | Remote inbox requires TLS, a passkey session from an allowlisted credential, and a fresh assertion bound to the action. |
| Wallet to key store or Ledger | Key lookups or signing requests | Keyring adapters check key identity; Ledger signs on the device. |
| Libraries to local files | Signed policy, approvals, audit rows, receipts, and spending reservations | Policy signature loader, locked stores, and audit anchors check their respective records. |
| Wallet to RPC | Ledger reads, simulations, and signed transactions | Endpoint identity checks the server's network; signature binding verifies signatures against that network. An oracle, a second RPC endpoint, can compare observations. |
| Wallet to protocol hosts | Discovery, authentication, and payment artifacts | Protocol adapters enforce URL and request bindings. |

The host and its operating-system user are trusted: these controls do not isolate hostile processes running as that user.
Operator approval separates agent and operator only when the agent cannot run commands as the operator's OS user.

## One agent payment end to end

An agent prepares an unsigned payment, obtains any required consent, and commits the exact transaction envelope, the encoded transaction and its signatures.

```mermaid
sequenceDiagram
  participant A as Agent
  participant M as MCP server and payment handler
  participant P as Policy engine
  participant S as Approval store
  participant O as Operator CLI
  participant K as Keyring
  participant L as Audit log and receipts
  participant R as Primary RPC
  participant W as Oracle RPC
  A->>M: stellar_pay
  M->>M: Read halt marker before dispatch
  break Halted or unreadable marker
    M-->>A: profile.halted or profile.halt_unreadable
  end
  M->>R: getNetwork and account reads
  M->>P: Evaluate with account views
  alt Deny
    P-->>M: Policy denial
    M-->>A: Refusal before nonce minting
  else Allow or require approval
    M->>M: Build envelope
    M->>P: Check commit approval requirement
    opt Approval required
      M->>S: Persist payment and envelope hash
    end
    M->>M: Mint commit nonce
    M-->>A: Envelope, nonce, expiry, approval request
  end
  opt Approval required
    O->>S: Read and display request
    O->>K: Load attestation key
    O->>L: Write or queue consent audit row
    O->>S: Persist bound attestation
  end
  A->>M: stellar_pay_commit
  M->>M: Read halt marker before dispatch
  break Halted or unreadable marker
    M-->>A: profile.halted or profile.halt_unreadable
  end
  M->>M: Check mainnet authorization and decode envelope
  M->>R: getNetwork and account reads
  M->>P: Evaluate decoded arguments
  opt Approval required
    M->>S: Check stored approval and attestation
  end
  M->>M: Rebuild and compare envelope
  opt Oracle comparison required
    M->>W: Compare payment observations
  end
  M->>L: Acquire audit writer and check anchor
  M->>M: Verify and consume commit nonce
  M->>K: Load signing seed for signature
  M->>M: Sign network-bound payload
  M->>R: Identify endpoint and read signer sets
  M->>M: Verify signature network binding
  M->>L: Receipt, pending row, optional reservation
  M->>R: sendTransaction and poll getTransaction
  alt Confirmed
    M->>L: Retain mainnet Pending receipt; record observation
    M->>S: Mark approval consumed
    M-->>A: Transaction hash and ledger
  else Definitive send refusal
    M->>L: Keep receipt, pending row, reservation
    M->>S: Mark approval consumed
    M-->>A: Submission error
  else Failed on chain
    M->>L: Keep receipt, pending row, reservation
    M->>S: Mark approval consumed
    M-->>A: Submission error
  else Outcome unknown
    M->>L: Keep pending
    M->>S: Mark approval consumed
    M-->>A: Submission error
  end
```

1. The agent calls `stellar_pay` with the source, destination, amount, and asset.
2. Before policy evaluation, keyring access, or network requests, the server checks applicable build refusal, then the halt marker; the handler then identifies the primary endpoint and reads account state.
3. A policy denial stops preparation before the wallet mints a commit nonce, a single-use token bound to this envelope, expiry, tool, and chain.
4. Preparation builds the envelope, checks commit approval requirements, stores any required consent request, mints the commit nonce, and returns the envelope, nonce, expiry, and request.
5. The operator reviews the summary and approves, writing or queuing an audit consent row before persisting an HMAC attestation, a secret-key integrity tag binding consent to bytes.
6. The agent calls `stellar_pay_commit` with the prepared artifact and any required approval proof.
7. The server checks build refusal and the halt marker again before dispatch; the handler checks mainnet authorization on a mainnet profile, evaluates decoded arguments against fresh reads, verifies required consent, and rejects an envelope that differs from its rebuild. On mainnet a direct commit of the intent that `stellar_pay` stored under the business id rebuilds the envelope from that intent with a fresh sequence and deadline instead of comparing a presented one. Its policy evaluation and consent check stay, and its arguments must name that intent. A canonical toolset commit also rebuilds from stored intent, retaining its original invocation proof and grant lease. An exact-envelope record keeps the envelope route.
8. It obtains any required oracle witness, checks audit readiness, and consumes the verified nonce before loading the signing key. A direct canonical commit needs no protocol nonce. A canonical toolset commit verifies its original nonce before signing the fresh candidate.
9. After signing, the submit layer checks endpoint and signature binding, then records the receipt, pending audit row, and any spending reservation before sending.
10. Confirmation records the primary observation in accounting. A mainnet receipt remains Pending until checked recovery; standard testnet records the reported success. A reported failure or uncertain outcome keeps any recorded receipt, pending row and reservation. Without checked recovery, legacy reconciliation keeps bounded window entries charged through their accounting horizon, even after an operator clear. Unlinked untimed window entries require an operator clear with both acknowledgement flags. Classified bound signed-intent window legs keep counting through witnessed ledger expiry plus their admitted window. Longer queried windows can extend that horizon. Timelock schedules also require a terminal witness. Intents without an authenticated purpose or execution bound never close and count indefinitely. Managed mainnet attempts follow checked recovery decisions and their accounting dispositions. Mainnet checked recovery confirms success or releases proven non-inclusion. Checked failure retains the charged fee only in exposed `native`-bucket period-cap entries. Other exposed value amounts, including `unlisted:native`, become zero. Confirmed rate-limit call counts remain, and expired entries stay expired. Checked failure and non-inclusion release the attempt's total-budget debit; success and operator clear retain it. All these paths leave an existing pending value-action row owed. Spent approval stays spent, and a live canonical operation can defer consumption for a successor. An eligible receipt clear cancels a linked mainnet unknown operation while preserving its receipt and operation record. See [recovery records](maintainers/security-internals.md#authorization-records-and-recovery).

Mainnet submission results may return the primary endpoint's observed ledger, while the receipt stays Pending with no ledger until checked recovery confirms finality. On testnet, confirmed success returns and stores a ledger number.
A sent submission consumes its approval hold, the reservation of consent for one submission, whatever its outcome.
No outcome audit row follows the send; the durable pending record supports recovery.

## Guarantees and who enforces them

Each guarantee has a specific enforcement point; wallet policy coverage depends on the command.

Crate names below omit the `stellar-agent-` prefix.
Toolsets are manifests routed to trusted handlers, not executable sandboxes.

| Guarantee | Enforcing component | Crate | Page to read |
| --- | --- | --- | --- |
| Default-deny signed policy | V1, the signed rule engine, verifies the owner's signature and denies when no rule matches. | `core` | [Policy](concepts.md#the-policy-engine) |
| Approval matches the envelope | Pending-approval attestations bind profile, chain, nonce, subject digest, user identity, approval kind, lifetime, and approver. Mainnet consent also binds the passkey receipt. | `core`, `mcp` | [Attestation](maintainers/security-internals.md#attestation-primitive) |
| Single-use commit nonce | HMAC verification and the replay window reject reuse; process boot binding rejects tokens after restart. | `nonce`, `mcp` | [Nonces](maintainers/security-internals.md#nonce-scheme) |
| Audit intent precedes payment send | Submission recorder writes the pending row before transmission for profiles with an audit writer. | `network` | [Audit](concepts.md#what-is-recorded) |
| Audit rollback detection | Hash chain and keyring tip anchor detect truncation or replacement relative to the retained anchor. | `core` | [Tip anchor](maintainers/security-internals.md#keyring-held-tip-anchor) |
| Signatures match the endpoint's network | Submit layer verifies signatures against the identified network. | `network` | [Network binding](maintainers/security-internals.md#submit-layer-network-binding) |
| Mainnet writes need authorization | Only a typed authorization issued for the action satisfies the mainnet-write guard; a policy decision alone does not authorize signing, and ordinary submission refuses mainnet. | `cli`, `mcp`, `network` | [Network checks](#network-checks) |
| Toolsets cannot expand authority | Installer verifies package pins; runtime intersects capabilities and allowed tools. A gated payment needs a first-invoke grant and follows the composed payment policies. Rule creation needs approval of each proposal. | `toolsets-install`, `toolsets-runtime` | [Toolsets](toolsets.md) |
| Per-profile emergency stop | `profile halt --profile <name> [--reason <text>]` renames a temporary marker into `<data_root>/profiles/<name>.halt`. Only MCP tools with `read_only_hint = true` and `value_kind = ReadOnly` skip the per-call check before policy evaluation, keyring access, or network requests. `stellar_toolset_invoke` applies the check to the tool its action routes to, so a read-only routed action skips it. Agent CLI verbs that sign or submit check it after profile loading and before those operations. After applicable structural, build, and CLI endpoint refusals, a valid marker refuses with `profile.halted`; unreadable or malformed markers refuse with `profile.halt_unreadable`. Halt writes the marker before attempting a `profile_halted` audit row. On a halted profile, `profile resume --profile <name>` records `profile_resumed` before removing the marker. Operator ceremonies, approval surfaces, read-only commands, and CLI verbs that only record or reconcile local state stay usable. | `core`, `cli`, `mcp` | [Emergency stop](concepts.md#emergency-stop), [halt marker](profiles.md#halt-marker), and [profile reference](cli-reference/profile-and-governance.md) |

V1 is the default policy engine for new persistent profiles.
The zero-configuration testnet profile uses Noop. Noop allows every testnet call except `smart-account multicall`, and refuses that command on testnet and destructive mainnet actions with `policy.engine_required`.
Quorum and session criteria, rule conditions for collective approval and authenticated sessions, deny because their live views, the required runtime evidence, are absent.
`smart-account execute` relies on the contract's context rule and evaluates no rule decision.
Under V1, a matching value rule without `allow_opaque_signing = true` refuses it with `policy.deny.unsizable_value_effect`, and count limits charge it.

## Key and signing custody

Signing secrets have different lifetimes depending on the signing path.

```mermaid
flowchart TB
  subgraph KS[Platform keyring or headless store]
    SIGNER[Agent signer seed]
    POOLSEED[Channel pool master seed]
    ATTEST[Approval HMAC key]
    NONCEK[Nonce HMAC key]
    AUDITK[Audit root HMAC key]
    OWNERPUB[Owner public key]
  end
  ENV[CLI secret environment variable]
  OWNERSEED[Operator-supplied owner seed]
  LEDGERDEV[Ledger-held seed]
  PASSKEYS[Authenticator-held passkey]
  MCPSIGN[MCP signing]
  CLISIGN[CLI signing]
  CHANNELSIGN[Channel-account signing keys]
  POLICYDOC[Signed policy]
  APPROVALS[Approval attestations]
  COMMITNONCE[Commit nonces]
  ROOTHMAC[Audit root tags in companion files]
  SA[Smart-account and remote consent]
  SIGNER -->|Load for each signature| MCPSIGN
  SIGNER -->|Load for each signature| CLISIGN
  POOLSEED -->|Derive per index when needed| CHANNELSIGN
  ENV -->|Unlock then transfer| CLISIGN
  LEDGERDEV -->|Device signs| CLISIGN
  OWNERSEED -->|Sign during unlock| POLICYDOC
  OWNERPUB -->|Verify at load| POLICYDOC
  ATTEST -->|Mint and verify| APPROVALS
  NONCEK -->|Mint and verify| COMMITNONCE
  AUDITK -->|Authenticate root| ROOTHMAC
  PASSKEYS -->|WebAuthn assertion| SA
```

| Material or path | Storage and lifetime |
| --- | --- |
| Keyring signer | `mcp_signer_default` references the keyring seed used by MCP tools. CLI `trade`, `trustline`, `vault`, and `pool init` use it through `enrolled_keyring_signer`. The handle reads the seed into a zeroizing buffer when it is built and again for each signature, without memory locking. |
| Channel pool | The keyring holds the pool master seed; channel-account signing keys are derived from it per index when needed. |
| CLI `--secret-env` | Seed enters an unlock window, a clock-checked in-memory session. The seed and its signing key stay in one zeroize-on-drop page, locked when the lock succeeds, until their wallet or signer drops them. [Memory protection limits](concepts.md#key-custody-and-the-unlock-window) apply. Testnet environment signers keep the seed for the command. Runtime signing on protected profiles refuses environment seeds, because the exported variable stays in the process environment for the life of the process. |
| Owner policy signing | Operator supplies the seed; signing starts during the unlock window, then disposes it; only the owner's public key is enrolled. |
| Memory locking | The profile controls whether locking memory is mandatory; permissive settings can continue after locking fails. The unlock clock bounds seed access and transfer, not the residency of a seed a signer holds. |
| Ledger and passkeys | Private keys stay on the device or authenticator; the host receives signatures or ceremony results. |
| Integrity keys and records | Keyring holds approval, nonce, audit, spending-window, counterparty-cache, and MPP state keys, plus audit anchors and bindings. MPP is the Machine Payments Protocol for service payments. |
| Headless deployments | An explicitly selected encrypted file store replaces the platform keyring; configuration failure refuses access. |

## Network checks

Network checks establish endpoint identity and signature binding and refuse mainnet writes that carry no authorization for the action.

| Check | Enforcement and limit |
| --- | --- |
| CLI entry | Payment commands refuse a mainnet profile before signing unless policy authority (Allow) or approval authority (RequireApproval) covers the action; the `--build-only`, `--sign-only`, and `--submit-only` stages always refuse it. |
| MCP entry | The four classic commit tools and the two x402 payment tools admit mainnet only under policy or approval authority for the action. `stellar_toolset_invoke` admits its exact `stellar_pay` and `stellar_pay_commit` actions under the same authority. Other commit and signing tools refuse mainnet before key access. MPP restricts its flow to testnet. |
| Submit layer | Ordinary submission refuses a mainnet passphrase or a known mainnet host before decoding or RPC. Authorized submission binds each action to its endpoint, signer, policy, approval, audit state, and window reservation. It counts a primary `FAILED` as failed on chain only when the oracle at the signed oracle host confirms it for the same hash before the send deadline; every negative answer retains the reservation. |
| Endpoint identity | `getNetwork` must match the configured passphrase before reads used for signing and again before sending. Profile-aware probes refuse unsupported protocols on protected profiles. Standard testnet and matching custom-passphrase probes warn outside the supported range. |
| Signature binding | Local verification checks the envelope's signatures against that network and fetched signer sets before transmission. |
| Cross-check witness | A configured oracle compares payment observations before signing when value thresholds or memo checks require it; mismatches refuse. Standard testnet can skip comparison without an oracle or asset threshold. Protected profiles refuse missing required evidence. |
| External visibility | x402 is a protocol for HTTP service payments. The primary RPC sees signed x402 and MPP authorizations during simulation before settlement; endpoint identity does not make its operator trustworthy. |

The payment witness compares source, destination, memo requirements, and applicable trustline state.
The oracle provides comparison evidence, not transaction consensus.

## Where to read more

These pages explain operation and implementation in more detail.

- [Concepts](concepts.md): policy, approvals, custody, and audit behavior.
- [Security internals](maintainers/security-internals.md): cryptographic inputs, storage, and refusal paths.
- [MCP reference](mcp.md): client configuration and tool calls.
- [CLI reference](cli-reference/index.md): commands, flags, and outputs.
- [Maintainer architecture](maintainers/architecture.md): crate layers, lints, and binary wiring.
