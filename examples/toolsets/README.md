# Example toolsets (capability isolation)

These are runnable examples of the wallet's **toolsets feature**, a
capability-isolation mechanism. A wallet toolset is a signed, installable package
that grants an AI agent a **narrow, wallet-enforced set of capabilities** (least
privilege). The wallet treats a toolset as data: it reads the `TOOLSET.md` frontmatter
(name, description, capabilities, allowed-tools) and never executes the toolset's
instructions itself. See [docs/toolsets.md](../../docs/toolsets.md) for the feature.

> Not to be confused with the **knowledge skill** at `skills/stellar-agent-wallet/`,
> which *teaches* an agent how to operate the wallet and is distributed for
> agentskills.io runtimes (Claude Code, Codex, Cursor). These examples do the
> opposite: they *restrict* what an agent may do.

| Toolset | Capabilities | What it shows |
|---|---|---|
| [`balance-reporter`](balance-reporter/TOOLSET.md) | `read-balance` | The simplest toolset: one read-only action, no signing path reachable. |
| [`payment-sender`](payment-sender/TOOLSET.md) | `propose-transaction`, `sign-payment` | The build-then-commit payment flow behind the first-invoke gate and the payment and outer toolset policies. |

These directories are toolset **source**, not packaged artifacts. The signing
material that `install` verifies is not, and should not be, committed here. The
steps below show how a publisher turns a source directory into something the
wallet will install.

## The install contract

`stellar-agent toolsets install` verifies origin and integrity before it extracts
anything: the package name and version, the package SHA-256 against `--shasum`,
and the publisher's ed25519 signature against a trust set. A key-touching toolset
(`sign-payment`, as `payment-sender` declares) additionally requires an auditor
attestation from a **separate** auditor trust set. See
[docs/toolsets.md](../../docs/toolsets.md) for what the owner prepares, and the
documentation of the `stellar-agent-toolsets-install` crate for the checks and their limits.

## Author

Make a separate publisher key with `stellar-agent accounts generate-key`.
Never use the payment key or the owner key. Keep the secret outside the source
folder. Give that folder the name in the manifest and put only a regular
`TOOLSET.md` in it. Use the real folder and file, without symbolic links.

From `examples/toolsets`, run either command in a terminal.

```bash
stellar-agent toolsets pack ./balance-reporter 1.0.0
stellar-agent toolsets pack ./payment-sender 1.0.0
```

Find the BEGIN and END lines that carry the SHA-256 checksum in the
summary on stderr. Cancel if you cannot see that BEGIN line. Read all
of `TOOLSET.md` between those lines. Your signature covers exactly that
text. The terminal doubles backslashes and shows control and invisible
formatting characters as escapes. Check the name, version, capabilities,
and checksum before entering your publisher secret key at the hidden
prompt.

The command writes `NAME-VERSION.tar.gz` in the current folder and refuses
to overwrite a file. Share the archive and the `data` fields of the JSON
answer. They include the package name, version, file name, checksum
(`shasum`), signature, publisher address, and `attestation_required`.

## Auditor

When `attestation_required` is true, as for `payment-sender`, an auditor
reviews and signs the finished package next. Check the archive against the
publisher's checksum and read the manifest, including its capabilities.
No wallet command makes this attestation. Use
`stellar_agent_toolsets_install::attestation::build_attestation_preimage(package, version, shasum, &capabilities)`
from the installer crate. Sign those bytes with the auditor key and give
the person installing the package the resulting `ToolsetAttestation` JSON.

## Person installing the toolset

Confirm the publisher address through a separate channel and list it in
`trust.txt`. Use the author's `package@version`, `file`, `shasum`,
`signature`, and `publisher` values.

```bash
stellar-agent toolsets install balance-reporter@1.0.0 \
  --file ./balance-reporter-1.0.0.tar.gz \
  --shasum "$SHASUM" --signature "$SIGNATURE" \
  --publisher "$PUBLISHER" --trust-set ./trust.txt
```

For `payment-sender`, also confirm the auditor's address and list it in
`auditor-trust.txt`. Add `--attestation-file ./attestation.json` and
`--auditor-trust-set ./auditor-trust.txt`. The installer refuses a missing
attestation unless you use `--override-attestation`. That option logs a
warning. First-use approval and payment rules still apply.

## After install

```bash
stellar-agent toolsets list                    # enumerate installed toolsets + actions
stellar-agent toolsets run balance-reporter stellar_balances   # resolve-only check
stellar-agent toolsets uninstall balance-reporter
```

`toolsets run` only runs the capability-enforcement check and reports the tool the
action routes to; it does not execute the tool. Execution happens through the MCP
surface (`stellar_toolset_invoke`). See
[docs/toolsets.md](../../docs/toolsets.md#use-it) for how the owner uses an installed toolset.
