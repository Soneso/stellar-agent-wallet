# Toolsets

After this page, you can decide whether you need a toolset, and install one. A
toolset is a signed package from somebody else, with instructions for one task and
the wallet actions that it needs.

**A toolset does not lock your agent in.** It limits only what the agent does
through the toolset. The agent can still use all other tools of the wallet. Your
[rules](rules.md) and approvals are the limit for all of them.

You need no toolset to pay with the wallet.

## Install one

Install only a toolset whose publisher you know. The signature shows who made it,
not that it is harmless.

1. Get four things from the publisher: the package, its SHA-256 checksum, the
   signature, and the publisher's address (`G...`). Take the address from another
   place than the package, such as the website.
2. **Owner.** Write the address into the file `toolsets/trust.txt` in the
   [wallet folder](settings.md#where-the-files-are), one address per line.
   Create the folder if it is missing.
3. Install it:

   ```bash
   stellar-agent toolsets install my-toolset@1.0.0 --file my-toolset-1.0.0.tar.gz --shasum HEX --signature HEX --publisher G...
   ```

A toolset that can pay also needs the signed statement of an auditor whom you
trust. You pass it with `--attestation-file` and write the auditor's address into
`toolsets/auditor-trust.txt`. Use `--override-attestation` only for a toolset that you
read yourself.

## Use it

Name the toolset to your agent. The first payment to a new recipient waits for your
[approval](daily-use.md#approve-a-payment). That approval lasts up to 30 days for
similar payments, within your rules.

You cannot give this permission on a mainnet or rehearsal profile. The wallet
refuses with `toolset.first_invoke_unavailable`. The toolset can only
prepare the payment; your agent then asks whether to send it directly, under your
rules alone.

```bash
stellar-agent toolsets list
stellar-agent toolsets uninstall my-toolset
```

## Write one

Run `stellar-agent toolsets pack ./balance-reporter 1.0.0` in a terminal to
make the archive, checksum, and signature. Read the `TOOLSET.md` text shown
in the terminal. Your signature covers exactly that text. At the hidden
prompt, enter a separate publisher key made with `accounts generate-key`.
Never use your payment or owner key. If `attestation_required` is true, an
auditor signs the finished package next. No command makes that attestation.
The [examples](../examples/toolsets/) show how the auditor uses
`build_attestation_preimage` from the installer crate.
