# Verifying releases

After this page, you know that the archive you downloaded is complete, and that this
project built it. The checksum finds a broken download. Only the signature shows
where the archive comes from. `cargo binstall` checks neither.

Replace `<version>` and `<target>` with the parts of your file name.

## Check the checksum

Download `SHA256SUMS` from the same release into the same folder. On Linux:

```bash
sha256sum --ignore-missing --check SHA256SUMS
```

On a Mac:

```bash
shasum -a 256 --ignore-missing --check SHA256SUMS
```

The line with your file must end with `OK`.

### On Windows

In PowerShell, download the archive, check it, and unpack it:

```powershell
$release = 'https://github.com/Soneso/stellar-agent-wallet/releases/download/v0.2.0-alpha.2'
$archive = 'stellar-agent-0.2.0-alpha.2-x86_64-pc-windows-msvc.zip'
curl.exe -fLO "$release/$archive"
curl.exe -fLO "$release/SHA256SUMS"
(Get-FileHash -Algorithm SHA256 $archive).Hash
Select-String -SimpleMatch $archive SHA256SUMS
Expand-Archive $archive -DestinationPath .
```

Go on only if both lines show the same checksum. Upper and lower case do not matter.

## Check the signature

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/), and
the file `<archive>.sigstore.json` from the release:

```bash
cosign verify-blob \
  --bundle stellar-agent-<version>-<target>.tar.xz.sigstore.json \
  --certificate-identity "https://github.com/Soneso/stellar-agent-wallet/.github/workflows/release.yml@refs/tags/v<version>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  stellar-agent-<version>-<target>.tar.xz
```

`Verified OK` means that the release workflow of this repository signed the file.

## Check the source

[slsa-verifier](https://github.com/slsa-framework/slsa-verifier) shows that the
archive was built from the tagged source code:

```bash
slsa-verifier verify-artifact stellar-agent-<version>-<target>.tar.xz \
  --provenance-path stellar-agent-<version>.intoto.jsonl \
  --source-uri github.com/Soneso/stellar-agent-wallet \
  --source-tag v<version>
```

If a check fails, do not run the program. Delete the file, download it again, and
report it as [SECURITY.md](../SECURITY.md) says if it fails again.
