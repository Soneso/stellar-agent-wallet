# stellar-agent-toolsets-install

Packs, installs, and removes toolsets, the signed packages that declare which capabilities of a Stellar wallet an agent may use through them. It checks the hash, the publisher's signature, and the content before it installs a package.

Use `stellar-agent toolsets pack FOLDER VERSION` to sign a toolset with a separate publisher key.
`pack::CheckedPackage::from_dir` reads and checks the only file, `TOOLSET.md`.
`CheckedPackage::sign` signs the reproducible archive and verifies the signature.
When `attestation_required` is true, an auditor signs the finished package next.
No command creates the attestation. The auditor uses `attestation::build_attestation_preimage` from this crate.

This crate is a part of the [Stellar agent wallet](https://github.com/Soneso/stellar-agent-wallet) and is not meant for use on its own. Use it through the `toolsets` command. It is experimental: its API can change without migration notes.

- [Documentation on docs.rs](https://docs.rs/stellar-agent-toolsets-install)
- [Repository](https://github.com/Soneso/stellar-agent-wallet)
