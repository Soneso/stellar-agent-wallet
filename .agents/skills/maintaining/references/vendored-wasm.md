# Vendored Wasm

Read when you change, add, or rebuild a contract under `crates/stellar-agent-smart-account/vendor/`, change its source under `contracts/`, or see the `vendored-wasm` check fail.

The wallet uploads these files to the network and trusts contracts by their digest. A wrong byte puts user funds under unknown code. Never change a digest only to turn a check green.

## Check without a rebuild

```bash
bash .github/scripts/rebuild-vendored-wasm.sh --check-tree --repo-root .
cargo test -p stellar-agent-smart-account --test vendored_wasm_release_cfg
```

This shows that files, records, and constants agree. Only the rebuild shows that the bytes come from the source.

## Rebuild all files

CI rebuilds whenever a change can affect the result. Run it locally to find a mismatch. The bytes match only with this setup:

- The work folder has no parent folder with a `.cargo/config.toml`.
- `CARGO_HOME` is new and empty for the rebuild itself.
- stellar-cli 25.2.0 is built from an exported archive outside every Git tree. Inside one, it writes a revision into each contract, and all bytes differ.
- stellar-cli 28.1.0 comes from crates.io, because its package carries the revision that the files contain.

The recipe is in `vendored-wasm.yml`: the `run` blocks of the jobs `stellar-cli-25`, `stellar-cli-28`, and `rebuild`, in this order. On macOS, export `RUNNER_TEMP` with a new folder from `mktemp -d` for all of them. Run each block in a new `bash -e` from the root of the repository, with the `env` values of its job, because some blocks change the folder. Leave out the blocks for the cache key and for packing and unpacking. The last block rebuilds and compares.

### When a file does not match

Look for the cause in this order: the version line of stellar-cli, the Rust version, a Cargo configuration in a parent folder, and the source. When all are right and the bytes still differ, stop and tell the maintainer.

## Change a contract of this repository

`contracts/multicall-router` and `contracts/cap85-beacon` are separate workspaces with their own lock files. The tests of the root workspace leave them out. Only the router has tests: run `cargo test --locked` in its folder.

1. Change the source, test it, and have new files tracked by Git: the build copies only tracked files.
2. Run the `build.sh` beside the vendored file, with the tools that its header names. It writes the new file, and prints the digest and the places that hold it.
3. Update the record, the `WASM_PINS` row in `build.rs`, and every constant and allowlist together.
4. Run the checks above.

A new digest does not change what is deployed. After a change of the router, users must unregister the old router and register one that they deploy again, so say this in the changelog fragment. They unregister without `--force`.

## Add a file or a new upstream version

Add the new version beside the old one. Contracts of the old version exist on the network, and the wallet must still recognize them.

One change contains:

- the row in `MANIFEST`, and for a new source the entry in `OZ_TAGS` with its commit;
- the record, `REFERENCE.md` or `PROVENANCE.md`, and `build.sh` beside the file;
- the `WASM_PINS` row in `build.rs`, when the crate embeds the file;
- the row in both `VENDORED` tables: `src/vendored_wasm_tests.rs` and `tests/vendored_wasm_release_cfg.rs`;
- for a constant or an allowlist entry, its assertion in both test files and its row in `DEFINITIONS`;
- the license and attribution of the source.

Add the same tag to the fetch step in `vendored-wasm.yml`.

A person decides whether an allowlist accepts a new contract. Give them the upstream diff and the audit status.

Afterward, the smart-account suites must pass on testnet.

## The limits of the check

- CI caches the two stellar-cli builds on branches. After a suspected compromise of a run on `main`, a person deletes these cache entries. A tag run uses no cache.
- GitHub stops scheduled workflows after 60 days without activity in the repository. After a quiet time, check that the runs on Monday and Thursday still happen.
