- Testnet suites read the second RPC endpoint from the `secondary.url` entry
  of the provider manifest in `STELLAR_AGENT_ACCEPTANCE_PROVIDERS`. Local runners
  set that variable. The former standalone variable is no longer read.
- The acceptance config job refuses the release-signing environment and
  `APPLE_` secret references.
