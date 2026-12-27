- The user documentation is rewritten for wallet owners: a short README, a setup
  guide that says who does each step, and pages for rules, daily use, settings,
  problems, and how the wallet works. They replace the old guides, the CLI
  reference, and the maintainer pages under `docs/`. `stellar-agent --help`
  describes every command, and [the security model](https://github.com/Soneso/stellar-agent-wallet/blob/main/docs/security-model.md)
  says what the wallet guarantees.
- Error messages about the audit log lead to the section "The log does not
  verify" of the problems page, and the setup skill holds the repair steps. The
  refusal of an interrupted rotation prints its remedy once.
- The help of `smart-account`, `credentials`, and `accounts deploy-c` says that
  smart accounts are experimental, sign on standard testnet only, and will be
  rebuilt.
