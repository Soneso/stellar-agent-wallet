- Commands that the wallet shows on its pages and in its messages name the profile, so they no longer act on the default profile.
  An example is the command that ends the enrollment of a passkey for remote approval on testnet.
- The refusal of a profile without an enrolled signer prints `profile enroll-signer` with the required `--secret-env`, and the report of `audit reanchor` on an unfinished last row prints the whole `audit verify` command.
- The next steps of `profile init` for a protected profile print the whole command that signs the policy again, and `profile enable-protections --check` as the step that lists what is still missing.
