- A fee refusal (`fees.percentile_exceeds_cap`) names the cap that decided: the
  profile's, the signed policy's, both, or the fee of the approved request. Each
  comes with its own remedy.
- `profile rotate-audit-key` reports a held audit writer as
  `audit.chain_key_unavailable` with `audit.writer_locked`, no longer as
  `internal.unexpected_state`.
- `network.envelope_unsigned` names the layer of a fee bump that has no signature.
- A link, a FIFO, or a device at the halt marker's path refuses with
  `profile.halt_unreadable` and does not stall the command. `profile halt`
  replaces it. Halt messages name the marker file without its folder.
- `profile migrate` refuses a version 1 file with keys that version 1 does not
  have, where it dropped them without a word. An unknown schema version reports
  `validation.config_invalid`, and a failed save reports `io.profile_save`.
- A profile whose name has a later part that starts with `stellar-agent-owner-`,
  such as `a.stellar-agent-owner-b`, refuses with
  `validation.key_matches_owner_public_key`. In a store that joins account and
  service, its entries can name the owner key of another profile. `profile init`
  refuses such a name before it asks or writes anything. The message
  covers signer and pool keys as well as symmetric keys.
- A `STELLAR_AGENT_PROFILE` value that is not UTF-8 refuses. It no longer selects
  the `default` profile.
