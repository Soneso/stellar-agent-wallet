# Security model

This page states what the wallet guarantees, against whom, by which means, and where each guarantee ends.
It is for auditors, for owners who judge the wallet, and for anyone about to change its security code.

Four terms recur:

- The *owner* holds the key that signs the policy, and usually operates the computer.
- The *policy* is the signed file of rules that decides whether an action is allowed, denied, or needs approval.
- A *protected profile* is a mainnet profile, or a testnet profile that is set to the same protections. Every other testnet profile is a *standard profile*.
- The *keyring* is the operating system's store for secrets. The wallet keeps signing keys there, and the keys that authenticate its own files.

Smart accounts are not covered: they are experimental, work on testnet only, and will be rebuilt.

## Who can do what

**The owner** is trusted. The owner signs the policy, enrolls keys and passkeys, and gives approvals.

**An agent that has only the MCP server** is not trusted. It can call every tool the server offers, with any arguments. The server offers no tool that approves an action, changes the policy, lifts a halt, or returns a secret key.

**An agent that has a shell**, or another program of the same user, can run the command line, edit the wallet's files, and use whatever the keyring gives to that user. A policy, where the profile has one, still judges what it sends through the wallet. A protected profile still asks for a passkey where the policy requires approval. Nothing forces it to go through the wallet.

**Another user of the computer** is kept out by the keyring and by the permissions of the files that the wallet creates. Nothing keeps out an administrator.

**The network endpoint**, called the primary, is the RPC server the wallet reads from and sends through. Its answers are checked where a false one would cost money.

**The second endpoint**, called the oracle, should be run by another operator. It only confirms or contradicts the primary. The wallet assumes that the two do not work together.

**A website or a paid service** is not trusted. The wallet builds its own payment from their requests.

**Whoever holds a copy of the files** learns the profile, the policy, addresses, amounts, and the history. The files hold no signing key in the clear, but the TLS key of the remote page is one of them. The headless key store is a file with encrypted keys, so its copy is only as safe as its encryption key.

### What no wallet of this kind stops

A program with the rights of the owner's user can defeat the wallet. If the operating system lets it read the keyring entry, it has the secret key and can sign with other software. It can also delete the wallet's files.

The remedy is separation. Run the wallet under [its own user account](dedicated-user.md), so that the agent is another user of the computer.

The wallet also cannot stop an owner who approves without reading, a policy that allows more than intended, or a compromised browser, authenticator, or operating system.

## The guarantees

### Secret keys stay inside the wallet

**Guarantee.** An enrolled secret key never appears in a tool answer, a command's output, a log, an error, or a network request.

**Against whom.** It holds against an agent with MCP only, endpoints, websites, other users, and readers of the files. It does not hold against a program that may read the keyring entry.

**How it works.** The signer that the server uses holds a public key and the name of a keyring entry, not the secret. For each signature it reads the secret, checks that it belongs to the expected account, signs, and erases its copy. What can be signed is limited by type: a transaction, a contract authorization, or a message under its own prefix. No constructor takes bare bytes. With a Ledger, the secret stays on the device.

**Why this way.** A signer that keeps the key would be faster, but would leave it in the server's memory. A function that signs any 32 bytes would be simpler, but a caller could pass off a transaction hash as something harmless.

An identity record beside each key lets the wallet refuse a wrong key before it reads the secret. On a protected profile the owner signs that record, so a swapped entry does not sign.

On a protected profile, payment commands refuse a signing key from an environment variable, which keeps the value for as long as the process runs. Enrollment and owner commands still read one there.

**Where.** `KeyringSignHandle`, `TxSigningPayload`, `SorobanAuthPayload`, `MessagePayload`, `LockedSeed`, `HardwareSigningKey`. The command line's checks are in `crates/stellar-agent-cli/src/common/signer_ceremony.rs`.

**Test.** `signing_path_does_not_leak_secret_key`, `a_transplanted_signer_refuses_before_seed_access`, `protected_eager_identity_checks_precede_seed_access`, `lazy_signer_construction_does_not_open_the_keyring`.

**Limits.**

- `stellar-agent accounts generate-key` prints a new secret only to a terminal. Run it yourself. Never use a key an agent has seen.
- `stellar-agent accounts create --generate` prints the secret key of the account it creates, in its JSON output. An agent that runs the command sees it. Protected profiles refuse the option.
- The buffer of a keyring signature and the short-lived copies of libraries are not locked in memory, so they can reach the swap file.

### Only a complete set of proofs can sign on a protected profile

**Guarantee.** On a protected profile, no path of the wallet signs value without a verified policy decision, a working audit log, the enrolled signer, and the reserved amount.

**Against whom.** It holds against an agent with MCP, and against a later change of this code that forgets a check.

**How it works.** Signing needs an `Authorization` value. The wallet creates one only after every proof is there: the policy, the approval if a rule wants one, the endpoint's identity, the oracle's confirmation where required, and the reserved amount. The value cannot be built elsewhere, copied, or stored. It serves one use, which is recorded on disk.

The build feature `mainnet-write` must be on for a mainnet authorization to exist. Default builds have it.

**Why this way.** A new command can miss one check of a list, but it does not compile without a required value.

**Where.** `Authorization`, `resolve_tx_sign`, `resolve_canonical_tx_sign`, `resolve_soroban_intent`, all in `crates/stellar-agent-network/src/checked/`.

**Test.** `mainnet_marker_remains_empty` proves that no mainnet authorization exists without the feature. `mainnet_off_authority_has_no_constructor` and the documentation tests prove that outside code cannot build one. `a_second_consume_refuses` and `a_consume_rereads_the_pin_under_its_lock` cover its use.

**Limits.** Standard profiles use ordinary checks instead. The payload types refuse mainnet to code without an authorization, so a missing check there risks test money only.

### Only the owner's signed rules decide

**Guarantee.** A policy that was changed without the owner's key is refused, and so is an older version of a numbered policy after a newer one was accepted.

**Against whom.** It holds against an agent with MCP and against a program that can only write files. It does not hold against whoever has the owner's key, or can write the keyring.

**How it works.** The wallet checks the owner's signature over the whole policy before it uses a rule. The loader refuses anything it does not know, because an ignored rule could be a restriction the owner relies on. The first matching rule decides. If no rule matches, the action is denied.

An older policy still has a valid signature. A policy of version 2 therefore has a sequence number, and the keyring holds the number, digest, and owner of the newest accepted policy. This record is called the pin.

A signature also does not show that a policy restricts anything. For a protected write the policy must contain a minimum: a fee cap, at least one approval passkey, and restrictions on each rule that permits a payment. These are limits for each payment and each period, a rate limit, an asset list, and a destination list. The policy also names the profile, both endpoint hosts, and the digest of a random value in this installation's keyring. A copy on another computer enables nothing.

`profile enable-protections` shows the final rules and asks the owner to sign once. It records the audit entry, pins the signed rules, replaces the file, and stores the random value last. Rotation also needs the owner key. Both signing commands warn when a file has a lower sequence than the pin. With `--yes`, the owner accepts the file without a question, including older limits and recipients.

**Why this way.** The profile file is not signed, so it cannot loosen what the signed policy fixes for a protected profile.

The server loads the policy once. Before a protected write it compares its copy with the file and refuses if they differ, until a restart. Loading the new file at once could mix two policies in one action.

**Where.** `load_verified_policy`, `verify_enablement`, and `verify_protected_freshness`. The pin is in `crates/stellar-agent-core/src/policy/pin.rs`, and the minimum in `crates/stellar-agent-core/src/policy/v1/protected_minimum.rs`.

**Test.** `tampered_policy_body_rejects_signature`, `honest_advance_accepts_and_rollback_refuses`, `equal_sequence_digest_fork_refuses`, `protected_minimum_rejects_unmet_policy_requirements`, `enablement_refuses_a_merged_oracle_host_other_than_the_signed_one`, `resigned_policy_requires_restart_without_advancing_pin`.

**Limits.**

- A standard profile without an enrolled owner can run without a policy. Its rules then allow every action.
- A policy of version 1 has no sequence number, so an older one is accepted. Protected writes require version 2.
- The minimum does not check that the limits are sensible. A destination list can also admit unlisted recipients, with approval or within a budget.
- The owner's seed also admits new approval passkeys. Signing a policy on a computer with hostile software can expose that seed.

### Spending limits count money before it moves

**Guarantee.** Payments that the wallet sends under one policy do not together exceed its limits, also when several processes pay at the same time.

**Against whom.** It holds against an agent with MCP or a shell that pays through the wallet, and against an endpoint that hides results. It does not hold against a payment made with other software.

**How it works.** The policy check works on a snapshot, which reserves nothing. Immediately before the send or signature, the wallet takes a lock, reads the counts again, applies the limits, and stores the amount.

A stored amount counts until its period ends, unless the payment was never sent. On a protected profile, proof from both endpoints that it was not made also ends it. The answer of one endpoint never does.

The counts are in a file with an authentication tag. The keyring holds a generation number and the digest of the current content. A changed, deleted, or older file is refused.

**Why this way.** If a payment counted only after its confirmation, one whose answer is lost would not count, and an agent that retries would pass the limit.

No command repairs a file that fails its check. It would be a way around the limits. `stellar-agent profile reset-window-state` restarts the period limits of an intact file and keeps what total budgets have spent. An owner on record must sign it.

**Where.** `PersistedWindowStore`, with `record_pending`, `record_authorized`, and `compose_window_entries`. Holds of signed authorizations are in `crates/stellar-agent-network/src/policy_state/ledger.rs`.

**Test.** `a_stale_second_process_cannot_overshoot`, `concurrent_admissions_admit_one`, `negative_reports_never_construct_failure_or_refund`, `a_rollback_whose_digest_matches_refuses_on_the_generation`, `deletion_after_use_fails_closed`, `an_expired_claim_keeps_its_spend_counted`, `a_reset_signed_by_the_pinned_owner_proceeds`.

**Limits.**

- Counts belong to a profile, not to an account. A second profile with the same signing key has its own counts.
- A total budget belongs to one policy text. A newly signed policy with another text or sequence number starts it at zero.
- Whoever restores the keyring and the file together to an older state restores the older counts.
- The operator can clear a pending payment by hand. This can free period limits, but proves nothing about the payment.

### An approval covers exactly what was shown

**Guarantee.** The approval of a transaction is valid for one action with the terms the wallet displayed, and it can be used once.

**Against whom.** It holds against an agent with MCP and against a program that can only edit the pending file. It does not hold against a program that can read the approval key in the keyring, except on a protected profile, where a passkey is needed as well.

**How it works.** A request waits in a file that anyone with the user's rights can edit. The page and the terminal show a transaction as decoded from its envelope or its bound intent, not from the stored summary. The approval is a tag, made with a secret key, over the request and its terms. An edited request does not match it.

The page sends back a digest of what it showed, so a request that changed after the page was loaded is refused.

The approval of a payment is bound to the exact envelope text on a standard profile. On a protected profile it can be bound to the meaning of the payment instead: who pays whom, how much, of what, with which fee at most. The wallet can then rebuild the transaction with a current sequence number. A changed amount or destination needs another approval.

On a protected profile, the authenticated window file records a used approval, so restoring the pending file does not revive it. On a standard profile, x402 payments and signatures returned by SEP-43 leave a mark in the keyring.

**Why this way.** An agent with a shell can edit the pending file as the server can, so the consent is protected instead. A stored summary could be edited to show one amount while another is approved, so transaction terms are decoded again.

**Where.** `attest_and_persist`, `verify_attestation`, `approval_view_digest`, `PendingApprovalStore`, `ApprovalRecorder`. Marks of used approvals are in `crates/stellar-agent-core/src/approval/spent.rs`.

**Test.** `tamper_envelope_hash_fails_verify`, `an_entry_swapped_after_the_page_loaded_is_not_attested`, `an_edited_entry_renders_the_envelope_amount`, `a_stale_view_digest_refuses_and_attests_nothing`, `an_approval_nonce_is_single_use_within_retention`, `a_revoked_approval_refuses_the_toolset_commit`.

**Limits.**

- On a standard profile, an approval proves that a process with the approval key gave it, not that a person did. An agent with a shell can approve its own request with `stellar-agent approve --yes`. Protected profiles refuse `--yes`.
- An approval records the system user of the request. The approving side refuses another user, but the server does not compare the recorded user with its own when it uses the approval.
- A program that can write the pending file can delete requests.
- For other standard payments, only unauthenticated files record a used approval. Whoever restores them can present the approval again, but the network refuses the used sequence number.
- The approval of a toolset grant covers every matching call until the grant expires.

### On a protected profile, an approval needs a passkey

**Guarantee.** When the policy of a protected profile requires approval, the wallet signs only after a passkey listed in the signed policy has confirmed this request.

**Against whom.** It holds against an agent with MCP, and within the limits below against an agent with a shell that uses the wallet. It does not hold against a compromised browser or authenticator.

**How it works.** The wallet derives a challenge from the request, the policy, and the time. The authenticator signs it after it has verified the person. The challenge is valid once and for at most 120 seconds. The receipt is stored with the approval and checked again when the approval is used. The wallet reads the current policy for that check, so a passkey the owner has removed no longer counts.

**Why this way.** An agent with a shell can type "yes", but it cannot touch the authenticator.

The list of passkeys is in the signed policy, not in a file of enrolled devices. A program that can write such a file could add its own.

**Where.** `issue_intent_presence`, `verify_presence`, `VerifiedPresence`, `PresenceApprovalAuthority`, `ApprovalWitness`.

**Test.** `mainnet_local_approve_route_requires_assertion`, `mainnet_assertion_challenge_is_single_use`, `presence_challenge_binds_every_consent_field`, `mainnet_policy_revocation_during_ceremony_refuses`, `protected_witness_reloads_current_policy`, `mainnet_refuses_yes_on_a_terminal`.

**Limits.**

- When the policy's decision is to allow, the wallet signs alone, also on mainnet. A rule marked `allow` can still require approval above an amount or for an unlisted recipient.
- Without an approval address in the signed policy, the page runs on `localhost`. A program of the same user that can read the approval key can serve its own page there. If the owner confirms there, the program can turn the result into a valid approval. A signed `approval_origin` ties the passkey to one HTTPS address instead.
- The passkey proves that the ceremony took place. It does not prove that the person understood the transaction, and the authenticator is not certified.

### One payment is sent once

**Guarantee.** The wallet records a payment before it sends it. On a protected profile, it does not send a second transaction for the same business id while the first can still take effect.

**Against whom.** It holds against crashes, lost answers, a hiding endpoint, and an agent that repeats a call.

**How it works.** Through MCP, most payments are first prepared. The answer holds a token that is valid once, for a short time, and only for this transaction and server process.

Before the send, the wallet stores a receipt, a pending audit row, and the reserved amount. If a stored profile cannot record one of them, nothing is sent. The network accepts each sequence number of an account once, so a second transaction with the same number cannot also take effect.

On a protected profile every payment needs a business id, a name for the payment that the caller chooses. A repeat with the same id and the same terms returns the stored state. Other terms under this id are refused.

**What an unclear outcome means.** After a timeout the payment can still take effect, or already has. The wallet keeps the record and the reserved amount. On a protected profile, recovery asks both endpoints and decides only what both prove. A missing transaction proves nothing by itself, because an endpoint can lag or hide it. An expired transaction counts as failed only when both endpoints have covered its whole valid time. Recovery never sends anything.

**Why this way.** A retry after a timeout is how a wallet pays twice.

**Where.** `WalletSubmissionRecorder`, `begin_submission_to`, `OperationRecorder`, `ReplayWindow`. Recovery is in `crates/stellar-agent-network/src/policy_state/recovery.rs`.

**Test.** `every_value_submission_carries_a_recorder`, `a_timeout_reports_the_local_hash_and_leaves_the_record_standing`, `a_second_submission_at_a_pending_sequence_is_refused`, `retried_business_id_returns_the_stored_operation_for_every_kind`, `recovery_account_non_inclusion_requires_both_lower_sequences_and_expiry_coverage`, `replay_rejected`.

**Limits.**

- A new business id is a new payment. An id can be used again after its last trace is removed. This is normally 30 days after the payment closed, sooner when a profile has many, and later while something is still owed.
- On a standard profile, the reported state of a payment is the word of the primary alone.
- A standard profile only echoes a business id. A repeated request can be a second payment there.
- The receipts file has no authentication tag, and a deleted one reads as empty. The sequence number and the reserved amount remain as protection.

### Endpoints are believed only where it is safe

**Guarantee.** A transaction signed for one network is not sent to another. On a protected profile, a payment at or above its threshold is not signed unless the oracle agrees with the primary.

**Against whom.** It holds against a primary that is wrongly configured or lies, but not when the oracle works with it.

**How it works.** The wallet asks the endpoint for its network, and does not rely on the name in the profile. It then checks each signature against that network before the send.

The oracle confirms the reported facts that the payment depends on, such as the account, its balance, and whether the destination needs a memo. A difference or a missing answer refuses the payment. On a protected profile, the signed policy names the hosts of both endpoints. The unsigned profile can lower a threshold, but not raise it above the signed value or the built-in one for XLM.

**Why this way.** The oracle's answer is compared and never used instead of the primary's.

A shared operator would make the comparison worthless, so a protected profile must name two different ones.

**Where.** `EndpointIdentity`, `verify_signature_network_binding`, `CrossCheckWitness`, `cross_check_requirement_for_requirements`, `require_protected_oracle`, `operational_check`.

**Test.** `endpoint_serving_mainnet_refuses_with_no_send`, `added_mainnet_signature_refuses_envelope_signed_for_mainnet`, `classic_account_disagreement_matrix`, `witness_required_refuses`, `below_threshold_mainnet_without_an_oracle_refuses`.

**Limits.**

- The owner enters the names of the two operators, and the wallet cannot prove that they are independent.
- Below the threshold, the balance and sequence number rest on the primary alone.
- Fees come from the primary and are capped, not confirmed. A lying primary can make the wallet pay up to the cap. For a contract payment on a standard profile, the default cap is 0.1 XLM.
- A standard profile skips the comparison when it has no oracle or no threshold for the asset.
- An endpoint sees every address that the wallet asks about, and it can always refuse service.

### The audit log shows tampering

**Guarantee.** Removing, changing, or replacing rows of a profile's audit log is detected by the next keyed use of the log at its configured path.

**Against whom.** It holds against a program that can only write files. It does not hold against one that can read the audit key or write the keyring.

**How it works.** Each row contains the digest of the row before it, so a changed row breaks the chain. Anyone can compute such a chain, so each row also has a tag made with a key from the keyring. Neither shows that the end of the file is missing. For that, the keyring holds the position and digest of the last row, called the anchor.

A payment is recorded as pending before it is sent, and the anchor must cover that row. If the log cannot be written or fails its check, the payment is refused.

**What it can prove.** The log proves that a holder of the audit key wrote these rows in this order. A pending row proves that a payment was about to be sent, not that it took effect.

**Why this way.** The row is written first and the anchor second. The other order would close the gap named below. A blocked keyring would then stop the log, which is worse than an anchor briefly behind.

[Repair](../skills/stellar-agent-wallet-setup/references/repair.md#the-log-does-not-verify) needs an acknowledgment and leaves a permanent row. An automatic one would accept a rollback.

**Where.** `AuditWriter`, `TipAnchor`, `verify_log`, `check_anchor_against_walk`, `check_missing_anchor`, `keyed_audit_access`, `audit_readiness`.

**Test.** `truncating_one_entry_refuses_with_a_tip_anchor_mismatch`, `a_forged_suffix_after_tagged_rows_fails_verify`, `a_chain_root_sidecar_refuses_to_adopt_a_truncated_log_whose_anchor_was_deleted`, `a_truncated_audit_log_refuses_with_the_rollback_code_before_the_receipt`, `pay_commit_refuses_tip_anchor_mismatch_when_the_log_is_rolled_back`.

**Limits.**

- If the keyring refuses the anchor and the process then ends, the last rows can be removed unnoticed until a later anchor is written.
- After a restart, the wallet accepts lock files with another device number until the first command that opens the log for writing has stored the new start, because macOS can assign these numbers anew. The same holds after the update from a version that did not store the start of the system. Two commands that do this at the same moment on two copies of the log can both be accepted.
- A log that never had an anchor is accepted as it is found, and rows from before its first tags stay without one.
- `stellar-agent audit verify` without `--profile` checks no tag and no anchor, so anyone could have written a log that passes. With `--profile`, a copy at another path is checked without the anchor, so a missing end goes unnoticed.
- While a server holds the log, rows of a halt, a resume, a rejection, or a revocation wait in a queue. They can be cut from its end unnoticed.
- A testnet command without a stored profile can pay without an audit log.
- Old files are pruned, and the log is on the same computer. Lasting evidence needs a copy elsewhere.

### The emergency stop refuses new actions

**Guarantee.** After `stellar-agent profile halt`, the wallet refuses every new tool call and command of that profile that signs with its key or sends a transaction.

**Against whom.** It holds against an agent with MCP, also while the server runs. It does not hold against a program that can delete a file in the wallet's folder.

**How it works.** The halt is a file beside the profile, and each check reads it again. A file that cannot be read counts as a halt. Reading, approving, and managing keys and policy stay possible, so that the owner can repair the profile. The status of a payment is then only available with `stellar-agent tx status`, because the MCP tool also writes.

**Why this way.** The command runs in another process than the server, so the halt is a file. A stop must not wait, so the file is written first, and a failed audit row is only reported. Resuming gives power back, so there the audit row comes first, and without it the halt stays.

**Where.** `read_halt`, `write_halt`, `ensure_write_admitted`, and `verify_protected_freshness`.

**Test.** `a_halt_set_on_a_running_server_refuses_the_next_call`, `every_tool_that_is_not_read_only_refuses_while_halted_without_signer_or_rpc`, `every_signer_building_file_checks_the_halt_marker`, `an_unreadable_marker_refuses_with_halt_unreadable`, `a_resume_whose_audit_log_is_unavailable_keeps_the_halt`.

**Limits.**

- An action that has passed its last check is finished, and a payment that has left the wallet cannot be recalled.
- The file has no authentication tag. An agent with a shell can remove it.
- A halt applies to one profile. Another profile with the same key goes on.

### Logs and errors do not repeat secrets

**Guarantee.** The wallet's own messages omit secret keys except for new keys printed by `accounts create --generate` or, only on a terminal, `accounts generate-key`.

**Against whom.** It holds against readers of logs, terminals, and tool answers, including the agent.

**How it works.** The code that writes a message leaves secrets out or shortens them. Errors name the check that failed, not the value. Behind this, the log formatter masks Stellar secret keys, fields with a secret name, and recovery phrases, also in the text of a crash. Text from a server is cleaned before it is shown, and a provider's credential is removed from it.

**Why this way.** The formatter knows only some shapes of secrets, and an error can reach the user without passing through it.

An error does not repeat bad input, which can be a misplaced secret.

**Where.** `init_subscriber` and `RedactingJsonFormatter`. The cleaning of server text is in `crates/stellar-agent-network/src/redact.rs`.

**Test.** `integration_strkey_in_value_is_redacted`, `a_seed_as_payment_destination_is_not_echoed`, `a_rejected_argument_stays_out_of_the_tool_result`, `credential_value_is_scrubbed_from_every_mapped_error`.

**Limits.**

- The formatter does not recognize a raw 32-byte key, a password in free text, or a recovery phrase inside unquoted text.
- A server can return a credential split or encoded, and the wallet does not find it then.
- Logs and the audit log contain shortened addresses, amounts, and hashes, which are private data.

### The local approval page serves only its owner

**Guarantee.** The local approval page is reachable only from the same computer. It accepts a decision only from the browser session that opened it with the one-time link.

**Against whom.** It holds against websites in the same browser, other computers, and other users. It does not hold against a program of the same user that can start its own approval.

**How it works.** The server listens on the loopback address and refuses any other. The link in the terminal works once and gives the browser a cookie. A decision also needs a second secret, which the browser keeps for this address and port alone. A session ends 15 minutes after its last decision or other confirmed action, and after 8 hours in any case. Reading does not extend it.

A page at `localhost` can be reached by two addresses, one for IPv4 and one for IPv6. The page of a protected profile takes both or does not start, because another user could serve a false page on the free one.

**Why this way.** A browser sends a cookie to every port of the computer, so another local service could receive it. The cookie alone therefore decides nothing.

**Where.** `start_serve` and `apply_decision` in the crate `stellar-agent-approval-ui`. Its sessions are in `crates/stellar-agent-approval-ui/src/auth.rs`.

**Test.** `bootstrap_is_single_use`, `cookie_and_csrf_without_proof_cannot_mutate`, `start_serve_rejects_non_loopback_bind`, `the_mainnet_inbox_binds_both_families`, `wrong_host_is_421`.

**Limits.** A stolen cookie lets its holder read the waiting requests until the session ends. It does not let the holder decide.

### The remote approval page needs a passkey for every decision

**Guarantee.** No approval or rejection from another device is accepted without a new passkey confirmation for that request.

**Against whom.** It holds against anyone on the network, and against someone who has stolen a session. It does not hold against a compromised phone or browser.

**How it works.** The page is served only over TLS, as [Approve from another device](daily-use.md#approve-from-another-device) describes. Signing in shows the list, and each decision then needs its own confirmation. On a protected profile only the passkeys of the signed policy count. The policy also fixes the address of the page and the key of its certificate. On a standard profile the passkeys come from a local file and the profile. The files are read again for each decision, so a removed passkey no longer decides.

**Why this way.** If a signed-in session could decide, whoever holds the unlocked phone could approve everything.

**Where.** `start_remote_serve`, `RemoteApprovalAuthority`, and `crates/stellar-agent-approval-remote/src/verify.rs`.

**Test.** `signed_origin_trust_comes_from_policy_alone`, `signed_origin_reject_requires_an_action_assertion`, `replayed_challenge_is_refused_second_time`, `wrong_origin_is_refused`, `signed_origin_refuses_cert_pin_mismatch`.

**Limits.**

- On a protected profile, the wallet checks the certificate it serves. The browser trusts its own list of authorities instead.
- All callers share one limit for sign-in attempts, so a stranger who can reach the page can delay the owner's sign-in.

### An x402 payment pays only what the wallet built

**Guarantee.** For an x402 request, the payer's key signs only a transfer that the wallet built from the checked terms. The amount counts against the limits before the signed payment leaves the wallet.

**Against whom.** It holds against the paid service. It does not hold fully against the primary endpoint, as the limit below explains.

**How it works.** The service names an asset, an amount, and a payee. The wallet uses the endpoint of its profile, never one that the service names. The policy judges the payment as any other. The audit row and the amount are stored before the signed payment is used.

**Why this way.** The wallet has to simulate the transfer again with the signature in it. Checking the signature can need ledger entries that the first simulation did not list, and the network would then reject the payment.

**Where.** `create_payment` and `create_payment_authorized` in `crates/stellar-agent-x402/src/exact.rs`.

**Test.** `create_payment_writes_its_row_before_the_signed_resimulation`, `create_payment_resimulated_other_authorization_writes_a_paired_withheld_row`, `x402_accounting_cap_refusal_withholds_the_payment_signature`, `x402_crash_after_spend_prevents_retry_release`.

**Limits.**

- The primary sees the signed payment before the service does. Until the payment expires, at most 60 ledgers later, it can have the transfer executed. The money goes to the payee in any case.

### An MPP charge is released once

**Guarantee.** The wallet returns the signed credential of a charge at most once. In this protocol, the payee's server sends the transaction and pays its fee.

**Against whom.** It holds against the payee, against an agent that repeats a call, and against a restored older file. It does not hold against a program that can write the keyring.

**How it works.** The wallet signs one token transfer, not a transaction. It marks the charge as used before it signs. A crash after the mark loses the credential, and the charge stays used. The records are in a file with a tag, and counters in the keyring reveal an older copy.

The payee's receipt is only a claim. The wallet looks at the ledger to decide whether the charge was settled.

**Why this way.** Whoever reads a stored credential could use it, so the wallet stores only its digest.

**Where.** `commit_with_audit`, `MppAuthorizationStore`, `reconcile_transaction`.

**Test.** `commit_is_one_shot_and_receipts_are_idempotent`, `concurrent_claim_has_exactly_one_winner`, `anti_rollback_restored_snapshot_refuses_reads_and_mutations`, `every_mpp_tool_refuses_mainnet_before_state_or_keyring_access`.

**Limits.**

- MPP runs on testnet only, on standard profiles.
- The primary sees the signed transfer, as with x402. The audit row of the charge follows this step, so a crash in between leaves a usable signature without that row.
- On Unix, a program that can write the state folder can replace the lock file at the right moment. Records of used charges can then be lost.
- Resetting the records with `stellar-agent profile reset-mpp-state` can discard them.

### Artifacts from other software are judged by their effects

**Guarantee.** When the agent brings a finished transaction or authorization to sign, every payment it can value is judged by the rule for that kind of payment. These are the SEP-43 tools.

**Against whom.** It holds against an agent with MCP. The signing tools refuse protected profiles entirely.

**How it works.** The wallet decodes the artifact and finds each payment by an account that its key can sign for. A payment, an account creation, a claim, or a trustline inside it meets the same rule as the direct tool. The amounts are counted before the key is loaded. An effect whose value the wallet cannot state, such as an exchange offer, needs an explicit permission in the SEP-43 rule. Merging an account of that key or changing its signers is refused in any case.

A signed message names no network. The message tools therefore also refuse a testnet profile that shares its key entry with a protected one.

**Why this way.** With one rule for all SEP-43 signing, a payment wrapped in an artifact would avoid the payment limits.

**Where.** `sep43_sign_supplied`, `transaction_effects_for_sources`, `authorized_invocation_effects`.

**Test.** `a_mixed_invocation_evaluates_every_retained_leg`, `a_merge_and_an_authority_change_refuse_under_the_opt_in`, `an_approval_binds_the_exact_envelope`, `signer_and_signing_failures_keep_admission`, `message_scope_refuses_testnet_shared_signer_coordinate`.

**Limits.** The wallet returns a signature and cannot know whether it was used. The amount stays counted. It reads the signers of the accounts once and does not see a later change.

### A toolset cannot reach more than its capabilities

**Guarantee.** A call that an agent makes through a toolset reaches only the tools of the capabilities recorded when the toolset was installed.

A toolset is an installed package of instructions for an agent. It declares capabilities, such as reading a balance.

**Against whom.** It holds against the author of a toolset, for calls through the toolset. It does not restrict the agent itself.

**How it works.** The installer checks the hash and the publisher's signature of the package. It then writes a record of the capabilities with a tag. Calls are decided by this record, not by the files of the package. Signing tools are in a separate table. They also need the owner's grant at the first use, and then the policy and approval of a normal payment.

**Why this way.** If the capabilities came from the installed text, an edit of that text could add one.

**Where.** `install_toolset`, `read_pin`, `resolve_toolset_and_check`, `resolve_toolset_gated`, `SIGNING_DENYLIST`.

**Test.** `an_edited_capability_fails_verification`, `gated_resolver_ignores_a_forged_grant`, `gated_resolver_refuses_an_edited_manifest`, `matrix_and_denylist_are_disjoint`.

**Limits.**

- A protected profile has no way to approve a new grant, so a toolset cannot gain a signing tool there.
- A toolset is not a sandbox. The agent can call every tool of the server directly. Only the policy and the approvals restrict it.
- An older installation that is copied back is accepted, and its grants apply again until they expire.
- Removing a publisher from the trust list does not affect toolsets that are already installed.

### The headless key store keeps secrets encrypted, without rollback protection

**Guarantee.** The headless key store writes no secret in the clear, and never moves to or from the system keyring by itself.

This store is an encrypted file for computers without a usable keyring.

**Against whom.** It holds against another user, and against someone who has the file but not its key. It does not hold against whoever can read the key, or on Windows a program of the same user.

**How it works.** The key comes from an environment variable, or from the Windows data protection service. A new secret is sealed together with the name of its entry, so it does not open under another entry. An old entry under Windows gets this seal when it is next read. If the store or an entry cannot be opened, the operation is refused.

**Why this way.** A fallback to the system keyring would put secrets in a place the operator did not choose. The environment selects the store, not the profile, because `profile init` opens it before a profile exists.

Nothing inside the file can show that it is an older copy. The rollback checks for policy, limits, and the audit log need a store that does not go back with the files. Payments of a protected profile and `profile enable-protections` therefore refuse the headless store.

**Where.** `init_headless_store`, `HeadlessStore`, `require_platform_keyring`.

**Test.** `file_on_disk_never_carries_the_plaintext_secret`, `env_key_open_rejects_mismatched_aad`, `production_selector_dispatch_preserves_backend_contract`, `a_headless_keyring_backend_refuses_protected_readiness`.

**Limits.**

- Setup, key, and approval commands of a protected profile still accept this store.
- The guarantees against older limits or audit rows hold only while this store itself is not restored.

## What to keep when changing it

**Keys.** Add a new kind of signature as a new payload type, never as a function that takes a digest. Verify the identity record before the secret is read.

**Authorization.** Do not add a constructor, `Clone`, or a test helper to `Authorization` that a normal build can reach. Make a new proof a required input.

**Policy.** Take a limit for a protected profile from the verified policy, never from the profile file. Advance the pin only for a verified policy.

**Spending limits.** Reserve before the first signature or send. On a protected profile, release only on evidence from both endpoints, or when nothing was sent or shown to anyone.

**Approvals.** Put every new term into the digest that is approved and into the page that shows it.

**Passkeys.** Read the policy again after every wait for a person, the keyring, or the audit log.

**Submission.** Give every new path that sends value a recorder. Never answer an unknown result with a new transaction.

**Endpoints.** Do not use an answer of the oracle as a replacement. Treat a missing answer like a disagreement.

**Audit log.** Write the row before the anchor. Add no anchor value that means "empty", because every file would match it. Do not adopt a log without an anchor when anything shows that one existed.

**Halt.** Check the halt in every new command that signs with a key of a profile or sends, again after any wait for a foreign server.

**Logs.** Redact where the message is made.

**Approval pages.** Require the second session secret on every request that changes something. Never let a remote session alone decide.

**x402 and MPP.** Count a payment before it is signed. For x402, write its row before the signed form reaches anyone, including the endpoint. For MPP, mark the charge as used before it is signed, and write the row before the credential is returned.

**SEP-43.** Classify each new operation in the decoder before any tool signs it. When a payment tool gets a new kind of rule, apply it to supplied artifacts too.

**Toolsets.** Add each new tool that signs to `SIGNING_DENYLIST`. A test finds a missing tool only if it is marked as destructive or needs a grant.
