# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0-alpha.3] - 2027-01-01

Testnet profiles with mainnet protections can now pay, and payments can go to contract addresses. After you approve a payment, the agent goes on with only the approval ID, and the approval page can run beside the MCP server. Many error codes and Rust names have changed, so read the entries that start with `Breaking:` before you upgrade, and restart every running MCP server afterward.

Contributions by @ADAMAMZAR (#1159, #1167, #1171, #1172, #1173), @Beehtrix (#1093), @ifaizk5 (#1095, #1098, #1100, #1101, #1102, #1104, #1106, #1107, #1108, #1109, #1112, #1113, #1115, #1129, #1134, #1136, #1166, #1197, #1216, #1233), @Jeanclaudech98 (#1315, #1318, #1319), @KBVKarthik (#1169, #1174, #1175, #1178, #1181, #1188, #1241, #1244, #1250, #1296, #1298, #1302), @laidahe (#1126), @Moaz-Khur (#1137), @mydd7 (#1135, #1138), @newchannelid432-code (#1295, #1297, #1301, #1304), @norman-bodis (#1097), and @RandomMoaz (#1125).

### Added

- Testnet profiles with `protections = "mainnet-equivalent"` can now sign and send, with the same checks as mainnet. This covers `pay`, `claim`, `trustline`, sponsored `accounts create`, the matching MCP tools, toolset payments, and both x402 payment tools. Other writes still refuse with `profile.protected_writes_unavailable`: trades, vaults, MPP, `pool init`, smart accounts, message signing, SEP-43 signing, and the staged modes of `pay` and `claim`. If a standard profile gains protections while a command or server runs, a write can return `profile.protections_enablement_invalid`. Restart it with `--profile <name>`. The MCP server does not start for an enabled protected testnet profile whose signer it cannot verify.
- `stellar-agent pay`, `stellar_pay`, `stellar_pay_commit`, and toolset payments can pay XLM or a classic asset to a contract address (`C...`), on testnet and mainnet. The fee you choose is the inclusion bid; the total contract transfer cap limits the whole fee.
- `stellar-agent profile delete <NAME>` removes the keys and files of a profile after you type a confirmation in a terminal. A protected profile also needs `--protected`. Keys and files that other profiles use stay. If the command is interrupted, run it again; the profile does not load until the deletion is complete.
- `stellar-agent balances --account <address> --profile <name>` reads balances through the endpoint of a profile. The command now also follows `STELLAR_AGENT_PROFILE`. Without a profile, it still reads testnet or the endpoint in `--rpc-url`. A protected profile refuses `--rpc-url`.
- `stellar_claim` accepts the same optional `fee` as `stellar_pay`. Breaking: `stellar_claim_commit` refuses a `source_account` or `balance_id` that differs from the envelope with `simulation.divergence`. Omit them when you pass an envelope.
- `stellar_sep6_deposit_info` and `stellar_sep24_interactive_url` return `warnings`, which say when the network of the anchor could not be checked.
- `pool list` and `pool status` print tables with `--output table`.
- The MCP server also supports the MCP revision `2026-07-28`, including `server/discover` and requests without a session.
- Each release archive contains `THIRD-PARTY-LICENSES` with the license texts of the bundled software.
- The agent skill `stellar-agent-wallet-setup` helps an agent to install, set up, and repair the wallet. The Claude Code plugin contains it.
- `stellar-agent accounts generate-key` makes a key offline, for mainnet too, and shows it once in your terminal. Save the secret immediately in your password manager.
- `stellar-agent toolsets pack <FOLDER> <VERSION>` creates the archive, checksum, and signature of a toolset. Use a separate publisher key.
- `stellar-agent audit verify --profile <NAME>` finds the audit log of the profile.
- With a separate system user, `cli-launch` can halt the wallet, resume it as an administrator, list the open requests, and keep the approval page open beside the agent.
- `stellar-agent profile policy set-limit per-day 3 --profile main` changes a limit in the rules for payments and x402. For signed rules, it asks for the owner key.
- `stellar-agent profile policy usage --profile NAME` shows how much of each rolling limit and total budget is used and left. Open payments count as used. To let the agent check, allow `stellar_policy_usage` in your rules.
- `pay`, `stellar_pay`, `stellar_pay_commit`, and toolset payments take `USDC` and `EURC` without an issuer and pay Circle's asset on the network of the profile. Policy rules still need `CODE:ISSUER`.
- `stellar-agent-core`: `PendingApprovalStore::request_trustline_clawback_opt_in` requests a clawback opt-in or returns the waiting one. `PendingApprovalView::awaits_decision` tells whether a request is still open. `policy::transaction_effects::check_network_minimums` finds fees and amounts that no ledger accepts.
- `stellar-agent-network`: `sign_and_submit_authorized` signs and submits an authorized transaction. `AccountView::check_native_spendable` and `BalanceView::check_spendable` check a balance before a payment. `fetch_contract_wasm_hashes` reads several contract code hashes at once.
- `stellar-agent-mpp`: `service::commit_with_audit`, `service::write_receipt_row`, and `service::write_settlement_row` record a charge together with its audit rows.
- `stellar-agent-sep43`: `signing::check_network_passphrase` checks a passphrase against the profile without a signer. `Sep43Error::ProtectedSigningForbidden`, code `sep43.protected_signing_forbidden`, reports a signing request on a protected testnet profile.
- `stellar-agent-sep45`: challenges with `AddressV2` credentials (CAP-71) are accepted.

### Changed

- Breaking: these error codes no longer say `mainnet`, because testnet profiles can return them too. Replace the old codes in scripts and agents. Stored operations and audit rows of earlier versions keep the old codes, so match both there. The list shows each old code, then the new one.
  - `network.mainnet_authorization_refused`: `network.protected_authorization_refused`
  - `sep10.mainnet_authorization_refused`: `sep10.protected_authorization_refused`
  - `sep43.mainnet_authorization_refused`: `sep43.protected_authorization_refused`
  - `identity.mainnet_authorization_refused`: `identity.protected_authorization_refused`
  - `network.mainnet_keyring_backend_unsupported`: `network.protected_keyring_backend_unsupported`
  - `profile.mainnet_oracle_required`: `profile.protected_oracle_required`
  - `profile.mainnet_enablement_invalid`: `profile.protections_enablement_invalid`
  - `profile.mainnet_requires_explicit_profile`: `profile.protected_requires_explicit_profile`
  - `validation.mainnet_secret_env_refused`: `validation.protected_secret_env_refused`
  - `validation.mainnet_fee_cap_required`: `validation.classic_fee_cap_required`
  - `approval.mainnet_remote_unsupported`: `approval.presence_remote_unsupported`
  - `policy.mainnet_minimum_unmet`: `policy.protected_minimum_unmet`
  - `policy.mainnet_table_on_testnet`: `policy.protections_table_on_standard`
  - `profile.enable_mainnet_precondition`: `profile.enable_protections_precondition`
  - `profile.enable_mainnet_profile_flag_required`: `profile.enable_protections_profile_flag_required`
  - `profile.enable_mainnet_default_refused`: `profile.enable_protections_default_refused`
  - `profile.enable_mainnet_not_mainnet`: `profile.enable_protections_not_protected`
  - `profile.enable_mainnet_nonce_exists`: `profile.enable_protections_nonce_exists`
  - `profile.bind_signer_mainnet_required`: `profile.bind_signer_protected_required`
  - `approve.operator_open_mainnet_required`: `approve.operator_open_protected_required`
  - `accounts.create.generate_refused_on_mainnet`: `accounts.create.generate_refused_on_protected`
- Breaking: two error codes are split. `network.mainnet_write_forbidden` now concerns mainnet alone. `network.protected_write_refused` covers a protected profile whose policy, enablement, or profile context is missing or has changed. `sa.quorum.mainnet_write_forbidden` now concerns a mainnet passphrase alone, and `sa.quorum.network_mismatch` a passphrase of another network than the simulation. Handle both codes of each pair.
- Breaking: most texts of errors and log lines that a protected testnet profile can also receive no longer say `mainnet`. Match error codes instead of texts.
- Breaking: after an approval, the agent passes `approval_nonce` alone, with the commit call or with the repeated call of a tool that has no commit. `stellar_pay_commit`, `stellar_claim_commit`, `stellar_create_account_commit`, `stellar_trustline_commit`, `stellar_x402_create_payment`, `stellar_x402_authenticated_payment`, `stellar_sep43_sign_transaction`, and `stellar_sep43_sign_and_submit_transaction` refuse `approval_attestation`. Remove it from your calls, also inside `stellar_toolset_invoke`. The terminal, the approval page, and the JSON of `approve --id` show an attestation only for a smart account rule proposal, and `stellar_rule_create_commit` still needs it.
- Breaking: an MCP tool call with an unknown argument is refused, and the message names the argument and the allowed ones. Remove extra fields. Before, `stellar_pay` with `memo` instead of `memo_text` prepared a payment without a memo.
- Breaking: the MCP server refuses `null` for `arguments` with `-32602`. Omit it or send `{}`. A reply over 1 MiB becomes a `-32603` error. A canceled call goes on without a reply. Check submissions with `stellar_transaction_status`.
- Breaking: the approval `reason` names amounts in units of the asset instead of stroops, for example `200 XLM is above your approval limit of 100 XLM`. Change programs that read a number of stroops from it. Amounts of token contracts stay in base units.
- Breaking: `profile init --output table` and `pool init --output table` print text instead of JSON. For JSON, omit the option or pass `--output json`.
- Breaking: a policy file such as `policy.toml` does not load when a `counterparty_allowlist` has an empty `kinds`, because it checked no recipient. Name at least one kind and sign the policy again. A `bundle_aggregate_cap` whose `asset` is not a string is refused too.
- Breaking: commands that sign or check a policy file such as `policy.toml` refuse the criteria `sep10_session_active` and `sep45_session_active`, because the wallet keeps no login session and such a rule refused every call. Remove them. A policy that is already signed with one still loads.
- Breaking: a classic fee below 100 stroops per operation is refused with `validation.amount_malformed`, or `trustline.fee_resolution_failed` for `stellar-agent trustline`. Raise or remove `classic_fee_per_op_stroops` in the profile if it is lower. `auto` never goes below 100.
- Breaking: `stellar_sep6_deposit_info` refuses an anchor on another network than the profile with `sep24.chain_anchor_network_mismatch`. Use an anchor or a profile of the right network. On a protected profile that is not enabled, `stellar_sep24_interactive_url` is refused with `network.protected_write_refused`.
- Breaking: the MPP commands and tools that use the network, `stellar_sep43_sign_and_submit_transaction`, `stellar_sep47_discover`, and `stellar_sep48_preview_invocation` now send the RPC credential of the profile. A missing or refused credential stops them before a submission with a keyring error or `network.rpc_credential_refused`. Enroll it with `profile enroll-rpc-credential --profile <name> --role primary`; `--force` replaces a refused one.
- Breaking: the `content_digest` of an MPP request must be `sha-256=` followed by padded base64 of 32 bytes; otherwise the answer is `mpp.challenge_mismatch`. If MPP commands return `mpp.state_unavailable` after the upgrade because of a stored charge with another value, run `stellar-agent profile reset-mpp-state <name> --reason <text> --acknowledge`. This discards the MPP history of the profile and closes unfinished authorizations.
- Breaking: the MCP server lists and reads account resources only for the account of the profile that it serves. Start a server for each profile whose resource you need. `stellar_balances` still reads other accounts.
- Breaking: `approve --id` answers `approval.consumed` in place of `approval.already_attested` for a spent request that has not expired. Change scripts that match the old code for this case.
- `pay`, `claim`, and sponsored `accounts create` without `--fee` use `classic_fee_per_op_stroops` of the profile. Before, they always paid 100 stroops. Check this setting; a fee above the cap refuses with `fees.percentile_exceeds_cap`.
- The approval pages name each request in words. The pages, `approve list`, and `approve --id` show the amount, recipient, and asset of an open x402 payment. On protected profiles, the page shows the agent's reference above the approval ID when there is one. Check it against your records to tell otherwise identical requests apart. The JSON output keeps the stored names.
- `approve serve` can run beside the MCP server, with and without `--remote`. The server adds the audit rows of your decisions, and `approve revoke` can answer `audit_row: queued`. Restart servers of earlier versions, because they refuse these rows and then also payments.
- `rate_limit` now counts calls of `stellar_sep53_sign_message`, `stellar_sep43_sign_message`, `stellar_sep24_interactive_url`, and `stellar_friendbot`, and `--submit-only` transactions of unknown value on standard testnet. Rules with the same window share one count. Check that your limits leave enough room.
- `profile enable-protections` adds the missing cross-check threshold for each non-XLM asset that the rules let the agent pay. Such a payment, for example in USDC, was refused before. If your profile is already enabled, add the entry that the refusal names to the policy file and sign it again.
- The first authenticated x402 payment changes the format of the spending-limit file. An earlier version cannot read it afterward.
- `profile init` creates the audit, nonce, and attestation keys and can enroll the signer. At a terminal, it asks for the secret key without showing it. Press Enter to skip. `--secret-env PAYMENT_KEY` reads the key from a variable. The separate `rotate-*` and `enroll-signer` steps are no longer necessary for a new profile. To finish an interrupted setup, run `profile init` again with the same options. After an error, do what its message says first. If the signer address is already in the profile, run `profile enroll-signer --profile <name> --secret-env PAYMENT_KEY`, or `profile enroll-signer --profile <name> --repair-identity` if the key is stored too.
- `profile init` also refuses a name whose audit log and spending limits another profile uses, such as `a_b` beside `a.b`.
- The approval inbox lists open requests separately from settled and expired ones, and counts only the open ones. `/pending.json` returns the settled ones in `settled`, and the expired ones too with `?include_expired=1` on the local page.
- The instructions of the MCP server tell the agent that limits stand in rules that count only once you have signed them, and that a note in its own memory changes none of them.
- The approval page says what each decision did and what to do next, and no longer shows `Approve by` after it. On a waiting request, `Revoke approval` is now `Block this request`. The local and the remote inbox can also approve x402 payments on standard testnet.
- Approval summaries in the terminal start with the action, amount, asset, destination, and memo, and show classic amounts in units and in stroops.
- A refused MCP commit of a payment, account creation, claim, or trustline leaves its nonce usable if the refusal comes before the last endpoint, record, and signer checks. After a later refusal, prepare again. A repeated account creation or trustline with the `business_id` of a closed one needs the original envelope; the ID alone returns `operation.business_id_conflict`.
- A `business_id` of an x402 payment belongs to its tool and home domain. Reuse with another one returns `operation.business_id_conflict`. An authenticated payment that an earlier version left open also answers a retry with this code; check its status instead.
- `accounts create` and `stellar_create_account` refuse a starting balance below two base reserves with `validation.starting_balance_below_reserve`. `accounts create --generate` refuses `--output table` with `accounts.create.generate_requires_json`, because the table does not show the new secret key.
- `trustline` signs only with the key of the `--from` account. With another signer of that account, it refuses with `auth.signer_key_mismatch` on standard testnet and with `auth.enrolled_identity_unusable` on mainnet.
- `stellar-agent claim` checks the policy before it checks whether the claim is possible.
- Swaps apply `submit_timeout_seconds` of the profile to the steps before submission and to submission. `stellar_dex_trade` reports the deadline in `preview.deadline` when you omit it.
- `vault` commands and tools apply `submit_timeout_seconds` of the profile, up to 500 seconds for each phase. They refuse to sign when the assets of the vault have changed since the first check. A failed first read of the vault returns `vault.upgradable_read_failed` instead of `vault.roles_read_failed` or `vault.assets_read_failed`.
- `stellar_mpp_charge_prepare` refuses a charge that the commit rule denies. `mpp charge authorize` returns `mpp.approval_required` when only the commit rule needs an approval, and creates the request.
- `stellar_x402_authenticated_payment` reports a login challenge for another account or memo as `identity.sep10_auth_failed`. It reported `network.mainnet_authorization_refused` before.
- SEP-43 signing reports a locked keyring or an unusable key as `sep43.signer_unavailable` (code -1). `sep43.user_rejected` (code -4) now means only a refusal on the hardware device. A wrong `address` or `network_passphrase`, or an envelope with 20 signatures, is refused before it uses a limit or an approval.
- A host clock that cannot be read is reported as `wallet.clock_error` by payment, claim, trustline, trade, vault, and MPP commands and tools. It replaces several codes, such as `trustline.clock_error`.
- `mpp` commands report input that cannot be read as `mpp.input_unreadable`, too large input as `mpp.input_too_large`, an empty reason as `validation.empty_input`, and a keyring failure with its own code. Before, almost all of them were `mpp.state_unavailable`.
- `profile init`, `profile enroll-signer`, `profile enroll-rpc-credential`, `profile migrate`, and `pool init` report a profile file that cannot be saved as `io.profile_save`. A command that finds the file in use by another one returns `profile.busy`; run it again.
- `tx status` and `stellar_transaction_status` report `ConfigurationRequired` with the action `EvidenceRequired` when the second endpoint is not available. They reported `MissingField` before.
- Anchor and x402 identity errors for a failed `stellar.toml` say why it failed, for example a timeout or a redirect.
- The pretty log format prints one line per event, without the source location. A log line shows its real origin as `target`, such as `reqwest::connect`. Adjust programs that read the old form.
- Command help, MCP tool descriptions, and the user documentation are rewritten. `stellar-agent --help` replaces the CLI reference. If you copied the skill `stellar-agent-wallet` by hand, delete the old folder before you copy the new one.
- The help marks smart accounts as experimental: they sign on standard testnet only and will be rebuilt. The descriptions of `stellar_rules_get` and `stellar_rules_list` explain that they show the rules of the smart account contract. The spending rules of the profile are separate.
- A source build needs a C compiler, but no Perl.
- The spending preview in table form groups tools with the same rules and shows shared limits once. It keeps the details for assets whose rules or counters differ. For the full preview of `profile init`, use `--output json` instead of `--output table`.
- Help, messages, and approval pages say `approval ID`, and commands show it as `APPROVAL_ID`. JSON fields and MCP arguments keep their names.
- Approval pages and terminal prompts show invisible characters as escapes such as `\u{fe0f}`.
- Breaking: `profile sign-policy` shows the rules and asks for `yes` before it reads the owner key. Scripts without a terminal need `--yes`.
- Breaking: `profile enable-protections` shows the final rules and signs them, so the owner signs the rules once instead of twice. Scripts pass `--secret-env` and `--yes`, also with `--rotate`, and drop both `sign-policy` steps. The answer has `sequence`, `digest`, and `owner_address` in place of `policy_needs_signature`.
- The preview of `profile enable-protections --rotate` says when it replaces an installation key. After an answer other than `yes`, the terminal says that nothing was signed.
- `profile init`, `profile sign-policy`, and `profile policy add-counterparty` name the next steps. Warnings come before the question that `profile sign-policy` asks, and before the prompt for the owner key in `profile policy add-counterparty`. For protected profiles, `profile init` lists the steps in the order of the mainnet guide. Set up the endpoints before you enroll the owner key. Bind the signer before you review the rules and enroll the passkey.
- `approve credential enroll` writes the passkey into the rules file. Do not add `policy_entry_toml` yourself anymore: rules with the same passkey twice cannot be signed. Sign the rules to make it effective.
- The answer of `pay` and `stellar_pay_commit` to a new payment shows the amount and the asset with its issuer.
- Breaking: in `stellar-agent-core`, replace `PendingApprovalStore::check_payment_recovery_identity` with `PendingApprovalStore::checked_payment_recovery_entry`. Pass the current Unix time in milliseconds as the last argument. The method returns `Ok(Some(entry))` or `Ok(None)` on success. If the entry has a recovery binding, it also checks the link and the decision.
- Breaking: in `stellar-agent-core`, match `ApprovalError::Rejected(_)` in place of `ApprovalError::Rejected`. The value is an `Option<PaymentRejection>`.
- Breaking: set `business_id` on `PresenceConfig` and `RevocationView` in `stellar-agent-approval-ui`, and on `ApprovalView` in `stellar-agent-network`. Use `None` without a reference.
- Breaking: in `stellar-agent-core`, `presets::total_bounds` and `TotalBound` are gone. For signed totals, pass a verified policy to `UsageSnapshot::signed_totals` in `stellar-agent-network` and handle the result as a list of `UsageRow` or an error.
- `stellar-agent-core`: Breaking: use the new names, signatures, and types. The lists show each old name, then the new one.
  - Modules: `mainnet`: `protected`; `mainnet_minimum`: `protected_minimum`.
  - Types: `CurrentMainnetApprovalPolicy`: `CurrentPresencePolicy`; `MainnetApprovalAuthority`: `PresenceApprovalAuthority`; `MainnetApprovalCredential`: `PresenceApprovalCredential`; `MainnetAssertionWire`: `PresenceAssertionWire`; `MainnetBody`: `ProtectionsBody`; `MainnetDecision`: `ProtectedDecision`; `MainnetEvaluationRequest`: `ProtectedEvaluationRequest`; `MainnetOracleGap`: `ProtectedOracleGap`; `MainnetPresenceAudit`: `PresenceAudit`; `MainnetPresenceOptions`: `PresenceOptions`; `MainnetPresenceReceipt`: `PresenceReceipt`; `MainnetProvenance`: `ProtectedProvenance`; `MainnetRefusal`: `ProtectedRefusal`; `OnDiskMainnetView`: `OnDiskEnablementView`; `PendingMainnetPresence`: `PendingPresence`; `VerifiedMainnetPresence`: `VerifiedPresence`.
  - Functions: `attest_mainnet_confirmation`: `attest_protected_confirmation`; `attest_mainnet_confirmation_admitted_with_row`: `attest_protected_confirmation_admitted_with_row`; `evaluate_mainnet`: `evaluate_protected`; `evaluate_mainnet_in_snapshot`: `evaluate_protected_in_snapshot`; `is_mainnet_presence_origin`: `is_presence_origin`; `issue_mainnet_intent_presence`: `issue_intent_presence`; `issue_mainnet_presence`: `issue_presence`; `mainnet_attestation_version`: `protected_attestation_version`; `mainnet_consent_subject`: `presence_consent_subject`; `mainnet_consent_view_digest`: `presence_consent_view_digest`; `mainnet_enablement_entry_ref`: `protections_enablement_entry_ref`; `mainnet_intent_consent_view_digest`: `presence_intent_consent_view_digest`; `mainnet_presence_origin`: `presence_origin`; `read_mainnet_view_on_disk`: `read_enablement_view_on_disk`; `require_mainnet_oracle`: `require_protected_oracle`; `verify_mainnet_presence`: `verify_presence`; `AuditEntry::new_mainnet_approval_attested`: `AuditEntry::new_presence_approval_attested`; `PendingApprovalStore::verify_mainnet_trustline_clawback_opt_in_admitted`: `PendingApprovalStore::verify_protected_trustline_clawback_opt_in_admitted`; `VerifiedPolicy::mainnet`: `VerifiedPolicy::protections`.
  - Constants: `MAINNET_APPROVAL_CREDENTIALS_MAX`: `PRESENCE_APPROVAL_CREDENTIALS_MAX`; `MAINNET_APPROVAL_CREDENTIALS_MIN`: `PRESENCE_APPROVAL_CREDENTIALS_MIN`; `MAINNET_APPROVAL_RP_ID`: `PRESENCE_RP_ID`; `MAINNET_ATTESTATION_VERSION`: `PROTECTED_ATTESTATION_VERSION`; `MAINNET_AUTHENTICATOR_DATA_BYTES`: `PRESENCE_AUTHENTICATOR_DATA_BYTES`; `MAINNET_CLAIM_TOOLS`: `PROTECTED_CLAIM_TOOLS`; `MAINNET_CLIENT_DATA_JSON_MAX_BYTES`: `PRESENCE_CLIENT_DATA_JSON_MAX_BYTES`; `MAINNET_INTENT_ATTESTATION_VERSION`: `PROTECTED_INTENT_ATTESTATION_VERSION`; `MAINNET_POLICY_AUTHORITY_TTL_SECONDS`: `PROTECTED_POLICY_AUTHORITY_TTL_SECONDS`; `MAINNET_PRESENCE_CHALLENGE_TTL_MS`: `PRESENCE_CHALLENGE_TTL_MS`; `MAINNET_PRESENCE_RECEIPT_VERSION`: `PRESENCE_RECEIPT_VERSION`; `MAINNET_PRESENCE_RECEIPT_VERSION_2`: `PRESENCE_RECEIPT_VERSION_2`; `MAINNET_READ_ONLY_TOOLS`: `PROTECTED_READ_ONLY_TOOLS`; `MAINNET_SIGNATURE_DER_MAX_BYTES`: `PRESENCE_SIGNATURE_DER_MAX_BYTES`; `MAINNET_TRUSTLINE_TOOLS`: `PROTECTED_TRUSTLINE_TOOLS`; `MAINNET_VALUE_OUT_TOOLS`: `PROTECTED_VALUE_OUT_TOOLS`.
  - Variants: `ConsentAuthorization::Mainnet`: `ConsentAuthorization::Presence`; `ConsentAuthorization::MainnetAdmitted`: `ConsentAuthorization::PresenceAdmitted`; `EndpointUrlRejection::MainnetCredentialInUrl`: `EndpointUrlRejection::ProtectedCredentialInUrl`; `EndpointUrlRejection::MainnetRequiresHttps`: `EndpointUrlRejection::ProtectedRequiresHttps`; `ApprovalFailure::MainnetRemoteUnsupported`: `ApprovalFailure::PresenceRemoteUnsupported`; `NetworkError::MainnetAuthorizationRefused`: `NetworkError::ProtectedAuthorizationRefused`; `NetworkError::MainnetKeyringBackendUnsupported`: `NetworkError::ProtectedKeyringBackendUnsupported`; `PolicyError::MainnetMinimumUnmet`: `PolicyError::ProtectedMinimumUnmet`; `PolicyError::MainnetTableOnTestnet`: `PolicyError::ProtectionsTableOnStandard`; `ProfileLoadError::MainnetRequiresExplicitProfile`: `ProfileLoadError::ProtectedRequiresExplicitProfile`; `ProfileLoadError::MainnetViewUnreadable`: `ProfileLoadError::EnablementViewUnreadable`; `ValidationError::MainnetEnablementInvalid`: `ValidationError::ProtectionsEnablementInvalid`; `ValidationError::MainnetFeeCapRequired`: `ValidationError::ClassicFeeCapRequired`; `ValidationError::MainnetOracleRequired`: `ValidationError::ProtectedOracleRequired`; `ValidationError::MainnetRequiresExplicitProfile`: `ValidationError::ProtectedRequiresExplicitProfile`; `ValidationError::MainnetSecretEnvRefused`: `ValidationError::ProtectedSecretEnvRefused`. `NetworkError::ProtectedWriteRefused` is new.
  - Receipts: `ReceiptStore::begin_submission_to` takes a final argument `submitted: bool`; pass `true` when signed material has already left the wallet. `ReceiptStore::mark_submitted` accepts only a pending receipt; call it before the first send, and do not send if it fails. Use `mark_submitted_after_exposure` only when signed material has already left the wallet; it does not permit a send. `ReceiptStore::finalize` refuses `Reorged`; use `finalize_reorged`.
  - Reserves: `AccountReservesView::unspendable_native_stroops` replaces `reserves_stroops` and must be implemented. `ValueLeg::is_native_debit` takes the network passphrase. `TransactionEffects` has `reserve_entries` and `sponsored_trustlines` in place of `pool_share_trustlines`.
  - Errors: `validate_halt_reason` returns `HaltReasonError`. `ProfileFragmentError::Save` and `ProfileFragmentError::Busy` replace `ProfileFragmentError::Io` and its conversion from `std::io::Error`. `PolicyError::NotImplemented` has the field `chain`. `InitError::Init` holds a `SetGlobalDefaultError`. `PolicyError::OwnerSignatureInvalid` no longer has the field `rules_with_signed_optional_keys`.
  - Audit: `AuditEntry::new_sa_context_rule_created_v2`, `AuditEntry::new_sa_context_rule_pins_updated_v2`, `AuditEntry::new_sa_context_rule_deleted`, `AuditReader::find_latest_context_rule_pinned_hashes`, and `AuditReader::find_installed_context_rule_ids` take a `RuleAccount` in place of the redacted account and the chain ID. The matching `EventKind` variants have the field `account_digest`.
  - Other: `payee`, `amount`, and `asset` of `ApprovalSummaryView::X402Payment` are no longer optional. `pre_verify_assertion` refuses high-S signatures. `redact_url_userinfo` returns `<invalid-url>` for text that is not a URL with a host. `DenyReason::AccountCoveragePending` has the field `retry_after_seconds`, and `DenyReason::retry_hint` returns a `String`; match the variant with `{ .. }`.
  - More signatures: pass the approval nonce first to `build_attested_grant`, the asset code last to `format_trustline_limit`, and `Some(&attestation)` or `None` to `verify_durable_approval` and `verify_durable_intent_approval`. Pass `PolicyDecision` before `request_id` to `new_mpp_authorization_withheld` and `new_x402_authorization_withheld`. Give `acknowledge_outbox_loss` a closure that revokes the counted approvals and grants. `decode_pay_args_with_context` returns `Result<Result<Value, EnvelopeDecodeError>, SacPaymentError>`.
- `stellar-agent-network`: Breaking: use the new names (old, then new), signatures, and fields.
  - Names: module `mainnet`: `checked`; `mainnet::clock`: `clock`; `MainnetAuthority`: `ProtectedAuthority`; `MainnetAuthorizationError`: `CheckedAuthorizationError`; `MainnetConsumer`: `CheckedConsumer`; `MainnetEndpointFlags`: `CheckedEndpointFlags`; `MainnetPrecondition`: `CheckedPrecondition`; `MainnetPrecondition::EndpointNotMainnet`: `CheckedPrecondition::EndpointNetworkMismatch`; `MainnetPrecondition::PolicyNotMainnet`: `CheckedPrecondition::ProtectedPolicyMismatch`; `WindowStoreError::MainnetStateUnverifiable`: `WindowStoreError::ProtectedStateUnverifiable`; `MAINNET_CLASSIC_DEADLINE_SECONDS`: `PROTECTED_CLASSIC_DEADLINE_SECONDS`; `MAINNET_SEND_MARGIN_SECONDS`: `PROTECTED_SEND_MARGIN_SECONDS`.
  - Fees and balances: `resolve_classic_fee_selection` takes its default as `(u32, FeeSource)`. `AccountView::unspendable_native_stroops` replaces `AccountView::reserves_stroops`. `AccountObservation` has the new fields `net_sponsoring` and `selling_liabilities`.
  - `ClassicFloorRequest` has the new field `write_admitted`, and `FloorSource::read` takes it. Pass `true` only for an operation that passed the halt check and may write.
  - `RecorderInputs` needs `request_id` and has no `operation`. `WalletSubmissionRecorder::new_authorized` takes the operation from the authorization.
  - `StatusRequest` needs `surface`, a `RecoverySurface`. `PersistedWindowStore::reconcile_due` and `PersistedWindowStore::reconcile_one` take no oracle client. `RecoveryRefusal` has the new field `message`.
  - `StellarRpcClient::get_transaction_status` returns `WalletError` in place of `NetworkError`, and `validation.config_invalid` for a malformed hash.
  - More signatures: `fund_with_friendbot` and `fund_with_friendbot_unchecked_development` return `FriendbotError` on failure. `select_signed_classic_fee_cap` returns `Result<Option<(u32, FeeBound)>, WalletError>`. Pass `Some(&SacPaymentContext)` to `envelope_facts` and `Some(&VerifiedSacPayment)` to `envelope_result_destinations` for contract payments, and `None` for classic payments. `StatusFailure::ChainQueryFailed` holds a `WalletError`.
- `stellar-agent-approval-ui`: Breaking: use the new names (old, then new) and the ceremony type parameter.
  - Names: `MainnetPresenceConfig`: `PresenceConfig`; `MainnetPresenceHandle`: `PresenceHandle`; `signed_mainnet_approval_enroll`: `signed_presence_approval_enroll`; `start_mainnet_approval_enroll`: `start_presence_approval_enroll`; `start_mainnet_presence`: `start_presence`; `ConfirmedOperatorEnrollment::into_mainnet_policy_credential`: `ConfirmedOperatorEnrollment::into_presence_policy_credential`; `DecisionContext::with_mainnet_authority`: `DecisionContext::with_presence_authority`; `DecisionContext.mainnet_authority`: `DecisionContext.presence_authority`; `EnrollmentPurpose::MainnetApproval`: `EnrollmentPurpose::PresenceApproval`; `RequestIdentity::Mainnet`: `RequestIdentity::Presence`.
  - `OperatorEnrollHandle`, `PendingOperatorEnrollment`, and `ConfirmedOperatorEnrollment` take `RemoteOperatorEnrollment` or `PresenceApprovalEnrollment` as type parameter. `persist` exists only for the first and `into_presence_policy_credential` only for the second, which returns `PresenceCredentialExportError`.
  - `ServeHandle::bootstrap_token_hex`, `OperatorEnrollHandle::bootstrap_token_hex`, `OperatorEnrollHandle::local_addr`, and `PendingOperatorEnrollment::purpose` need the feature `test-helpers`. Use `ServeHandle::bootstrap_url`, `OperatorEnrollHandle::enroll_url`, and `EnrollmentKind::PURPOSE`.
  - `/static/revoke.js` needs `/static/app-shared.js` loaded first.
  - `ConsentRecording::precheck` returns `Result<Option<EvidenceReservation>, WalletError>`. Return the reservation for a queued consent row, or `None` without one.
- `stellar-agent-approval-remote`: Breaking: `RemoteServeStartError::MainnetPresenceUnsupported` is now `RemoteServeStartError::PresenceUnsupported`. `SignedEnrollmentHandle::public_origin` needs the feature `test-helpers`; use `enroll_url`. `SignedEnrollmentHandle::await_completion_until` returns a `PendingOperatorEnrollment<PresenceApprovalEnrollment>`.
- `stellar-agent-webauthn-bridge`: Breaking: `PasskeysRegistryPubkeyLookup` needs the feature `test-helpers`. Pass your own `ApprovalPubkeyLookup` to `start_bridge_with_pubkey_lookup`.
- `stellar-agent-windows-identity`: Breaking: `dpapi_protect` needs the feature `test-helpers`. Use `dpapi_protect_with_entropy`, and decrypt with `dpapi_unprotect_with_entropy` and the same entropy.
- `stellar-agent-headless-keyring`: Breaking: `requested_backend` returns `Result<Option<String>, HeadlessKeyringInitError>`. Handle a setting that is not valid Unicode.
- `stellar-agent-mcp`: Breaking: `entry::harden_process` returns `Result<(), i32>`. Stop on `Err` and handle the operating system error number.
- `stellar-agent-mpp`: Breaking: `commit_authorization` takes an `ApprovalStoreOpener` in place of an open store. `persist_prepared_authorization` refuses a passphrase of another network than testnet with `mpp.network_forbidden`. `SponsoredRpc` implementations must add `latest_ledger`. `MppAuthorizationStore::record_ledger_outcome` takes the transaction hash as second argument, and `TransactionObservation` has no `transaction_hash`. Read a `PaymentReceipt` with `parse_receipt`, because it no longer implements `Deserialize`. `MppStateReset::stale_carry` is an `Option<StaleCarry>`. `AuthorizationStatusView` has the field `superseded_failure`. `StellarSponsoredRpc::new` and `StellarReconciliationRpc::new` take a `StellarRpcClient` and cannot fail.
- `stellar-agent-pool`: Breaking: the `build_ops` closure of `submit_pooled` returns `Result<(), WalletError>`. `ChannelLease::sequence_number` returns `Option<i64>`. `ChannelPool::release` and `allocator::release` take no sequence number, and `allocator::release` is synchronous, takes no client, and returns nothing.
- `stellar-agent-defi`: Breaking: `DefiAdapterCtx::new_with_submit_ctx` takes no profile name, and `simulate_invoke_returning_scval` takes no network passphrase. `dispatch_gate` refuses `lend` and `bridge` with `GateError::UnknownVerb`.
- `stellar-agent-defindex`: Breaking: `DefindexVaultAdapter::new` takes the assets that `inspection::inspect_vault` returns. `read_vault_upgradable_flag`, `read_vault_assets`, and `read_vault_roles` are synchronous and take the storage map of `storage::fetch_vault_instance_storage`. `is_blend_strategy` takes a `Caip2`. `VaultOperationPreview::withdraw_shares` is an `i128`, zero for deposits. `DefindexPinError::HashMismatch` and `DefindexPinError::ExternalRef` carry no data.
- `stellar-agent-dex`: Breaking: `verify_soroswap_router_wasm` takes no router address. `reverify_slippage` returns the amount as `i128`; call `fetch_quote` for the whole quote. `QuoteError::SlippageExceeded` carries no data. `DexSwapAdapter` refuses mainnet with `DefiAdapterError::MainnetWriteForbidden` before any request, also in `preview`.
- `stellar-agent-stablecoin`: Breaking: `resolve_denomination`, `clawback_gate`, and `TrustlinePreview::build` take a `TrustlineChange`. `Caip2` of `stellar-agent-core` replaces `pins::NetworkId`; it serializes as `stellar:mainnet` and `stellar:testnet`.
- `stellar-agent-sep7`: Breaking: `parse_and_verify_uri` replaces `verify_origin_signature`. The fields of `Sep7TxParams` and `Sep7PayParams` are private, except `replace` and `memo`; create requests with `parse_sep7_uri` and read values from `preview::build_preview`. Create a `CallbackInfo` with `preview::inspect_callback`. `Sep7Error::TomlFetchFailed` has the new field `reason`. `verify_against_toml_body` takes the decoded signature as `&str`. Without a signature, use `SignatureStatus::MissingRequired`, which it returned for `None`.
- `stellar-agent-sep10`: Breaking: `Sep10Error::MainnetAuthorizationRefused` is now `Sep10Error::ProtectedAuthorizationRefused`. `complete_ephemeral_auth_authorized` also accepts receipts for testnet.
- `stellar-agent-sep43`: Breaking: `Sep43Error::MainnetAuthorizationRefused` is now `Sep43Error::ProtectedAuthorizationRefused`. `module::get_network::dispatch` returns the value without a `Result`. `sign_soroban_auth_entry_authorized` also accepts authorizations for testnet.
- `stellar-agent-sep48`: Breaking: `fetch_contract_spec` and `discover_claimed_seps` take a `StellarRpcClient` in place of a URL.
- `stellar-agent-smart-account`: Breaking: `timelock::schedule_upgrade` returns `TimelockScheduleError`; its `error` field holds the `SaError`. `PinResult::context_rule_created_entry` takes a `RuleAccount`. `QuorumError::NetworkMismatch` is new. Pass the smart account's `ScAddress` before the target contract's `ScAddress` to `build_authorization_entry_with_sub_invocations`.
- `stellar-agent-toolsets-install`: Breaking: `ToolsetInstallError::TrustSetEmpty` has the fields `role` and `file`. `ToolsetInstallError::ToolsetPathOccupied` is new.
- `stellar-agent-toolsets-runtime`: Breaking: `resolve_toolset_gated` replaces `resolve_toolset_sign_payment_gated`, with the same arguments. Pass the approved request's nonce as `grant_id` immediately after `profile_name` to `record_first_invoke_grant`.
- `stellar-agent-x402`: Breaking: `X402MainnetProofs` is now `X402CheckedProofs`, `X402Error::MainnetAuthorization` is `X402Error::CheckedAuthorization`, and `X402Error::MainnetAuthorizationRefused` is `X402Error::ProtectedAuthorizationRefused`. Payments on checked testnet are accepted too. `create_payment_with_pre_sign_and_timeout` takes `prior_observed_ledger` after `submit_timeout`. Pass `Some(sequence)` for a ledger you already observed, or `None`.
- `stellar-agent-x402-identity`: Breaking: `MainnetCounterpartySession` is now `CheckedCounterpartySession`, `MainnetIdentityInputs` is `CheckedIdentityInputs`, and `IdentityError::MainnetAuthorizationRefused` is `IdentityError::ProtectedAuthorizationRefused`. `IdentityError::HomeDomainUnresolvable` has the new field `reason`.
- Breaking: these Rust types have new public fields. Set them where you create a value, and name them or write `..` where you match one.
  - `stellar-agent-core`: `CarrierRecord::boot`, `ApprovalSummaryView::TrustlineClawbackOptIn::asset_issuer`, `ValidationError::AuditReanchorNotAcknowledged::unfinished_row`, and `ValidationError::FeeAboveCap::bound`.
  - `stellar-agent-network`: `CanonicalCheck::policy`, `CanonicalCheck::retained_envelope`, `CanonicalRebuild::sac_payment`, `CanonicalRebuildRequest::retained_envelope`, `ClassicFloorRequest::confirmed`, `IntentBaseFacts::contract_fee_cap`, `PreparedSacPayment::cap_stroops`, `SubmissionOutcome::Rejected::sequence_unused`, `TrustlineWitnessInputs::trustline`, and `X402Intent::home_domain`.
  - Other crates: `RevocationView::audit_row` (`stellar-agent-approval-ui`), `TrustlineState::buying_liabilities` (`stellar-agent-claimable`), `StellarClaimArgs::classic_base` (`stellar-agent-mcp`), `SubmitInvokeResult::request` (`stellar-agent-smart-account`), and `IdentityError::Sep10AuthFailed::posted` (`stellar-agent-x402-identity`).

### Removed

- Breaking: the MCP server no longer serves `mcp-resource://usage.md`. Use the tool descriptions and the server instructions.
- `stellar-agent-core`: Breaking: `PendingApprovalStore::verify_attested_trustline_clawback_opt_in` and `PendingApprovalStore::verify_mainnet_trustline_clawback_opt_in` are removed; use `PendingApprovalStore::verified_trustline_clawback_opt_in`. Use `pre_verify_assertion` for `pre_verify_assertion_with`. `HIGH_VALUE_THRESHOLD_STROOPS` has no replacement. Use `redact_free_text` for `redact_decision_reason` (it also redacts secret keys), `refuse_unsupported_write` for `runtime_write_latch` (it also refuses mainnet), and `verify_contract_call` for `refuse_contract_transfer`. `verify_contract_call` returns `Ok(Some(_))` for a valid transfer, which the old function refused, and refuses every other contract call. For `stored_tip_anchor`, pass the text that `load_raw` on `AuditWriter::tip_anchor_store` returns to `StoredTipAnchor::from_raw`, with `as_deref`. `current_tip_anchor` has no replacement. Drop `expected_hex` and `got_hex` from `WriterError::ChainBrokenAtOpen`. `WriterError::PartialRotation` has `create_error` in place of `active_locked_by`. Match `MigrateError::UnknownVersion` without fields.
- `stellar-agent-network`: Breaking: use `fees::check_classic_fee_cap_signed` for `check_built_fee_cap`, and `PersistedWindowStore::reconcile_one` for `PersistedWindowStore::reconcile_one_within`. `WalletSubmissionRecorder::with_operation`, `StageMarkedRecorder::new`, `end_operation_attempt`, and `AttemptEnd` have no replacement. `PersistedWindowStore::rotate_key(profile)` replaces `resign(profile, new_key)`. It creates and stores the new key itself, so do not write one, and handle `RotateKeyError`. `TransitionEvidence::send_never_started` has no replacement.
- `stellar-agent-approval-ui`: Breaking: use `stellar_agent_core::asset_id::asset_code` for `asset_code`, `ServeStartError::presence_failure` for `PresenceStartRefusal::failure`, `presence::refusal_status_of_code` for `presence::refusal_status`, and `await_completion_until` for `OperatorEnrollHandle::await_completion`. The fields of `ServeConfig` are private; use `ServeConfig::new` and `ServeConfig::with_page_identity`. Pass `grant_store_path_override` to `DecisionContext::new`. Import `REJECT_TOMBSTONE_TTL_MS` from `decision`. `DecisionContext::permits_revocation` has no replacement. In `APP_SHARED_JS`, `startInbox` and `renderRows` replace `renderInbox`; the single formatting helpers, such as `amountText`, are gone. Replace `DecisionContext::audit_writer` with `row_sink`, a `stellar_agent_core::approval::OperatorRowSinkSource`. For a shared writer, return `Ok(OperatorRowSink::Writer(Arc::clone(&writer)))` from the closure. Match `Outcome::AlreadyResolved` on `consent` instead of `attestation`. Handle `CredentialInvalid` on `PresenceCredentialExportError`. `OperatorEnrollmentConfirmationError::WrongPurpose` has no replacement.
- `stellar-agent-approval-remote`: Breaking: the modules `challenge_store`, `rate_limit`, `remote_origin`, `verify`, and `wire` are no longer public. Use `validate_remote_config` for `validate_rp_id`, `stellar_agent_approval_ui::verify_csrf` and `stellar_agent_approval_ui::session_cookie_value` (pass `session::SESSION_COOKIE_NAME`) for the functions in `session`, `TlsProvisionError::wallet_error` for `TlsProvisionError::approval_failure`, `RemoteServeStartError::Tls` for `RemoteServeStartError::TlsConfigLoad`, and `to_string` for `TlsFileField::as_str`. The fields of `SignedEnrollmentConfig` are private; use `new`, `with_label`, and `with_page_identity`. Set the page identity of a `RemoteServeConfig` with `with_page_identity`. `session::CSRF_HEADER_NAME`, `session::session_set_cookie_header`, and `SessionState::is_expired` have no replacement.
- `stellar-agent-loopback-http`: Breaking: use `pair.v4_addr().port()` for `LoopbackPair::port`. `PageIdentity::display_name`, `PageIdentity::shows_project_mark`, and `PAIR_BIND_ATTEMPTS` have no replacement.
- `stellar-agent-headless-keyring`: Breaking: `HeadlessStore::backend_label` is removed. Use `registered_backend` for the default store.
- `stellar-agent-webauthn-bridge`: Breaking: `CsrfToken`, `CsrfTokenParseError`, and `BRIDGE_BODY_LIMIT_BYTES` are removed. `stellar_agent_core::approval::generate_csrf_token` creates a token.
- `stellar-agent-windows-identity`: Breaking: the functions exist only on Windows, and both `UnsupportedPlatform` variants are gone. Compile your calls only for Windows.
- `stellar-agent-mcp`: Breaking: the `stellar_mpp_*` methods of `WalletServer` are private. Send an MCP `tools/call` request instead.
- `stellar-agent-mpp`: Breaking: use `MppError::authorization_not_found` for `absent_state_lookup_error` and `absent_state_approval_lookup_error`. An exhaustive match on `MppErrorCode` needs an arm for `TransactionHashInvalid`, one on `InspectionReason` of `stellar-agent-core` needs arms for `NotAttested` and `EnrolledSignerMismatch`.
- `stellar-agent-claimable`: Breaking: use `balance_id_strkey` of `ClaimPreview::build` for `BalanceId::to_strkey`, its `window` for `derive_window`, and a match on `PredicateVerdict::Satisfied` for `is_satisfied`. `require_intent_claim`, `IntentClaimRefusal`, and `MAX_PREDICATE_DEPTH` have no replacement. The feature `test-helpers` is gone.
- `stellar-agent-defi`: Breaking: use `DefiAdapterCtx::new_with_submit_ctx` for `DefiAdapterCtx::new`, `stellar_agent_network` for the module `network`, and `stellar_agent_core::hex::wasm_hash_first8_hex` for `pin_hash_first8_hex`. Remove `criterion_kinds` from adapters. These items have no replacement: the modules `oracle_staleness` and `reflector`, `SubmitWitness::verb`, `GateOutcome::RequireApproval`, `GateError::PolicyError`, `require_approval_error`, `live_verb_registry`, `check_pin_outcome`, `PinOutcome`, and `PinVerifyError::Divergent`. For the `WIRE_CODE_*` constants, match the variants of `PinVerifyError`. Remove `profile_name`, `auth_rule_ids`, `audit_legs`, and `audit_tool` from uses of `DefiAdapterCtx`. These fields have no replacements.
- `stellar-agent-defindex`: Breaking: use `is_blend_strategy` for the Blend hash constants, `UpgradableEvalExt::evaluate` for `proceed_with_upgradable_override`, `VaultOperationPreview::from_deposit` and `VaultOperationPreview::from_withdraw` for struct literals, and `VaultOperationPreview::summary` to show a preview, because most of its fields are private. These items have no replacement: `DEFINDEX_FACTORY_WASM_HASH`, `UpgradableOverrideToken`, the module `scval`, `MAX_VAULT_ASSETS`, `check_asset_count`, `read_vault_share_balance`, the fields `name` and `paused` of `WalletStrategy`, `Display` of `VaultOperation`, and `Serialize` and `Deserialize` of `WalletStrategy` and `WalletAssetStrategySet`. `VaultShareBalanceFetchError` has no replacement.
- `stellar-agent-dex`: Breaking: use `pinned_router_for_network` for `SOROSWAP_ROUTER_WASM_HASH_PUBNET`, the passphrase constants of `stellar_agent_core::profile::caip2` for `passphrase_for_network`, and the `summary` of `build_swap_preview` for `preview_summary`. `encode_get_amounts_out_args`, `MIN_PATH_LEN`, `MAX_PATH_LEN`, `DexPinError::RouterAddressMismatch`, both `XdrEncode` variants, and the fields `network` and `expected_out` of `SwapPreview` have no replacement. The feature `test-helpers` is gone.
- `stellar-agent-pool`: Breaking: import `PoolConfig` and `PoolChannelRecord` from `stellar_agent_core::profile::schema`. Use `ChannelPool::from_records` for `ChannelPool::from_config`, and check the configured size yourself. `ChannelPool::update_sequence` is gone, because the pool reads an unknown number itself. `pool_size`, `free_count`, `in_flight_count`, `channel_snapshot`, `ChannelSnapshot`, `MIN_SIZE`, and `INIT_SUBMIT_TIMEOUT` have no replacement.
- `stellar-agent-toolsets`: Breaking: import `ToolsetArgsError` from the crate root; the module `args_error` is private.
- `stellar-agent-toolsets-install`: Breaking: `load_trust_set` reads a trust set from a file. `parse_trust_set_content`, which took the text, `check_signer_trusted`, `ToolsetsLock::root`, `ToolsetPinRecord::publisher`, `ToolsetPinRecord::pin_path`, and the constants for size limits have no replacement.
- `stellar-agent-toolsets-runtime`: Breaking: use `acquire_toolset_grant_lease` for `recheck_toolset_grant`, `facts` of `ToolsetGrantEvidence` for `ToolsetGrantLease::grant`, `Option<PathBuf>` for `GrantStorePathOverride`, `GatedResolveOutcome::FirstInvokeApprovalRequired` for the `ToolsetRuntimeError` variant, `grants_for_capability` for `READ_RULES_GRANTS`, `ALL_MATRIX_ENTRIES` for `ALL_MATRIX_TOOL_NAMES`, and `GATED_MATRIX_ENTRIES` for `SIGN_PAYMENT_GATED_TOOLS` and `gated_grants_for_capability`. Import `read_pin` and `validate_package_name` from `stellar_agent_toolsets_install`. Read `grant_id` from `facts` instead of `VerifiedToolsetGrant::grant_id`. `VerifiedToolsetGrant::pin` has no replacement.
- `stellar-agent-stablecoin`: Breaking: use `pins::expand_pinned_code`, which turns `USDC` or `EURC` into `CODE:ISSUER`, for `EURC_MAINNET_ISSUER`, `EURC_TESTNET_ISSUER`, and `pinned_issuer`. The module `deny`, `KNOWN_LOOKALIKES`, `LookalikeEntry`, and `is_known_lookalike` have no replacement. The feature `test-helpers` is gone.
- `stellar-agent-sep5`: Breaking: `Sep5Wallet::from_mnemonic` and `DeriveError::InvalidMnemonic` are removed. Derive the BIP-39 seed yourself and pass it to `Sep5Wallet::from_bip39_seed_zeroizing`. Import `DeriveError` from the crate root.
- `stellar-agent-sep7`: Breaking: read the signature status and the memo type from `preview::build_preview` instead of `SignatureStatus::as_str` and `MemoType`. `CallbackInfo::url` and `Sep7Error::SignatureMissingWithOriginDomain` have no replacement. Read `CallbackInfo::authority` from `preview::build_preview` at `callback.authority`. Enable `test-helpers` and use `verify::build_signature_payload` for signature fixtures.
- `stellar-agent-sep10`: Breaking: parse the suffix of `sub` for `Sep10Session::memo`, and use `message_facts().content_digest` for `PreparedEphemeralAuth::content_digest`. `Sep10Client::network_passphrase`, `Sep10Error::ReplayDetected`, and the fields `client_domain`, `nonce`, `time_bounds`, `server_account`, `web_auth_domain`, and `client_account` of `Challenge` have no replacement.
- `stellar-agent-sep43`: Breaking: use `ModuleAdapter::sign_transaction` for `module::sign_transaction::dispatch`, and `module::sign_message::dispatch` for `signing::sign_message_bytes`. Messages must be UTF-8.
- `stellar-agent-sep45`: Breaking: use `sub` for `Sep45Session::contract_id`, `nonce.as_bytes()` for `AuthorizationEntries::nonce_bytes`, and the feature `test-helpers` for `testnet-integration`. `AuthorizationEntries::entries` and `Sep45Client::network_passphrase` have no replacement.
- `stellar-agent-sep48`: Breaking: `extract_seps_from_wasm` is removed. Use `discover_claimed_seps` for a deployed contract.
- `stellar-agent-sep53`: Breaking: `Sep53Error::InvalidSignature` and the feature `test-helpers` are removed. No function returned this error.
- `stellar-agent-smart-account`: Breaking: use `stellar_agent_core::approval::webauthn` for `webauthn::pre_verify_assertion`, `webauthn::normalize_der_to_compact_low_s`, and `webauthn::NormalisedSignature`. `SaError::from` converts the error of the first.
- `stellar-agent-soroban-auth`: Breaking: `AuthCredentialsVersion::envelope_type` and `AuthCredentialsVersion::envelope_type_number` are removed. Match the version instead: `V1` is 9 and `V2` is 10.
- `stellar-agent-x402-identity`: Breaking: use `into_parts` for the `session` method of `CheckedCounterpartySession`.

### Fixed

- After a restart of the computer, payments, approvals, and `audit verify` work without `audit bind-carriers`. The wallet could take its own audit lock files for replaced ones, because macOS can give a volume a new device number at each start. An earlier version of the wallet can no longer open the audit log after that.
- After a canceled approval page, the wallet says that an approval from another page still counts. It said that no approval was recorded. A repair command in an error of the audit log includes its `--profile` option. For a damaged last line of the audit log, the advice starts with a check of your payments and a copy of the `audit` folder. When a command opens a protected approval page in the browser of this computer, it says so. If the page does not open, press Ctrl-C and run the command again.
- On a standard profile, `pay`, `claim`, and sponsored `accounts create` explain why they need `--secret-env` or `--sign-with-ledger`. They do not use the enrolled key.
- Cached counterparty domains with a hyphen need `counterparty refresh <domain>` after the upgrade. `my-bank.com` and `my.bank.com` shared one cache entry before.
- `counterparty refresh`, `warm-up`, and `list` work again. `refresh` failed after each download with `counterparty.keyring_unavailable`, so rules with `HOME_DOMAIN` or `home_domain_resolved` admitted no account with a home domain. `counterparty warm-up` now prints `ok:false` when a domain fails, and `stellar-agent pay` on testnet uses the cache.
- `pay` and sponsored `accounts create` refuse to sign when the source has too little balance, and `pay` also when a trustline is missing. `pay` and `stellar_pay` refuse an amount of zero or less. With `--sign-only` and `--submit-only`, `pay` and `claim` refuse a fee or an amount that no ledger accepts. Such an envelope could block the next payment of the account until `tx receipt clear`.
- The issuer of an asset can pay it out with `stellar_pay` and claim it without a trustline.
- An empty trustline can be removed with `--limit-stroops 0` for every asset that you name as `CODE:ISSUER`, also for USDT, known lookalikes, and assets whose issuer is gone. An explicit asset code keeps its case; `yUSDC` became `YUSDC` before. Repeated calls reuse the waiting clawback request, and the printed approve command is complete.
- Errors after a signed request has left the wallet no longer say that nothing was sent. They give the envelope hash and ask you to check the status before a retry. A submission whose record is missing or closed is refused with `submission.record_unavailable`, because sending it could pay twice.
- A failed transaction reports its first failed operation, for example `ledger.insufficient_balance`. An underfunded payment names the right asset, and amounts in this error are in units, not in stroops.
- A send or confirmation without a clear outcome reports `submission.tx_timeout` with the transaction hash, also for contract deployments and smart accounts.
- An RPC credential that the provider refuses is reported as `network.rpc_credential_refused` in status, simulation, and MPP requests. An endpoint is no longer taken for mainnet because of its path or query.
- An abandoned authorization no longer counts toward the balance floor. Later payments could refuse with `account.floor_refused` or `account.unread`. A new profile with `balance_floor` can now make its first payment: the first attempt refuses with `account.unread` and names the wait.
- A refusal by the rules says in words what was refused, such as `150 XLM is above the limit of 100 XLM per transaction`, also on the command line. The MCP message no longer contains JSON; use the error code in programs.
- After a payment on a protected profile, the answer says when to check it, because the second endpoint confirms it later. The MCP commits give this text in `next_step`.
- `operation.business_id_conflict` asks you to check the earlier operation before you use another `business_id`.
- Breaking: `profile policy add-counterparty` shows the edited rules on stderr as text, no longer as JSON, and names the new recipient before it asks for the owner key. The JSON answer to a signed edit omits `spending_summary`. Read the preview on stderr before you sign.
- Breaking: when stderr is a terminal, a refusal after a spending preview omits `error.details.preview`. To keep the preview in the error, redirect stderr.
- `profile enroll-signer` reports an earlier payment key that stays in the keyring as `previous_key_kept`.
- `profile enable-protections --check` sets `code` in every row that fails with a policy error. The new `audit_log` row reports a damaged log or one that is missing after use. Before the first entry, its status is `not_evaluated`.
- `minimum_reserve` counts sponsored entries and XLM offers as the network does. It refused payments that were possible and allowed some that broke the reserve. SEP-43 transactions also count new offers, data entries, and signers.
- Payments through the MCP server on mainnet are no longer refused with `network.mainnet_authorization_refused` when another tool call runs at the same time.
- `[cross_check_thresholds]` entries under a contract address also apply to classic payments of that asset.
- `pay`, `claim`, `trustline`, `accounts create`, `trade`, and `vault` keep the codes `policy.accounting_invalid` and `policy.accounting_overflow` instead of `policy.engine_required`. Fee refusals name the cap that applies.
- `accounts create --generate` returns the new secret key in `error.details.secret_key` when the run fails after the request was sent. The key was lost before.
- `profile` commands no longer lose changes of each other. `profile enroll-signer` and `pool init` keep the comments of the file. `profile migrate` refuses unknown keys, which it dropped silently. A `default.toml` that cannot be reached is refused; the wallet went on with a testnet profile without rules.
- A profile file at schema version 1 is refused with an error that names `stellar-agent profile migrate <name>`.
- `approve operator enroll` answers `approve.operator_credential_already_enrolled` for a credential that is already enrolled and `approve.operator_credential_invalid` for an ID, public key, or label that the credential store refuses, no longer `internal.unexpected_state`.
- Refusals name the real cause: missing fields of a commit tool, an approval nobody has decided yet (`not_attested`), a malformed transaction hash (`validation.usage_error`, for MPP `mpp.transaction_hash_invalid`), an unknown MPP authorization ID, the directory of an audit log (`audit.*` codes), the pool (`validation.config_invalid`), signed rules that `enable-protections` has not bound yet (`policy.protections_unbound`), and a trustline that still holds a balance (`ledger.trustline_limit_invalid`).
- When a sent transaction failed on the ledger, `error.details.tx_hash` names it, so that the status check finds it. Smart account commands, `trade`, and `vault` still give only `envelope_hash`.
- `profile enable-protections` keeps the comments around the `version` line of a policy file such as `policy.toml`, and reports `rotated: true` only when it replaced a nonce. `profile policy-check` names what is wrong in the file. A valid file gets `signature_checked: false` even if it is signed. The command does not verify signatures.
- `profile rotate-policy-state-key` changes the key and re-signs the spending limits in one step, so another command cannot write in between. If it fails, the message says which key is stored, as far as the wallet can tell. A damaged key is no longer replaced silently.
- `tx status` and `stellar_transaction_status` no longer warn about a locked audit log when a checked decision already has its receipt. If the lock blocks further work, stop the process that holds it, usually the MCP server. Repeat the check and restart the server.
- `policy.owner_signature_invalid` says that the policy file does not match its signature.
- `fees stats` follows `STELLAR_AGENT_PROFILE`, `friendbot --network futurenet` works without `--friendbot-url`, and `--output table` works in `audit verify`, `tx status`, and `tx receipt clear`.
- Commands exit with code 1 and name the problem on stderr when stdout is closed. Several stopped with a panic, also after a sent transaction or for a very large `--timeout-seconds`.
- After a wrong value for `--output`, or for an option whose help shows a list of possible values, the error message names the accepted values.
- More of the commands that the wallet prints name the profile and quote it where needed. Some acted on the default profile or missed a required option. Replace `OWNER_KEY`, `PREVIOUS_OWNER_KEY`, and `PAYMENT_KEY` with your own environment variable names if they differ.
- `approve` no longer blocks payments of the agent while it waits for your answer or for the keyring password. It refuses when it cannot show the summary, and `approve serve` exits with code 1 after an unclean stop.
- Approval pages ask you to try again when another process holds a lock. After a lost answer they say that the decision may be recorded. The inbox no longer looks empty when the list cannot be read.
- `approve list` and `approve gc` refuse a profile name that has neither a saved profile nor an approval file. A mistyped name looked like an empty list.
- When the network refuses a payment because a trustline or the destination account is missing, the error names the account in short form, and for a missing trustline also the asset.
- `approve serve --include-expired` shows expired requests, and the notices of waiting requests also appear on protected profiles.
- `stellar_approval_status` and `approve status` report `rejected` for a request that you rejected on a protected profile, until the request would have ended, and a payment call that repeats its approval ID returns `policy.approval_rejected`. Both said that it was still waiting. MCP says when the same payment can be approved again or that its `business_id` cannot be reused. Ask again only if the owner wants it. A command in the terminal says that you can use another `--business-id` to go on after all.
- Toolset payments that need an approval return its nonce in `error.details.approval`. On a protected profile, a toolset without permission is refused with `toolset.first_invoke_unavailable` instead of a request that nobody can approve.
- After a lost commit answer, refusals ask for the first payment before they advise a new one. This covers `nonce.expired`, `nonce.replayed`, `simulation.divergence`, `simulation.deadline_invalid`, and `operation.unknown`.
- A protected profile names the cause and the next step after its rules were signed again (`operation.policy_resigned`) or another signer was enrolled (`auth.enrolled_signer_mismatch`). `approve list` shows used and revoked requests as settled, and `approve status` shows the outcome of every action that may already have been sent.
- After you sign the rules again or change the signer, `approve list` and the inbox no longer show the earlier requests as open. `tx status` and `stellar_transaction_status` say `invalidated` for them: nothing was sent, and the agent can prepare the action again with another business ID.
- With a `business_id` alone, `tx status` and `stellar_transaction_status` no longer name an earlier attempt while the next one is open. An agent could read this as not paid, and pay again.
- Remote approval creates a new certificate when `remote_approval.rp_id` changes and recovers from an interrupted renewal. Devices see a new fingerprint. It refuses names that no browser accepts for a passkey, such as names with uppercase letters.
- MPP charges that you approve late can be paid. The signature had already expired, and the budget was spent. A commit before the approval or while the approval store is busy no longer spends the nonce.
- `mpp settlement reconcile` and `stellar_mpp_reconcile_transaction` can settle charges with an unclear outcome, charges with an earlier failed transaction, and fee-bump transactions. Two equal charges can no longer stand for each other.
- MPP challenges with unknown request fields are accepted. A wrong system clock can no longer make the MPP state unreadable.
- `stellar_x402_create_payment` and `stellar_x402_authenticated_payment` name the real cause when the signer fails: `x402.auth_entry_sign_failed` instead of `x402.rpc_simulate_failed`. On mainnet, they withhold the signature when its record cannot be confirmed, and such payments now expire instead of staying open.
- SEP-10 logins work with servers that leave out `network_passphrase`. A server of another network is reported as `sep10.network_passphrase_mismatch`, and an expired challenge is refused before it uses your approval.
- `stellar_sep24_interactive_url` works with a transfer server address that has a query. `stellar_sep6_deposit_info` reports `account_creation` as `true` when the anchor leaves it out.
- `stellar_sep7_parse_uri` refuses malformed federation addresses and contradictory assets, and shows `origin_domain` only when the signature is verified.
- `stellar_sep47_discover` lists the SEPs of all metadata sections, in a fixed order. `stellar_sep48_preview_invocation` refuses a function with two parameters of the same name with `sep48.render_failed`; it left one out before.
- `stellar_dex_quote` accepts `stellar:mainnet` on a mainnet profile and refuses the chain of another network. A testnet server could return amounts for the wrong router.
- `pool init` says that a new channel needs XLM before it can pay fees. After a failed submission, a channel can be used again.
- `trade` errors for an unusable endpoint answer no longer blame your arguments.
- `toolsets install --force` keeps the installed version until the new one has passed every check, and can replace a damaged install record with `--allow-downgrade`. An interrupted `toolsets uninstall` no longer leaves a damaged toolset. `toolsets list` and `stellar_toolset_list` report a folder that they cannot read.
- Audit logs recover from an interrupted write or rotation in more cases, where every later command refused. `audit verify` and the wallet now accept the same logs: an archive without its closing entry is refused with `audit.rotation_gap`. A log path without a folder, such as `default.jsonl`, works.
- When `audit reanchor` needs `--acknowledge-rollback` and does not get it, it refuses before it changes anything on disk. The refusal labels the stored anchor and the log on disk. Each pair gives the number of entries and bytes. A changed log path or key alone still needs only `--acknowledge-binding-change`. The `audit` repair commands refuse a key that cannot be read.
- Ledger requests end with `wallet_state.hardware_timeout` when the device does not answer. Reject the open request on the device before you try again.
- A `STELLAR_AGENT_PROFILE` or `STELLAR_AGENT_KEYRING_BACKEND` value that is not valid Unicode is refused. Before, it selected the default. An empty `STELLAR_AGENT_LOG` or `RUST_LOG` counts as unset; it turned off all output.
- `networks.toml` keeps the entries of both registries when one of them is saved.
- `smart-account multicall --fee` sets the inclusion fee of the transaction; the resource fee comes on top. `smart-account timelock` commands wait up to 20 seconds for a slow endpoint, and a failed `timelock schedule` returns the operation ID and the salt. A failed deployment names the step that failed.
- `smart-account` commands that change a rule return `sa.pin_record_write_failed` when the audit log refuses the record. They reported success before. Run `smart-account rules verify-pins`, as the message says.
- `smart-account rules get` reports a rule as missing only when the contract says so. `smart-account rules add-policy` refuses options that do not fit `--kind`.
- `stellar-agent-network`: the idempotent submission API returns `submission.tx_already_submitted` for a receipt that an operator cleared, and an error when a confirmed result cannot be saved. `ClassicOpBuilder` refuses invalid issuers with `validation.asset_invalid` instead of a panic, and stores an empty text memo as no memo.
- An approval page that meets a busy wallet says so and loads itself again every two seconds.
- `stellar_create_account` names `starting_balance` and the reason when it cannot read the value, for example `"2"` without `XLM`. The answer is a JSON-RPC error with `data.code`, no longer a tool result with `isError`.

### Security

- On Linux, the MCP server does not start when it cannot protect its memory from other processes, and exits with `wallet.process_hardening_failed`. It only warned before. A sandbox must allow `prctl`.
- `stellar_sep24_interactive_url` refuses with `policy.approval_required_unsupported` when the policy asks for an approval. It opened the session without one. If your last rule requires approval for every tool, add an `allow` rule for this tool before it.
- Toolset installation refuses lists and mappings in the text fields of `TOOLSET.md`, such as `allowed-tools`. Check the recorded tools of installed toolsets with `toolsets list`. If a file has such a list, install a corrected package with tool names separated by spaces.
- `smart-account` signing refuses with `sa.policy_pin_missing` when a rule has a policy and its record names none. Review the policy, then remove it and add it again with `--auth-rule-id 0`. If another client added a simple-threshold policy, compare the rule on the chain with what you intended before you run `signers refresh --accept-divergence`.
- `smart-account` rules of earlier versions have no full account in their records. If a profile holds several accounts, reinstall these rules. Rule checks and changes now ask both RPC endpoints, and each signature is bound to its account. The resource fee is limited to 1 XLM for a call and 10 XLM for each deployment step.
- `pay` refuses every contract call that is not exactly one verified payment, and `claim --sign-only` and `claim --submit-only` refuse every contract call, also when the policy sets `allow_opaque_signing`.
- Asset codes and issuers are used exactly as given. A payment in `xlm` of an issuer became `XLM` after you had seen `xlm`. Envelopes with malformed asset codes are refused before the rules are checked.
- On a protected profile, `minimum_reserve` and `balance_floor` use the balance that both endpoints confirm. A false answer of the primary endpoint could move money below these limits.
- An approval is checked again after every wait. A passkey that was revoked, or a profile that became protected, in the meantime no longer approves. Protected testnet also needs a passkey.
- A payment whose approval was revoked is no longer sent, even when new rules allow it without an approval.
- Approvals of trustlines whose issuer can claw back show the whole issuer address. They showed ten characters, so a similar address could pass unseen. The JSON has `asset_issuer` in place of `issuer_redacted`.
- Remote approval limits login attempts, answers 429 beyond the limit, and refuses passkey answers from another site. A failed read of the passkey file no longer counts as an empty list.
- A used commit nonce stays refused when the system clock steps back by up to a day, or when the commit waits past its expiry.
- `vault` commands and tools compare the vault on both endpoints and refuse with `vault.rpc_divergence` when they differ.
- MPP commits check the approval again in every case and refuse mainnet before they change anything. A refused preparation leaves no state.
- Anchor, login, and `stellar.toml` requests refuse more private and reserved addresses, and URLs with a user name or password. `stellar_sep24_interactive_url` refuses a page that is not HTTPS with `anchor.sep24_invalid_interactive_url`, and names the host when it does not belong to the anchor.
- Logs in every format mask secret keys, passphrases, and recovery phrases by the same rules, also in panic messages. Audit reasons, such as that of `profile halt`, mask secret keys. Rows that are already written stay as they are.
- Errors no longer show endpoint paths, credentials in URLs, or unescaped text of servers and endpoints in more cases. A URL password with a space can still be partly visible when it looks like a host.
- On Unix, the next write makes the headless key store, its lock file, its folder, and the spending-limit file readable only by their owner. A folder behind a symbolic link keeps its permissions.
- No key write replaces an owner key, a policy pin, or an installation key. A profile name with a part that starts with `stellar-agent-owner-` after a dot is refused with `validation.key_matches_owner_public_key`.
- An RPC endpoint can no longer make the wallet reserve up to 4 GB of memory with a short answer. Friendbot requests follow no redirects. Answers about another account, contract, or key than the requested one are refused.
- `tx receipt clear` checks the receipt against the verified wallet state and refuses a mismatch.
- `stellar-agent-sep43`: `sign_message` refuses a protected testnet profile with `sep43.protected_signing_forbidden`. Preimages that are not canonical XDR are refused with `sep43.invalid_xdr`.
- `stellar-agent-sep45`: a challenge whose entries do not all have the same arguments is refused. A server could add arguments that the caller had not asked for, and the crate signed them.
- `stellar-agent-smart-account`: `submit_multicall_bundle` refuses a protected profile before any request.

## [0.2.0-alpha.2] - 2026-12-13

A testnet profile can be set up with the mainnet protections (`profile init --protections mainnet-equivalent`): an owner-signed policy, a signed installation, and passkey approval. The CLI and the MCP server refuse to sign or submit transactions for such a profile in this release. Mainnet writes keep a receipt unresolved until checked evidence settles its outcome.

Contributions by @badrisatyam1-ctrl (#916, #1088), @Beehtrix (#931, #934, #941, #945, #946, #969, #979, #987, #1000, #1083), @Daronely (#1055), @deosiree (#901), @EslaM-X (#881, #891, #896, #899, #911, #919, #921), @hedigrrr1 (#1054), @iyazici00 (#936, #949, #976, #978, #982, #990, #1005, #1006, #1030, #1033, #1039, #1048, #1053), @jay23606 (#997), @NginxL (#1059), @norman-bodis (#853, #854, #855, #856, #857, #962, #1079) and @rushitha-vallamreddy (#1031).

### Added

- Add protected Testnet browser-origin acceptance with a virtual authenticator for enrollment, signed-origin consent, authenticated delivery and rejection paths. Missing browser, TLS or origin prerequisites fail the run.
- Add the `stellar_agent_network::audit_acquisition` module as the single owner for keyed audit-writer acquisition and strict audit-row delivery across surfaces.
- `stellar_agent_core::http_body::read_capped` reads a response body up to a
  byte limit and refuses a body that would pass it before buffering more than
  the limit. It borrows a `ChunkSource` whose chunk futures are `Send`.
  `CappedBodyError` tells an over-the-limit body from a read failure.
- Add `publish_signed_policy` and its `PublishError` to
  `stellar_agent_core::policy::v1::verified`. It advances an existing policy
  pin to a signed policy text under the exclusive policy-state lock, then
  replaces the policy file. The module also adds `advance_pin_to_signed`,
  which refuses a version 1 text over a present pin with
  `PolicyError::SequenceRollback`. `acquire_publication_lock` creates a
  missing window-state directory only when the keyring holds a pin entry.
  It creates a missing lock file with a pin entry, and without one when the
  directory exists. `read_pin_for_publication` creates the directory and the
  lock file only when the keyring holds a pin entry.
- Link the approval inspection and contract transfer fee bounds maintainer guides from the documentation index.
- Document SEP-47 discovery failures and empty results.
- Document SEP-7 message length and chain depth refusals.
- Add the module `stellar_agent_network::clock` as the home of the wallet clock `now_ms`. `stellar_agent_network::mainnet::clock` names the same module.
- Version 2 policies accept the signed installation table under `[protections]`
  or `[mainnet]` with identical canonical bytes, and refuse a file containing
  both names.
- The signed protections table accepts an optional `chain` key. Mainnet
  profiles accept an absent `chain` or `"stellar:mainnet"`. Protected testnet
  profiles require the table with `chain = "stellar:testnet"` at signing and
  verification, and standard testnet profiles refuse the table under either
  name. Mismatches refuse with `policy.protections_chain_mismatch`.
- `stellar-agent profile init` generates and writes the unsigned version 2
  policy of a protected testnet V1 profile, with a `[protections]` table carrying
  `chain = "stellar:testnet"`. It tells the operator to review and sign the policy.
- `stellar-agent-core` adds `protections_table_key`, `protections_item`, and
  `has_protections_table` in `policy::v1::schema`, adds
  `PolicyError::ProtectionsChainMismatch`, and adds a `chain: Caip2` parameter
  to `policy::v1::presets::policy_body`.
- Profile files support a top-level `protections` setting (`"standard"` or
  `"mainnet-equivalent"`). Mainnet profiles always carry mainnet protections and
  refuse `protections = "standard"`. Testnet profiles with
  `protections = "mainnet-equivalent"` use schema version 3, refuse
  standard-testnet overlays, and load only with `--profile <name>`.
- `stellar-agent profile init` accepts `--protections <standard|mainnet-equivalent>`,
  reports the effective `protections` level in its output, and refuses
  `--network mainnet --protections standard`. `profile show` reports the
  effective `protections` level, and `profile migrate` treats version 3 profiles
  as a no-op.
- Protected testnet profiles refuse every CLI verb that signs or submits, and
  every MCP tool that is not read-only, with
  `profile.protected_writes_unavailable` after the halt check, while reads and
  operator ceremonies stay usable.
- `stellar-agent-core` adds `ProtectionSetting`, `ProtectionRequirements`,
  `Profile::protection_requirements`, `read_protections_on_disk`,
  `check_explicit_selection` (replacing `check_mainnet_selection`),
  `ValidationError::ProtectedWritesUnavailable`, and the `ProfileLoadError`
  variants `MainnetRequiresProtections` and `ProtectionsVersionMismatch`.
- The profile loader recognizes schema versions 2 and 3, and
  `ProfileLoadError::VersionUnsupported` reports `supported: 3` for any other
  version. The stored chain and `protections` setting decide the required
  version separately, refused with `ProtectionsVersionMismatch`.
  The loader's private `SUPPORTED_VERSION` constant is removed, so
  `supported` no longer names the only version the loader reads.
- Document the public constants
  `stellar_agent_core::policy::v1::schema::{PROTECTIONS_TABLE, LEGACY_PROTECTIONS_TABLE}`.
  Their supported values are `"protections"` and `"mainnet"`, respectively.

### Changed

- Testnet suites read the second RPC endpoint from the `secondary.url` entry
  of the provider manifest in `STELLAR_AGENT_ACCEPTANCE_PROVIDERS`. Local runners
  set that variable. The former standalone variable is no longer read.
- The acceptance config job refuses the release-signing environment and
  `APPLE_` secret references.
- Add protected Testnet acceptance with a real platform keyring, verified signed installation and live audit and endpoint readiness. Missing prerequisites fail the run.
- Preserve equivalent provider values during profile setup and reject installation state changes during acceptance checks. Cancelled attempts refuse success and retain ownership until their worker exits.
- Clarify that provider acceptance requires three configured providers with distinct hosts and attested operators, Stellar Testnet identity, and supported protocol versions. Missing prerequisites fail the run.
- Apply durable authorization minting, claims, consumption and accounting to
  the profile's actual Stellar chain in both builds. Reject mismatched or
  unsupported profile passphrases before ledger and pending-write effects,
  and validate them during inspection and hydration. Storage receipts grant
  no signing authority; protected-testnet execution remains unavailable.
- Preserve protected integrity and reset authority checks in either build.
  Precommit refusals preserve committed state. A persistence failure can leave
  a prepared image; readers accept only an image matching the committed counter.
- Release signing and notarization of the macOS binaries start only after the vendored Wasm rebuild of the tagged commit passed.
- `PaymentRecoveryContext` requires `ProtectionRequirements` derived from the
  stored profile. Rust callers must supply that field for recovery and binding.
  Protected contexts require a retained operation on either chain.
  Durable approval origin uses window version 21, which older readers refuse.
  Its committed version floor survives compaction, empty sections and reset.
- `stellar_agent_network::mainnet::audit_readiness::require_platform_keyring` replaces `refuse_headless_keyring_backend` and enforces the platform keyring for protected profiles. `audit_readiness` refuses profiles with standard protections, and `network.mainnet_keyring_backend_unsupported` names a profile with mainnet protections.
- Share balance and fee-statistics read workflows across CLI and MCP while preserving standalone endpoints, profile credential binding, results, and error channels.
- Exit with code 1 without panicking when fee-statistics table output cannot be written or flushed.
- The release and crate publication workflows sign and verify the release bundles with cosign v3.1.6.
- Add the public requirements-aware `StellarRpcClient::probe_endpoint` API to bind the actual chain and enforce supported protocols on protected profiles. Protected testnet probes enforce the protocol range in both builds. Protected testnet endpoints require HTTPS without userinfo and configured secondary or oracle roles require independent provider attestations. Public mainnet write probes without `mainnet-write` still refuse before any request. MCP probes preserve the caller's absolute deadline. Protected testnet V1 `profile init`, `profile enable-protections` and approval-credential enrollment work in both builds. Protected-testnet runtime signing and submission stay latched with `profile.protected_writes_unavailable`.
- Refuse unrepresentable durable accounting amounts, counts, and time horizons before publication. Legacy horizon overflow retains recorded exposure and returns a typed accounting error.
- Refuse overflowing transaction times even without accounting entries. Accounting overflow in total-usage reads returns `policy.window_state_unverifiable`. An overflowing classic exposure `max_time` in an operator clear returns `internal.unexpected_state`.
- Return `policy.accounting_overflow` for durable accounting overflow in CLI policy-engine hydration, MCP policy-window refresh, and MCP x402 payment admission. Submission recorders return `submission.record_unavailable`; signed-intent recording returns `submission.intent_record_unavailable`; MCP SEP-43 effects admission returns `policy.engine_required`; CLI and MCP MPP accounting return `mpp.state_unavailable`.
- Count native reservations once per authorization using shared release evidence. Message and X402Submit authorizations contribute no native obligation or unreserved legacy entry.
- Add a checked-chain parameter defaulting to Mainnet to resolver requests and
  continuation receipts, preserving existing callers and one-use ownership.
  Their Testnet specializations are available in both builds. Classic,
  canonical, Soroban-intent and message resolution, and intent, submit and
  message consumption, run in the library on both checked chains.
  Public protected-testnet workflows stay latched.
- Bind authorized transaction and Soroban signing payload construction to the checked chain (`AuthorizedSorobanAuthPayload<C>`, with `MainnetSorobanAuthPayload` as its mainnet alias) while preserving signing hashes and mainnet compatibility. In library construction, a mismatched Soroban preimage network or stored chain refuses before address, signer, and clock checks; public protected-Testnet execution remains latched.
- The library provides a checked protected-testnet profile context in both builds.
  Checked contexts compare stored protection, all endpoint roles, canonical
  passphrase and credential metadata, and bind oracle enablement to the selected
  profile. Their oracle clients check protected providers before credential reads or
  client construction. Mainnet context construction still refuses without `mainnet-write`.
  Public protected-testnet writes remain unavailable.
- CI runs the Windows checks as three parallel jobs, advances the mainnet toolset test's clocks instead of waiting, and measures coverage with instrumented nextest and summary reports.
- Classic transaction resolution and atomic canonical minting now use checked chain identity for Mainnet and protected Stellar Testnet. Testnet library calls are available in both builds; public protected-Testnet execution remains latched, and Mainnet still requires `mainnet-write`.

- Canonical commits reuse the fresh source account and selected fee, clip the deadline before obtaining one witness over the final bytes, and reject bytes that differ from the pending authorization, or a pending authorization resolved for another attempt index, before opening an attempt. Deadline arithmetic rejects unrepresentable milliseconds. Toolset commits recheck grant expiry and candidate timing before nonce consumption. Clock failures after the replay lock, on legacy payment commits, and at the deadline cap of a canonical Mainnet `stellar_pay` preparation return the business error `wallet.clock_error`.
- Validate and preserve presented deadlines in protected classic MCP envelope
  rebuilds in both builds. Keep standard rebuild compatibility, actual-chain
  identity, nonce binding, and the protected-testnet public write latch.
- Select the trustline envelope commit's signed fee check by effective protection:
  protected checks follow policy and attestation, and standard checks precede source reads.
- Return the nonce-expiry business response for claim commit builder failures,
  matching the other classic commits. Claim preparation keeps its protocol errors.
- A mainnet approval refuses with `approval.presence_changed` when the pending approval differs from the request the passkey ceremony covered in kind, subject, process UID, creation time, or expiry.
  The refusal writes no audit row and leaves the approval pending.
- A mainnet write accepts a queued consent row as delivered only when the audit evidence matches its queue generation, sequence, and digest.
  Any other reference refuses before signing.
- Contributor pull requests target the `next` branch, and `preflight.sh` compares against `next` by default.
- `docs/getting-started.md` and the skill's `references/security.md` warn
  about address poisoning by small payments from look-alike addresses and
  advise picking each destination from a trusted record and comparing the
  whole address.
- The profiles guide states that RPC, secondary, and oracle requests ignore
  the proxy environment variables, that Friendbot, SEP-10, SEP-45, anchor, and
  `stellar.toml` requests honor them, and that SOCKS proxies are not supported.
- Refuse any `--friendbot-url` outside the Friendbot host allow-list in `stellar-agent accounts create --fund-with-friendbot` with `network.rpc_unreachable`.
- Validate the Friendbot URL against the host allow-list inside `stellar_agent_network::fund_with_friendbot` before any network request.
- Add `stellar_agent_network::fund_with_friendbot_unchecked_development` for the CLI `friendbot --friendbot-url-unchecked` escape.
- Use passkey consent for protected testnet profiles in local approval commands and the browser inbox. Validate protected local listener admission before binding. Keep operator approval status non-consuming.
- Refuse changed intents and terminal requests before one-shot listener binding. Preserve CLI flag and policy-parse refusal order, authenticate remote requesters before consent admission, and retain protected entry evidence during collection.
- Refuse revoked browser approvals before writing an attestation audit row, including after keyring and writer waits. `ConsentRecording` implementations must provide the read-only, fail-closed `check_revocation` check.
- Library callers must pass profile-derived `ProtectionRequirements` as the first argument to `PendingApprovalView::sac_payment`. `ApprovalContext::from_profile` retains its signature and exposes effective requirements through `requirements()`. `ConsentRecording` implementations must provide the read-only, fail-closed `has_protected_origin` probe.
- `stellar-agent-network` adds versioned `OperationProvenance` on operation
  records, tombstones, handles, views, `StatusTarget`, and
  `OperationProjection`, preserving each
  operation's opening chain and protection requirements across profile setting
  changes. Legacy mainnet records without explicit provenance normalize in
  memory to version 0 (`stellar:mainnet`, `mainnet-equivalent`) when
  authenticated under mainnet scope.
- Window state format version advances to 20 whenever explicit operation
  provenance is written, and a committed version-20 floor never decreases
  across compaction, pruning, reset, or prepared successors. Older wallet
  binaries refuse newly written version-20 window files with
  `UnsupportedVersion`; legacy files without explicit provenance keep their
  existing version selection.
- `OperationRecorder::new` retains operations for a supplied `BusinessId` on
  mainnet, protected testnet, and standard testnet under actual chain and
  passphrase validation. `entry_business_id` now requires a business id for
  every protected profile, mainnet or protected testnet.
- `stellar-agent-network` adds process-local `EphemeralOperations` with
  `OperationRecorder::ephemeral` and `OperationStatus::ephemeral` for
  standard-testnet operations without a business id through the same session
  engine. `business_id` on `OpenRequest`, `OperationHandle`, `OperationView`,
  `OperationProjection`, and `CommittedTransition` is now `Option<BusinessId>`.
  Public CLI and MCP execution routing remains unchanged in this change.
- Verify protected approval assertions and attestations against the profile's actual chain and current signed credentials in both builds. Refuse `approve --yes` on protected testnet with `approval.presence_required`. Public protected-testnet execution remains unavailable.
- Standard testnet MCP commits accept only version 4 attestations and refuse retained protected consent after a profile switches to standard protection.
- Protected approval inspection reads policy authority from the persisted profile and refuses a caller whose chain or protection requirements differ. Standard callers do not load the policy.
- Release binaries are built with Rust 1.100.0 instead of 1.99.0; the repository's
  `rust-toolchain.toml` pins 1.100.0 instead of the floating `stable` channel.
- Both builds enforce minimum policies and installation bindings for protected
  profiles. Rule matchers require the actual profile chain.
- Enabled mainnet profiles support MCP reads without the write feature.
  Protected testnet retains its write latch and uses no mainnet write context.
- Policy signing diagnostics describe protections for either table name.
  Rotation help names the three identity binding keys and the absent-table case.
- `stellar-agent profile init`, `profile enable-protections` and
  approval-credential enrollment support protected testnet V1 profiles in both builds.
  Runtime signing and submission stay latched with `profile.protected_writes_unavailable`.
- Require an explicit G-account simulation source for protected CLI rule enumeration and MCP rule list/get, including admitted toolset reads.
  Validate sources before read-handler audit and RPC work; MCP source validation also precedes full dispatch.
  Standard testnet keeps its default source when omitted. These reads do not sign or debit the source account.
  CLI missing-source wording names protected enumeration instead of mainnet enumeration.
  MCP rule get honors the profile's rule-scan bound, with 50 as the default. List retains its fixed range of IDs 0 through 49.
  The outer toolset gate still precedes the inner source check, and actual-mainnet toolsets retain their non-payment refusal.
- Request approval for unlisted-budget excess under protected profiles and report
  that requirement in spending summaries. Protected-testnet runtime writes remain unavailable.
- Recompute signed counterparty-edit summaries after verification so the contract
  transfer fee report reflects the verified authority.
- Refuse negative debit contributors before unlisted-budget evaluation and sizing.
- Report a required contract transfer fee cap, with no effective cap, for an
  uncapped body under a protected profile on either chain. Unprotected testnet
  profiles keep the testnet default.
- Allow protected testnet profile initialization, installation enablement, approval credential enrollment and signed remote consent in both builds. Runtime signing and submission remain unavailable until activation.
- Name the installation command `profile enable-protections`, with visible compatibility alias `enable-mainnet`. Both spellings share enable, rotate, check and state modes.
- Validate unsigned bootstrap policy scope and signed enrollment inputs before listener startup. Export credentials only after terminal confirmation; owner signing establishes consent trust.
- Expose the existing signed-chain predicate, stored requirements parser and shared enablement oracle check for bootstrap and provisioning validation. Use the normal testnet RPC default in stored enablement views without rewriting the profile.
- Compare stored and supplied oracle configuration during enablement and again after its preview. Keep unavailable classic fee caps unset; report a signed cap only for an integer in verified policy.
- Crate publication verifies the Release run's signatures, provenance, and vendored Wasm evidence for the tag and commit without rebuilding the Wasm.
- The release workflow refuses a tag unless the tagged commit passed the push CI on `main`, and `ci.yml` can be started by hand for a full run.
- Protected Stellar Testnet remote library admission requires a signed origin and pinned TLS. Admission runs only from the default profile directory and compares every parsed profile field and protected security setting, including counterparty and pool keys and the full remote configuration. Before the listener opens, admission revalidates the stored profile identity, policy, actual TLS bytes, and one-shot bindings. The listener and one-shot presence reuse the admitted origin, remote, and bind settings. Running listeners refuse scope, RP, origin, or pin drift, and ordinary allowlist authorization cannot authorize protected consent. Protected-testnet CLI provisioning works in both builds, including `profile init`, `profile enable-protections`, `approve credential enroll` (also with `--origin-from`) and signed-origin `approve serve --remote` and `approve --id`. Runtime signing and submission stay latched.
- Standard Testnet one-shot consent returns the unsupported-presence error before the inner protected authority check.
- Add the read-only accessors `RemoteApprovalAuthority::profile_dir`, `RemoteApprovalAuthorization::profile`, `RemoteApprovalAuthorization::requirements`, and `RemoteApprovalAuthorization::remote_config`. Signed listeners require the canonical profile counter store; standard listeners keep custom-store support.
- `approve serve --remote` reports `approve.remote_not_configured` for an absent or disabled remote section, as the remote approval guide documents.
- Classic preparation selects fresh transaction bounds from effective protection
  requirements. Protected testnet uses a zero minimum and a 120-second deadline;
  standard defaults and actual network identity remain unchanged.
  The public builder adds `with_protection_deadline(requirements)` and retains
  `with_mainnet_deadline()` as the compatible passphrase-selected adapter.
  Stored envelopes and presented deadlines retain their bounds.
  Protected-testnet runtime writes remain latched; existing unsigned CLI pay
  and claim build-only paths retain their prerequisite checks.
- Make `FloorSource::checked_floor`, `CheckedFloor::for_mint`, and `invalidate_unconsumed` generic over checked chains in both builds. Public protected Testnet execution remains latched, and Mainnet execution still requires `mainnet-write`.
- `smart-account rules create` refuses an empty rule name before audit and signer loading.
- CLI and MCP rule creation refuse duplicate signers by decoded address and key bytes.
- Rule creation checks stored passkey SEC1 markers, non-empty credential ids, and the 256-byte signer key-data limit through one decoder.
- `stellar_rule_create` refuses empty External key data as invalid parameters before audit and the policy gate.
- `smart-account rules create` uses the fixed `sa.auth_entry_construction_failed` verifier-address refusals of `signers add`.
- MCP rules with only contract delegates need no fallback acknowledgement; External signers without an account delegate still require it.
- `stellar_rule_create` refuses more than eight authorization rule ids as invalid parameters before audit, dispatch, and simulation.
- Library rule installs refuse signer addresses of the wrong kind with `sa.auth_entry_construction_failed` at stage `auth_payload`.
- Share rule proposal and installation coordination while preserving operator approval and replay protection.
- Refuse direct rule proposals on an unhalted mainnet server before parsing, credential access, audit or dispatch, using the canonical business error envelope. On the toolset route and on a halted profile, an earlier refusal can answer first.
- Classify consumed approvals from other operations as approval-required at direct rule commit when no nonce marker exists.
- Refuse mainnet rule simulation and validate local definitions and invocation arguments before verifier and policy contract pin RPCs.
- Clarify rule proposal input validation for direct calls on a server that is not mainnet and not halted and whose profile is not protected. On the toolset route and on a halted or protected profile, an earlier refusal can answer first.
- Share authorization storage over sealed chain and use markers, retaining the
  existing mainnet aliases and private construction barriers. Testnet storage
  and observations work in both builds; protected Testnet execution stays latched.
  The stored Mainnet marker remains uninhabited without `mainnet-write`.
  The consuming Soroban transition relinquishes signing authority and need not
  produce a signature.
- The security policy is a short page about supported releases, private
  reporting through GitHub security advisories, coordinated disclosure, and
  scope. Only the latest published release receives security fixes.
- The docs and the skill references describe attestation bindings, the Noop
  engine on mainnet, Ledger passkey consent, and mainnet reservation
  reconciliation as the code implements them.
- The security summary scopes the platform-keyring requirement to running
  `profile enable-mainnet` in any mode and signing mainnet transactions,
  payment authorizations, or SEP-10 challenges.
  The linked concepts explain spending release per limit; audit guidance
  distinguishes recovery commits from receipt projection and MCP from CLI
  synthesized-profile writer checks.
- Accounting-expiry guidance uses stored and admitted windows, retaining any
  longer recorded horizon. Queried windows apply only while exposure remains
  open, and accounting expiry keeps total-budget debits charged.
  Untimed exposure stays counted until checked inclusion or an operator clear
  with `--acknowledge --acknowledge-unbounded`; checked recovery cannot prove
  its non-inclusion. The clear keeps total-budget debits charged.
- Share sealed authorization binding, expiry, claim and consumption-expectation checks across supported chain types while preserving mainnet compatibility. Claims compare operation identity even without a canonical intent digest. Testnet-bound checks require both the stored chain and candidate to be Testnet, reporting `ChainMismatch` for either mismatch. Mainnet retains `ChainNotMainnet` for a foreign candidate.
- `smart-account rules create` now validates each `--signer-ed25519` entry's hex encoding and 32-byte key length before resolving or parsing its verifier, in input order, matching `smart-account signers set-signer-weight` and `smart-account signers batch-add`.
- Route wallet submission recording through one persistence core before transactions are sent.
  End attached attempts on early unexposed refusal and retain exposed scope refusals for recovery.
  Release grant-derived accounting with the matching unsent proof after a failed submitted mark, including empty-entry recorders.
- Share signed-transaction submission, witness-anchor transfer, and restriction lifetime through outcome reporting between checked Mainnet and protected-Testnet library calls. Public protected-Testnet writes remain unavailable.
- Report a primary `FAILED` of an authorized protected-Testnet library submission as failed only when the authorization's signed testnet oracle confirms it before the send deadline. Otherwise report `submission.tx_timeout`. Reject unrepresentable submit timeouts before recording and authorized deadlines whose millisecond conversion overflows.
- Soroban intent resolution, intent consumption, submission derivation, payload-release consumption and the preimage check use checked chain identity for Mainnet and protected Stellar Testnet. Testnet library calls are available in both builds; public protected-Testnet execution remains latched, and Mainnet still requires `mainnet-write`. The policy evaluation of an intent names the checked chain.
- Intent consumption, submission derivation and payload-release consumption check the continued authorization's profile, chain and claim store before audit or store access. Authenticated intent resolution checks its message receipt's profile and chain before network access. Intent consumption refuses an intent for another consumer, and its receipt keeps the authorization entry's nonce and signature expiration ledger. A submission derivation requires exactly one final authorization entry, with address credentials of the enrolled account carrying that nonce and ledger. For x402 payments, payload-release consumption refuses while the payment's approval is revoked. The preimage check refuses a type 10 preimage bound to any other address, and on Testnet an unknown network refuses as a chain mismatch.
- Clock failures after the replay lock return the business error `wallet.clock_error`.
- Bind a checked toolset grant to the profile's effective protection requirements. `GatedInvokeParams` and `GrantRecheckParams` of `stellar-agent-toolsets-runtime` take a required `requirements` field, and `ToolsetGrantEvidence` in `stellar-agent-core` has a required `requirements()` method that reports the requirements the grant was resolved under.
- Refuse a toolset grant resolution or recheck whose attestation binding names another chain than the requirements with `toolset.binding_mismatch`, before any lock, store, or clock read. Its message now names profiles or chains. A recheck under other requirements than the resolution's refuses with `toolset.grant_invocation_mismatch`.
- Add `resolve_toolsets_root` to `stellar-agent-toolsets-runtime` and `keyring::read_toolset_pin_key` to `stellar-agent-network`. CLI `toolsets list` and `toolsets run` and MCP `stellar_toolset_list` and `stellar_toolset_invoke` resolve the root and read the pin key through them. `toolsets run` still checks and reports without running the routed tool.
- Document that a `stellar_toolset_invoke` payment commit holds its toolset grant lease until submission returns, after the send, any oracle reads and the outcome report. Grant insertion, revocation, reinstallation and uninstallation stay refused until then, and owed approval consumption completes after the lease drops. The lease neither renews the grant's end nor stops the clock. Public protected-Testnet writes remain unavailable.
- Authorization headers retain a checked chain marker and the matching profile
  snapshot in both builds. Shared assembly preserves supplied records, proof
  bindings, and leases, and rejects a request whose scalar chain differs.
  Inner payloads and the generic authorization type compile and are populated in both builds.
  Mainnet authorizations cannot exist without `mainnet-write`, because the `Mainnet` marker has no values.
  Shared Testnet header storage grants no public signing authority.
- Describe the fixed `validation.usage_error` message in the CLI reference and the
  skill troubleshooting page. The documentation covers error classes, argument
  names from all command schemas, fixed text when none match, and the help suffix
  on refusals the argument parser reports. The envelope and exit code
  are unchanged.
- Select witness and fee-cap obligations from `ProtectionRequirements` so protected profiles enforce non-skippable evidence on their actual chain in both builds. Preserve the shared readiness and freshness limits.
- Check the oracle identity and ledger bound for protected bound Soroban payments below threshold, while returning `not_required` without a full witness comparison.
- Require a signed classic per-operation fee cap on protected profiles in `select_signed_classic_fee_cap`, `check_classic_fee_cap_signed`, and MCP SEP-43 fee checks, including fees above `u32::MAX`, while keeping stored-cap validation for unsigned MCP preparation.
- Require verified signed contract transfer fee consent on protected profiles in `contract_transfer_fee_cap_for_requirements`, `sep43_fee_check`, and `sac_payment`.
- Add `requirements: ProtectionRequirements` to `SacPaymentBuildRequest` (source-breaking change for struct literals; pass the profile's `ProtectionRequirements` whose chain matches `context.chain()`).
- Enforce protected URL, provider attestation, and context bindings before credential, client, or RPC effects in `check_profile_role_provider`, `OracleEndpoint::from_profile`, witness producers, and `LedgerWitnessCapability::acquire_for_profile`.
- Refuse feature-off mainnet write-evidence witness and ledger-witness entries before credential, client, or RPC effects while keeping internal read-only oracle recovery available.

### Removed

- Breaking (`stellar-agent-network` API): the modules `fee_bump` and
  `fee_bump_retry` are removed with `build_and_sign_fee_bump`,
  `submit_fee_bump_idempotent` and `FeeBumpError`. No wallet command built a
  fee bump of its own; the checks of fee-bump envelopes stay.
- Breaking (`stellar-agent-network` API): `policy_state::BudgetProjection` and
  its types are removed; no command showed the report.
- Breaking (`stellar-agent-network` API): items that only the crate itself
  or its tests use are removed or no longer public, and code that imports
  one of them no longer compiles. A caller of `redact_rpc_error_display(&err)`
  calls `redact_rpc_error(&err.to_string())`. At the crate root these items
  are `RetryPolicy`, `CATCHUP_MAX_POLLS`, `CATCHUP_POLL_INTERVAL`,
  `redact_rpc_error_display`, `fetch_account_observed`, `ObservedTransaction`,
  `MainnetOracle`, `MUXED_CONTRACT_MIN_PROTOCOL`, `check_protocol_version` and
  `ALLOWED_FRIENDBOT_HOSTS`; `build_bounded_https_client` and
  `intent_xdr_hash` stay public only with the `test-helpers` feature. The
  `provenance` fields of `StatusTarget` and `OperationProjection` and
  `OperationProjection::business_id` are internal to the crate.

### Fixed

- MCP startup validates the selected profile before backend initialization and
  preserves selected Noop startup when its owner namespace is unavailable.
  Classic CLI writes apply mainnet structural/build refusal before endpoint flags
  and halt, including Friendbot's distinct mainnet refusal. Protected profiles
  refuse endpoint overrides, and loaded protected-testnet profiles retain their latch
  when their files disappear or change. Classic and x402 MCP entries and toolset
  payments apply build refusal before halt. Freshness checks repeat this admission
  before verification reads. Both x402 mainnet entries check freshness before opening
  an operation. Read-only startup and missing-evidence fallbacks remain available.
  Missing selected profiles report `validation.profile_not_found`; malformed
  or schema-invalid profiles report `validation.config_invalid`.
  Implicit protected selection reports `profile.mainnet_requires_explicit_profile`,
  and forbidden overlays report `profile.non_overlayable_field`.
  The MCP kill-switch reports `mcp.disabled_per_profile`, name reconciliation
  reports `profile.name_mismatch`, and mainnet key-scope conflicts report
  `profile.key_scope_conflict`. These configuration refusals exit with status 1.
  Argument and invalid-name refusals remain usage text with exit status 2.
  Server-construction failures report error text and applicable next steps,
  without a structured code field. Shared admission and freshness refusals
  log their own entry names.
- Collect expired pending, attested and rejected approval payloads without
  evidence. Require independent durable consumption evidence for consumed
  tombstones. In standard-testnet `approve gc`, accept the protected time floor
  at or past the expiry of a consumed x402 payment, rule, payment or trustline
  approval as that evidence. Accept it only after a successful durable store
  read, for an entry with no durable record, protected recovery origin or
  protected consent evidence. Never accept the floor on mainnet or protected
  testnet. Insertion pruning accepts only receipt evidence.
  Refuse a restored testnet payment or trustline approval whose
  expiry lies at or below that floor. Preserve replay protection through
  collection, deletion and restoration. Count every retained payload and recovery binding
  toward the 4,096-nonce cap.
- Require the caller's admitted operation ID in both durable approval library verifiers, after proof verification.
- Preserve consumed inbox identity through rejection and repeated consumption, including the first outcome.
- Bind session collection evidence to the consumed snapshot and invalidate it on removal, collection or replacement.
- Require insertion pruning to match session grants to the consumed snapshot while continuing to accept receipt evidence.
- Preserve protection provenance when loading approval recovery links, including
  protected-testnet storage. Reject ambiguous origins and retain legacy mainnet
  history, signed clocks and terminal dispositions. Durable approvals retain
  their authenticated operation origin after compaction and payload collection.
  Reset retains protected approval history on either chain.
  Protected-testnet public execution remains behind the runtime write latch.
- Validate approval transaction chain scope before directory and lock creation,
  and evidence-reservation scope before protection admission. Read and verify
  held approval state once, preserving deletion refusals without retries.
- Approval producers share one lock across CLI and MCP selection and cleanup.
  CLI contention still makes one attempt; MCP still makes five attempts with
  20 milliseconds between attempts. Integrated CLI admission releases its audit
  writer before opening the approval inbox.

- Cleanup preserves recovery-bound and attested work, including losing candidates.
  It removes only matching live orphans after authenticated status excludes a
  durable reference. Other approval kinds, subject conventions and x402 home domains
  remain in the inbox. Duplicate payload nonces also survive cleanup.
- Keep the validated approval identity after an interrupted CLI or MCP opening.
  Published payments recover an exact retained payload before opening or
  reserving, and a retry with a missing committed payload refuses without
  creating a replacement approval.
- Validate every retained CLI and MCP approval winner against its durable identity,
  signed payload and applicable intervals. Refuse revoked, consumed, expired or
  ended-link approvals before evidence effects and again at reservation.
  Reread authenticated approval state before reuse. Check a selected recovery
  binding's identity before persisting expiry, preserving foreign bindings.
  An inbox attestation without authenticated consent cannot extend waiting for
  integrated recovery; committed consent retains its execution interval.
  Captured payment intervals still persist an observed recovery binding expiry.
  When an MCP winner is missing, prepare the operation again under a new
  `business_id`.
- An audit open refuses only temporary files of the log it opens. A profile writing its root HMAC sidecar in the shared audit directory does not block the opens of other profiles.
- Accept canonical G/M addresses for CLI balance reads, fetching the G base and preserving the full address in JSON.
- Limit balance reads to 100 raw asset entries, including duplicates and native/XLM aliases. Native aliases use the account balance without requesting native trustlines. Account reads accept each requested ledger key at most once. Native trustlines, substituted accounts or assets, and unrequested, duplicate, or conflicting entries refuse with `network.rpc_response_malformed`.
- Flush balance table output after writing, sanitize balance table errors, and use shared JSON format-character escaping. Failed JSON or table writes and flushes exit 1.
- Share read endpoint construction while preserving URL admission and exact primary credential binding. Fee-stats reads classify HTTP 401 and 403 as `network.rpc_credential_refused`, and MCP fee errors use the shared envelope boundary with existing error codes and redaction.
- Evaluate matched balance floors with observed account facts on testnet CLI pay, claim, trustline, and sponsored account creation, including staged pay and claim routes.
- Read observed floor facts for testnet MCP pay, claim, trustline, and create-account preparations when either the preparation or paired commit rule carries a floor. Off-mainnet commits read floor facts only for their own rule. Mainnet commits continue to consider both rules.
- Preserve refusal codes for classic floor reads and gates. Typed policy and floor denials carry the CLI verb's policy-denial message and the MCP policy reason. Mainnet CLI signature-stage refusals also say that the signature was withheld and nothing was sent.
- Return `nonce.replayed` for a matching live consumed toolset payment preparation when its canonical operation resumes, before the envelope binding check and queueing, instead of an intermittent `operation.business_id_conflict`. An unreadable clock in that check returns `wallet.clock_error` without queueing or consuming the nonce.
- Correct the README branch description: `main` holds the released state, and contributions and unreleased changes go to `next`.
- The dedicated-account wrappers check access control lists on Linux
  with `getfacl`: an entry beyond the three base entries refuses with exit 65.
  On macOS every allow entry refuses and deny entries alone are accepted,
  including paths with extended attributes. A path whose list cannot be
  read refuses on both platforms. `provision` checks an existing remote or
  policy directory before the mainnet state check, and `cli-launch
  keychain-unlock` checks an existing keyring control directory before it
  reuses live daemons. The bootstrap tier refuses an existing profile that is
  not private: `keychain-unlock`, `profile enable-mainnet --state`,
  `keychain-access-lists`, and `profile init` refuse a profile with another
  mode, owner, a symlink, or an access control entry that grants access.
  `provision remote-key` reads the PEM private key from the operator's
  terminal with echo off, up to its matching END line, at most 200 lines and
  65,536 bytes. `bootstrap.sh` requires the
  `acl` package on Linux and refuses a home, `run`, `tmp`, or data root with an
  access control entry that grants access, naming the repair. The validation
  scripts take a required `--phase local|signed-origin`, follow the recipe's
  provisioning order once per run, record one entry per observation ID with an
  assessment, exit 1 for a failed, 2 for an incomplete, and 0 for a complete
  record, and refuse `--key`. No real-host run is recorded.
- Deployment validators require Python 3 for complete JSON evidence parsing,
  require successful ACL measurements and valid upgrade digests, and bound server
  shutdown waits on exit or interruption. A shutdown timeout requires root cleanup
  and fails the server observation. The local phase refuses signed-origin options
  even when their values are empty.
- Keep `policy.total_epoch_unavailable`, `policy.total_epoch_stale`, and `policy.total_epoch_retired` wire codes when DEX and DeFindex submissions are refused before signing.
- Profile and governance documentation and the skill state that the signed
  path of `profile policy add-counterparty` writes the policy pin keyring
  entry, and that a `profile sign-policy --file` signature advances the live
  pin.
- Point value verbs to the matching audit writer-lock detail in the troubleshooting guide.
- Name the Friendbot starting balance, 10,000 XLM on the SDF testnet, in the skill CLI reference. Friendbot also pays that amount to an existing account with a lower XLM balance.
- `submit_transaction_idempotent` refuses a non-V1 envelope with
  `submit_transaction_idempotent accepts only V1 (Tx) envelopes; got <type>`.
  The message previously also named a separate fee-bump retry path, which
  does not exist; the submit workflow records and sends fee-bump envelopes.
- A cached `Failed` receipt reports `transaction recorded as failed
  (code=<code>)`. It previously reported `transaction previously failed
  on-chain`, although the receipt can record an attempt that was never sent.
- Receipt documentation describes the receipt key as SHA-256 of the supplied
  base64 envelope string for every envelope type, and a `Failed` receipt as
  a recorded outcome that does not by itself show the envelope was sent.
- Remote approval documentation states that a canonical request whose stored
  intent or challenge envelope does not match its approval record answers
  HTTP 409 `approval.wrong_kind` without a page. It also states that a
  signed-origin listener shows an `INCONSISTENT` entry without actions.
- Remote approval documentation names the session-rule horizon among the
  compared profile fields. It names the `approval.presence_policy_unavailable`
  refusal of one-shot consent on standard Testnet, and the
  `internal.unexpected_state` code of an absent or disabled remote section.
- x402 documentation states that a matching mainnet `balance_floor` rule makes
  `getHealth` the first request for a payee other than W. It states that a W
  payee is checked right after requirement validation, and that mainnet
  `stellar_x402_create_payment` prepares under the shared early deadline.
- Toolset documentation names the refusal of each queueing path at the pending
  approval cap.
- MCP documentation limits the late readiness check and submission observation
  to mainnet classic commits. It lists `auth.enrolled_identity_unusable` among
  the message signing refusals before the signer loads.
- The skill states that mainnet and protected testnet profiles both support a
  signed approval origin, including the `approve --id` link. It names the
  `next` notice that `profile enable-protections` adds for protected testnet.
- The getting-started guide states that `profile sign-policy` advances the
  installation pin before it writes the file. The `profile sign-policy`
  reference names the keyring pin write and the directory and lock file a
  refused signing can create. It lists `policy.state_lock_busy` from a reader,
  `policy.pin_unusable` for a pin that cannot be written, and
  `policy.sequence_rollback` and `policy.sequence_fork` from a pin that moved
  before the publication.
- `stellar-agent profile enable-mainnet --rotate` writes the full installation
  binding whenever the policy table lacks `profile`, `endpoint_host`, or
  `oracle_host`. Retrying after an interrupted first enablement leaves a policy
  that `profile sign-policy` accepts.
- Enforce shared operational readiness (`getHealth` healthy and latest ledger closed within 60 seconds of the host clock; `network.endpoint_not_ready` on endpoint failure and `wallet.clock_error` on clock failure) across CLI classic value verbs (including post-consent pre-mint checks on mainnet), MCP classic prepares and commits (entry identity probe before operation lookup, then entry readiness and source sequence catch-up sharing the 30-second entry deadline on both supplied-envelope and canonical routes so retained replays need no readiness, plus a late pre-sign check and bounded post-mint oracle observation), and both x402 payment tools (entry readiness before SEP-10 and spending-window admission, plus later library readiness replacing the legacy standalone health read).
- Keep preparation and readiness checks on fixed 30-second pre-send budgets (`PreSendBudget`) independent of `--timeout-seconds` and `submit_timeout_seconds`, while keeping classic send/confirmation and x402 signed re-simulation bounded by `submit_timeout_seconds` and the fixed per-attempt `send_by_ms` bound (`maxTime - 30s` on classic mainnet, 6-ledger headroom and observation-time `send_by_ms` on protected/mainnet x402, capped by authority expiry and unchanged across restart). Recheck the original preparation deadline and `send_by_ms` after x402 persistence/pre-sign callbacks return (immediately before signing), and check the unchanged wall-clock `send_by_ms` immediately before the first signed simulation and every busy retry.
- On standard testnet and mainnet, reuse one lazily built primary `StellarRpcClient` and one lazily started early 30-second readiness deadline per executing x402 payment across W-payee eligibility, payer preparation, and execution entry (zero clients and no budget started for local no-read approval preparation), check primary identity, W-payee protocol eligibility, operational readiness, and SEP-10 before spending-window admission so pre-admission refusals consume no window budget, and preserve typed readiness, deadline, margin, and clock wire codes through `stellar_x402_authenticated_payment` instead of collapsing them to `x402.payment_build_failed`.
- Update the published `stellar-agent-x402` payment behavior and additive API: `create_payment` and `create_payment_with_pre_sign` retain their signatures with a 60-second default post-sign timeout while enforcing cumulative 30-second preparation budgets, shared operational readiness, headroom, and in-memory send-by bounds; add `create_payment_with_pre_sign_and_timeout`, `X402MainnetProofs::create_payment_with_timeout` (taking the caller's primary client, explicit post-sign timeout, and send-by-aware pre-sign callback), the public `AuthorizedPayment.send_by_ms` field, and new variants `X402Error::Readiness`, `X402Error::Deadline`, and `X402Error::Margin` on the existing `#[non_exhaustive]` `X402Error` enum (retaining `create_payment_authorized` with compatibility defaults and in-memory-only send-by enforcement; callers needing persisted send-by enforcement across restart should use `X402MainnetProofs::create_payment_with_timeout`).
- Add `StellarRpcClient::latest_ledger_within`, `StellarRpcClient::simulate_transaction_envelope_within`, `operational::await_before_deadline`, and `PreSendBudget` constructors/deadline accessors in `stellar-agent-network`, enforce exact pre/post-await deadline equality in operational readiness, and make `submission_observation` take a mandatory checked `OperationalReport` while removing its unused primary client parameter.
- Keep exposed submissions unresolved when a send deadline or pre-send check
  refuses, including signing intents without a durable identity. Retain recorded
  receipts, reservations, pending audit rows and spent approvals for recovery.
  Repair approval consumption from exposure evidence on testnet and mainnet;
  leave durably unsent attempts unconsumed. Mainnet classic `sent_outcome_unknown`
  operations require checked outcome or non-inclusion evidence, or an explicit
  operator clear.
  On mainnet, an eligible `tx receipt clear --acknowledge` cancels the unknown
  operation whose authenticated exposure names the cleared receipt's envelope,
  after clearing that receipt; a transaction hash alone selects no operation.
  Untimed holds on every network, and on mainnet eligible sent untimed receipts
  or untimed `sent_outcome_unknown` operations without a hold, also require
  `--acknowledge-unbounded`. Cancellation commits an
  `unknown` native release at the time bound, or unconditionally when untimed.
  The receipt remains. Unlinked untimed window entries stop counting, and only
  then does the clear report `reservation_released: true`; a hold that accounting
  expiry ends during the clear reports `false`. Bounded entries keep
  their accounting horizon. Classified bound signed-intent window legs count
  through witnessed ledger expiry plus their admitted window, extended by longer
  queried windows; a timelock schedule also needs its terminal witness. Intents
  without an authenticated purpose or execution bound never close and count
  indefinitely. Total-budget debits and any pending audit row
  remain, and approval is not restored. A refused transition preflight changes
  nothing; an interrupted cancellation finishes on a rerun with the required flags.
  An interrupted untimed clear without a remaining hold resumes on its
  authenticated clear row and reports that row's `reservation_released`.
  A `pending` or `ambiguous` receipt, recovered or not, still passes the
  applicable endpoint, oracle and orphan-retention checks before that resume.
  A recovered receipt that records `success` resumes its interrupted clear
  without them.
- The documentation style checker accepts reference definitions with escaped
  delimiters and balanced parentheses, and it checks a malformed definition,
  such as an unbalanced destination or an empty label, as prose.
- Recognize Friendbot HTTP 400 responses containing `createAccountAlreadyExist` without regard to ASCII case. CLI and MCP funding report `network.friendbot_account_already_funded`; test funding accepts the existing account.
- Name getLedgerEntries once in smart-account ledger-entry fetch errors while preserving the endpoint role, request id, and sanitized diagnostic.
- Name getTransaction once in timelock event confirmation errors while preserving the endpoint role and sanitized diagnostic.
- Send Friendbot the funded account as one `addr` query parameter when the endpoint URL carries a query string or a fragment. The request keeps the path and the other query parameters, drops the fragment, and replaces any `addr` pair. A `--friendbot-url-unchecked` URL that does not parse is refused with `network.rpc_unreachable`.
- Policy diagnostics inspect nested criteria and refuse count overflow.
  Repeated rejection preserves the original tombstone and expiry.
  Invalid profile passphrases cause no direct-store side effects.
  SEP-7 amounts receive complete input validation.
  Extreme deadlines refuse. Audit codes, prerequisites and polling versus
  durable-recording deadlines are documented accurately.
- The four classic MCP prepare tools refuse a mainnet profile at entry with `network.mainnet_write_forbidden` in builds without `mainnet-write`, before any endpoint request, key access, or state write.
- The MCP docs state that the server answers `initialize` with the requested protocol version from 2024-11-05 to 2025-11-25 and does not support the 2026-07-28 revision.
- Return `approval.not_found` when CLI or MCP winner validation finds a missing
  or collected linked payload after authenticated status and recovery identity
  checks, including after waiting expiry. Integrated CLI admission runs first
  and preserves its authenticated `approval.expired` refusal. Retries retain
  the committed record and create no replacement approval after restart.
- Correct approval storage regression fixtures for version 21 and legacy images.
  Consent fixtures record consent while the linked operation remains live.
  New and repeated consent require a nonterminal linked operation and no approval
  closure marker, including when a receipt predates the waiting expiry.
  Explicit approval origin selects version 21 and preserves its committed floor.
- Return an error result with code `wallet.clock_error` from MCP `stellar_pay`, `stellar_pay_commit`, and payment or rule-proposal actions of `stellar_toolset_invoke` when these clock reads fail. This covers canonical and protected preparation deadlines, nonce minting, envelope commit, sign-payment and rule-proposal routers, the replay-locked grant check, and payment preparation and toolset queue approval insertion. Each read stops the call before any later approval write, nonce use, signing or send.
- Enforce the outer `stellar_toolset_invoke` rule strictly at toolset payment preparation and envelope commit on every admitted chain. On testnet the early outer gate still runs first. Its deferred `balance_floor` and `minimum_reserve` refuse in the routed stage with `account.floor_refused` or `policy.deny.minimum_reserve_breached` before policy approval, nonce use, signing or send. The early outcome's approval requirement and absolute end still apply.
- Mainnet CLI `pay` and `claim` start a fresh readiness deadline after
  reservation reconciliation, policy reload, and operation start, so keychain
  dialogs during those steps no longer cause `network.endpoint_not_ready`.
- The operator enrollment page disables "Create passkey" during an attempt
  and after the passkey is sent, so a second click cannot start another
  passkey creation. A failed attempt enables the button again.
- `approve list --output table` shows `expired` instead of `expires in expired`.
  The note about hidden expired entries appears only when entries are hidden,
  and stays absent with `--include-expired`.
- A `submission.record_unavailable` refusal after a failed spending-window write states the store error as text. It previously showed the error's debug form.
- Correct the `counterparty refresh --help` text for the home domain. It states the validator's limits: lowercase LDH ASCII, 1 to 255 bytes, each label 1 to 63 bytes.
- Mainnet toolset payment commits avoid expired preparation deadlines by signing envelopes rebuilt from stored approved intent with a fresh sequence and bounded deadline.
  They keep the original operations, memo, fee cap and grant.
  Unsendable legacy envelope records refuse with `simulation.deadline_invalid` and sign nothing.
  Canonical MCP commits return `wallet.clock_error` for failed rebuild, policy or final timestamp reads, as do toolset payment candidate checks and queue lookups, without queueing or consuming the approval nonce.
- A release fails when an archive or its signature is missing, the release workflow verifies every Sigstore bundle before it publishes, and the release checks compare the name and version line of each binary.
- Refuse a restriction binding without its end, or an end without its binding, with `account.unread` during locked mint admission and resolver binding, including when no balance floor applies.
- An owner rotation through `profile sign-policy` whose file write fails after
  the pin advanced completes when the same command runs again with both
  seeds. The `sign_policy.policy_file_write_failed` refusal names that step,
  and the refusal of `profile policy add-counterparty` names
  `profile sign-policy` followed by the edit again.
- Mainnet CLI `pay` and MCP tools `stellar_pay_commit` and `stellar_x402_authenticated_payment` return `network.mainnet_authorization_refused` when a clock rollback leaves an audit proof dated in the future. They no longer treat such proofs as fresh.
- CLI `smart-account migrate-verifier --dry-run` builds its plan without fetching the nonexistent simulation sentinel account, instead of failing during plan construction.
- CLI `pay` keyring signing logs redact account coordinates in construction, success, and failure events; full signer addresses no longer appear, and Unicode coordinates no longer panic.
- CLI `pay` signer-set reads return `network.rpc_credential_refused` immediately for HTTP 401/403, instead of retrying rejected credentials until the deadline.
- CLI `pay` readiness checks return `network.endpoint_not_ready` after one HTTP 401/403 ledger response, instead of retrying rejected credentials.
- Preserve rule-commit refusal order before attestation-key access.
  Preparation runs without approval store locks. Final validation reads the
  current expiry and clock under both locks before publishing consumption.
- Share read-only rule-toolset grant lookup locks so concurrent approved
  commits install once and the loser reports `policy.approval_consumed`.
  An active install or grant writer returns `toolset.coordination_busy`.
- A toolset rule commit through the MCP server stays within the 2 MiB thread stack of a Windows debug build. The rule commit handler and the gated tool route box their futures and the coordinator's check and commit calls.
- Keep `/info` in the path of the SEP-6 info request when the transfer server URL carries a query string or a fragment. The request keeps the configured query parameters and drops the fragment.
- Validate SEP-7 `pay` memo values (`MEMO_TEXT` 28-byte UTF-8 limit, `MEMO_ID` unsigned ASCII `u64`, and `MEMO_HASH`/`MEMO_RETURN` 32-byte base64 or base64url decoding) before preview construction.
- Refuse a SEP-7 `pay` URI whose `amount` has no digit or equals zero, such as `.`,
  `0` or `0.0000000`. `stellar_sep7_parse_uri` returns an invalid `amount` error
  for these values.
- Reject malformed SEP-11 `replace` entries, extra semicolons, and empty parts before comparing replacement identifier sets.
- `smart-account signers add`, `smart-account signers set-signer-weight`, `smart-account signers batch-add`, `accounts deploy-c`, and weighted `smart-account rules add-policy` now validate stored WebAuthn passkey metadata through the shared decoder. They refuse missing or invalid `0x04` uncompressed SEC1 markers, empty credential ids, and key-plus-id payloads over 256 bytes as `validation.address_invalid` before audit and signer loading.
- Report `policy.approval_consumed` when a concurrent approval commit reads its protected nonce marker while the winner still holds the spent-record lock.
  An unavailable lock still refuses when no matching marker is readable.
  Rule commits and toolset invoke check that evidence before opening pending.
  Audit access, signer access, and local install checks run without approval store locks; final validation and consume hold both locks.
  A clock read failure during final validation returns JSON-RPC error -32603 with a `clock_error:` message and leaves the stored record unchanged.
- Operation entry reports every store policy denial with its `policy.deny.*` code, including `policy.deny.per_period_cap_exceeded` when concurrent usage exhausts a period cap. Non-account denials previously returned `submission.record_unavailable`.
- Authorization consumption reports a failed audit append as `audit.append_failed` and an inadmissible exposure state as `internal.unexpected_state`. Both previously returned `submission.record_unavailable`.
- Submitting a transaction through the network library keeps the submission state on the heap. Before this change, a debug build could overflow a 2 MiB thread stack while submitting.
- Smart-account testnet acceptance tests fail when their binary is missing, and the payment evidence check requires the tested commit and feature state.
- MCP `stellar_pay_commit` actions of `stellar_toolset_invoke` return `wallet.clock_error` when either grant lease clock read fails, preserving the original diagnostic without signing, sending, acquiring a lease, or consuming the nonce.
- Toolset grant lease acquisition and recheck return `ToolsetRuntimeError::Clock` with the clock error for an unreadable clock; its Display stays `toolset.io_error: clock_unavailable`.
- CLI `trustline` reports `network.pre_send_timeout` for a timeout before the send. Its rendered error envelope includes `error.details.preview`.
- Protected profiles report window-state integrity defects in either build.
  Inspection preserves the observed defect, and reset verifies its snapshot
  under the window lock. Standard profiles keep generic integrity errors.
  Missing authenticated chain scope retains `policy.window_chain_unverifiable`.
- Window-state reset refuses effective open or claimed authorizations on both
  networks, including after protections are disabled. Successful reset preserves
  total-budget accounting, authorization obligations, operation provenance, and
  mainnet approval history.
- CLI reset preserves `policy.window_state_unverifiable`,
  `profile.reset_window_state_open_authorizations`, `reset.operations_open`, and
  `reset.approvals_pending` in either build. Integrity messages describe protected
  profiles and include the recovery notice once. Transient failures retain their
  existing diagnostics.
- `submit_transaction_idempotent` and `reconcile_receipt` return
  `ProtocolError::XdrCodecFailed` when a stored transaction hash they decode
  is not 64 hexadecimal characters, and `redact_tx_hash` accepts any string
  without panicking. Before this change, including in 0.2.0-alpha.1, a stored
  hash with multibyte UTF-8 characters could make these functions panic, and
  a hash written with plus signs, such as `+a+a...`, decoded as valid.
  Thanks to @badrisatyam1-ctrl.
- `StellarTomlResolver` keeps cached entries live when its TTL reaches past
  the platform's time range and reports their `expires_at` as
  9999-12-31T23:59:59Z. A cached entry whose signed fetch time lies past that
  range reads as an invalid cache entry. Before this change, both cases
  panicked on Windows, and Linux and macOS reported such an expiry as an
  instant 10^13 seconds after 1970. The CLI and the MCP server use a one-hour
  TTL and are not affected.
- On Windows x64, unlocking a wallet allocates its locked seed page directly
  on the heap. Before this change, including in 0.2.0-alpha.1, the page was
  built on the stack first, so a command or MCP tool that unlocked a wallet,
  for example to sign, could end the process with an access violation
  (0xc0000005), depending on how much stack the thread had used before. Linux
  and macOS are not affected.

### Security

- Confirm a primary endpoint's `FAILED` answer under an authorized submission only through the oracle at the authorization's signed oracle host, on Mainnet and in protected-Testnet library submission. The oracle must report the grant's chain under the protected protocol rule, then answer `FAILED` for the same transaction hash, compared as bytes, with a decodable failure result, before the send deadline.
- Report every other oracle answer, an oracle outside the signed host or the profile's provider rules, and every authorized send refusal as `submission.tx_timeout`, an unknown outcome. Every negative outcome, a confirmed failure included, keeps the receipt, the pending audit row and the reservation. Public protected-Testnet writes remain unavailable.
- Counterparty `stellar.toml` responses, anchor responses, and the responses
  of the `test-helpers` base-URL fetch of `StellarTomlResolver` are read only
  up to their 64 KiB limit. A larger body, including one without
  `Content-Length` that never ends, is refused before more than the limit is
  buffered.
- Cap SEP-10 and SEP-45 challenge and token answers at 64 KiB (65,536 bytes). Larger successful answers are refused with a fixed oversized detail, and SEP-45 error pages read under the same cap and show `<unreadable>` over it. Answer parse failures report the JSON category, line, and column without the parser's message.
- Check the signed certificate pin against the leaf the remote approval
  listener presents. The pin check and the listener read the certificate file
  with one parse, so a file whose pinned certificate the listener skips
  refuses with `approval.cert_pin_mismatch`.
- Bind canonical claim construction and approval reuse to the complete balance
  record compared with the second endpoint. Recheck that binding before signing
  and label stored ledger-entry facts in terminal and browser consent.
  Validate balance identity and canonical assets, and check issued-asset trustlines
  at commit. Legacy preparation remains unwitnessed; protected-testnet execution stays unavailable.
- The workspace uses `ed25519-dalek` 3.0.0. The root lockfile resolves
  `curve25519-dalek` 5.1.0, which fixes RUSTSEC-2026-0620, and `deny.toml` no
  longer accepts that advisory.
- Refuse locally invalid enrollment identities before keyring initialization. Signer enrollment derives and persists one zeroizing seed snapshot; repair classifies its single stored identity snapshot before seed access. Owner enrollment zeroizes historical owner-entry bytes and the owned string's spare capacity even when only checking existence.
- Apply core signer-pin and network owner-binding verification to both protected chains in both builds. Eager keyring loaders compare record and source with the pin before seed access. Protected profiles refuse environment-seed runtime signers with `validation.mainnet_secret_env_refused` before any read. Ledger and keyring resolvers check owner and identity evidence before device or seed access. CLI resolvers keep the comparison of the resolved key with the enrolled signer. Standard testnet has no pin and checks no identity evidence. Final signer construction checks the source against enrolled evidence for Agent and FeePayer roles. Public evidence reads remain permitted; successful checks grant no write authority. `profile bind-signer` and `profile enable-protections` support protected testnet. Only runtime writes stay latched.
- Keep wallet paths and raw I/O details out of receipt errors in CLI output, MCP results, reconciliation reports, and operator logs. Thanks to @norman-bodis.
- `serde_json` moves from 1.0.150 to 1.0.157 in the lock. Release 1.0.157 checks
  that a raw JSON value read from an already parsed JSON map holds exactly one
  JSON value. Crafted input therefore cannot add fields to the document the raw
  value is written into. No wallet code takes that path: the wallet reads its
  only raw value, the recovery run in the policy state file, directly from JSON
  text. Release 1.0.157 also holds crafted JSON text parsed into a generic JSON
  value to the nesting limit, so such text cannot crash the process with a stack
  overflow. The wallet parses answers from Stellar RPC servers, tool arguments
  from MCP clients, and x402 payment data into such values.
- Keep mainnet receipts unresolved after a primary-only success report until checked evidence establishes the outcome. Refuse signing or sending a new operation at an unresolved source and sequence until checked evidence permits reuse.
- Advance the window state format to version 22 whenever pair ownership, envelope identity, detached recovery, or checked pair-release fields are written. Retain a committed version-22 floor across compaction, pruning, reset, and prepared successors; older binaries refuse version-22 files with `UnsupportedVersion`.
- Checked library message mint, consume and receipt validation support protected Testnet in both builds; Mainnet context construction requires `mainnet-write`.
- Message consumption refuses a foreign profile, chain or claim-store path before audit access or cleanup.
- Unknown message authorization records skip refused-consume cleanup; settled-record cleanup preserves expiry maintenance.
- Soroban intent resolution checks message receipt ownership before network requests. Public protected-Testnet execution remains latched.
- Under the existing store lock, message consumption on either checked chain refuses a revoked approval. Refused-message cleanup retains spent consent.
- Enforce key-scope reconciliation, default window-state key rules, and unreadable-document refusal for profiles with mainnet protections (mainnet and protected Stellar Testnet) in both builds. In `stellar-agent-core`, `key_scope_findings`, `key_scope_findings_in_dir`, `enforce_key_scope`, `enforce_message_signing_scope`, and `enforce_message_signing_scope_in_dir` apply these protected rules, including `KeyScopeKind::WindowStateKeyOverride`. Opaque message signing refuses a signer key shared with any protected sibling and treats a sibling with an invalid `protections` setting as unreadable.
- Refuse runtime environment-seed flags on protected profiles across all CLI runtime resolvers before identity preflight, keyring initialization, environment reads, or device access, with a chain- and flag-neutral refusal message.
- Require the canonical signer keyring service on protected-profile signer enrollment and repair before keyring initialization, and admit `profile bind-signer` on protected Stellar Testnet and mainnet profiles in both builds. Binding zeroizes legacy owner-entry bytes before release and revalidates the stored signer identity under the window-state lock before mutating it; standard profiles refuse before initialization, and protected-testnet runtime writes remain latched.
- Retain legacy diagnostic identifiers for compatibility across protected profiles: `mainnet_signer_identity` (`KeyScopeKind::MainnetSignerIdentity`), `validation.mainnet_secret_env_refused`, and `profile.bind_signer_mainnet_required`.
- `profile sign-policy` and the signed path of `profile policy add-counterparty`
  advance an existing policy pin to the signed sequence and digest under the
  policy-state lock, then replace the policy file. A restored earlier signed
  file then refuses every load. A compare-only load, such as `profile
  enable-mainnet --check`, refuses with `policy.pin_absent` when the pin entry
  exists without its lock file or window-state directory. Every authorization
  minted under the earlier sequence refuses at its signing claim and
  consumption. A signature at a `--file` path advances the pin too.
- `profile sign-policy` and the signed path of `profile policy add-counterparty`
  decide from the keyring whether a policy pin exists. With a pin entry,
  `profile sign-policy` recreates a missing window-state directory and lock
  file, then advances the pin. `profile policy add-counterparty` refuses with
  `policy.pin_absent` when they are missing at the pin read of its start or of
  a recheck. The body preparation after each such pin read, and the
  publication, recreate them when they go missing after that read. A directory
  moved away during a re-sign no longer leaves the earlier signed file
  loadable.
- Enforce routed and outer toolset balance floors at locked authorization admission. Bind grant protection requirements to checked resolver contexts and share accounting checks across protected networks.
- Include the outer toolset rule in MCP payment floor reads for preparation and commit, sharing one observed source across their evaluations; on testnet, the outer toolset floor is read, and the carried provisional outer outcome does not enforce it.
- Bind shared resolver policy, endpoint and witness admission to the checked network in both builds. Enforce endpoint probe deadlines before polling and before using the probe answer. Protected Testnet execution remains latched.
- Bind shared resolver final checks to the checked network and current signed policy in both builds. Refuse an enablement record that differs from the signed policy or names another primary host. Protected Testnet execution remains latched.
- Refuse an authorization whose approval was revoked after its mint, at the
  signing claim and at the consumption of every domain, with
  `approval_revoked`. The signer is never called after the revocation.
- Resolve `tx status` and `stellar_transaction_status` selectors from the retained operations on Mainnet and Testnet alike, before any settlement readiness check or client. A Testnet business id now projects its operation instead of an echo with null keys, an unknown one refuses with `operation.unknown`, and a selection without an exposed hash reads no network.
- Keep a target's opening protection after the profile's setting changes. A Testnet operation that opened with mainnet-equivalent protections answers from its cached results with no primary lookup, and its hold settles on no primary answer. Without a checked decision it reports `UNKNOWN`; a checked decision shows as stored. A compacted tombstone likewise reports `UNKNOWN` without a checked decision and sends no primary lookup. Its protected settlement and recovery stay deferred in this release: through MCP always, through the CLI while the profile cannot pass the protected enablement check, and paired Testnet recovery in every case.
- Select `tx receipt clear` targets on both chains: a linked Testnet operation in `sent_outcome_unknown` is cancelled after its clear as on Mainnet. A protected exposure clears only on a verified enablement, so a protected profile later switched to standard cannot clear it. Its oracle must report the exposure's own chain under the protected protocol rule. An untimed `sent_outcome_unknown` operation needs `--acknowledge-unbounded` on either network, and so does an unheld sent untimed receipt of a protected exposure.
- Keep an unlinked Testnet hold or receipt pending while its profile, stored profile file, window or witness anchor shows protection. Its clear refuses with `submission.not_clearable` before any request, except when a re-run under `--acknowledge` finishes a clear whose row the authenticated audit history already holds. A timed hold still ends at its accounting horizon. Known limit: an unlinked hold without an anchor reads as ordinary once no protection evidence remains. The profile's current requirements and its stored file are standard. The window retains no protected operation record, tombstone or approval and no authorization without an operation link.
- Refuse a clear whose `submit_timeout_seconds` no deadline can represent with `validation.config_invalid` before any request, instead of panicking.
- Run only the legacy stage of a dispatch pass whose stored business id cannot be read, and log the read error once. This hardens the library: no deterministic public test produces a failed read followed by a successful one.
- `pin-project-lite` moves from 0.2.17 to 0.2.19 in the lock. Its maintainer
  yanked every release from 0.2.14 to 0.2.18, because the `pin_project!` macro
  accepted forms that break the drop guarantee of pinned values or bypass the
  macro's own checks. No wallet crate calls the macro. It reaches the wallet
  through `tokio`, `hyper`, `reqwest`, `rmcp`, and other asynchronous
  dependencies, and the workspace builds with 0.2.19.
- `profile sign-policy` refuses a version 1 body with
  `policy.sequence_rollback` when a policy pin exists, before it reads the
  owner seed. A version 1 signature carries no sequence, so it could not
  advance the pin past a restored earlier signed file.
- Protected and mainnet x402 payments count ledger headroom from the highest
  of the `getLatestLedger` read, the unsigned simulation's ledger, and the
  ledgers of the payment library's two readiness checks, before mint and
  after signing. A readiness check that an MCP tool runs before the library
  and the oracle's ledger are not counted. A read from a backend behind any
  counted ledger no longer passes a payment with less than the 6-ledger rule.

## [0.2.0-alpha.1] - 2026-11-24

An agent can move funds on mainnet through the CLI and MCP server under an owner-signed policy, with passkey approval above policy thresholds. The CLI and MCP server ship as one `stellar-agent` executable.

Contributions by @agenticsymphony-tech (#542), @aolieman (#544), @himanchalkaushale (#531, #546), @huong8373tt-beep (#532), @jiangyuer018 (#577), @painbaba (#609, #610), @pennyops (#566, #569, #574, #576, #579, #580, #581, #584, #586, #587, #589), @PrathaMesh3056 (#607, #616, #617) and @Vamsi-2581 (#530).

### Added

- `presets::classify_recipient` classifies G, M, C, and W payment destinations.
  `presets::add_payment_recipient` edits effective payment lists or reports existing coverage.
  It states shared rule scope and refuses edits that widen other recipients' permissions.
- `stellar_agent_core::policy::v1::presets` derives mainnet spending presets,
  writes their v2 policy body, and states a funding plan. Its summary of any
  policy body bounds what the payment tools pay without approval. `mainnet_minimum` exports
  `MAINNET_READ_ONLY_TOOLS`, `MAINNET_TRUSTLINE_TOOLS`, and
  `MAINNET_CLAIM_TOOLS`.
- `profile init --network mainnet --engine v1` writes the policy body of a
  spending preset. `--preset`, `--asset`, `--tolerated-loss`,
  `--typical-payment`, `--unlisted-budget`, `--total-budget`, and `--output`
  choose it; elsewhere they refuse with `validation.usage_error`. A terminal
  answers missing inputs. The bounds are previewed on stderr before any write,
  and the envelope adds `spending_summary` and `plan`. New codes are
  `profile.preset_invalid`, `profile.preset_input_required`,
  `profile.spending_preview_unwritable`, `profile.policy_already_exists`, and
  `profile.preset_write_failed`.
- `profile enable-mainnet --check` adds the `spending_summary` of the
  installed signed policy. The ceremony previews the rebound policy on stderr
  before its first write, and later refusals carry it at
  `error.details.preview`.
- A generated body lists G, M, and C recipients in one list per payment rule.
  An unlisted budget is one table on every payment rule, shared by CLI `pay`
  and the MCP payment tools.
- Both x402 tools accept W payees at protocol 30 or later, preserving the full
  address and id. A C allowlist entry admits its W destinations; an exact W
  entry admits only that id. Testnet rules without a counterparty criterion
  admit W within their caps.
- Mainnet x402 accepts M under a base G or exact M allowlist entry. Eligible W
  follows the same Allow or two-call RequireApproval flow under C or exact W.
  Signed policies apply without rewriting their bytes.
- Empty, non-matching and wrong-kind lists admit unlisted M or eligible W
  under a configured budget, with shared-window exhaustion refusing the next call.
  Testnet approval escalation refuses for every address form.
- Authenticated x402 anchoring compares M by its base G account. Empty lists,
  C payees and W payees report `unknown`.
- CAP-84 W destinations decode, retain their mux id in approval displays,
  and redact to five leading and five trailing characters in audit text.
  C allowlist entries cover their W destinations; a W entry covers only itself.
  Envelope signing, submission, SEP-43 tools and MPP refuse W before storing a
  request.
  SEP-43 addresses report that a muxed contract address (W) is not a signer.

- `approve revoke` and authenticated inbox actions revoke existing durable approvals without changing consent, clocks or operation state.
  The `approval_revoked` audit event follows the state commit and excludes consent payloads.
- Pending approvals record a subject kind, `envelope-text` by default or
  `intent-digest` for a payment, claim or trustline. Attestation version 6
  binds a canonical intent digest, and each kind verifies under its own layout
  only. The intent witness takes consent from the receipt's verified time and
  ends execution at consent plus the smaller of 15 minutes and the governing
  rule lifetime.
- Mainnet HTTPS consent serves an owner-signed approval origin with explicit TLS paths and a matching leaf SPKI pin.
  Policy credentials authorize login and decisions; counters update once per verified assertion.
  One-shot consent prints a secret-free signed link, needs no display, and closes synchronously.
  Policy signing and certificate replacement require a listener restart.
- Window reset requires owner consent whenever a pin or enrolled owner exists,
  including testnet and nonce-free mainnet profiles. It records the verified
  signature and retains one latest consent record. Stored total-budget entries
  survive reset exactly; reset creates no epoch.
- V2 policies accept a signed top-level `engine` selector, `v1` or `noop`.
  Enrolled profiles require a matching signed selection through CLI and MCP.
  Sign each switch with the owner seed, update the profile, and restart MCP.
  Omission means `v1`; mismatches refuse with `policy.engine_selection_unsigned`.
- `approve credential enroll --origin-from <PATH>` enrolls a mainnet approval credential for the RP of a signed approval origin.
  It reads the origin and pin from an unsigned bootstrap policy body and serves the page over TLS from the explicit `[remote_approval]` paths.
  A single-use eight-digit enrollment code opens the page session, and the page's confirmation code at the terminal exports the entry.
  The signed consent listener serves no enrollment helper page.
- Mainnet recovery releases expired source sequences on fresh two-endpoint
  ledger evidence while retaining each operation's unknown outcome and budget
  hold.
- `scripts/deploy/` holds the scripts that run the mainnet wallet as a
  dedicated `stellar-agent` account with its platform keyring. They are a root
  bootstrap, three `sudo -u` wrappers, a sudoers source, and one validation
  script per host. CI tests them with an offline harness on Linux and macOS,
  and runs a Secret Service keyring round trip on Linux.
- `profile enable-mainnet --state` reports nonce presence with classified exits. Signing permits complete mainnet content without installation bindings while the nonce is absent. Initial pinning verifies that signed content without granting runtime authority.
- `profile policy-check` validates stdin policy bodies, and `profile apply-fragment`
  validates provisioning edits. Operator-open approval includes a guard against
  signed origins. The dedicated-user page documents deployment and validation.
- On Windows, `stellar-agent-mcp` drains its cached audit outboxes on
  Ctrl-Break and on console close, as it does on Ctrl-C. A listener that
  cannot be registered logs a warning and leaves the others active.
- A second shutdown signal or console event during the shutdown wait or the
  exit drain ends `stellar-agent-mcp` at once with exit code 3. Undelivered
  rows stay queued, and the next draining writer appends them in order.
- The MCP exit drain waits at most two seconds for each cached audit writer's
  mutex. A writer still held then is logged with its profile and keeps its
  queued rows and commitment. The bound covers the mutex wait only.

- Version 2 policies accept the optional signed `[mainnet]` field `approval_origin`, a canonical HTTPS DNS origin.
  The paired `approval_cert_spki_sha256` field contains the lowercase hex SHA-256 of a leaf certificate's SPKI DER.
  The mainnet minimum requires both or neither.
  Mainnet presence binds the signed origin's host as the relying-party ID, the origin, and the pin.
  The local inbox and localhost passkey page refuse with `approval.origin_signed_remote`.
  The HTTPS listener serves consent at the signed origin.
- A business id names one mainnet value operation, and a retry with it returns the stored state of that operation instead of doing new work.

- A CI check verifies the release proof matrix: each claim for each value tool on MCP and the CLI names its proving tests or its delivering change.
- `stellar_agent_core::approval::intent` defines the classic intent, its canonical bytes and digest, and its claim value leg; `stellar_agent_core::approval::IntentView` shows it.

- Version 2 policies accept an `unlisted` table on `counterparty_allowlist`.
  Its `approval` mode requests approval for a verified recipient outside the
  list. Its `budget` mode admits such payments within a per-call and a
  rolling-window bound and refuses beyond them with
  `policy.deny.unlisted_budget_exceeded`. A rule carries at most one table,
  and every table of a policy equals the first.

- The `total_budget` criterion bounds the debits of one asset over the life of
  a signed policy and refuses with `policy.deny.total_budget_exhausted`. A
  newly signed policy starts a new allocation. A confirmed multicall bundle
  counts each transfer against the allocation and any unlisted budget. A
  bundle with an unrecognized call refuses under either criterion.

- The `balance_floor` criterion refuses a call that would leave the observed
  native balance below a floor, with `account.floor_refused`, `account.unread`,
  or `account.stale`.

- The `memo_binding` criterion requires the bound memo on payments to up to 64
  destinations and refuses with `policy.deny.memo_binding_mismatch`.

- `PolicyEngine::evaluate_provisional` evaluates a call without its
  account-dependent criteria and marks the result provisional.
  `PolicyEngineV1::policy_digest` returns the digest of the verified policy.

- Every classic prepare on MCP and the CLI verbs `pay`, `claim`, sponsored
  `accounts create`, and `trustline` check the endpoint's health, latest
  ledger, and close-time lag before reading the account they sign against. A
  failed check refuses with `network.endpoint_not_ready`
  (`NetworkError::EndpointNotReady`). The bound is
  `stellar_agent_network::operational::MAX_LEDGER_CLOSE_LAG`, 60 seconds. On
  MCP and on the CLI mainnet path, an account read still running at the
  check's deadline refuses the same way. The MCP prepare result carries the
  observed ledger in `operational`, and the CLI mainnet summary names the
  ledger.

- `stellar_agent_network::signing::source::require_signer_key` compares a signer's public key with the expected signing account and names that account in the mismatch error.

- `submission_accounting_expired` audit event and the
  `submission.settlement_unverifiable` code.

- `ResetConsent` and `OwnerResetSignature`, the `WindowStoreError` variants
  `ResetProfileMismatch`, `ResetOwnerRequired`, `ResetOwnerMismatch`,
  `ResetPinAbsent`, `ResetPinUnreadable`, `ResetEnablementUnreadable` and
  `ResetSignatureInvalid`, and the `profile.reset_window_state_signature_invalid`
  code.

- `audit_log::reader::audit_history_refusal` reports an unreadable retained
  history as `audit.chain_key_unavailable`, with the integrity code at the
  head of the detail.

- `rule_approval_spent_entry_ref`, `RuleApprovalSpentStore`, and
  `KeyringRuleApprovalSpentStore` provide the protected record of spent rule
  approvals. `approval.spent_record_unavailable` reports an unusable record.

- `ValidationError::MainnetSecretEnvRefused`, wire code
  `validation.mainnet_secret_env_refused`, refuses an environment seed for
  mainnet signing; its message names no variable.
- `stellar_agent_core::audit_log::schema::WasmHashPin` holds a full 32-byte
  Wasm code hash and serializes as 64 lowercase hex characters;
  `WasmHashPin::parse` refuses every other form. The audit event kinds
  `sa_context_rule_created_v2` and `sa_context_rule_pins_updated_v2`
  (`AuditEntry::new_sa_context_rule_created_v2`,
  `AuditEntry::new_sa_context_rule_pins_updated_v2`) record verifier and
  policy pins and the resolved hash of each executable reference in full.
  The reader returns `ContextRulePinRecord`: `Complete` for a full record,
  `Incomplete` (`IncompletePinRecord`) for an older row that holds
  eight-byte hash prefixes. The newest row across both formats is the record.
- `sa.wasm_pin_incomplete` (`SaError::WasmPinIncomplete`) refuses signing
  under a rule whose selected pin record holds eight-byte hash prefixes,
  before anything is simulated or signed. No override flag bypasses it.
  Recovery is a reinstall of the rule, after a review of the intended full
  hashes, through an independently authorized rule such as rule `0`.
  `rules verify-pins` reports such a rule as `unavailable` with this code,
  and the startup advisory names it without a status lookup.
- Multicall accepts exact `{"scval": "<base64 XDR ScVal>"}` argument objects.
  `stellar_agent_core::policy::v1::bundle::decompose_bundle_calls` values typed
  wallet transfers. `OpaqueReason::UnvaluedBundleCall` identifies other calls.
  `CredentialsError::VerifierStatusRefused` identifies passkey status refusals.
- `SignersManager::check_signing_rules` produces `CheckedSigningRules`, a consumed
  proof required by public smart-account signing APIs, including quorum signing.
- `stellar_agent_core::approval::webauthn_registration` verifies WebAuthn
  registration responses for a caller's challenge, origin and relying-party
  ID: `verify_registration_response`, `RegistrationResponse`,
  `RegistrationExpectation`, `VerifiedRegistration`,
  `RegistrationVerifyError`, `ConfirmationCode`,
  `PASSKEY_REGISTRATION_CODE_DOMAIN`, `decode_b64url_capped`, and the size
  and credential bounds it applies.
- `CredentialsManager::confirm_registration` and `abandon_registration`,
  `PendingPasskeyRegistration` and `UnconfirmedEnd` complete a passkey
  registration from its confirmation code. `CredentialsError` gains
  `RegistrationConfirmationMismatch`, `RegistrationConfirmationExpired` and
  `AuditWrite`, with the wire codes
  `credentials.registration_confirmation_mismatch`,
  `credentials.registration_confirmation_expired` and
  `credentials.audit_write_failed`. `credentials add-passkey` adds
  `credentials.registration_tty_required` and
  `credentials.registration_confirmation_canceled`.
- `audit acknowledge-outbox-loss --profile <NAME> --reason <TEXT>` records
  the loss of queued operator rows and revokes the profile's decided approvals
  and toolset grants. Verification reports each record with an
  `outbox_loss_acknowledged` warning.
- `stellar_agent_core::audit_log` exposes `OutboxState`, `OutboxLoss`,
  `check_outbox_commitment`, `outbox_path`, `outbox_state_account`, and
  `outbox_state_account_for_digest`, and `OutboxLossReport` and `RevokedCounts`
  for `AuditWriter::open_for_outbox_acknowledgement`, `AuditWriter::outbox_loss`,
  and `AuditWriter::acknowledge_outbox_loss`.
  `ToolsetGrantStore::revoke_all` removes every toolset grant.
  `ValidationError` gains `AuditOutboxRowsMissing` and
  `AuditOutboxLossNotFound`, `EventKind` gains `AuditOutboxLossAcknowledged`
  with its `AuditEntry::new_audit_outbox_loss_acknowledged` constructor, and
  `VerifyWarning` gains `OutboxLossAcknowledged`.
- `stellar_agent_core::file_lock::HeldFileLock`, the guard every file-backed store lock holds: it takes the lock with `try_lock` and unlocks when it drops.
- Approval credential enrollment exports a WebAuthn credential ID and P-256
  public key for the owner-signed mainnet policy.
  `stellar-agent approve credential enroll --profile <NAME> [--label <LABEL>]
  [--timeout-seconds <SECS>]` runs a local browser ceremony, confirms the
  credential by a typed code, and prints the credential's
  `mainnet.approval_credentials` entry; it writes nothing.
- `stellar_agent_core::approval` exposes `MainnetApprovalCredential`,
  `MainnetApprovalAuthority`, `issue_mainnet_presence`,
  `verify_mainnet_presence`, `MainnetPresenceReceipt`, `ConsentAuthorization`,
  `compute_attestation_v5` and `MAINNET_ATTESTATION_VERSION`. `ApprovalFailure`
  gains the `approval.presence_*` refusals and `MainnetRemoteUnsupported`
  (`approval.mainnet_remote_unsupported`). `ApprovalWitness` reports the
  receipt and policy digests it binds, and the mainnet authorization refusal
  gains the precondition `approval_policy_mismatch`.
- `stellar_agent_approval_ui::operator_enroll` exposes `EnrollmentPurpose` and
  `start_mainnet_approval_enroll`; `OperatorEnrollmentConfirmationError` gains
  `WrongPurpose` and `CredentialInvalid`, and `Outcome` gains
  `PresenceRefused`. `stellar_agent_test_support::webauthn` provides a
  deterministic WebAuthn test authenticator under `test-helpers`.
- `stellar_agent_core::approval::GrantQuery` describes the invocation and
  installation cutoff for a verified toolset grant lookup.
  `timefmt::parse_rfc3339_utc` parses second-precision UTC install timestamps.
- `approve operator remove --credential-id <B64URL> [--profile <NAME>]`
  removes an enrolled operator credential and prints `{"removed": true}` or,
  for an id that is not enrolled, `{"removed": false}`. It never edits the
  profile. `OperatorApprovalCredentialStore::remove` backs it.
- `stellar_agent_core::approval` exposes `AttestedApprover`,
  `compute_attestation_v4`, `PENDING_ATTESTATION_VERSION`, and
  `RemoteApprovalAuthority`, which reads a profile's `[remote_approval]`
  authorization and its operator-credential store at each check.
  `ApprovalFailure` gains `OperatorCredentialRevoked`
  (`approval.operator_credential_revoked`) and
  `RemoteAuthorizationUnavailable` (`approval.remote_authorization_unavailable`).
- `stellar_agent_approval_ui::operator_enroll` exposes
  `PendingOperatorEnrollment`, `ConfirmedOperatorEnrollment`,
  `OperatorEnrollmentConfirmationError`, and
  `OperatorEnrollHandle::await_completion_until`. The `test-helpers` feature
  exposes `operator_enroll::test_support`, a software authenticator and HTTP
  client for enrollment tests.
- `stellar_agent_core::profile::key_scope` exposes
  `enforce_message_signing_scope` and `enforce_message_signing_scope_in_dir`,
  which refuse an unsafe message-signing identity on every chain before key
  access, and the finding kind `KeyScopeKind::MainnetSignerIdentity`
  (`mainnet_signer_identity`). `Profile::is_overlaid` reports whether a loader
  overlay set a top-level key.
- `stellar_agent_soroban_auth::preimage_entry` returns the nonce and the
  signature expiration ledger a Soroban authorization preimage commits to.
- `stellar_agent_network::mainnet::authorization::MainnetSignedSorobanIntent`
  is the Soroban intent authorization whose one signature was produced, and
  `MainnetSorobanIntentAuthorization::into_signed` converts one into it.
- `stellar_agent_toolsets_install` exposes `PinKey`, the installation's
  toolset pin key, and `ToolsetsLock` with `lock_toolsets` and
  `TOOLSETS_LOCK_FILE_NAME`, the toolsets directory lock. `ToolsetInstallError`
  gains `PinRecordUnverifiable` and `Busy`. Under `test-helpers`,
  `write_pin_for_test` and `write_toolset_for_test` write tagged records.
- `stellar_agent_toolsets_runtime` re-exports `PinKey`.
  `ToolsetRuntimeError` gains `PinUnverifiable`
  (`toolset.pin_unverifiable`).
- `stellar_agent_network::keyring` exposes `read_secret_32`, which reports an
  absent entry as `None`, and `load_or_mint_secret_32`, which mints a 32-byte
  secret only when the entry is absent.
- `KeyringEntryRef::toolset_pin_key`, `TOOLSET_PIN_KEY_SERVICE` and
  `TOOLSET_PIN_KEY_ACCOUNT` name the toolset pin key's keyring entry. The
  key-scope finding `KeyScopeKind::InstallationEntry` (`installation_entry`)
  reports a profile role naming an entry under that service.
- `profile::toml_diagnostic::toml_error_position` renders a TOML error position without source text.
- `ValidationError::address_argument` and `ValidationError::address_check`
  build an `AddressInvalid` refusal for a named argument or for a fixed check.
  `stellar_agent_core::policy::toml_syntax_detail` and `PolicyError::toml_syntax`
  report a policy body that is not valid TOML by position.
- `stellar_agent_core::approval::approval_view_subject` returns the subject
  an approval of an entry attests, and `approval_view_digest` the digest of
  the approval terms a page renders.
  `stellar_agent_approval_ui::shown_view_digest` reads that digest from an
  approve request body, and `consent_changed` is the
  `approval.presence_changed` refusal.
- `ReconcileReport::unrecorded` lists the endpoint answers a reconciliation
  pass does not record on the receipt of an untimed hold, as
  `UnrecordedAnswer` with a `ReportedAnswer` whose wire codes are
  `REPORTED_SUCCESS_CODE` and `RETENTION_EXPIRED_CODE`. Struct literals must
  supply `ReconcileReport.unrecorded`.
  `stellar_agent_core::audit_log::reader::try_unbounded_submission_receipt_cleared_exists`
  reports a clear row with the unbounded acknowledgement and the release.

- `PreparedSigningLedgerRead` checks an endpoint's identity once and reads
  its latest ledger through the same client under the same deadline.
- `friendbot_fund`, `FriendbotFundingError` and `FriendbotRequestError` in the
  test-support testnet helpers.

- `stellar_agent_network::submission_flow` holds the submission flow after
  the policy gate that the CLI and the MCP server share: recorder assembly,
  recovery details, the settlement oracle, reconciliation and transaction
  status.
- The testnet acceptance driver runs the mainnet consent browser suite,
  records the wall seconds of every suite, and runs every suite against the
  `mainnet-write` build on request (`MAINNET_WRITE=on`, or the `mainnet_write`
  input of the `Testnet acceptance` workflow).
- The notarization smoke exports its signed archive as a workflow artifact on
  request (the `export_archive` input), for the keychain measurement.
- Maintainer pages describe the keychain measurement and the mainnet release
  reviews.
- The testnet acceptance driver selects a share of the suite registry
  (`SHARE=k/N`: every N-th suite from position k, in registry order) and
  refuses a malformed share before the first build. The `Testnet acceptance`
  workflow runs the suites in two chained jobs, one share each, within
  GitHub's six-hour job limit.
- Add a non-consuming core approval inspection API for retained HMAC and
  WebAuthn consent, with compare-only policy loading and safe error mapping
  for opening the approval inbox.
- `approve status` and `stellar_approval_status` inspect retained approval
  state and consent without consuming approvals or granting retry authority.
- `approve --id` commits consent for an existing mainnet value approval record
  before reporting success. A queued consent row keeps its outbox reference in
  the durable record. A retry recovers missing consent from the stored receipt.
  It then returns `approval.already_attested`. A revoked, consumed, or expired
  record, or one that does not match the inbox entry, refuses with its approval
  code before presence and before recovery. These refusals write nothing.
- Authenticated recovery run records provide bounded reading, exposure validation, contextual classification, and pure scheduling views.
  Run objects select a dedicated wire version, which remains after compaction. Builds supporting only version 12 refuse these files.
  The maximum operation size changes from 184,365 to 192,685 bytes. Admission headroom changes the file threshold from 1,179,648 to 1,048,576 bytes.
  The threshold also applies to existing version-12 files. Eligible pruning frees capacity; protected authorizations retain their records.
  Public `recover_outcomes` writes run records; production dispatch and status continue to use the legacy driver.
  The driver retains its request, selection, timeout, and settlement behavior and preserves run bytes on every commit.
  Views grant no proof, debit release, successor permission, or retry command.
  `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge` records an accounting acknowledgement.
  Untimed holds also require `--acknowledge-unbounded`; neither acknowledgement proves a chain outcome or permits a successor.
- Add authenticated submission progress to library transaction status. It
  separates ordinary evidence recovery, checked receipt projection and
  predecessor eligibility for a suitably authorized successor. Admission
  revalidates the prospective authorization, policy and envelope.
- Keep failed current receipt repair visible as pending even after its
  decision was acknowledged, without changing successor permission. A later
  successful repair clears display pending. CLI and MCP payloads stay unchanged.
- `transaction_effects` values the SEP-41 calls `transfer`, `transfer_from`, `approve`, `burn` and `burn_from` that a transaction signature authorizes for the source account. Other authorized contract functions are reported as unvalued. An operation that holds both is reported once as unvalued with its valued legs. Every leg names its token contract. A transaction with a payment leg and a text memo that is not UTF-8 returns `UnreadableMemo`.
- Public `recover_outcomes` filters runnable attempts and writes owned run reservations, stops, and resolved decisions.
  A call can commit matched expiry evidence and a checked account decision together.
  The public API adds `RecoveryAttemptResult` and `RecoveryReport::attempts`; `RecoveryError` and `RecoveryReport` are `#[non_exhaustive]`, and `RecoveryReport` is no longer `Copy`.
  Recovery uses a read-only identity and health prefix, up to four shared requests and six requests per timed attempt.
  One 20-second network deadline covers up to four reached attempts; each spends one of sixteen reservations.
  Failed prefixes leave attempts unchanged and can repeat without a durable throttle or a reservation charge.
  Prefix invocations are outside the spent-run cap and its associated cost totals.
  Successful partial evidence remains authenticated but cannot complete a paired proof.
  Production dispatch, sequence recovery, and status retain their existing behavior and do not call this driver.
  Status still makes its separate diagnostic lookup; these recovery budgets do not bound status.
  A diagnostic failure can mask an earlier recovery result; structured CLI and MCP reporting remains deferred.
  Receipt replacement and acknowledgement remain separate from the checked accounting decision.
  `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge` records an accounting acknowledgement.
  Untimed holds also require `--acknowledge-unbounded`; neither acknowledgement proves an outcome or permits a successor.
  No chain-proof command or retry flag resolves high account sequences, exhausted runs, or unusable records.
  Frozen targets and production activation remain separate deliveries.
- The acceptance runner gives the two approval browser suites a test certificate authority that only their Chromium trusts.
  Before each attempt it generates the authority and a leaf, installs the authority into fresh NSS databases below `target/tmp`, and fails the suite before cargo when setup fails.
  Each suite carries trust controls: a page served with a leaf the authority issued loads, and a signed listener with another authority's leaf never loads.
  The consent control stores nothing, and the enrollment control stages no registration.
  The operator-enroll suite enrolls a credential at the signed origin in Chromium and exports it only after the terminal confirmation of the displayed code.
  The consent suite consents at the signed origin through the approval link, and checks that an assertion from another origin, a page of another RP, and the local inbox under the signed policy cannot consent.
  The browser keeps certificate errors fatal; no host trust store or keychain changes, and the HTTPS cases run on Linux only.
  The testnet workflow installs `libnss3-tools` for `certutil`.
  `stellar-agent-approval-remote` gains a default-off `mainnet-write` feature that forwards to the core, network and MCP crates, so `MAINNET_WRITE=on` reaches its suites.
- Add a budget projection to the network library. It reads one verified
  window generation under the shared lock. It writes no policy, budget,
  approval, or audit state. It reports each rule's limits with the used,
  reserved, and remaining amounts of each accumulating limit, or why it has
  none. It also reports every authorization's native obligation at the
  stored observation. A missing or unreadable committed file, or an
  unreadable generation counter, refuses with a typed error. The
  transaction, period, total, and unlisted budget criteria describe their
  amount limits.
- Connect stored canonical intent to CLI and browser consent, including claim
  value, fee bounds, V6 verification and durable recovery. Preserve signed clocks
  and audit provenance without changing the store wire version or activating
  canonical transaction producers.
- Add canonical intent rebuild helpers for classic mainnet operations.
  `canonical_slot_intent` validates a stored canonical intent against its digest and the current chain, source, and policy.
  `match_envelope` checks a rebuilt envelope's shape, source, fee, and deadline, and requires the intent rebuilt from its memo and operation to hash to the stored digest.
  `rebuild_canonical` builds a fresh envelope after the readiness check, the account read, and the fee selection, and binds a new oracle proof to it.
  `require_intent_claim` checks a fresh claimable balance against the intent and its first matching claimant.
  No command or tool uses these helpers yet.
- Add explicit composition of one payment's policy holds. It keeps each
  accounting key and epoch once, with the tighter compatible limit. Payment
  handlers supply one evaluation, so their accounting is unchanged.
- Operation recorders collect each state edge whose generation commit returns success as a `CommittedTransition` in a `CommittedBatch`.
  `OperationRecorder`, `ApprovalRecorder`, `WalletSubmissionRecorder`, and `StageMarkedRecorder` expose `take_committed`, which drains the batch once.
  An exposure, pure evidence, a refused step, a replay, or a commit that returns an error adds no entry.
  Edges committed before a later refusal in the same call stay in the batch.
  `begin_classic_attempt_committed`, `end_operation_attempt_committed`, `reconcile_pass_committed`, `reconcile_legacy_pass_committed`, and `transaction_status_committed` append their commits to a caller's batch.
  The existing functions keep their signatures, results, and request order.
  `OperationStatus::watch_classes` classifies the operations `list_since` selects as settled, needing attention, or pending, from one verified read.
- Consent records carry authenticated delivery metadata, and consumers check exact queued delivery and evidence time. Production kinds remain unenforced until their integration prerequisites hold.
- `approve --id` reports a queued approval success with `audit_code: audit.outbox_queued`; a directly written success omits the field.
- Mainnet confirmation and `approve --id` record consent through the attesters that return a delivery reference, so a direct consent needs a current audit tip anchor and a queued consent requests delivery evidence.
- Rotate the audit key of initialized consent evidence while preserving its records and time floor, with fenced recovery after interruption.
- Authenticated storage for consent delivery evidence. Two fixed evidence files
  beside the audit outbox hold a tagged snapshot that a version 2 owner value
  commits. Initialization turns earlier recent digests into migration pins. A
  restored older owner entry recommits the newest authenticated snapshot, and
  two distinct newest snapshots refuse with `owner rollback`. Every evidence
  refusal uses the code `audit.outbox_evidence_unusable` with a fixed reason.
  Existing profiles keep their version 1 owner value until initialization.
- Retain consent evidence throughout each approval's permitted lifetime, with a 4,096-slot admission cap and `approval.evidence_capacity` for new requests.
- Defer consent batches when evidence reports owner rollback, while unrelated payments continue. Anchored delivery and explicit lifecycle clocks preserve existing grants through publication retries.
- Adopt a migration pin as Delivered consent evidence of a caller-verified queue reference, with exact retries and `missing migration pin` for an absent proof.
- Authenticate consent evidence during carrier binding and `audit verify`. A binding commits a newer source image before staging it, and verification refuses a pending image with `owner recommit required` without repairing it.
- Add the consent admission and publication foundation for mainnet approvals.
  A strict mainnet consent other than a clawback opt-in stores an
  authenticated sink handoff with its inbox attestation.
  `record_consent_with_delivery` commits the verified sink and exact queued
  reference. Admission reserves evidence for the committed pending record and
  refuses while no owner-scope inventory exists. No approval kind enables
  delivery enforcement.
- Refuse payments to C contract recipients on every payment surface with
  `validation.contract_payment_unavailable`, or
  `validation.contract_payment_memo_unsupported` with a text, id, hash, or
  return memo. MCP preparation and commit, both toolset payment actions, CLI
  full and build-only payments, and the mainnet CLI refuse before any
  request, approval, nonce, or signing. On mainnet the mode, feature,
  admission, and freshness refusals come first.
- Refuse an envelope holding one contract transfer on CLI `--sign-only` and
  `--submit-only`, MCP and toolset commit, the paired commit evaluation, and
  the mainnet resolver. It refuses with `validation.contract_payment_invalid`
  without a valid asset. Otherwise it refuses with
  `validation.contract_payment_memo_unsupported` when it carries a memo,
  `validation.contract_payment_unavailable` once proven for the asset, and
  `validation.contract_payment_invalid` when not proven. The paired evaluation has no asset, so it always answers
  `validation.contract_payment_invalid`. Such a transfer never signs under
  the opaque-signing posture. SEP-43 transaction tools keep their own policy
  decision.
- Add a signed total transaction fee cap for contract transfers to policy versions 1 and 2. Presets and mainnet enablement insert 1,000,000 stroops when absent and preserve explicit zero. Shared lookup and checking APIs use verified policy metadata, preserve full u64 totals, and report cap provenance. The resource-fee criterion remains unknown; contract payment execution remains unavailable.
- `stellar_agent_core::policy::transaction_effects` decodes a caller-supplied
  transaction into the operations a payment rule decides, the effects the
  wallet cannot value, and the fee the wallet account pays.
  An account merge and a signer, weight or threshold change refuse.
  A negative operation amount refuses the whole transaction before valuation.
  The refusal identifies the operation index, kind, and field.
- A mainnet CLI value command under an approval rule opens a durable approval
  record before the passkey ceremony and commits its consent before the
  witness returns. A rerun of the same operation reuses the record's entry,
  completes an attested entry's consent without a second ceremony, and removes
  the unattested entries of the same envelope that a crash left before the
  record opened. A presence refusal keeps the entry and the record until the
  waiting expiry. The open stores the prepare decision and ends the
  operation's waiting window at the earlier of the signed waiting expiry and
  the envelope's end. A new consent payload keeps a queued row's outbox
  reference, or names its row `written` or `recovered`.
- Add read-only durable approval facts and envelope and intent verification APIs.
  Retain intent challenge subjects and distinguish revoked approval records.
  Callers constructing `ConsentPayload` set `challenge_subject` to `None`;
  `record_consent` fills the verified intent value.
- A mainnet payment, claim, trustline, or x402 approval through `approve serve`,
  on the loopback inbox or at the signed origin, commits its consent to the
  durable approval record before the attestation response. A failed commit
  answers unavailable and keeps the attested entry. A repeated approve, an
  assertion retry, or the stored attestation page then completes the consent
  from the stored receipt without a second row. An entry without a record
  keeps its inbox path.
- Open durable approval records for MCP create-account, trustline and claim
  preparations. Retries reuse the linked approval, and consent completes its
  record before a mainnet commit uses it.
- Open durable approval records for MCP payment preparations. A retry recovers
  the retained payment approval and its nonce, and an interrupted preparation
  keeps its entry for that retry.
- Add offline contract payment intents, contextual decoding, and approval
  records with verified summaries and active-network binding. Approval views
  show full contract recipients and fee components; payment audit records
  retain redacted recipients and full-destination hashes. Payment execution
  routes retain their current admission rules.
- Add offline verification of classic-asset contract payments, with validated
  context, closed refusal codes, forward footprint and atomic restoration checks,
  and a single supplied total fee bound. The API grants no signing or execution
  authority and changes no CLI or MCP payment admission.
- Select a transaction status by business id. `stellar-agent tx status`
  takes `--business-id` beside an optional hash, and `stellar_transaction_status`
  takes `business_id` beside an optional `tx_hash`. On mainnet both must name
  the same operation, and an unknown business id refuses with
  `operation.unknown`; neither selector refuses with `validation.usage_error`.
  A business id without an exposed hash reads no network. On testnet the id is
  checked and echoed.
- Report the stored mainnet operation as `operation`: its state, attempts
  with their exposed identity, last transition, bucket hold, awaiting approval
  and result, from one authenticated read. It is `null` for an unrecorded hash
  and on testnet, and it carries no amounts, next action or recovery outcome.
- `stellar_agent_core::payment_accounts::PaymentAccount` parses the canonical,
  checksum-valid G account or M address of a classic payment. An M address
  keeps its complete text and ID, including ID zero. C, W, bad checksums,
  whitespace, and other spellings refuse with `validation.address_invalid`.
- Core `sign-payment` first-invoke grants accept G and M destinations. A G
  grant covers its account and every M address of that account. An M grant
  covers only its complete address. The attestation binds the stored
  destination bytes exactly, and `sign-rule-create` keeps its C destination.
- Payment summaries and `sign-payment` grants validate the destination at
  construction, deserialization, and store insertion. Existing checksum-valid
  G records load without changing their destination or attestation bytes.
- A stored grant or pending entry whose destination fails the canonical
  check loads and lives as an ordinary record: it is listed, found,
  rejected, revoked, expired, and counted like any other. A grant matches
  nothing. Approval, consumption before a send, and commit return
  `approval.entry_inconsistent`. Rejection, revocation, and the receipt
  repair after a send read no destination.
- `ApprovalSummaryView::ToolsetFirstInvokeGate` adds `destination`, the
  complete validated destination, and keeps `destination_redacted`.
- `ValueLegRecord::from_payment_leg` adds `destination_sha256`, the lowercase
  hexadecimal SHA-256 of the complete payment destination. The generic
  conversion adds no hash. Rows without the field read, serialize, and verify
  unchanged.
- These core interfaces do not change which destinations the CLI and MCP
  payment paths admit.
- CLI pay results, MCP payment commits, and retries of a retained payment show the complete destination, including the full muxed ID, and list each payment operation's destination when they differ. Toolset consent shows the complete destination for G and M accounts. A payment preparation refuses with the read error when the destination account cannot be read.
- `profile policy add-counterparty --profile <NAME> --recipient <ADDRESS>`
  adds one G, M, C, or W recipient to the target payment rules, and
  `--tool` narrows the selection. It previews the edited body on stderr with
  `edit_scope` before the authoring guard, the prompt, and any write.
  On an unsigned draft it edits the body, signs nothing, and names
  `profile sign-policy` as the next step.
  On a signed body it rechecks the file, the profile, and the pin under the
  guard and again after a hidden seed prompt, then signs the change with the
  next sequence. It compares the pin and replaces the file under the
  policy-state lock.
  A W recipient carries a note that the entry takes effect when the wallet
  pays W destinations. New codes: `profile.policy_changed_during_edit`,
  `profile.policy_owner_prompt_required`, `profile.policy_owner_rotation_pending`,
  and `profile.policy_version_required`.
- Queued consent APIs return durable row references for delivery evidence.
  Mainnet consent through `attest_and_persist_with_row` or
  `attest_mainnet_confirmation_with_row` requires a keyed outbox, or a direct
  writer whose configured tip anchor can be made current. A direct writer
  without an anchor store completes after row durability. Non-mainnet
  `attest_and_persist_with_row` accepts unkeyed queues and uses best-effort direct anchoring.
  Existing `attest_and_persist` and `attest_mainnet_confirmation` callers observe
  no change in results or written rows, retaining unkeyed queue acceptance and
  best-effort direct anchoring. Their queue writes use ordinary append with
  marker `r=0`; only reference-returning entries request delivery evidence with `r=1`.
- Mainnet dispatch reconciliation and transaction status now free native holds
  that both recovery endpoints prove due: expired x402 signatures and terminal
  classic transactions whose `maxTime` both latest closes passed. Each release
  uses the smaller paired ledger and close time and commits its release row
  atomically; live x402 expiry also records its transition audit row. Stores
  with only such obligations read one identity and health prefix, and the
  releases take no classic recovery slot. Untimed holds still need
  `tx receipt clear --acknowledge --acknowledge-unbounded`.
- `OperationStatus::release_candidates` lists the authenticated release
  obligations before their proof, optionally for one transaction hash.
- Transaction status reports `recovery` results for managed mainnet attempts in
  both the CLI and MCP output. The new default-off `--retry-recovery` flag and
  `retry_recovery` argument start one bounded evidence run for a stopped
  attempt, also after its runs are exhausted. That run never resubmits.
- Add a restricted classic payment authorization for a live toolset grant. It
  binds the checked grant, installation, and exact invocation, evaluates the
  routed and toolset rules in one private policy frame, expires no later than
  the grant, and holds the grant's lease until the authorization drops or,
  once submission starts, until submission returns.
  Composition of one payment's holds pairs each accounting key and epoch
  across the two evaluations only, so each evaluation keeps its repeated
  criteria and a shared key takes the larger count and the tighter compatible
  limit. The mainnet toolset payment commit supplies this restriction.
  On mainnet, toolset signing admits only the exact `stellar_pay` and
  `stellar_pay_commit` actions.
- Add an optional toolset context to the shared payment commit handler. With
  it, the routed and the toolset's outer policy rule both govern the payment:
  either approval requirement applies, the earlier end bounds the approval,
  and an outer denial refuses. Off mainnet, a required approval is queued with
  that interval before any nonce use or send. On mainnet, a required approval
  is queued through the durable approval record of the prepared operation,
  before any nonce use or send. The verified grant stays leased from before
  nonce verification until submission returns. Public toolset payments
  require approval only when the composed policies require it. On mainnet,
  toolset signing admits only the exact `stellar_pay` and `stellar_pay_commit`
  actions.
- The codes `policy.total_epoch_unavailable` and `policy.total_epoch_stale`
  refuse total-budget accounting without a readable, matching policy pin.
  CLI, MCP, MPP, x402, and mainnet authorization paths report them, and
  `policy.total_epoch_retired`, under their own codes.
- Smart-account signing admits total-budget legs under the pinned policy. Unexposed cancellation releases them; witnessed closure retains their charge.
- `profile enable-mainnet --check` reports authenticated total-budget use and remaining amounts without changing wallet state.
- `stellar_sep43_sign_transaction` and `stellar_sep43_sign_and_submit_transaction` accept `approval_nonce` and `approval_attestation`. A single payment, path payment, account creation or trustline change that needs approval returns a pending approval and signs on the attested repeat.
- A sign-only signature under approval consumes the approval before the signature is returned. Its `opaque_payload_signed` row records `require_approval`.
- A transaction of another shape that needs approval keeps `policy.approval_required_unsupported`.
- `stellar_x402_create_payment` and `stellar_x402_authenticated_payment` queue a payment for owner approval on testnet when the policy requires approval.
  The repeated call with the approval proof pays once.
- `stellar_agent_x402::exact::create_payment_with_pre_sign` runs a caller check immediately before the payer signs.
- `KeyringSignHandle::sign_soroban_address_auth_payload_checked` runs a caller check after the payer-key read, immediately before signing.

### Changed

- One executable, `stellar-agent`, carries the CLI and the MCP server. It runs
  the server as `stellar-agent mcp serve` or under the file name
  `stellar-agent-mcp`. Release archives hold both names as byte-equal copies,
  signed once on macOS. `cargo install` and `cargo binstall` of
  `stellar-agent-cli` install `stellar-agent`; copy it to `stellar-agent-mcp`
  for clients that start that name. `bootstrap.sh` installs both names from
  one `--cli` source; `--mcp` is optional and must hold the same bytes.
- `profile sign-policy` and `profile enable-mainnet` serialize policy writers with a persistent authoring lock.
  Lock refusals use `sign_policy.authoring_lock_busy` and `sign_policy.authoring_lock_io`.
  Enablement rechecks its body and authority state after the preview under that guard.
  Changes refuse with `profile.enable_mainnet_precondition` and `policy_file: changed during enablement` or `policy_state: changed during enablement`.
- A full `profile enable-mainnet` binding writes
  `classic_max_fee_per_op_stroops = 10000` into `[mainnet]` when the policy
  states no fee cap, and keeps an authored one.
- The mainnet V1 `profile init` next step asks to review the generated
  `version = 2` policy file.
- The startup advisory skips `profile init` and `profile enable-mainnet`. No
  startup advisory precedes the spending preview.
- Multicall transfers to M retain the full destination and count toward payment
  limits. Policies that require recognized transfers or record spending admit
  them when the asset, counterparty and limits pass, or request approval.
  With `allow_opaque_signing`, M transfers obey asset and value limits
  and counterparty restrictions. A rule without value criteria follows its configured decision.
- `stellar-xdr` 30 decodes CAP-84 muxed contract addresses without a feature flag.
  The wallet uses strkey 1.0.0, RPC client 30.0.0, Ledger 30.0.1, baselib 0.7.1
  and spec-tools 30.0.1. The spec-tools 30 line pins the prerelease
  `soroban-spec 30.0.0-rc.1`.

- `counterparty_allowlist` treats `G_ACCOUNT` and `C_ACCOUNT` as
  alternatives. An unchanged signed policy admits these calls:
  - A raw M destination matches its exact entry or its base G.
  - A `G_ACCOUNT` plus `C_ACCOUNT` list admits either listed form.
  - An unlisted G debit under both kinds reaches the approval or budget mode.
  - An unlisted issuer under both kinds and `KNOWN_ISSUER` reaches the mode.
  - Both kinds with `HOME_DOMAIN` reach the mode only with a verified domain
    binding.
  - Mixed G and C debits and transfer bundles run one address check, and the
    budget accumulates each unlisted transfer.
  - A C x402 recipient under `G_ACCOUNT` alone reaches the mode.
  - On testnet, the toolset sign-payment and `stellar_pay` actions carry their
    payment effects through the outer gate. They reach the routed approval and
    record once at confirmation.
  - A per-transaction cap on a rule naming `stellar_toolset_invoke`
    refuses a payment action above it.
  Missing destinations, unverified domains, reserved kinds, gated-inflow
  failures, and opaque signing keep their refusals in every mode.

- A keyed audit outbox starts with a generation line, tags each queued row, and
  keeps owner state in the keyring. `audit acknowledge-outbox-loss` refuses
  such a queue with `audit.outbox_unusable` (`queue held by owner state`)
  before it revokes or writes anything. The next keyed acquisition delivers
  the queue instead.
- `profile rotate-audit-key` fences the audit outbox before it writes the new
  key, so no row is queued under the replaced key. Every keyed audit writer
  open compares its key with the stored key before it writes anything. A
  replaced key refuses with `audit.key_replaced`, and opening again loads the
  stored key.
- On mainnet, `tx status` and `stellar_transaction_status` settle no
  submission from one endpoint's answer. Before its accounting horizon, a
  submission with an unknown outcome stays `pending` with its reservation
  open, even when the primary endpoint reports `SUCCESS`. After the horizon,
  the accounting expiry makes a `pending` or `ambiguous` receipt `ambiguous`
  with `submission.accounting_expired`, and the chain outcome stays unknown.
  Only a checked recovery decision, the same answer from the primary endpoint
  and the oracle in one pass, settles the chain outcome. The receipt records
  no `retention_expired` mark, and a clear row carries no reported evidence.
- On mainnet, the `tx receipt clear` pre-check sends `getTransaction` to the
  primary endpoint, then `getNetwork` and `getTransaction` to the oracle.
  Reconciliation sends no chain request on mainnet. An oracle that cannot be
  reached, or does not answer by the verb's deadline, refuses with
  `network.rpc_unreachable` and the cause. An oracle that reports another
  network or an unsupported protocol still refuses with
  `submission.not_clearable`.
- A `not_included` mainnet operation refuses a further attempt with
  `recovery.retry_refused` until the checked decision of its last attempt is
  projected onto that attempt's receipt. The new attempt keeps its
  predecessor's policy.
- On mainnet, CLI `pay`, `claim`, `trustline`, and sponsored `accounts create`
  sign actions the signed policy allows without a passkey ceremony. An approval
  rule requires a passkey ceremony.
- On an admitted mainnet MCP server, a value call under an Allow rule signs
  without an approval request. A commit also evaluates its preparation's
  rule, and a RequireApproval rule of either still needs a verified approval.

- A version 2 policy loads with equal `unlisted` tables on several rules.
  Equal `budget` tables, for example on `stellar_pay` and
  `stellar_x402_create_payment`, share one counter per asset across the rules
  that carry them. A rule without a table, its allow list, and its caps are
  unaffected. Equal `deny` tables admit
  listed recipients, and equal `approval` tables request approval for an
  unlisted recipient. A second table in one rule, or a table that differs
  from the policy's first, refuses to load.

- The audit settlement lookup before an authorized submission answers from an
  index the audit writer keeps. Fresh or settled bytes read no audit row file
  while the file listing and the writer's tip are unchanged, and an owed
  original reads one row. A keyed writer builds the index from the
  verification walk of each acquisition. Answers, refusal codes, and audit
  rows are unchanged.

- The reads before a send of `pay`, `claim`, sponsored `accounts create` and
  `trustline` on both binaries run under a fixed 30-second pre-send budget,
  `PRE_SEND_BUDGET`, and a submit-layer read that outlasts it refuses with
  `network.pre_send_timeout`.

- A mainnet classic submission must be sent at least 30 seconds before the
  envelope's time bound closes; a deadline inside that margin refuses before
  any request.

- A submission whose send-by instant passes before the first send sends
  nothing, removes its receipt, closes its pending row and releases its
  reservation, unless it is bound to a signed intent.

- A `TRY_AGAIN_LATER` answer to `sendTransaction` resends the same bytes under
  the backoff until the send-by instant or the send deadline.

- Without `--timeout-seconds`, CLI `pay`, `claim`, sponsored `accounts create`
  and `trustline` use the profile's `submit_timeout_seconds`, then 60 seconds,
  for the send and the confirmation poll; `trustline` accepts the flag.

- Policy evaluation reads one clock instant per evaluation; a clock failure
  before an evaluation refuses with `wallet.clock_error`.

- The window-state file uses version 10 when an authorization carries policy
  authority.

- The mainnet window-state file moves to version 11 when it records an
  operation, an approval record or an authorization disposition; earlier versions load unchanged.

- `MAINNET_CONFIRMATION_TTL_SECONDS` is renamed
  `MAINNET_POLICY_AUTHORITY_TTL_SECONDS`.

- The mainnet minimum policy accepts approval rule lifetimes up to 86,400
  seconds and requires a rate limit on non-deny trustline and claim rules.

- A `counterparty_allowlist` with `G_ACCOUNT` checks a muxed destination by
  its base account.

- The CLI and MCP server share submission recording, reconciliation and
  transaction status logic; the wire output is unchanged.

- The wallet accepts protocol 30 on mainnet endpoints beside protocol 29.

- A multicall cross-RPC simulation divergence names each differing part of
  the transaction data, `footprint`, `instructions`, `read bytes`,
  `write bytes` or `resource fee`, and a minimum resource fee beyond the
  tolerance names `min resource fee`. The `resource_fee` field of the
  transaction data holds within the same 5 percent tolerance as the minimum
  resource fee. Neither refusal carries a value of either simulation.

- The MPP interoperability harness runs the released `@stellar/mpp` 0.7.1
  server on `@stellar/stellar-sdk` 16.4.1, which decodes protocol 30 ledger
  headers.

- `pool init --resume` keeps an attempt the endpoint reports as failed.
  `pool status` names `tx receipt clear --acknowledge`, and resume retries with
  the same keys after the clear.

- `SettledSubmission` carries `decision_id` in place of `status`,
  `release_code` and `ledger`. `SubmissionReceipt` gains
  `settlement_decision_id`.

- A window snapshot carrying an accounting expiry record uses wire version 8,
  which older builds refuse.

- `PersistedWindowStore::reset` takes the profile name, reason and request id,
  an authorizer returning `ResetConsent`, and a recorder that receives the
  verified consent. `ResetRecord` carries the profile name, chain, bounded
  reason, request id and the store's challenge, and
  `ResetRecord::statement_digest` returns the digest the owner signs.

- The `wiped` record of the `policy_window_state_reset` row gains
  `retained_authorizations`, present only when the reset keeps authorization
  records.

- `tx status` and `stellar_transaction_status` acquire the audit writer only
  to deliver an unacknowledged accounting event. An unavailable writer leaves
  the event owed and logs the refusal at WARN; the answer still renders.

- On mainnet, an oracle `FAILED` answer refuses `tx receipt clear` only for a
  held reservation.

- `Decision::Approve` carries the view digest the approving page rendered
  (`shown_view_digest`). The local inbox's approve request and the remote
  inbox's approve challenge request send `{"view_digest":"<hex>"}`; a reject
  sends no body. The remote action challenge is derived over that digest:
  `derive_action_challenge` takes the view digest, `ActionChallengeStore::mint`
  stores it with the challenge, and `ActionChallengeStore::consume` returns it
  in a `ConsumedActionChallenge`.
- `compute_toolset_gate_digest`, `verify_toolset_gate_attestation`,
  `build_attested_grant`, `record_first_invoke_grant`,
  `new_toolset_first_invoke_gate_pending` and `ToolsetGrantRequest` take an install
  identity, package version and package shasum. `ToolsetPinRecord::install_id`
  holds the random identity minted at each install. `ToolsetGrant::matches` and
  `GrantQuery` take the same three values. `ToolsetGrant`,
  `ApprovalKind::ToolsetFirstInvokeGate` and
  `ApprovalSummaryView::ToolsetFirstInvokeGate` gain the fields.
  `verify_toolset_gate_entry_terms` is new.
- Mainnet authorization records include a `Claimed` state and `claimed_ms`.
  Snapshots carrying a claim use wire version 6.
  `PersistedWindowStore::claim_authorization` durably claims signing authority.
  `invalidate_unconsumed` refuses a claimed authorization with `NotOpen`;
  `OpenAuthorization::claimed_at_ms` exposes its claim time.

- `PendingApproval::new_rule_proposal_pending` computes the proposal digest
  from the stored account, network, chain, definition and summary line.
- A log with an archive that carries no chain-root tag refuses keyed use until
  `profile rotate-audit-key` re-signs it after an operator checks the history.
  Each keyed acquisition reads every retained file.
- `LockedSeed::signing_key` and `Wallet::signing_key` borrow the signing key
  from the seed's page; wallet access checks disposal, expiry, and the clock.

- `stellar_agent_core::policy::pin::write` is internal to the core crate;
  test fixtures use `pin::write_for_test` under the `test-helpers` feature.
- Public error enums hold no field for a refused value. Removed: `ValidationError::AuditLogNotFound.path`,
  `FeeTotalOverflow.per_op`, `ResetWindowStateNewerVersion.version`, `.max`;
  `NetworkError::EnvelopeSignatureUnverifiable.hint`;
  `WindowStoreError::UnsupportedVersion.version`, `.max`;
  `VerifyError::NonRegularFileLogPath.path`, `LogNotFound.path`;
  `SignerSetCanonicalBodyError::InvalidVerifierContract.strkey`;
  `WalletLifecycleError::TtlInvalid.ttl_seconds`, `.reason`;
  `WriterError::PathMismatch.requested_path`;
  `FeeBumpError::FeeBelowCap15Minimum.supplied`, `FeeExceedsPolicyCap.supplied`;
  `vault_redacted` of `DefindexPinError::{HashMismatch, SacNotVault, ExternalRef,
  Absent}`; `ClaimError::NotClaimant.account`; `PoolError::SizeOutOfRange.requested`,
  `FeeOverflow.fee_per_op`, the `DeriveError` of `DeriveFailed`; `QuoteError::SlippageExceeded.amount_out_min`;
  `ResolveError::UsdtRefused.code`, `LookalikeRefused.code`, `.issuer_redacted`,
  `PinnedCodeIssuerMismatch.supplied_issuer_redacted`,
  `UnresolvableSacAddress.address_redacted`;
  `Sep48Error::InvalidContractAddress.addr`, `FunctionNotFound.function_name`;
  `ToolsetFormatError::DuplicateKey.key`, `ReservedMetadataKey.key`,
  `NameDirMismatch.name`, `.dir`, `CapabilityTokenInvalidChar.token`,
  `UnknownCapability.token`; `ToolsetInstallError::UntrustedPublisher.publisher_key_redacted`,
  `ArchivePathTraversal.entry_name`, `ArchiveDuplicateEntry.entry_name`,
  `NotInstalled.package`, `AuditorUntrusted.auditor_key_redacted`;
  `SaError::ThresholdUnreachable.requested_op`, `contract_address_redacted` of
  `VerifierMutable`, `PolicyMutable` and `ContractInstanceUnsupported`, `recorded`
  of the five `*Sha256Drift` variants, `NetworksTomlIo.path`,
  `SignerSetMissingBaseline.rule_id`, `MulticallSha256Drift.attempted`,
  `.existing`, `VerifierHashDrift.observed_hash`, `.observed_executable`,
  `PolicyHashDrift.observed_hash`, `.observed_executable`,
  `VerifierWasmNotInAllowlist.observed_hash_first8`,
  `PolicyWasmNotInAllowlist.observed_hash_first8`,
  `PinVerifyError::Drift.observed_first8`,
  `PinVerifyError::Divergent.primary_first8`, `.secondary_first8`,
  `VerifierWasmRevoked.verifier_hash_first8`,
  `VerifierWasmRetired.verifier_hash_first8`,
  `SignerDecodeError::UnknownTag.tag`, `TimelockCancelFailed.operation_id_redacted`,
  `TimelockExecuteFailed.operation_id_redacted`, and the fields of
  `TimelockExecuteFailureReason::OperationIdMismatch`.
  Replaced: `AuthError::KeyringNotFound.name` by `cause: KeyringMissingCause`,
  `ValidationError::FeeAboveCap.per_op` by a `DerivedFee` field,
  `ReceiptStoreError::Json.source` by `detail`,
  `FetchContractWasmHashError::InvalidAddress.contract_redacted` by `reason`, and
  `observed_wasm_hashes_summary` of `SaError::ThresholdPolicyIdentificationFailed`,
  `SpendingLimitPolicyIdentificationFailed` and
  `WeightedThresholdPolicyIdentificationFailed` by `observed_policy_count`, the
  number of attached policies. `signers::types::WasmHashSummary` and
  `WasmHashSummaryError` are removed. The drift audit rows keep the observed
  hash and executable.
  `WriterError` gains `EntryParse`, and `stellar_agent_mcp::transport` gains
  `BoundedTransport`, `SessionStartError` and `serve_on`. The `approve list` and
  `approve gc` reports name `profile` only when the name resolves to a saved
  profile.
- A single-contract executable-fetch divergence names the kind of each side,
  `<Wasm>`, `<SAC>`, `<Absent>` or
  `external-ref(owner=<redacted> tag="<bounded>")`, and no part of either
  fetched hash, in `WasmHashDivergenceError` and in the
  `network.rpc_divergence` error of the smart-account checks.
- The migration destination allowlist refusal and the multicall router hash
  refusal name no part of the refused hash. The router refusal names the leg
  that diverged and the first eight hex characters of the pinned hash.
- On a mainnet profile `--secret-env` is refused by `pay`, `claim` and
  `accounts create` with `validation.mainnet_secret_env_refused`, and these
  verbs sign with the enrolled seed in the keyring when no signer flag is
  given. Testnet signing is unchanged.
- A host without IPv6 loopback cannot run the mainnet presence, mainnet
  inbox, enrollment and passkey registration ceremonies.
  `stellar-agent-loopback-http` gains `LoopbackPair`, `PairServer`,
  `PairBindError` and `LoopbackFamily`. `ServeStartError`,
  `OperatorEnrollStartError` and `BridgeStartError` gain `LoopbackPair`;
  `ServeStartError::loopback_pair` returns it. The handles of these servers
  close both listeners when dropped.
- `OperatorEnrollStartError::Bind` and `BridgeStartError::Bind` are removed;
  their start functions report `LoopbackPair`.
- An audit log with keyed history refuses keyed use with
  `audit.carriers_unbound` until `stellar-agent audit bind-carriers --profile
  <NAME>` runs once with every wallet process stopped. A log without keyed
  evidence enrolls its lock files at its first keyed open. `audit reanchor`
  and `audit acknowledge-outbox-loss` refuse with `audit.carriers_busy` while
  any wallet process holds an audit lock file. `TipAnchorStore` gains the
  carrier record and a generation parameter on the outbox commitment.
- `ValidationError::AddressInvalid` carries an `AddressField`, and `AssetInvalid`
  carries `field`; `ProfileNotFound` has no field. The amount variants carry
  the field without the input, and `OutputFormatInvalid` and
  `ValidUntilInvalid` carry nothing. `ProfileLoadError::NotFound` carries
  nothing, `InvalidName` carries only `reason`, `VersionUnsupported` carries
  only `supported`, `InvalidScanIdBound` and `InvalidHorizonBound` carry only
  `upper_bound`, `Extraction` replaces `Figment`, and `TomlSyntax` reports
  syntax positions. `ProfileSaveError::InvalidName` and
  `HaltError::InvalidName` carry only `reason`. `MigrateError` carries no
  profile name, and `MigrateError::UnknownVersion` carries only `supported`.
  `ProfileNameMismatch` exposes `names_another_profile` in place of
  `requested`, `derived` and `service`. `Caip2ParseError::Unknown` and
  `CounterpartyKindParseError::UnknownKind` carry nothing, and
  `CounterpartyKindParseError::InvalidValue` carries only `field`.
  `RpcUrlError::InvalidUrl` and `NonHttps` carry nothing, and
  `HostNotAllowed` carries only the allow-list. `SaError::NetworksTomlParse`
  carries a `position` in place of its parser source. Callers pass argument
  names or fixed checks instead of values.
- `stellar-agent approve` without `--id`, and `stellar-agent fees stats` with
  an `--rpc-url` that breaks the RPC URL rule, refuse with
  `validation.config_invalid`.

- `MintRequest::chain_deadline_ms` caps authorization expiry at the signed
  envelope's deadline. `MainnetPrecondition` includes `DeadlineMissing`,
  `DeadlineElapsed` and `DeadlineTooFar`. `ClassicOpBuilder::with_mainnet_deadline`
  chooses the mainnet deadline; `with_presented_deadline` copies it, and
  `check_classic_deadline` validates it. `SubmissionReceiptCleared` and its
  constructor carry `unbounded_exposure`, omitted when false.
- `SignerIdentityRecord` uses version 2 and `SignerBinding`; its `agent`
  constructor takes the profile and chain. `render` returns a `Result` and
  refuses a record without a binding, `bind_owner` signs the owner binding,
  and `SignerIdentityRecord::binding_digest` and `verify_owner_signature`
  cover the binding. `enrolled_signer` takes the owner parameter,
  `enrolled_keyring_signer` takes the established owner as an `Option`,
  `check_signer_binding` checks the custody binding, and
  `read_and_check_signer_binding` reads and checks the record without reading
  the seed. `enroll-signer` refuses `identity_bound_elsewhere` and
  `coordinate_not_canonical`.

- The agents guide explains shell access, approval authority, and Claude Code
  permission modes. The wallet skill routes agent payments through MCP and
  identifies CLI signing exceptions and operator ceremonies.
- The first keyed acquisition of an existing log appends
  `audit_entry_tags_started` with the anchored count and the count of rows it
  absorbs; `audit verify` warns when that count is nonzero. Builds without
  entry tags refuse a log holding the new rows (`audit.parse_error`).
- `audit verify` reports `entry_tags_verified` and `entry_tags_boundary`;
  `profile rotate-audit-key` appends `audit_entry_tags_rekeyed`;
  `audit acknowledge-outbox-loss` reports `discarded`; read-only verbs whose
  audit key does not load refuse a keyed log.
- Smart-account Wasm pins compare all 32 bytes of the code hash: the
  verifier and policy drift checks, the resolved hash of an executable
  reference, the migration repoint, the refresh and signer-add pin
  deduplication, the policy-removal match, diversification and the startup
  advisory. The wallet writes pin records only as
  `sa_context_rule_created_v2` / `sa_context_rule_pins_updated_v2` rows;
  older prefix rows keep their bytes and chain hashes. A binary that predates
  these event kinds refuses an audit log holding one of them with
  `audit.parse_error`, in its audit-log reads and in `audit verify`. A
  downgrade after such a row is written therefore stops every signing verb
  that reads the log until the newer binary is restored.
- JSON fields carry full 64-character hashes and drop the `_first8` names,
  with no alias. `smart-account rules create` and the MCP
  `stellar_rule_create` result: `pinned_verifier_wasm_hashes_first8` and
  `pinned_policy_wasm_hashes_first8` become `pinned_verifier_wasm_hashes` and
  `pinned_policy_wasm_hashes`; an executable-reference entry's
  `resolved_hash_first8` becomes `resolved_hash`. `smart-account rules
  verify-pins`: `pinned_verifier_first8`, `pinned_policy_first8`,
  `observed_verifier_first8` and `observed_policy_first8` become
  `pinned_verifier_hashes`, `pinned_policy_hashes`, `observed_verifier_hashes`
  and `observed_policy_hashes`. `smart-account migrate-verifier`:
  `from_hash_first8`, `to_hash_first8` and `current_hash_first8` become
  `from_hash`, `to_hash` and `current_hash`. The `sa.verifier_hash_drift` and
  `sa.policy_hash_drift` error details: `pinned_hash_first8` becomes
  `pinned_hash`, and the message prints it in full. The library types follow
  the same names: `PinResult::pinned_verifier_hashes` and `pinned_policy_hashes`,
  `PinnedHashesRecord`, `VerifyPinsResult`, `SignerMigrationStep`,
  `RuleMigration`, `MigrationPlan` and `ExecutableRefPin` carry
  `WasmHashPin` values.
- Rule install, `signers add`, `signers batch-add`, `rules add-policy` and
  `signers refresh` refuse to pin a verifier or policy contract with no
  Wasm code, no instance at the address or a built-in executable such
  as the Stellar Asset Contract, with `sa.contract_instance_unsupported` and
  the reason `no Wasm code` (`AdminOrOwnerKey::NoWasmCode`).
  Neither override flag admits it. At signing, a contract with no Wasm code never
  matches a pin. The drift rows carry `none`, and `rules verify-pins` reports a
  `null` entry in `observed_verifier_hashes` / `observed_policy_hashes` for a contract with
  no Wasm code or an external reference with no live tag entry, beside its
  executable summary.
- `stellar-agent-cli` and `stellar-agent-mcp` enable the `mainnet-write`
  feature by default. Release archives, `cargo binstall`, `cargo install` and
  source builds produce binaries that report
  `STELLAR_AGENT_BUILD_MAINNET_WRITE=on`. A mainnet write still requires an
  explicit mainnet profile, the owner-signed policy and its enablement, the
  enrolled identities, the cross-check witness, and passkey consent for each
  action. `--no-default-features` builds the binaries with the feature off.
  The library crates keep it off by default; a dependency on the
  `stellar-agent-mcp` library sets `default-features = false` to stay off.
- The messages of `network.mainnet_write_forbidden` and
  `network.envelope_signed_for_mainnet` describe the refused path; the codes
  stay.
- Breaking (`stellar-agent-smart-account` API): `complete_authorization_entry`,
  `complete_authorization_entry_multi_signer`, `sign_with_ed25519_rule` and
  `collect_quorum_signatures` take a `CheckedSigningRules` as their first
  argument. `SignersManager::check_signing_rules` produces it; the value binds
  the smart account, the network and the rule IDs, and each entry point
  refuses a partial entry outside that binding before any key access.
- `VerifierWasmRevoked` and `VerifierWasmRetired` carry `rule_id: Option<u32>`.
  Unsizable multicall calls use audit code `multicall.unsizable_value_effect`.
- `smart-account signers add` and `signers batch-add` observe every new
  verifier before submission, also on a rule without a pin record. On such a
  rule the add can refuse with `sa.verifier_wasm_revoked`,
  `sa.verifier_wasm_retired`, `sa.contract_instance_unsupported`,
  `network.rpc_divergence` or `sa.deployment_failed`, and the pin record stays
  absent.
- Breaking (`stellar-agent-smart-account` API): `AddPasskeyOutcome::Registered`
  is replaced by `AwaitingConfirmation`, and `poll_registration` takes
  `&mut AuditWriter`. Polling registers nothing; the registration completes
  through `confirm_registration`.
- Breaking (`stellar-agent-core` API): `ApprovalKind::RegisterPasskey`
  carries `registration_challenge`, and `record_passkey_registration` refuses
  an entry without one.
- Mainnet approve, the local inbox, and direct CLI confirmation use the localhost passkey page. Headless consent, --yes, --no-open on the mainnet inbox, and remote mainnet approval are refused.
- Mainnet audit rows record the credential fingerprint, consent request, challenge and receipt digests, policy, origin, verification flags and signature counter.
- Breaking (`stellar-agent-network` API): every ed25519 method of `Signer`
  takes a typed payload from `signing::payload`, and `Signer::sign_message` is
  required. Implementations sign `payload.as_bytes()`; callers build payloads:
  - `sign_tx_payload` takes `&TxSigningPayload`, from
    `TxSigningPayload::for_envelope` or `TxSigningPayload::for_tagged`.
  - `sign_soroban_address_auth_payload` takes `&SorobanAuthPayload`, from
    `SorobanAuthPayload::from_preimage`.
  - `sign_auth_digest` and `sign_webauthn_assertion` take
    `&SmartAccountAuthDigest`, from `SmartAccountAuthDigest::new`.
  - `sign_message` takes `&MessagePayload`, from `MessagePayload::sep53`.
  The inherent signing methods of `KeyringSignHandle` take the same types, and
  `KeyringSignHandle::sign_message` is added. A mainnet Soroban payload comes
  from `SorobanAuthPayload::authorized`, which consumes the intent
  authorization; `MainnetSorobanAuthPayload::sign` signs it once.
  `MainnetPrecondition::PreimageAddress` names a type 10 preimage bound to
  another address than the authorization's signer. The SEP-43 and SEP-53
  signing functions keep their signatures.
- A mainnet policy body requires approval_credentials with at least one
  credential. Owners enroll a credential, review its policy entry, and sign
  the updated body at a higher sequence.
- Mainnet approval receipts use attestation version 5 and retain the verified
  WebAuthn assertion. Testnet approvals retain version 4.
- The core approval APIs accept sealed mainnet presence authorization and the
  current verified policy. MainnetBody includes approval credentials,
  AttestedApprover includes MainnetPasskey, and AttestationScope::pending
  accepts a presence receipt.
- The smart-account WebAuthn verification and normalization APIs forward to
  shared core implementations.
- Upgrading: a mainnet approval recorded under version 4 needs a fresh
  consent. An existing mainnet policy needs the `approval_credentials` field
  and a new signature before the MCP server or `approve serve` starts on it,
  including for read-only mainnet use. Signing a policy invalidates every
  outstanding mainnet approval receipt bound to the previous one. Restart
  every wallet process after the upgrade: a process from an earlier release
  cannot load a pending-approval store that holds a mainnet passkey approval.
- `decode_owner_public_key` returns `Result<[u8; 32], OwnerKeyDecodeError>`.
  `OwnerKeyForm`, `OwnerEntryRewrite`, `rewrite_older_form_owner_entry`,
  `rewrite_owner_value_if_older`, `log_owner_entry_rewrite`,
  `rewrite_older_form_owner_entries_in_dir`, `rewrite_older_form_owner_entries_once`,
  and `BuildRegistryError::OwnerKeyLengthMismatch` are removed.
  `BuildRegistryError::OwnerKeyOlderForm` identifies refused base64 entries.
  `owner_key_fingerprint` identifies stored bytes without rendering their value.
- `ResetRecord` exposes the store SHA-256 and guarded pin reading, and its
  private fields restrict construction to its crate.
  `WindowResetStatement` and `window_reset_digest` define reset authorization,
  including the store's challenge, which `WindowResetAuthorization` records.
  `EventKind::PolicyWindowStateReset` adds optional `owner_authorization`, and
  `AuditEntry::new_policy_window_state_reset` takes that authorization.
  `bound_window_reset_reason` bounds the signed and recorded reason to 50 Unicode
  characters; `WINDOW_RESET_REASON_MAX` names the bound.
  `bound_recorded_str` exposes the general audit string bound.
- `Wallet::unlock` and `Wallet::unlock_with_clock` take `&[u8; 32]` and run
  synchronously. `signer_from_wallet` consumes the wallet. `LockedSeed::seed`
  is public, and `Wallet::into_locked_seed` transfers its stable seed home.
- `AuditOutbox::for_log` requires the log's shared tip-anchor store, and
  `AuditOutbox` drops its `PartialEq` and `Eq` implementations.
  `TipAnchorStore` requires `load_outbox_state` and `store_outbox_state`, called
  under the outbox lock from any process. Explicit outbox drains require an
  attached store.
- `WriterError` gains `OutboxRowsMissing` and `OutboxLossNotFound`. The enum is
  not `#[non_exhaustive]`, so an exhaustive match on it needs the two arms.
- MPP state adds a `default-generation-intent` keyring entry beside its committed
  counter; `intent_account` and `generation_intent_account` derive its account.
  `reset_for_profile` accepts the current time and returns `MppStateReset`.
  The `reset-mpp-state` result adds `carried_records`, `carried_generation`,
  `stale_carry` and `warnings`, and `AuditEntry::new_mpp_state_reset` takes the
  carried generation and the stale flag, which the `mpp_state_reset` row records
  when set. `find_for_prepare` looks up challenge identity before pending
  approval creation.
- `ToolsetGrantStore::find_matching` takes a `GrantQuery`, the attestation key,
  and the profile/chain binding. `GatedInvokeParams` gains `attestation_key`
  and `attestation_binding`; its debug output redacts the key.
- `read_pin` takes an `Option<&PinKey>`. `install_toolset` and
  `install_toolset_from_path` take a `&ToolsetsLock` and a `&PinKey`, and
  `uninstall_toolset` takes a `&ToolsetsLock`; each refuses a lock taken on
  another toolsets directory. `ToolsetPinRecord::toolset_md_shasum` is a
  `String`, and the record derives `Serialize` only; `read_pin` is the one
  way to read it.
  `list_pinned_toolsets` and `resolve_toolset_and_check` take an
  `Option<&PinKey>`, and `GatedInvokeParams` gains `pin_key`.
- `SIGNING_DENYLIST` adds `stellar_trustline_commit`,
  `stellar_mpp_charge_commit`, `stellar_dex_trade`,
  `stellar_defindex_vault_deposit`, `stellar_defindex_vault_withdraw` and
  `stellar_friendbot`, and drops the read-only `stellar_x402_parse_receipt`.
  It holds every destructive registry tool, every tool that reaches a signer,
  and the dispatcher's own tools.
- `toolsets install`, `toolsets list` and `toolsets run` read the toolset pin
  key from the platform keyring, and `toolsets install` mints it on the first
  install. `toolsets install` and `toolsets uninstall` hold the toolsets
  directory lock. `toolsets uninstall` reads no install record and removes the
  directory of the requested package name. `toolsets run` reports
  `toolset.pin_unverifiable` and `toolset.content_digest_mismatch`.
- Interactive operator enrollment requires the browser's confirmation code at
  the terminal. `approve operator enroll --interactive` needs a terminal on
  stdin and stderr. The page requests a single-use registration challenge from
  the server (`POST /enroll/challenge`) and posts the authenticator's
  `clientDataJSON` and `attestationObject`, which the server verifies against
  that challenge. The server stages the verified credential and writes
  nothing; the command enrolls it only after the operator types the 16-digit
  code the page shows before the timeout, which covers the browser ceremony
  and the confirmation. `OperatorEnrollHandle::await_completion` returns the
  `PendingOperatorEnrollment`; `PendingOperatorEnrollment::confirm` and
  `ConfirmedOperatorEnrollment::persist` enroll it.
- Pending approvals created before version 4 require fresh consent. Every
  pending-approval commit requires attestation version 4, which also
  authenticates the approver: the local operator or the remote operator
  credential. `PendingApprovalStore::record_attestation` and
  `attest_and_persist` take an `AttestedApprover` in place of the optional
  credential id. Toolset grants keep their versions.
- `RemoteServeConfig::new` takes a `RemoteApprovalAuthority` in place of the
  allowlist and the operator-credential store path, and the remote listener
  reads `allowed_credentials` and the store at every login, request, and
  decision, so a running listener honors an edited list without a restart.
  `RemoteServeStartError` gains `UnknownChain`.
- `KeyScopeKind` gains `MainnetSignerIdentity`. The enum is exhaustive, so
  downstream exhaustive matches must add the arm.
- `profile sign-policy --previous-owner-secret-env` builds an owner rotation
  statement before the new owner signs. The previous seed must match the owner
  the policy pin names, or the enrolled owner when no pin exists. Install the
  policy before enrolling the new key.
- `profile enable-mainnet` refuses a v1 or unsigned policy at first enablement:
  sign a v2 policy first. The ceremony pins that policy before it stores the
  nonce. `--rotate` keeps a present pin. An installation that holds a nonce
  but no pin is refused with `policy.pin_absent`, with and without `--rotate`,
  and nothing is written.
- `profile enroll-owner-key` writes the owner the policy pin names without a
  rotation statement, so a lost owner entry of an enabled mainnet profile can
  be restored. Any other key needs the installed rotation policy whenever an
  enablement nonce or a policy pin exists at the profile's window-state entry,
  or an enablement nonce exists at its default entry, whatever chain the
  profile file names.
- A mainnet profile whose `policy_window_state_key_id` names an entry other
  than `stellar-agent-policy-window-<profile>` / `default` is refused with
  `profile.key_scope_conflict`, also when the profile file names that entry.
- Loopback approval sessions expire after 15 minutes of inactivity and 8 hours overall.
- Ctrl-C during `approve operator enroll --interactive` and `credentials add-passkey`
  stops the listener, removes the redirect file, and exits 1. Enrollment reports
  `internal.unexpected_state`; registration reports `credentials.registration_user_canceled`.
- New wire code `audit.tip_anchor_missing`. A keyed audit writer refuses a log
  whose tip anchor is absent while a recorded audit binding, a chain-root
  sidecar, or an `audit_tip_anchored` row shows one was written, and writes
  neither an anchor nor a row. `audit verify --profile` fails on the profile's
  own log under the same conditions, with a message that says `anchor: missing`.
  For an empty active file, only the sidecar counts as evidence. Profile
  verification checks the chain and HMAC sidecars first unless the missing-anchor
  rule applies after an unkeyed chain walk. After investigation,
  `audit reanchor --acknowledge-rollback` accepts an intact prefix and writes its
  `rollback_acknowledged` row. It refuses a broken chain. A log a keyed writer signed without an anchor
  store carries a chain-root sidecar and needs that repair once. A log written
  only by unkeyed writers adopts on its first key.
- A keyed audit use records an absent audit binding only after the audit key
  has loaded. `profile rotate-audit-key` minting a profile's first key records
  it after its writer opens.
- With a changed or unreadable audit binding, `audit reanchor` treats an absent
  anchor whose log shows prior anchoring, through a chain-root sidecar or an
  `audit_tip_anchored` row, as disagreeing, and needs both
  `--acknowledge-binding-change` and `--acknowledge-rollback`. Under the writer
  lock it reads those rows from the active file.
- `profile rotate-audit-key` mints a key only where no audit key entry exists.
  A stored key it cannot read or decode refuses before anything is written, and
  the message gives the remedy: investigate, and if the key is corrupt, remove
  its keyring entry with the platform keyring tool, rotate to mint a new key,
  and run `audit reanchor --acknowledge-rollback` if the log's anchor is gone.
  The `audit.chain_key_unavailable` message names minting for a missing key
  only.
- New wire code `network.mainnet_keyring_backend_unsupported`. Mainnet
  readiness and `profile enable-mainnet`, in both modes, refuse a process whose
  keyring backend is `headless-env` or `headless-dpapi` before any keyring entry
  is read. Testnet use of the headless backends is unchanged.
- `AuditWriter::open_with_tip_anchor` takes a fourth argument,
  `BindingHistory`, which says whether the profile's audit binding was recorded
  before the call. `WriterError` gains `TipAnchorMissing`; it is exhaustive, so
  downstream exhaustive matches must add the arm. `VerifyError` and
  `ValidationError` gain `TipAnchorMissing` and `AuditTipAnchorMissing`, and
  `NetworkError` gains `MainnetKeyringBackendUnsupported`.
  `AuditWriter::stored_anchor_disagrees` takes the `BindingHistory`, and an
  absent anchor disagrees when `PriorAnchoring` finds evidence.
  `stellar_agent_core::audit_log` exposes `BindingHistory`, `PriorAnchoring`,
  and `check_missing_anchor`; `KeyedAuditAccess` gains `with_binding_history`
  and `binding_history`. `stellar_agent_network::keyring::check_audit_binding`
  returns the `BindingHistory`, and the module exposes `KeyringBackend` and
  `active_keyring_backend`. `stellar_agent_network::mainnet::audit_readiness`
  exposes `refuse_headless_keyring_backend`.
  `stellar_agent_headless_keyring` exposes `registered_backend` and
  `HeadlessStore::backend_label`. `stellar_agent_windows_identity` exposes
  `dpapi_protect_with_entropy` and `dpapi_unprotect_with_entropy`.
- The `approve` summary, the approval inbox detail page, and the remote
  approval detail page decode every payment, claim, and trustline field from
  the transaction envelope the approval attests: destination, amount, asset,
  memo, limit, balance id, fee, and sequence number. No surface displays the
  stored summary fields, and `approve list` and the inbox JSON carry the same
  decoded values. A muxed destination shows as its `M...` address, and a path
  payment shows both legs. A claim summary carries no asset or amount, since
  the claim transaction names the balance by id only; the claim view drops
  its `asset`, `amount_stroops`, and `envelope_source` fields, the trustline
  view drops `source`, and the payment and claim views carry `source` as a
  string. `ApprovalSummaryView` gains `Inconsistent`, and the payment view
  gains `dest_asset` and `dest_amount_stroops`. The `approve` prompt for an
  MPP charge lists its terms.
- Approval surfaces show a memo with its signed type: `none`,
  `text "<value>"`, `id <n>`, `hash <hex>`, or `return <hex>`. The payment
  view's `memo` is a `ClassicMemo`, serialized as `{"kind": ..., "value":
  ...}` with an id as a decimal string and a hash as 32 bytes, and the
  trustline and claim views gain the same `memo` field.
  `ClassicMemo::display` returns that text as a `String`.
- Every value the three approval surfaces show renders C0, DEL, C1, U+2028,
  U+2029, and every Unicode format character (category Cf) as a visible
  escape such as `\u{1b}` or `\u{202e}`, through
  `stellar_agent_core::observability::redact::escape_untrusted_text`. The
  inbox JSON, in the page and from `/pending.json` on both inboxes, carries
  every string already escaped by the same rule. The JSON the CLI prints,
  `approve list` included, writes these characters as JSON `\uXXXX` escapes
  and parses to the same values. `untrusted_display_bounded`, which renders
  audit-log tags, smart-account and wasm-hash values for logs and errors,
  escapes the same set, so U+00AD, U+0600 to U+0605, and the other format
  characters appear as escapes there as well. The set is public as
  `stellar_agent_core::observability::redact::is_untrusted_format_character`.
- A text memo holding a control character (U+0000 to U+001F, U+007F to
  U+009F) or a Unicode format character (category Cf), line separator
  (U+2028), or paragraph separator (U+2029) is refused with the new code
  `validation.memo_control_character` on every network: by the `stellar_pay`
  and `stellar_pay_commit` `memo_text` argument, by `pay --memo-text`, by
  `stellar_agent_network::parse_memo_fields`, and by
  `ClassicOpBuilder::memo`, which also refuses a text memo that is not UTF-8
  with `validation.memo_invalid_type`. The format characters include the
  zero-width non-joiner and joiner (U+200C, U+200D). `McpMemoTextArgumentError`
  gains `ControlCharacter`.
- An MPP charge approval can be `Inconsistent`. Every approval surface checks
  the profile, payer, amount, token contract, recipient, and challenge expiry
  an MPP entry shows against its authorization fingerprint, and its network
  against the passphrase digest the fingerprint binds, through the new public
  module `stellar_agent_core::approval::mpp`, which holds the one
  fingerprint implementation; `stellar_agent_mpp::authorization_fingerprint`
  calls it and returns the same bytes, so authorization ids and stored MPP
  records keep their values. A pending MPP entry holds the digests that check
  needs; one without them, such as an entry an earlier release prepared,
  shows as inconsistent, and the charge must be prepared again. A charge
  commit whose pending entry shows another transport, authority, or target
  than the prepared request refuses with `approval.entry_inconsistent`
  (`MppErrorCode::EntryInconsistent`).
- `stellar_agent_network::submit::submit_authorized_transaction_and_wait`
  takes the oracle client as its second parameter, an
  `Option<&StellarRpcClient>`. On the mainnet path the primary's `FAILED`
  confirmation settles as `OnChainFailed` only when the oracle reports the
  mainnet passphrase and then the same transaction `FAILED`, under the oracle's
  code; a refusal at the send, and a `FAILED` the oracle does not confirm,
  return `submission.tx_timeout` with the receipt, the pending row and the
  reservation standing.
- `PersistedWindowStore::reconcile_due` and `reconcile_one` take the oracle
  client after the primary client. On a mainnet profile the primary's `FAILED`
  and `NOT_FOUND` are checked against the answers of an oracle that reports
  the mainnet passphrase. The oracle's identity is checked once per pass with
  one `getNetwork` request that is not retried, and a pass may spend four reads
  per reservation and one for the oracle's identity. `reconcile_one_within` reconciles one submission
  against an oracle the caller already checked, a `MainnetOracle`, and ends every read of
  that oracle by the caller's deadline. `ReconcileFailure` gains
  `kind`, a `ReconcileFailureKind` (`Unreachable` or `OracleNotConfigured`);
  code that constructs it must set the field.
  `NetworkContext::oracle_client` and `MainnetWriteContext::oracle_client`
  build the oracle client a profile names, and `MainnetOracle::verify` returns
  that client once its endpoint reports the mainnet passphrase.
- `tx receipt clear` on a mainnet profile with an oracle asks the oracle before
  it clears, and refuses with `submission.not_clearable` when the oracle does
  not report the mainnet passphrase, reports `SUCCESS` or `FAILED`, or cannot
  answer. Every oracle read of the clear, its reconciliation's included, ends
  by one deadline, the profile's submit timeout, so a stalled oracle cannot
  hold the audit writer past it; a reconciliation read still open then refuses
  with `network.rpc_unreachable`. On a mainnet profile without an oracle, the
  primary's `FAILED` goes on to the acknowledged clear, and a sent submission
  with a time bound is refused with `submission.still_pending` until that
  bound passes on the host clock.
- The rustdoc of `stellar_agent_test_support::keyring_mock::install` and
  `install_with_read_hooks` states their contract: each call replaces the
  process-global store and discards every credential already seeded in the
  process, so a test that installs or reads the mock keyring store holds the
  same `serial_test` key as every other test in its binary that touches the
  store or the process environment (`STELLAR_AGENT_HOME`).
- `AuditEntry::new_x402_payment_authorized` takes the signature expiration
  ledger as its last parameter. The `x402_payment_authorized` row gains
  `signature_expiration_ledger`, the last ledger at which the signed
  authorization is valid. A row with it verifies with this release or later.
  An older binary refuses once a checked root HMAC, later row or tip anchor
  covers that row. It can read an uncovered tail with the field dropped; a row
  it then appends makes this release refuse the extended log at that row. Rows
  without the field retain their serialized form.
- `sign_soroban_auth_entry_authorized` takes the
  `MainnetSorobanIntentAuthorization` by value and returns the signature with
  a `MainnetSignedSorobanIntent`; `consume_soroban_intent` takes the
  `MainnetSignedSorobanIntent`. `SorobanIntentRequest` gains `nonce` and
  `signature_expiration_ledger`, the entry fields the signed preimage must
  carry. `MainnetPrecondition` gains `EntryNonce` (`entry_nonce`) and
  `EntryExpiration` (`entry_expiration`), both reported as
  `network.mainnet_authorization_refused`.
- `stellar_agent_smart_account::submit::SubmitInvokeArgs` adds
  `sub_invocations`, a `DeclaredSubInvocations`: `None` (the default),
  `TokenTransfers` of `DeclaredTransfer` values (token, optional recipient,
  amount bound), or `Calls`. It names the sub-invocations a submission
  authorizes under its host function.
- The quorum path of `submit_signed_invoke` refuses a simulated tree that
  carries sub-invocations at stage `quorum_external_contract_guard`, as it
  refuses a host function on a contract other than the wallet.
- Authorized mainnet submission checks the endpoint's protocol version and
  refuses a version outside the supported range with
  `network.unsupported_protocol_version`. Authorization resolution refuses
  such an endpoint with `network.mainnet_authorization_refused`.
- `stellar_agent_core::policy::v1::loader::load_signed_policy`,
  `load_signed_policy_text`, and `validate_unsigned_policy` take the network
  passphrase of the profile the policy governs. An `approval_above` threshold
  must be below every `per_tx_cap` of the same asset in its rule, and a
  classic asset and its Stellar Asset Contract address on that network count
  as the same asset.
- The profile and governance reference states when an MCP server holds the
  audit writer that `profile reset-window-state` needs. The concepts page
  documents the `rate_limit` criterion with its fields, its shared count per
  profile and window, and when a call counts and stops counting. The security
  internals page states the same shared count and counting. The concepts and
  profiles pages name the code each surface reports when the policy fails its
  initial load or its reload before the send. The profiles page names the codes
  for a native key in `[cross_check_thresholds]` and for a failed read or send
  at the primary endpoint. It also names the commands that read
  `classic_fee_per_op_stroops`.
- A payee that omits `expires` from an MPP challenge or sets it more than six
  minutes ahead is not supported. `stellar_agent_mpp::limits::MAX_CHALLENGE_LIFETIME_SECS`
  is 360 seconds.
- The policy window-state lock file is `policy-state-<digest>.lock` in the
  policy-state directory; stop every wallet process before upgrading, so no
  process of an earlier build holds the earlier lock file. `window_lock_path`
  takes the keyring entry; `PersistedWindowStore::at_path` and
  `WindowStoreLock::acquire` require the `test-helpers` feature;
  `PersistedWindowStore::resign` takes the profile; `PersistedWindowStore::path`
  is public.
- `friendbot_funding_request` in the test-support testnet helpers returns
  `FriendbotRequestError`. Its `DeadlineElapsed` variant reports a deadline
  that expires before the first attempt, so no request starts.
- A timelocked smart-account submission checks the simulation response after
  the ledger witness, as the ordinary submission does. An erroring simulation
  with an unreachable secondary RPC refuses with
  `smart_account.ledger_witness_unavailable`, and one simulated above the
  witnessed pair refuses with `simulation.divergence.ledger_skew`.
- `audit acknowledge-outbox-loss` acknowledges a loss of a keyed audit outbox
  under owner state. Without a loss it refuses with
  `audit.outbox_loss_not_found` before any write.
- `stellar_sep43_sign_auth_entry` decides each `transfer`, `transfer_from`, `approve`, `burn` and `burn_from` the signing account authorizes in the entry's invocation tree under the `stellar_pay_commit` rule, with the contract asset, the exact quantity and the recipient. A transfer that rule refuses is not signed.
- The tool admits those payments and its own rule's count to the policy windows before it loads the signer. A signer or signing failure keeps them, and each call charges again.
- A call in the tree the wallet cannot value needs `allow_opaque_signing = true` on the tool's rule. An approval requirement refuses with `policy.approval_required_unsupported`, and a profile signer that is not a G-strkey refuses with `policy.engine_required`.
- The preimage passes the SEP-43 input checks before any account read, and its `opaque_payload_signed` row carries the allowed payment legs.
- `stellar_agent_sep43::signing::validate_soroban_auth_entry` runs the `signAuthEntry` input checks without a signer.
- Bind canonical transaction authorizations to their stored intent, exact envelope, operation, and previous attempt.
  Reread claimable balances during canonical resolution.
  Refuse a canonical intent prepared under a different signed policy.
  Keep consented intent operations resumable through their execution window after the waiting window closes.
  Persist optional authorization lineage under store wire version 17, retaining compatibility with legacy records.
  Canonical slot creation remains internal; command and tool preparation continues to use envelope slots.
- Stage canonical classic preparations with full intent bindings and retained
  audit decisions. Validate authenticated intent handoff, preserve legacy
  envelope behavior, and distinguish claim reread outages from intent changes.
- Contributors add changelog entries in separate files under `changelog.d/`.
  Release preparation folds these entries into the released section.
- Native balance criteria count the current network's native asset contract and
  use checked debit and fee arithmetic. The policy engine refuses negative or
  malformed native facts with `AccountingInvalid` and overflow with
  `AccountingOverflow`; the CLI and MCP server surface both as
  `policy.engine_required`.
- Every classic prepare in the MCP server (pay, claim, create account,
  trustline) selects the fee and runs the fee-cap check before policy
  evaluation, so a request that policy would deny can return a fee-cap or
  network refusal first.
- The durable store exposes a strict native reservation projection and rechecks
  checked floor facts under its mint lock. Missing legacy amounts and ambiguous
  Soroban zeros refuse floor use while lifecycle and recovery remain available.
  Public payment paths still refuse configured floors until observed reads and
  retained-history coverage are supplied. No stored format or migration changes.
- The CLI verbs `pay`, `claim`, `trustline` and sponsored `accounts create`
  on mainnet now prepare a canonical record: the lasting intent, the policy
  decision and the envelope built at preparation. The confirmation shows the
  intent. After it the verb rebuilds the envelope with the account's current
  sequence, the fee the `--fee` choice gives now, a new deadline at the
  earlier of 120 seconds and the last second before the end of the
  approval's execution window or the policy decision's authority, and a
  fresh oracle check, then mints the authorization inside the attempt's
  begin. A slow confirmation no longer refuses with `deadline_elapsed`, and
  a refused begin leaves no authorization.
- A business id whose record holds an exact envelope keeps that envelope: the
  verb signs the stored transaction and never rebuilds it.
- A rebuilt claim whose balance no longer matches the stored intent refuses
  with `simulation.divergence` before any signature.
- After a canonical send the inbox approval stays unconsumed until the
  operation ends or its execution window passes; `tx status` then records the
  consumption.
- A published consent of a canonical record, on `approve --id` and at the
  confirmation, now completes as a consent to the stored intent.
- `approve list` puts `Consumed` and `Rejected` tombstones in `resolved`, with the same entry shape and `kind_name` distinction. `pending` holds only non-tombstones; table output groups tombstones under `Resolved`.
- CLI `balances` and MCP `stellar_balances` report `asset_type` as `native`, `credit_alphanum4`, or `credit_alphanum12`. Credit assets carry `code` beside `issuer`.
- Recovery releases held funds when two endpoints confirm a transaction was
  never included across its full validity window. It checks the transaction
  again after saving the completed ledger scan. Accounts missing from both
  endpoints can use this recovery path.
- Mainnet claim and trustline approvals now enforce consent delivery
  evidence. A request reserves its evidence slot before it is shown, and
  its consent records delivery facts. A commit refuses consent without
  exact delivery. A live claim or trustline grant without delivery facts
  blocks new requests of every enforced kind in its scope until it ends or
  is revoked. A request pending from before the upgrade whose scope holds
  no consent evidence refuses approval with `audit.outbox_evidence_unusable`
  and the reason `consent evidence not initialized`, and must be prepared
  again. A scope whose evidence holds a migration pin that no live grant
  adopts refuses every request, a fresh one included, with the reason
  `unresolved migration pin`.
- A CLI confirmation of a canonical intent request of an enforced kind
  compares the approval with the intent digest its entry binds, and
  completes its consent through the intent verifier.
- Add capability-gated CLI consent admission and authenticated publication,
  preserving exact queued references and same-grant recovery. Production
  capabilities remain disabled pending complete route and lifecycle integration.
- The wallet releases consent evidence only after an authenticated revocation
  or the final termination of its operation. Integrated admission, recovery,
  and CLI revocation retry the release. Every Approval mint, claim,
  consumption, and signing expiry check of an enforced kind uses the fresh
  persistent evidence floor. The production capabilities stay disabled.
- Add capability-gated consent admission and authenticated publication to both
  approval inbox listeners. Every inbox response shows a value attestation only
  after its verified direct delivery commits. Production capabilities remain
  disabled.
- Mainnet payment and account creation approvals now enforce consent
  delivery evidence. A request reserves its evidence slot before it is
  shown, and its consent records delivery facts. A commit refuses consent
  without exact delivery. A live payment grant without delivery facts
  blocks new requests of every enforced kind in its scope until it ends or
  is revoked.
  A payment or account creation request pending from before the upgrade
  refuses approval with `audit.outbox_evidence_unusable` and the reason
  `unresolved migration pin`, or `consent evidence not initialized` when
  the scope holds no consent evidence. In that second case a new request
  initializes the evidence, so the payment must be requested again.
- A testnet `trade` or `vault` refusal that requires approval names only
  the approval requirement. It no longer points to the MCP server, which
  has no approval path for either verb.
- Integrated consent admission proves its owner scope ready from stored
  state. It refuses while a sibling profile shares the scope's audit
  coordinates, a profile file or the profiles directory cannot be read, or
  the verified window holds a live consent of an enforced kind without
  delivery facts. A migration pin that matches a live grant's queued
  reference is adopted; any other pin keeps refusing. The production
  capabilities stay disabled.
- Mainnet x402 payment approvals now enforce consent delivery evidence, for
  both the plain and the authenticated x402 tools. A request reserves its
  evidence slot before it returns the approval, and a payment call refuses
  consent without exact delivery before it mints the Soroban intent. A live
  x402 grant without delivery facts blocks new requests of every enforced
  kind in its scope until it ends or is revoked. An x402 request pending
  from before the upgrade refuses approval with
  `audit.outbox_evidence_unusable` and the reason `unresolved migration pin`,
  or `consent evidence not initialized` when the scope holds no consent
  evidence. With this change, all four approval kinds enforce consent
  delivery evidence: payment, which covers account creation, claim,
  trustline, and x402 payment.
- A pull request into `mainnet-write` that changes only documentation skips
  the `ci.yml` build and test jobs. The new `changes` job decides with
  `.github/scripts/classify-docs-only.py`, which prints `docs_only=false`
  for every other event, base, or path, and after any error.
- On such a pull request the new `docs-tests` job runs the tests that read a
  documentation path, in both feature states, and checks every listed package
  with `cargo check --all-targets`. The registry `.github/docs-tests.tsv`
  lists the tests, and `.github/scripts/check-docs-reads.py` fails on a
  documentation read that the registry does not cover.
- Documentation now describes the version 2 policy additions as the loader
  and evaluator enforce them. The skill policy reference covers unlisted
  recipient modes, total budgets, balance floors, and memo bindings. The
  profile guides state that each `profile sign-policy` starts a new total
  allocation and that `profile reset-window-state` keeps total-budget usage.
  They state that a matched balance floor refuses a payment with
  `account.unread` on the shipped CLI and MCP payment paths. Memo bindings are
  documented beside SEP-29, and the skill troubleshooting reference lists the
  six refusal codes of the version 2 additions. Mainnet pages distinguish
  Allow, which signs without an approval, from RequireApproval, which needs
  one. The `minimum_reserve` description names the CLI commands that count the
  envelope fee. It states that a balance equal to reserve plus margin passes
  and that the paired MCP commit check counts the encoded fee during
  preparation.
- `fees stats --rpc-url` with `--profile` follows the shared endpoint rules.
  Without `--profile`, it takes an HTTPS URL without credentials. MCP
  `stellar_fee_stats` accepts `rpc_url` only when its scheme, host, and port
  match an endpoint the profile configures; other values refuse with
  `invalid_params`. No fixed host list applies.
- `profile rotate-audit-key`, `audit reanchor`, `audit bind-carriers`,
  `audit acknowledge-outbox-loss`, and `audit verify` report a keyring refusal
  on the tip anchor or its companion entries under its `auth.*` code, such as
  `auth.keyring_platform_error`. Another failure on that state keeps its code.
  When `profile rotate-audit-key` refuses at the anchor write it owes, the
  message says that the audit key was not rotated and names the command to
  rerun.
- `auth.enrolled_identity_unusable` names the remedy for its reason. A source
  mismatch names the enrolled signer address to pass as the source. On the
  CLI, it names the verb's source flag: `--source` on `pay` and `claim`,
  `--from` on `trustline`, and `--sponsor` on `accounts create`. A missing
  or malformed record names `profile enroll-signer --repair-identity`, and an
  unbound signer or a rotated owner names `profile bind-signer`.
- On mainnet, `stellar_create_account`, `stellar_trustline` and
  `stellar_claim` now store the lasting intent under the business id. Under
  an approval requirement the approval binds that intent's digest; under
  `Allow` no approval record opens.
- Their commits look the business id up, rebuild the envelope from the stored
  intent with a fresh sequence, deadline and oracle witness at the prepared
  envelope's fee per operation, and sign under the stored record's approval
  or a fresh policy decision. The deadline is the earlier of 120 seconds
  after the commit and the last whole second strictly before the end of the
  authority: an approval's execution end, or a policy decision's governing
  end; a successor's deadline also stays before the record's execution end.
  The resolver refuses a canonical envelope whose deadline does not lie
  before that end. The `nonce`, `expires_at_unix_ms` and `envelope_xdr`
  arguments are optional on that route and play no part, so a commit after
  a server restart proceeds.
  A lasting argument other than the stored intent's refuses with
  `operation.business_id_conflict`, and a claimable balance that changed
  since the preparation refuses with `simulation.divergence`.
- An operation recorded with its exact envelope and every call off mainnet
  keep the envelope route, which answers an omitted `nonce`,
  `expires_at_unix_ms` or `envelope_xdr` with the tool's fixed argument
  refusal.
- On mainnet, `stellar_pay` now stores the lasting payment intent under the
  business id, as the other three classic tools do. Under an approval
  requirement the approval binds the intent digest, and a retried
  preparation recovers the same approval nonce. A retry after a crash before
  the first approval record opened queues a new entry over the decision's
  whole lifetime, and its consent admits the payment on either route. A
  crash after that record's reservation and before its inbox entry ends the
  business id with `approval.not_found`; prepare again under a new one.
- `stellar_pay_commit` on mainnet rebuilds the envelope from the stored
  intent with a fresh sequence, deadline and oracle witness, at the fee per
  operation of the envelope the preparation returned, so it proceeds more
  than 120 seconds after the preparation and after a server restart. The
  deadline is the earlier of 120 seconds after the commit and the last whole
  second strictly before the end of its authority; a successor's deadline
  also stays before the record's execution end. Its `nonce`,
  `expires_at_unix_ms` and `envelope_xdr` arguments are optional on that
  route. A source, destination, asset, amount or memo
  other than the stored intent's refuses with
  `operation.business_id_conflict`, also after the payment was sent.
- On mainnet one payment has one record per business id, and its first
  preparation decides its kind: `stellar_pay` stores the intent, a toolset
  preparation the exact envelope. Either route resumes that record.
- A toolset commit, a direct commit of a record with its exact envelope, and
  every payment off mainnet keep the envelope route and its 120-second
  nonce lifetime. A toolset commit of a `stellar_pay` record signs only an
  envelope of its stored intent; any other refuses
  `operation.business_id_conflict` and sends nothing. The envelope a mainnet
  `stellar_pay` preparation stores carries the earlier of 120 seconds after
  the preparation and the last whole second before its decision's end. A
  toolset commit of a direct-first payment signs that envelope unchanged
  while the authority it adds outlasts the stored deadline; an authority
  that ends sooner refuses with `network.mainnet_authorization_refused` and
  sends nothing, and a direct commit of the record completes it. On the
  envelope route an omitted `nonce`, `expires_at_unix_ms` or `envelope_xdr`
  answers the tool's fixed argument refusal, and a present value, empty or
  zero included, keeps its own refusal.
- Add capability-gated consent admission to the six MCP approval producers.
  When enabled, payment, account creation, claim, trustline, and both x402
  tools reserve the committed record's evidence slot before they store an inbox
  entry or return an approval block. Production capabilities remain disabled.
- The policy window store writes format version 18, which carries an
  authenticated native coverage marker. Builds that read at most version 17
  refuse the file. Retention and a window reset keep every value-holding or
  fee-holding authorization without a release row, and a reset keeps both
  admissible floors. The first write that sets the marker raises the
  close-time floor 300 seconds past the store clock.
- The native floor projection refuses with `account.unread` when the store
  file or its marker is missing. A legacy claimed authorization without
  amounts keeps floor use refused on its profile; a new profile is the remedy.
  A floor that passes still refuses with `account.unread` on every public
  path.
- A matched `balance_floor` on a mainnet classic action reads the operating
  account after a readiness check and counts its retained native reservations.
  The CLI `pay`, `claim`, `trustline`, and `accounts create` verbs, the MCP
  claim, create-account, and trustline tools, and signing resolution use these
  facts, so a breach refuses with `account.floor_refused` and an old read with
  `account.stale`. A floor that passes still refuses with `account.unread`,
  because retained history cannot prove that it counts every native
  obligation. MCP `stellar_pay` and the x402 tools keep refusing configured
  floors with `account.unread`.
- Account denials keep their codes under a policy authority at signing
  resolution, and accounting errors of a mainnet evaluation keep
  `policy.accounting_invalid` and `policy.accounting_overflow` on the CLI and
  MCP paths and at classic signing resolution.
- A mainnet `balance_floor` that passes now admits the action when the window
  store carries its native coverage marker and the balance read lies past
  both admissible floors. The mint checks the floor again under its lock with
  the action's amounts: when native exposure committed after the read takes
  the balance below the floor, the action refuses with
  `account.floor_refused`. Without the marker the floor still refuses with
  `account.unread`.
- MCP `stellar_pay` and `stellar_pay_commit` read the operating account and
  its reservations for a floor on mainnet, and the commit reads them again.
- A mainnet MCP pay, claim, create-account, or trustline commit refuses with
  `account.unread` when the preparation tool's rule carries a
  `balance_floor` and the commit tool's rule carries none, or a lower one.
  Put the same floor on both tool names.
- Both mainnet x402 tools read the enrolled payer before their preparation:
  under a `balance_floor` with its reservations, and under a
  `minimum_reserve` alone as a bounded account read. A reserve rule no longer
  refuses with `policy.engine_required`.
- A mainnet x402 payment on the native asset contract records its amount as
  a native debit. The resolver refuses an amount above the 64-bit range with
  `policy.accounting_overflow` when it records the debit. Such an amount
  always needs the cross-check witness, which the resolver checks first; a
  call without one refuses there.
- When the resolver refuses an x402 payment with an accounting refusal, the
  x402 tool result carries `policy.accounting_overflow`,
  `policy.accounting_invalid`, or `policy.approval_required` in place of
  `network.mainnet_authorization_refused`.
- The policy summary describes a mainnet x402 floor as a funding condition;
  off mainnet such a floor still denies every call.
- Give ordinary wallet tests and child processes owned, marked storage with filtered wallet settings. Strengthen refusal, path, MCP protocol and child diagnostic assertions, and label explicit native acceptance routes separately from fixture storage. The manual testnet workflow gains a `keyring` input, headless by default, that selects the platform keyring for the declared native routes.
- Recovery resumes its two-endpoint ledger scan across bounded runs, starting
  from the authenticated record of the ledger recorded before the payment was
  exposed. A pruned ledger or a missing starting record stops the scan with an
  explicit reason, and a configuration change restarts a stopped scan.
- Coverage measures feature-off and feature-on in two parallel jobs,
  `coverage (feature-off)` and `coverage (feature-on)`. The required `coverage`
  check passes only when both jobs succeed and both reports pass their floors.
- Pushes to `mainnet-write` and `main` run the Coverage workflow and seed its
  caches. Rust caches in CI and Coverage save on push runs only. The
  stellar-cli caches save on push and schedule runs only.
- Each coverage report carries the run attempt in its artifact name, so the
  `coverage` check reads only reports of its own attempt. After a failed
  download, a maintainer reruns all jobs.
- The changelog guard refuses a sync merge whose `CHANGELOG.md` differs from
  the clean three-way merge and names only the maintainer remedy.
- `ToolsetGrant` keeps its capability and destination private behind the
  `capability()` and `destination()` accessors. Deserialization and
  `ToolsetGrantStore::insert` refuse a `sign-payment` destination that is not
  a canonical G account or M address.
- Production dispatch and targeted transaction status now run the bounded outcome driver of `recover_outcomes` once per call.
  The driver applies the runnable filter before the four oldest attempts, so isolated, exhausted, live-lease, and future-due attempts send no recovery request.
  Each reached attempt reserves one of sixteen runs with a 20-second lease, stores a contextual stop with automatic backoff, or commits a checked decision in the same call.
  A store refusal of the reservation, the release or stop, or the decision write returns `RecoveryError::Context` with the store root code, the verified progress of the selected attempts, and `; decided: N`.
  `recover_sequences` keeps its signature and returns the driver's report, with per-attempt results, evaluated counts, and selection of attempts that hold a matched release.
  The public `OperationStatus::recovery_snapshot` is removed; `outcome_snapshot` selects attempts with a matched release as well.
  The legacy sequence collector, its health refresh, and its saved-upper target veto are removed; shared requests stay at four per call.
  Targeted status acquires the audit writer at most once after reconciliation and shares it with recovery, accounting delivery, and receipt repair.
  Status still makes its separate diagnostic lookup outside the recovery budget; its failure can replace the returned answer while committed recovery state persists.
  Failed identity or health prefixes leave attempts unchanged and are not bounded by the run cap; structured CLI and MCP recovery reporting remains deferred.
  `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge` records an accounting acknowledgement, not chain proof or permission for a successor.
  No chain-proof command or retry flag resolves high account sequences, exhausted runs, or unusable records.
- Submission receipts keep the muxed destination of a transaction with several payment operations and list each payment operation's destination when they differ. Receipts rebuilt from a reservation, an accounting expiry, or a committed decision keep it. Window state with destination fields uses version 14 and keeps that committed floor.
- Recovery of an uncertain mainnet payment requests one ledger per history
  call and reads a compact health answer. A read that cannot prove
  non-inclusion reports a typed reason with the endpoint, the method and the
  missing evidence, and the debit stays held.
- Refusals of spending state that no verb recovers now end with "No verb
  recovers such state; create a profile under a new name." This covers
  `policy.window_state_unverifiable`, `policy.window_chain_unverifiable`, a
  window-state generation mismatch, and a window-state store whose tag or
  content does not verify.
- The `stellar_toolset_invoke` tool description now states that on mainnet
  only the exact `stellar_pay` and `stellar_pay_commit` actions run, after
  setup, and every other action refuses.
- Add the public `RecoveryError::Context` variant for authenticated sequence progress and bounded receipt repair diagnostics while preserving refusal codes.
- Transaction status uses authenticated recovery results for managed classic
  mainnet attempts and reports UNKNOWN when validated evidence is unavailable.
  It sends no additional transaction lookup for these attempts. Unknown
  submission errors include targeted-status guidance and a checked retry time
  or a typed reason that the time is unavailable.
- Upgrading: a `v0.1.0-alpha.13` build cannot open a profile's audit log once this build has written to it. The first keyed open writes an `audit_entry_tags_started` row, and `audit bind-carriers` writes an `audit_carriers_bound` row; alpha.13 knows neither kind.
- The MCP server's `profile.mainnet_requires_explicit_profile` message names the selection source and `stellar-agent-mcp --profile <name>`, and leaves out the requested name. The CLI message for the same refusal names the profile.
- A testnet classic envelope carries no time bound, so a testnet commit that reserved spending keeps its reservation open after a reported `SUCCESS`. `tx status` answers `chain_status: SUCCESS` with `record.reservation_open: true` until `tx receipt clear <ENVELOPE_HASH> --acknowledge --acknowledge-unbounded`. A commit that reserved nothing answers `record.reservation_open: false`.
- On mainnet, a recovery decision runs once the host clock is at least six seconds past the envelope's maxTime. It needs identical answers from the primary endpoint and the oracle, and it takes the profile's audit writer. While an MCP server holds that writer, a CLI `tx status` answers `chain_status: UNKNOWN` with `recovery.refusal.code: audit.chain_key_unavailable`.
- A commit on mainnet follows the stricter decision of its own rule and its preparation's rule. On testnet the commit's own rule alone decides, so a commit rule needs its own `decision = "require_approval"` to require an approval.
- `profile enroll-signer` writes `[mcp_signer_default].account` before the keyring entry. After a refused keyring write, a re-run with the same seed completes the enrollment.
- `profile enroll-signer` and `pool init` change only their own keys, and they write the whole profile file again with keys sorted within each table and comments dropped.
- Each `balances` entry carries `asset.asset_type`, which is `native` for XLM or the asset code, such as `USDC`, and a trustline adds `asset.issuer`.
- Signing a policy leaves the installation pin at its old sequence until the first CLI value verb or MCP server start moves it. A `profile enable-mainnet --check` before that reports `total_budget_usage: null` with `policy.total_epoch_stale`. Sign, restart the MCP server, then run the check.
- No wallet command deletes a profile. Retire one by moving its funds out, stopping its processes, and deleting its files and keyring entries, the policy pin and the enablement nonce together. The keyring holds the only copy of the pool master seed, so deleting it gives up the channel accounts and their sponsored reserves.
- Policy loads that only compare the policy pin share the policy-state lock.
  A load takes the lock exclusively only to advance the pin, and compares the
  pin again under that lock before it writes. A load that cannot take the
  required lock through its retries fails before it checks freshness. A
  writer causes this, and so does a reader when the load must advance the pin.
  The mainnet approval surfaces then answer `approval.presence_policy_busy`,
  and the remote approval listener answers a retriable `503` `store_busy`.
  Other policy callers keep their own codes. A signed-origin login, consent
  assertion, or rejection takes the lock shared, and a revocation takes it
  exclusively, before it consumes its challenge. Each holds that one guard
  until it answers, and a revocation writes its durable record under it. Its
  busy answer leaves the challenge, the counter, the session, and the entry
  unchanged. No busy answer
  grants a session, a consent, or a pin change. The lock does not order edits
  of the policy file. A rolled-back policy answers busy while the lock is
  busy, and its rollback refusal once the lock is free. A login or consent
  refused after its assertion verified needs a fresh ceremony.
- Toolset grant writers and installers now coordinate through advisory locks.
  Every grant insertion and revocation holds an exclusive lock on a sidecar of
  the grant store, so concurrent `approve`, approval UI, and outbox-loss
  recovery writes no longer lose or resurrect a grant. The gated toolset
  resolver holds the toolsets lock shared and the grant lock while it looks for
  a grant, and releases both before it queues a first-invoke approval. A held
  lock refuses outbox-loss recovery with `approval.writer_locked` before it
  revokes anything. The resolver and the grant writer return the library
  result `toolset.coordination_busy`. An MCP toolset payment call answers it as
  that business code. An MCP toolset rule-creation call nests it in an internal
  error whose message starts with `toolset.enforcement_error:`, and `approve`
  nests it in the detail of `approval.grant_persist`.
  Existing grants keep matching, and the resolver returns the verified grant's
  identity and stored expiry. A library recheck verifies that exact grant and
  installation under shared locks, creates no file, and never renews expiry.
  Its library results are `toolset.grant_invocation_mismatch`,
  `toolset.coordination_busy`, `toolset.coordination_unavailable`,
  `toolset.grant_changed`, `toolset.grant_expired`, and
  `toolset.io_error: clock_unavailable` for a clock failure.
- `stellar_toolset_invoke` compares its `toolset` and `action` arguments
  exactly as sent, at the server's halt check and in routing. A name that
  differs only by an escape sequence or a control character no longer reaches
  the tool its display form names; it answers `toolset.not_installed` or
  `toolset.unknown_action`, and a halted profile refuses it as an unknown tool.
- Window files use wire version 12.
- An operator clear and an accounting expiry keep a total debit counted. A
  checked failure or non-inclusion releases that attempt's total debit once
  and keeps its fee charged.
- A reservation that its writer cancels before the signed bytes leave the
  process releases its total debit. Any other cancellation keeps it counted.
- Every spelling of one asset, such as `native` and its asset contract,
  counts against one total-budget allocation.
- Final total-budget charges fold into per-policy sums after one week. Their full amount remains charged through restart and reset.
- `stellar_sep43_sign_transaction` and `stellar_sep43_sign_and_submit_transaction` decide each payment of a transaction under the rule of its payment tool, with the signed asset, amount, recipient and memo. A payment that rule refuses or escalates is not signed.
- Both tools admit the payment usage to the policy windows before they load the signer. A signer, signing or send failure keeps it, and each sign-only call charges again.
- An account merge, except another account's merge into the wallet account, and a signer, master weight or threshold change refuse with `policy.deny.unsizable_value_effect`. Offers, pool deposits, sponsorship, wallet clawbacks and contract calls the wallet cannot value need `allow_opaque_signing = true` on the tool's rule.
- A fee the wallet account pays passes the classic per-operation cap, and a resource transaction's full fee passes the contract transfer fee cap.
- A negative operation amount, a resource fee above the transaction fee, and a text memo that is not UTF-8 on a valued transaction refuse with `sep43.invalid_xdr`.
- `opaque_payload_signed` rows of the sign-only transaction tool and the pending rows of the submitting tool carry the allowed payment legs.
- `per_tx_cap` and `approval_above` refuse or escalate a debit sum beyond the representable range.
- Refuse overflowing period, total, and unlisted budget sums with the governing limit's denial code. Exact-cap use remains allowed.
- Add ordered authorized accounting batches, a first-rule opaque-signing consent query, and optional value legs on signing audit rows. Existing signing callers retain empty legs.
- `stellar_sep43_sign_transaction` and `stellar_sep43_sign_and_submit_transaction` count an operation of another source account only when that account's signer set lists the wallet key, at any weight. Each call reads those signer sets once over the profile's RPC endpoint, and a read failure refuses with its own `network.*` or `protocol.*` code.
- Operations of an account that does not list the wallet key add no payment, opt-in requirement, refusal, window charge or audit leg. Negative amount fields refuse for every source, and fee ownership is unchanged.
- An approval still covers the complete envelope: a transaction of two operations with one counted payment keeps `policy.approval_required_unsupported`.
- `stellar_agent_network::account::fetch_account_signers` is public, and `stellar_agent_core::policy::transaction_effects` adds `transaction_source_candidates` and `transaction_effects_for_sources`.
- Toolset payments no longer force per-payment approval under an Allow policy.
  Exact payment preparation and commit actions support enabled mainnet profiles,
  compose the outer and routed policies, and retain first-invoke grant checks.
  Required consent keeps its original recovery interval; rule creation still
  requires its existing approval and remains excluded on mainnet.
- On a mainnet profile, a payment to an unlisted recipient beyond the
  `unlisted` budget's per-payment or rolling bound requests a per-payment
  approval instead of failing with `policy.deny.unlisted_budget_exceeded`.
  The approved payment counts in full, and every cap, rate limit, and total
  budget still applies. Other networks keep the denial.
- Every spelling of an unlisted budget's asset, such as a classic asset and
  its asset contract, counts in one budget, including rows an earlier build
  stored.
- An unlisted budget sum that overflows refuses with
  `policy.accounting_overflow`, and a negative stored amount with
  `policy.accounting_invalid`. A mainnet authorization under policy authority
  that finds the budget spent refuses with `policy.approval_required`.
- The spending summary states `unlisted_exhaustion = "approval"` on mainnet.
  Its largest unlisted payment is the hard maximum available with approval,
  which neither unlisted budget bound limits, while the unattended bounds
  still keep the budget's window counter.
- Document mainnet approval beyond unlisted allowance bounds, continued hard
  limits, and the shared classic/SAC counter across re-signing and restart.
  Add fixture companions for the network split and durable alias history.
  Correct fixture descriptions of zero-digest loading and structured denials.
- Upgrading: on testnet, every signing `smart-account` verb, a rule reinstall through rule `0` included, needs a secondary RPC on a host other than the primary's. Set `secondary_rpc_url` in the profile, or pass `--secondary-rpc-url` to the verb. Without one the verb refuses with `smart_account.ledger_witness_unavailable`. `profile init` writes no secondary, so a `v0.1.0-alpha.13` testnet profile needs one before it reinstalls rules.
- Upgrading: once this build has written a profile's spending state, a `v0.1.0-alpha.13` build refuses the file, as not valid JSON or as a newer wire version. Its message advises `profile reset-window-state`. Do not run that reset with the alpha.13 build. The reset discards the upgraded state. This build then refuses the profile with `policy.window_chain_unverifiable`, which no verb recovers. Continue with a profile under a new name.
- Pending approvals record the subject kind `intent-digest` only for a mainnet payment, account creation, claim, or trustline prepared under a business id. Every testnet approval records `envelope-text`, which `approve status` reports as `binding: "legacy-envelope"`.
- MCP startup requires `approval_credentials` only when a signed policy has a `[mainnet]` table. The server starts on a mainnet policy without that table. Mainnet writes and `approve serve` still need `profile enable-mainnet`.
- Testnet approval escalation queues every supported address form.
- Testnet approvals refuse a clock reading before their creation without consuming the approval.
- `stellar-agent approve list` labels a spent x402 approval with its payment digest.
- `stellar_agent_core::approval::subject::verified_x402_subject` is public.

### Removed

- The `stellar-agent-mcp` executable target and its binstall metadata. The
  `stellar-agent-mcp` crate is a library.
- `SettledRow` and `ReceiptStatus::settled_row`.

- `compute_context_rule_proposal_sha256`, `compute_rule_proposal_digest` and
  `RULE_PROPOSAL_DOMAIN_TAG`; `rule_proposal_digest` replaces them.

- `ValidationError` loses the unused `ConfirmTtyRequired`, `ConfirmProfileNameMismatch` and `ConfirmInputUnavailable` variants and their `confirm.*` codes.
- The JSON bundle decomposer `decompose_bundle` and `parse_i128_arg`.
- The wallet TTL background task. Clock checks bound seed access and transfer;
  the wallet or signer owns the seed until disposal or drop.
- `LockedSeed::is_disposed`. Disposal consumes the `LockedSeed`, so no disposed
  value remains to query.
- `StellarRpcClient::signing_ledger_observation`.
  `StellarRpcClient::prepare_signing_ledger_observation` and
  `PreparedSigningLedgerRead::read` replace it.
- `DefiAdapterCtx::emit_value_action_submitted` in `stellar-agent-defi`. Every
  DEX and DeFindex submit refuses a context without a submission recorder, and
  the recorder writes no row for a reported success.

### Fixed

- Concurrent remote approval sign-ins wait up to two seconds for the credential
  store instead of failing as invalid assertions.
  A busy store returns a retriable response, and the page retries with fresh
  challenges up to three times.
- `approve gc --include-consumed` also removes consumed approval entries
  before their TTL ends, so they stop counting toward the store's entry cap.
  Plain `approve gc` removes expired entries only. The submission receipt keeps
  refusing a spent nonce after its entry is gone.
- The MCP server drains the audit outbox of every keyed writer it holds when
  it exits on client EOF, on SIGINT, or on SIGTERM on Unix. A consent, halt,
  or resume row queued while the server held the writer reaches the log at
  shutdown. A refused drain leaves the rows queued. After SIGINT or SIGTERM
  the server exits `0`. Thanks to @PrathaMesh3056.
- `smart-account execute` refuses an `--expect-rule-signer` value that is not 64
  hexadecimal characters at the argument parser, before any profile or key is
  read. The `validation.usage_error` envelope names the flag, never the value.
  Thanks to @PrathaMesh3056.
- The startup advisory scan reads the audit log without a writer. It opens one,
  with the profile's audit key, only to append a
  `sa_verifier_allowlist_advisory` row for a finding. A start without findings
  logs no warning.
- A Ledger signer-key mismatch on mainnet names the flag that supplies the account (`--source` or `--sponsor`), as the testnet path does.
- A file-backed store lock (approval, audit writer, window state, receipt, counterparty cache, MPP, pool initialization, headless keyring) is released when its guard drops, also while a process spawned by another thread still holds a copy of the descriptor. The next opener of the same store succeeds at once instead of reading the store as locked by another writer.
- Interrupted MPP writes leave the committed store readable or complete on the
  next read. State reset keeps authenticated records and closes unclaimed
  charges, and a keyring or file access error refuses it without changing
  anything. A repeated prepare of a challenge whose unclaimed record expired
  returns `mpp.challenge_expired`.
- Audit verification follows retained history through the authenticated
  `<log>.pruned` marker and reports a `pruned_prefix` warning with the first
  retained file and pruned-file count. Audit-key rotation re-signs the marker.
- SEP-43 `signMessage` documentation describes the SEP-53 prefixed digest and
  standard base64 signature. Both message tools produce the same signature bytes.
- CLI `pay`, `stellar_pay` and `stellar_pay_commit` accept the asset code as the
  amount unit for an issued asset and refuse any other label. The documented
  form `"100 TST"` with `TST:<issuer>` works.
- The `auth.signer_key_mismatch` message names the identity the signing key
  fails to match: `--source`, `--sponsor`, `--expect-rule-signer`, the
  expected signing account, the cached signing public key, or the keyring
  entry's account. Every context named `--source`.
- Testnet funding helpers retry transient Friendbot failures within bounded
  attempts and time. They accept already funded responses and report bounded
  failure details.
- Smart account signing checks both endpoints before it reads either ledger
  height. It reads the pair again when it is stale or disagrees, within the
  pre submit deadline. The two ledger tolerance and the expiry bound stay.
- A smart-account submission whose simulation ran more than two ledgers below
  the witnessed ledger pair re-simulates once, unsigned, on the same primary
  RPC within the same pre-submit deadline. Only a replacement outside the
  pair's range refuses with `simulation.divergence.ledger_skew`; a simulation
  above the range refuses without a re-simulation.
- Show the execution window in exact minutes and seconds on pending mainnet intent consent pages. Other pending pages show only the approval deadline. Label inbox countdowns as approve within.
- Disable all decision buttons after a final mainnet entry outcome or one-shot cancellation, with half opacity and a not-allowed cursor. Keep inbox cancellation retryable and prevent duplicate Cancel requests.
- Name trustline removal or addition and change in the detail headline, with the issuer in its own row.
- Label classic intent fees as caps per operation and contract payment intent fees as total caps.
- Use the wallet enrollment page's trimmed label as the passkey user name and display name on loopback and signed origins. The remote approval host's enrollment page keeps the user name operator.
- Refuse approvals revoked during the CLI presence ceremony before writing
  consent, and preserve the MCP protocol error channel for approval directory
  and initial inbox-open failures.
- An x402 retry no longer opens a second approval record, an authenticated
  message mint no longer uses an approval without its operation, and CLI or
  inbox presence no longer starts for a value approval without its durable
  record. On mainnet, the second x402 call reuses the first
  call's `business_id`; another `business_id` refuses with
  `policy.approval_consumed`.
- Approval refusals keep their own codes. A request changed after review refuses with approval.presence_changed, and a record of another kind refuses with approval.wrong_kind. Both inboxes answer a wrong-kind or inconsistent entry with HTTP 409.
- Retry full simulation queues within the path deadline while preserving signed limits and refusal reasons.
- Keep each request future of a busy-simulation retry on the heap, so the futures of the submission paths no longer grow by the size of the request.
- A classic CLI or MCP payment to a destination with a memo binding no longer
  fails with `policy.deny.memo_binding_mismatch` when it carries the bound
  memo. Policy evaluation keeps the kind and exact value of every classic memo,
  including an ID of zero and the full 64-bit ID range. Preparation checks the
  parsed memo, and signing and commit check the memo signed in the envelope.
- CLI help and MCP tool descriptions match the code. They state the mainnet
  refusals of the signing, vault, trade, and SEP-43 tools, and the mainnet
  admission of the classic commit tools. They name the approval proof fields
  each commit step takes and the codes a refused approval returns. They list
  every subcommand of `approve`, `audit`, `counterparty`, `profile`,
  `toolsets`, and `smart-account`.
- `toolsets run` help states that the command checks an action and does not
  execute the routed tool. `stellar_rules_list` states its fixed scan of rule
  IDs 0 to 49.
- `--profile` help states that a mainnet profile must be named with the flag.
  The `approve` help states the mainnet limits of `--open-by-operator`,
  `--no-open`, and `--remote`. The classic MCP tool descriptions state the
  account read a mainnet `balance_floor` rule adds.
- The concepts guide and the skill reference now state that an
  `approval_above` escalation makes CLI `pay` return `policy.approval_required`
  on testnet and run the passkey ceremony on mainnet. The mainnet consent
  sentences no longer limit the ceremony to the local browser, and Ledger
  signing needs the ceremony only under an approval requirement. The skill,
  its tool, CLI, security, and troubleshooting references, and the CLI
  rustdoc now describe the same consent paths and refusal.
- The enrollment prompt could start while a loopback listener was still open
  after the shutdown timeout. On that timeout, shutdown now aborts both server
  tasks and waits for both cancellations before the prompt starts.
- Mainnet success output from `pay`, `claim`, sponsored `accounts create`, and `trustline` echoes a supplied `business_id`.
- `profile enable-mainnet` lists policy hints only for missing or invalid settings and a sign-policy hint whenever the policy needs a signature.
- Readiness retries a `getLedgers` read that timed out or failed in transport, up to three attempts within the caller deadline, with pauses of 250 ms and 500 ms. Each refusal of the read keeps `network.endpoint_not_ready` and names the attempts made.
- The getting started guide now states that an MCP mainnet write signs
  without an approval under Allow and needs a verified approval under
  RequireApproval, as the server enforces.
- One invalid line on the MCP stdio input no longer ends the session. An empty
  line or a line that holds only `\r` is skipped. A line that is not a JSON-RPC
  message, or one over the 1 MiB line limit, is answered with a JSON-RPC
  `-32700` error without an `id`, and the server reads the next line, also
  before `initialize`. A line that is not a JSON-RPC message and holds a
  `method` the server does not know and no `id` is skipped without an answer.
  The session still ends at end of input or on a read error, and also when an
  answer cannot be written.
- The `minimum_reserve` criterion adds one base reserve for each trustline a call opens, so it refuses a trustline the network would reject for low reserve before signing. The trustline commands and SEP-43 signing read the trustline the call names, so removing a held trustline or changing the limit of a held credit trustline adds nothing. A trustline the account read cannot show counts as opened. In SEP-43 signing, each wallet-sourced pool share `ChangeTrust` with a nonzero limit raises the checked reserve by two base reserves, whether or not the wallet holds that trustline. The `stellar_trustline_commit` rule judges each wallet-sourced pool share `ChangeTrust` as its own trustline operation, with or without other operations, and one with a limit of 0 opens nothing. Its leg carries no asset, so an `asset_allowlist` on that rule refuses it with `policy.deny.asset_not_allowlisted`. The trustline commands judge the asset the transaction carries, the resolved `CODE:ISSUER`, whatever spelling the caller used.
- Accept muxed payment destinations in CLI and MCP payments, gated toolset payments, payment URIs, MCP balances, and MCP account resources. The transaction, signed policy decisions, and submission receipts keep the complete M address and its ID. A submission receipt carries no muxed destination for a transaction with several operations, a receipt rebuilt from a reservation, or an absent receipt rebuilt from a committed decision. A stored receipt repaired from a committed decision keeps its muxed destination. Approval pages, the approval inbox, and `approve run` show a muxed destination in full with its base account on a separate row, and `approve list` shows the base account in parentheses beside the address. Read ledger state from the base account and skip the SEP-29 lookup for muxed destinations. Refuse muxed addresses in account-creation and issuer fields with the field name and reason.
- Payment approvals now display retained envelope facts with structured memo details, preserve exact policy expiry through queueing delay, and bound mainnet signing authority by the captured decision end.
- Repeated payment preparation queued another approval nonce for the same payment.
  A retry of the same payment under the same profile, chain, verified policy, and operation now reuses the original approval nonce and interval.
  While its recovery binding is retained, a recorded expiry, rejection, consumption, or collection keeps its refusal, also after the clock moves backward.
  The binding is written atomically with the approval inbox.
  Recovery needs a verified policy. Without one, the forced toolset approval still queues an entry with no recovery binding.
  A payment approval under split rules ends at the earlier decision end, also off mainnet.
- The startup advisory names only rules without an `sa_context_rule_deleted`
  row in the local audit log. A rule removed with `smart-account rules delete`
  produces no warning on any command for its revoked or retired
  verifier or for its pin record of eight-byte hash prefixes, and the advisory
  appends no `sa_verifier_allowlist_advisory` row for it.
- Paired policy checks stay on one private state, cache, and time frame, so
  concurrent requests cannot replace the window image between evaluations.
- On Windows, the checked receipt repair no longer refuses a receipt that is
  already current with `Access is denied. (os error 5)`. A repair after a
  crash or a repeated repair confirms the stored receipt durable and
  acknowledges its decision, as on Linux and macOS.
- CLI `pay`, the MCP payment tools, and the toolset payment actions refuse a canonical W muxed contract destination as they refuse a C destination. The code is `validation.contract_payment_unavailable`, or `validation.contract_payment_memo_unsupported` with a memo. The refusal comes before the keyring and any request. The CLI no longer initializes the keyring for such a destination. MCP no longer answers with an invalid-params protocol error.
- `audit verify`, `audit bind-carriers`, `audit acknowledge-outbox-loss`, and `audit reanchor` report a carrier refusal under its documented code instead of `internal.unexpected_state`. The codes are `audit.carrier_replaced`, `audit.carriers_unbound`, `audit.carrier_identity_unavailable`, `audit.carriers_busy`, and `audit.carrier_binding_incomplete`.
- An audit verb failure whose message starts with its own code, such as `audit.tip_anchor_unavailable` or `audit.outbox_full`, no longer carries the verb's general failure code ahead of it.
- A policy refusal raised while the policy engine loads, such as `policy.engine_selection_unsigned`, no longer repeats its code at the start of the message.
- An explicit MCP `fee` above `classic_max_fee_per_op_stroops` on `stellar_pay`, `stellar_create_account`, or `stellar_trustline` refuses with a `fees.percentile_exceeds_cap` message that names `fee`. The message no longer tells an MCP caller to lower the CLI flag `--fee`.
- On Linux, the MCP server sets `PR_SET_DUMPABLE` and `PR_SET_NO_NEW_PRIVS` on its initial thread before it starts any other thread. Every server thread inherits both flags. The initial thread and the runtime worker threads no longer run without no-new-privs.
- `profile enable-mainnet` refuses any set `STELLAR_AGENT_KEYRING_BACKEND` value with `network.mainnet_keyring_backend_unsupported` before the keyring initializes, in every mode. A non-platform backend that fails to initialize no longer surfaces as `profile.enable_mainnet_precondition`. A testnet profile refuses with `profile.enable_mainnet_not_mainnet` before the backend check and before the keyring initializes.
- `profile enable-mainnet` refusal messages name the failed check and its accepted form or cause. For example, `profile.enable_mainnet_not_mainnet` says "the profile's chain_id must be stellar:mainnet" instead of "chain_id". The `profile.enable_mainnet_precondition` details for `body_version`, `contract_transfer_max_fee_stroops`, `mainnet_table`, `nonce`, and `classic_max_fee_per_op_stroops` no longer stop at the check name. The `profile.enable_mainnet_profile_flag_required` and `profile.enable_mainnet_default_refused` messages name `--profile <name>` instead of "supply --profile" and "use a dedicated profile".
- The `profile init` next steps name the policy file to sign by its path, `policies/<name>.toml`. On mainnet, the signing step no longer calls the generated version 2 policy "the V1 policy file".
- The `profile init` total-budget prompt and the spending summary notes state the allocation rule per policy version. Signing identical version 1 bytes keeps the allocation, and every signing of a version 2 body gives it a new sequence, digest, and allocation. The text no longer says that signing the same policy body again keeps the allocation.
- `sign_policy.policy_file_unreadable` names `--file` only when the caller passed it. Without the flag, the message names the profile's policy file instead of "the policy file --file names".
- A repeated `tx receipt clear` on a submission recorded as `cleared_by_operator` refuses with `submission.not_clearable` and says the submission is already cleared by an operator. The message is the same whether or not a hold remains. It no longer says the submission is not cleared by an operator.
- `profile policy-check` accepts an unsigned version 2 body without `sequence`, as `profile sign-policy` does, instead of refusing it. An explicit invalid `sequence` and a `sequence` in a version 1 body still refuse.
- `profile policy-check` refuses a `[mainnet]` table on a testnet profile with `policy.mainnet_table_on_testnet` and exit code 65. Signing already refused such a body, and `policy-check` no longer reports it as valid.
- A crash between a committed recovery decision and the write of its receipt
  no longer leaves the receipt behind the decision. The next dispatch rewrites
  the receipt of every committed decision with the exact identity and failure
  code of its attempt, or names the missing fact. `tx status` and
  `stellar_transaction_status` run the same repair and report their result
  even when a repair fails. A repair keeps an operator clear and a consumed
  approval, and a refusal lists the repaired and the refused decisions.
- A browser that negotiated HTTP/2 with a signed-origin listener got `421 host_header_rejected` and could not sign in, approve, or enroll.
  The signed consent listener and the signed enrollment listener now offer only `http/1.1` over ALPN, so browsers send the `Host` header that the signed authority check reads.
  A client that offers only `h2` fails the TLS handshake.
  Testnet remote listeners keep their protocol list.
- A smart-account refusal names the contract error when the simulation
  reports it in a diagnostic event, for example
  `Error(Contract, #3221) [OZ:SpendingLimitExceeded]`. The code comes from an
  `error` event of the invoked contract or of a smart account the auth entries
  name. Without such an event the message carries the top-level error.
- A successor attempt whose predecessor has no attempt or no non-inclusion
  proof refuses with `recovery.retry_refused`. A successor under a linked
  authorization whose policy the current pin no longer names refuses with
  `policy_pin_mismatch` before admission writes anything.
- Tests, examples and repository scripts isolate wallet storage. Test builds refuse native storage outside explicit live acceptance entry points and resolve wallet overrides only inside marked sandboxes. Fixture temporary paths remain caller-selected.
- A `total_budget` allocation counts every debit of its signed policy across
  restarts, state refreshes, pruning, and owner resets.
- A policy with a different signed digest starts its total budget at zero,
  and an engine under a replaced policy cannot spend.
- An expired hold frees total-budget capacity only once a committed sweep
  removes it, so a clock rollback cannot revive capacity already reused.
- A multi-leg debit whose total-budget sum overflows refuses with a typed
  error.
- Total-budget guidance identifies the signed policy digest as the allocation boundary.
- The README and user guides state the MCP mainnet `allow` path, the default
  `mainnet-write` build feature, the MCP tools without `chain_id`, the policy
  gate coverage, and the conditions of the retained-intent reset messages as
  the code decides them. The CLI reference corrects the home domain bounds,
  the `list-rules` endpoint flags, the startup advisory exemptions, the DeFi
  pre-sign order, and the `init` next steps. The guides also state the mainnet
  approval witness and `business_id`, the balance floor refusal codes, the
  SEP-43 fee and credential coverage, the toolset and MPP refusal codes, and
  the audit outbox codes of `audit verify` and key rotation.

### Security

- Smart-account signing durably charges spending and count limits before the first signature. A failed re-simulation or send keeps the charge, and final submission binds to it without a second charge.
- A signing flow without a checked admission refuses with `submission.intent_record_unavailable`. A signing request or final transaction that differs from its admitted intent refuses with `submission.intent_binding_mismatch`.
- `smart-account execute`, timelock `schedule` and timelock `execute` refuse an unvalued call under a matching value rule without `allow_opaque_signing`, with `policy.deny.unsizable_value_effect`. Administration verbs and timelock `cancel` count against V1 rate limits.
- A window snapshot carrying a signed intent uses wire version 9, which older builds refuse. `profile reset-window-state` refuses while a signed intent stands.
- `smart-account list-intents` and the MCP tool `stellar_signed_intents_list` list signed intents without writing.
- `SubmitInvokeArgs::admission`, `TimelockScheduleArgs::submission_recorder` and `TimelockCancelArgs::intent_admission` are required. The public signing primitives and `sign_with_passkey_rule` take a `SigningGate`.
- Quorum signing runs as `plan_quorum_signatures` and then `sign_quorum_plan`, which signs exactly the admitted plan.
- The checked sizing methods of `PolicyEngine` refuse by default, and `NoopPolicyEngine` reports no applicable limit.

- Timelock signing validates SourceAccount invocation trees and refuses unsupported
  credential variants before any auth or envelope signature is produced.

- Receipt contents authorize no settlement audit rows. Accounting expiry
  persists a durable audit obligation with its accounting transition. Verified
  recovery delivers each obligation once per decision identifier in the
  retained audit history.

- Receipt status is display data, with settlement evidence marked unavailable.

- An approval on the local or remote inbox attests the request its page showed.
  The page carries a digest of the request, and approval refuses with
  `approval.presence_changed` when the pending request differs. Reload the page
  and review it again.
- A toolset install record carries a random install identity that its tag covers,
  and every first-invoke approval request and grant is bound to that identity,
  the package version and the package shasum. A request queued before a reinstall
  yields no grant the new installation honors, and the approval surfaces show the
  version, the shasum and the install identity. Install records and pending
  first-invoke requests of an earlier build need a reinstall and a new request.
  The gated resolver and `record_first_invoke_grant` refuse an attestation binding
  of another profile with `toolset.binding_mismatch`.
- Mainnet signing records a durable claim on its authorization before the signer
  runs. An authorization invalidated or expired before the claim is never signed.
  A claimed authorization keeps its spend counted until it is consumed or ages
  out of the spending windows. A signature returned after the authorization's
  lifetime is discarded.

- A committed rule approval is recorded as spent in the platform keyring before
  the install starts. Restoring an earlier copy of the pending approval store
  does not re-arm it: the commit refuses with `policy.approval_consumed`.
  Moving the clock back does not re-arm it either, and profiles that share the
  attestation coordinate serialize on one lock. When the spent record cannot be
  read or written, does not parse, is busy, holds 16 live approvals, or is past
  this approval's expiry, the commit refuses with
  `approval.spent_record_unavailable` and installs nothing.

- A rule proposal's digest covers the smart account, the network, the chain,
  every displayed field of the rule and its summary. The CLI, the local inbox
  and the remote inbox recompute it and show the proposal as inconsistent when
  it differs, and approval refuses with `approval.entry_inconsistent`. Rule
  proposals created by an earlier build show as inconsistent; propose them again.
- A keyed audit writer verifies the whole retained history at open and every
  keyed acquisition: every archive's chain, bridge and chain-root tag, the oldest
  file's start against the authenticated prune marker, and entry tags.
  A deleted, edited or substituted archive refuses value-moving verbs with
  `audit.history_unverified`. Audit readers refuse a retained history whose
  oldest file does not start at the zero seed or the seed its prune marker records.
- The memory lock of an environment or owner seed also covers the signing key
  built from it. The key lives in the same locked page, the owner ceremony clears
  its parsing buffer before it signs, and a wallet-backed signer signs without
  building a second key. The documentation states which copies the lock covers
  and which it does not.
- Uncertain submissions retain spending capacity through their execution bounds
  and accounting windows. Endpoint failure and absence do not create definitive
  failure audit records. Clearing untimed pending exposure requires an explicit
  recorded acknowledgement. A window snapshot carrying an exposure,
  accounting-expired or operator-cleared row, an accounting field or a
  submission anchor uses wire version 7, which older builds refuse.

- Clearing an untimed transaction needs both acknowledgement flags on every
  network and releases its hold whatever the endpoint reported.

- A reported success writes no submitted audit row; the pending row stays
  open, and the reservation counts through its accounting horizon.

- The receipt of an untimed hold that records a network answer keeps it
  through reconciliation. The clear row's `evidence` records an endpoint
  answer reconciliation did not record, `submission.reported_success` or
  `submission.retention_expired`. A clear stopped after its hold's release
  finishes on a re-run with both acknowledgement flags and writes no second
  row.

- Spending state authenticates its original network and refuses reconciliation
  under a different profile network. Legacy state without authenticated network
  history refuses automatic migration.

- No public function of a build without the `test-helpers` feature writes a
  pin the caller composes. The typed policy pin writer is internal to the core
  crate.
- Smart-account, timelock and multicall signing require an independent ledger
  observation before creating signatures. Missing or inconsistent evidence
  refuses the operation.

- An error, log event, MCP result, stderr line or HTTP response holds no value
  that a check refused, in any form: whole, redacted to a fragment, decoded to
  one byte, or inside a retained dependency error. The rule covers CLI
  arguments, MCP arguments, environment variables, configuration and wallet
  state files, keyring values, browser request bodies and the public function
  arguments of the published crates. Refusals state the check, the argument and
  the accepted form; stable error codes are unchanged. Simulation failures
  report a contract code and any known OpenZeppelin name, a recognized name
  alone, a host class, or a fixed fallback. The missing-rule refusal uses its
  fixed rule text. Endpoint diagnostics are omitted. Three dependency paths
  follow the same rule: an MCP tool argument that fails to deserialize answers
  `<tool>: the arguments have a missing field or a field of the wrong type or
  value`, a refused WebAuthn bridge body answers `{"error":"invalid_body"}`, and
  a non-overridable log filter keeps the rmcp events that format a client's
  message out of the log at every operator directive.
- Crate publication rebuilds every vendored contract Wasm file of the published
  commit from its pinned source with the pinned tools and compares the bytes
  before the registry credential is requested. A failed, cancelled or skipped
  rebuild stops the publication, and the publish job refuses a tag that moved
  after verification.
- Mainnet `pay`, `claim` and `accounts create` refuse `--secret-env` with
  `validation.mainnet_secret_env_refused` before the write context, any
  keyring read or any request, and sign with the enrolled seed in the keyring
  when no signer flag is given. An exported seed stays in the environment of
  the process for its whole life, so mainnet signing reads none. On Linux the
  CLI marks its process non-dumpable before the async runtime starts, so
  other processes of the same user cannot read its memory or environment or
  attach to it, and refuses to run with `wallet.process_hardening_failed` when
  it cannot. A CLI that cannot start its async runtime refuses to run with
  `wallet.runtime_unavailable`.
- Mainnet presence, the mainnet inbox, approval credential and operator
  enrollment, and passkey registration bind `127.0.0.1` and `[::1]` on the
  same port before any token exists, and refuse to start when either cannot
  be held, so another local account cannot serve a page under the wallet's
  `localhost` origin. Both listeners close together, also when either one
  ends unexpectedly. Each ceremony keeps its refusal code.
- Audit appends, drains and keyed writers refuse a lock file that is not the one
  the keyring records (`audit.carrier_replaced`), so replacing a lock file cannot
  let a stale drain erase an operator row queued after it. `audit bind-carriers`
  records the lock files and starts a new outbox generation.
- Errors, guidance, logs, MCP stderr and CLI output name the rejected argument,
  field, line, position or check without its value. This includes policy
  semantics, credentials and registries, endpoint URLs, configuration values
  and CLI usage diagnostics. A profile name that resolves to no profile is
  absent from the refusal and its log event.
  `ValidationError::MainnetRpcUrlRequired`, `X402Error::UnsupportedScheme` and
  `X402Error::UnsupportedNetwork` carry no rejected value. The V1 policy loader and
  `profile sign-policy` report a key outside the policy schema by its location
  and the keys accepted there, without the key. A profile, policy, halt-marker
  or registry syntax error reports its line and column. A seed or credential typed into the wrong
  place stays out of diagnostics.

- Classic mainnet envelopes built by `pay`, `claim`, `accounts create`,
  `trustline` and their MCP tools carry an on-chain deadline 120 seconds after
  they are built. The operator's consent covers it, the authorization expires
  no later than it, and the network refuses the signed transaction after it.
  A confirmation that completes after the deadline refuses with
  `network.mainnet_authorization_refused` (`deadline_elapsed`); run the command
  again for a fresh envelope. An MCP commit whose envelope carries no valid
  deadline refuses with `simulation.deadline_invalid`. On a mainnet profile,
  `tx receipt clear` on a sent `pending` or `ambiguous` receipt, a restored
  orphan included, without a time bound requires `--acknowledge-unbounded`
  beside `--acknowledge` and records the exposure in the clear row.
- The signer identity record names its profile, chain and owner, signed by
  the owner. Every signing path checks the record before it reads the seed,
  and refuses a signer bound to another profile; mainnet refuses a record
  without an owner binding. A seed without its record, as an interrupted
  enrollment leaves it, refuses on every chain.
  `profile bind-signer --owner-secret-env` binds an existing signer to its
  profile and pinned owner, and rebinds it after an owner rotation. Existing
  mainnet profiles need `bind-signer` once before they sign; testnet profiles
  with a version 1 record warn until the signer is enrolled again.

- Audit entries carry a keyed `entry_tag` derived from the profile's audit
  key. Once a log holds its `audit_entry_tags_started` row, keyed writers
  refuse an untagged tail (`audit.tip_anchor_mismatch`, reason
  `unauthenticated_tail`), `audit verify --profile` refuses it
  (`audit.entry_tag_invalid`), and the settlement, pin, signer-set, timelock,
  rule-id and pool readers stop at the writer's verified tip.
  `audit reanchor --acknowledge-unauthenticated-tail` quarantines such a tail
  and keeps it.
- The audit outbox drains only committed operator rows (consent, halt, and
  resume); a line past the commitment or of another kind refuses the drain.
  An unkeyed writer refuses a log that shows keying
  (`audit.chain_key_unavailable`).
- MPP checks the held state lock identity before publication, before each
  state-key rotation, and before and after counter writes. Guarded counter
  comparisons refuse stale writers and equal reservations and retain generation
  high-water marks across state-key rotation. Outside the documented Unix race
  limit in [MPP persistence](docs/maintainers/mpp.md#durable-state), a losing
  writer never overwrites or invalidates the winner's snapshot and counters.
  Inside it, a stale writer can overwrite a newer counter or snapshot, or
  replace the state key so that the winner's snapshot stops authenticating; a
  discarding reset recovers the store.
  A discarding reset keeps every valid counter, publishes above both counters,
  and proceeds under an absent or malformed counter.
  Reset refuses to carry an authenticated state file beside an absent or
  malformed committed counter or a malformed intent, and names the discarding
  reset. An adoption interrupted at intent one resumes on open. A publication
  under an absent committed counter completes when the intent names its snapshot.
  A discard interrupted before publication needs another reset. After publication
  under a malformed committed counter, recovery requires moving the state file
  out and resetting. The same recovery applies to an adoption interrupted again
  at generation two before publication.
- A smart-account Wasm pin authenticates the whole 32-byte code hash. A
  verifier or policy whose code shares only the first eight bytes with its
  pin refuses as drift, with or without the admission override flags.
- Signer and rule commands refuse a revoked or retired verifier at install,
  and every signing path refuses it under a rule pinned to that hash.
  No override flag admits either status. Raw wallet self-calls can reach
  admin entrypoints without manager install probes; signing still checks pins.
- Multicall values the encoded calls the transaction carries. A transfer from
  the smart account counts against value criteria and bundle caps. Other calls
  are unsizable under per-call value criteria unless `allow_opaque_signing` applies.
  Bundle caps keep their generic-call refusal. `minimum_reserve` requires an
  account view and fails closed in bundle evaluation.
- Passkey registration through the WebAuthn bridge validates the challenge
  the bridge issued, the page's exact origin, and the relying-party ID hash.
  It checks user presence and verification, and matches the posted credential
  ID and key against the authenticator's response. `credentials add-passkey`
  registers the passkey only after the operator types the confirmation code
  the registration page shows. It requires terminals on stdin and stderr.
  It refuses before the ceremony when the profile's keyed audit writer is
  unavailable. The `passkey_registered` row precedes the registry write.
- The keyring, software, and hardware signers refuse a mainnet payload bound to another signer key; the mainnet Soroban signing call rechecks freshness.
- Every admitted mainnet consent requires a fresh WebAuthn assertion with user presence and user verification from an owner-pinned approval credential. The commit witness verifies the retained assertion against the current signed policy.
- Owner readers refuse entries in the older base64 form and keep them unchanged.
  An installation that runs `profile rotate-owner-key` on v0.1.0-alpha.1 or
  v0.1.0-alpha.2 holds that command's generated owner seed at the owner coordinate.
  Builds from v0.1.0-alpha.10 store those bytes as a G-strkey.
  Treat that seed as disclosed, generate a new owner key offline, enroll it with
  `profile enroll-owner-key --force`, and sign the policy again.
  A `sign_policy.owner_key_mismatch` with your own seed identifies this disclosed
  seed case. `sign-policy` mismatch errors identify enrolled bytes by fingerprints.
- A window-state reset on an installation with mainnet enabled requires the
  pinned owner's seed in every build. Its audit row records the owner's
  signature over the reset, including the store digest and generation pair.
- The window state reset verifies the pinned owner's signature inside the store
  under its lock, so no caller of the store resets an installation with mainnet
  enabled without the owner. The signed statement binds a challenge the store
  draws for each reset, so a signature authorizes one reset of one store.
  A reset preserves nonce reuse checks and prevents a completed continuation
  from being repeated. Pruning keeps a settled authorization record while its
  approval can still be presented.
- Environment signing locks the seed's stable home before copying into it.
  Signing reads that home; disposal zeroizes before unlocking and freeing it.
  Mainnet environment signing records tolerated lock failures in the audit log.
- Queued operator rows are committed in the platform keyring. Removed or changed
  committed rows refuse the profile's keyed writers until `audit acknowledge-outbox-loss`
  records the loss and revokes decided approvals and toolset grants.
- Release and rehearsal builds restore and save no cache.
- Release signing, provenance, and publication wait for the vendored Wasm
  rebuild of the tagged commit, and a tag run of the vendored Wasm workflow
  passes only after that rebuild.
- No test feature reaches a release build, and release binaries are checked
  for test overrides.
- The Windows libsodium archive requires a matching digest pin.
- Release publication uploads only the archives `SHA256SUMS` lists, with
  matching digests.
- Release binaries build with the pinned toolchain.
- MPP replay checks match challenge identity at any later preparation time while
  its record is retained. A pruned-expiry watermark refuses challenges at or below
  removed expiries after a host-clock regression. An MPP state reset that
  discards history, or carries a snapshot the generation counter proves rolled
  back, raises the watermark to six minutes past the reset, so a challenge
  whose record it lost is refused while it can still be live.
- Operator registration validates a server-issued challenge, the exact
  origin, the relying-party hash, user presence and verification, and the
  posted credential id and key against the authenticator's response.
  Credential-store writes are serialized under a lock file, so concurrent
  enrollments and sign-count updates never lose an entry or lower a counter.
  Remote logins and decisions, and mainnet pending-approval commits, enforce
  the current credential authorization: removing a credential from
  `allowed_credentials` or removing its enrollment revokes its sessions and
  its uncommitted mainnet approvals. `approve operator enroll` and
  `approve operator remove` refuse a profile name that is not a safe file
  name with `validation.config_invalid`.
- No operator credential label that holds a control character is accepted
  or stored: the operator-enrollment server refuses it with `label_invalid`
  wherever the control stands, and `OperatorApprovalCredentialStore::enroll`,
  and with it `approve operator enroll` argument import, refuses it as
  invalid. The terminal confirmation prompt shows the label with every
  control or format character as a visible escape.
- Anchored audit appends refuse a file that grows beyond the writer's last
  append offset, including complete foreign rows and torn prefixes. The
  refusal latches under `audit.tip_anchor_mismatch` before writing a row.
- The audit writer refuses a row longer than 1 MiB with `audit.row_too_large`
  and never writes it. A rotation handoff is always its file's last entry, for
  keyed and unkeyed writers alike: a rotation retried after a failed rename or
  a failed handoff fsync, or after the file is reopened or reconciled, reuses
  its one pending handoff, and the next row of any kind follows the rename. So
  every archive the writer produces stays within the prune's read budget. A
  rotation never renames over an existing file and refuses with
  `audit.rotation_bridge_unusable` instead. Archive names sort in the order the
  archives were created, also after the clock is set back.
- A keyed audit open writes a missing chain-root tag only for a file its
  anchor proves from byte 0: the replay yields the anchored entry count, and
  the anchored entry ends exactly at the anchored offset and is the anchored
  tip. An anchored file that fails the proof refuses with
  `audit.tip_anchor_mismatch`.
- The start of the retained audit history is authenticated the same way as
  its end. Pruning requires the oldest archive to chain from the seed the
  prune marker records for it, or from the zero seed when no marker exists. A
  log whose oldest archives or marker were removed outside the writer stalls
  pruning and fails `audit verify` until the operator moves it aside and
  re-anchors a new log with `audit reanchor --acknowledge-rollback`. Pruning
  and `audit verify` read that start by one rule, so a marker that names
  neither boundary for the oldest archive stops both.
- Audit rotation deletes only archives of one chain it proves from the
  authenticated start of the oldest archive to the one just rotated, and stops
  with a warning on any file in that range it cannot prove. A sibling placed
  under a name that sorts after every archive precedes the next archive and
  stops the prune until it is removed. The prune trusts the proof it just made;
  a concurrent writer of the audit directory is outside its guarantee.
- `stellar_rule_create_commit` spends its approval before the install starts.
  A retry with the same approval and attestation, directly or through
  `stellar_toolset_invoke`, returns `policy.approval_consumed` whether the
  install confirmed, failed, or lost its confirmation, so one operator approval
  installs at most one rule. The message asks the caller to list the account's
  rules before proposing the rule again. A commit that cannot record the spent
  approval refuses with `approval.record_failed` and installs nothing; the
  approval stays usable only when the write failed before it replaced the
  store file. `stellar-agent approve list` shows a spent rule proposal with its
  proposal digest.
- First-invoke toolset grants require a verified version 3 attestation, a bounded
  lifetime, and issuance after the current installation and not after the
  current time. A forged or edited grant suppresses no prompt. Per-action
  payment approval fires on every toolset-routed payment.
- Toolset grant, pending-approval and operator-credential store parse errors
  report only the error position, keeping store lines out of diagnostics.
- SEP-43 and SEP-53 message tools refuse signer-scope conflicts on every chain,
  including shared entries, collisions, out-of-scope references, and a mainnet
  sibling's enrolled identity. Unreadable profiles or directory scans refuse.
- Message signing refuses an overlaid `mcp_signer_default`. Other testnet tools
  retain that overlay. Both message tools require an audit writer before key
  loading and record a redacted `opaque_payload_signed` row after signing.
- The signing documentation identifies wallet authorization checks and the
  keyring custody boundary.
- Signing primitives refuse a mainnet payload without an authorization. The
  public constructors of transaction, Soroban, and smart-account payloads
  refuse mainnet. A mainnet Soroban payload exists only by consuming its intent
  authorization, carries no public bytes, and signs once after its signer key
  check. Message and transaction payloads are separate types, so a message
  digest is never signed as a transaction hash.
- SEP-7 parsing refuses parameters after `signature`, including a trailing
  empty pair, and percent-encoded signature parameter names with
  `sep7.invalid_param_value`. Verification independently refuses trailing
  parameters, so the verified payload covers every URI parameter the preview
  shows.
- The owner of an enabled mainnet profile changes only with a statement
  signed by the previous owner. A verified load refuses a new owner without
  that statement, an installation with an enablement nonce refuses an absent
  policy pin, and owner enrollment checks the installed rotation policy before
  it replaces the public key, also when the profile file names testnet or
  another window-state entry. No wallet command establishes the pin of an
  installation with a nonce. The pin and the nonce stay at the profile's
  default window-state entry, which a mainnet profile cannot move.
- Bearer browser URLs open through private redirect files. Loopback mutations
  require an origin-scoped proof in addition to cookies and CSRF values.
- Request traces of the three loopback listeners record the matched route
  template, never a request path that carries a token or nonce.
- A truncated audit log whose tip-anchor keyring entry was deleted is refused
  rather than adopted as a fresh log. A recorded audit binding, a
  chain-root sidecar, or an `audit_tip_anchored` row in the log outlives the
  deleted anchor, and with any of them the writer and `audit verify --profile`
  refuse with `audit.tip_anchor_missing`.
- The headless keyring store has no freshness witness, so an older copy of its
  file restored beside a truncated audit log agrees with it. Mainnet readiness
  and `profile enable-mainnet` therefore refuse the headless backends with
  `network.mainnet_keyring_backend_unsupported`.
- Mainnet enablement and mainnet writes require an oracle:
  `oracle_provider_url` with its `providers.oracle` record. Mainnet reads run
  without it. `profile enable-mainnet` refuses a profile without one with the
  new code `profile.mainnet_oracle_required` and writes no enablement state,
  and `--check` reports its `oracle_provider_url` check as failed. Every
  mainnet write, in the CLI and in the MCP server, refuses such a profile with
  the same code before signing, so an existing enabled mainnet profile without
  an oracle refuses writes until one is set.
  `stellar_agent_core::mainnet::oracle::require_mainnet_oracle` decides the
  requirement; `ValidationError::MainnetOracleRequired` carries the new
  `MainnetOracleGap`.
- `headless-dpapi` binds each entry to its keyring coordinate (service and
  account) as DPAPI optional entropy, so an entry moved to another coordinate
  fails to open. An entry sealed without entropy opens once through the call
  without entropy and is rewritten bound to its coordinate under the store
  lock; a failed rewrite fails the read. An entry that opens neither way fails
  as before.
- A payment, claim, or trustline approval whose stored digest is not the
  SHA-256 of its stored envelope, or whose envelope does not decode as its
  kind, cannot be approved. Every approval surface shows it as inconsistent
  and offers no approve action. Attestation refuses it with the new code
  `approval.entry_inconsistent` before writing the consent row, and the
  mainnet resolver refuses it with the same code before minting a witness,
  also for a record attested by an earlier release.
- An MPP charge approval shows only terms its authorization fingerprint or
  the prepared request binds. An entry whose shown terms differ is shown as
  inconsistent and refused at attestation and at commit, and the consent
  attestation binds both the fingerprint and the prepared artifact.
- Approval surfaces show the memo type, so a text memo cannot pose as an id
  memo or as no memo, and render control and format characters as visible
  escapes, so a memo or another shown value cannot move the cursor, recolor,
  or reorder the lines the operator reads.
- On mainnet a spending-window reservation is released automatically only on
  the oracle's `FAILED`, or on its fresh `NOT_FOUND` after a passed time bound
  or a consumed sequence that oracle observed, and only from an oracle that
  reports the mainnet passphrase. A send the primary endpoint refuses keeps
  its reservation pending. A profile without an oracle keeps such a
  reservation until `tx receipt clear`.
- The release code a submission receipt records releases nothing by itself:
  reconciliation finds the evidence on the chain again, and `tx receipt clear`
  treats the code as evidence only when the spending window bears it out.
- Confirmed spend is never dated before its reservation was taken, so a
  `createdAt` older than the reservation cannot move the spend out of the
  window.
- A `getLedgerEntries` answer whose `latestLedger` is 0 or does not fit a
  ledger sequence refuses with `network.rpc_response_malformed` before the
  send, and a reservation recorded against ledger 0 never releases on
  `NOT_FOUND`.
- A mainnet x402 payment below its cross-check threshold has the oracle answer
  its mainnet identity and `getLatestLedger` before the payer signs. The
  oracle's ledger must trail the primary's simulation ledger by at most two
  ledgers and lie before the signature expiration ledger, or the payment
  refuses with `simulation.divergence`, so a primary that reports an inflated
  ledger cannot stretch the signed window. A mainnet profile without
  `oracle_provider_url` refuses every x402 payment with
  `network.witness_unavailable` before the payer signs.
- Every mainnet x402 error reply after the transmit gate passes appends
  `; the signed authorization may have reached the configured RPC and is valid
  through ledger <L>`, the ledger the `x402_payment_authorized` row records.
  The codes and the message prefixes are unchanged.
- A mainnet Soroban intent authorization binds the authorization entry's nonce
  and signature expiration ledger and signs one preimage. A preimage under
  another nonce or another expiration ledger refuses before key access, and a
  second signature needs a second authorization.
- Smart-account submissions sign the host function the wallet built as the
  root of the authorized invocation tree, with only the sub-invocations the
  caller declared under it. A simulated root on another contract, with
  another function or other arguments, or a simulated subtree outside the
  declaration refuses with `simulation.divergence.auth_contexts` before
  anything is signed. A Soroswap swap accepts transfers of the input token
  from the wallet totaling at most the input amount, a DeFindex deposit, per
  vault asset, transfers from the wallet to the vault totaling at most that
  asset's desired amount, and a multicall bundle its own calls in bundle
  order. A DeFindex withdraw,
  `smart-account execute`, and the rule and signer verbs accept no
  sub-invocations.
- Timelock `schedule`, `execute`, and `cancel` sign only the timelock call
  itself with the operator's key. No entry is signed unless every
  authorization entry of the simulation names that key and has the call as
  its root with no sub-invocations; otherwise the verb fails with
  `sa.timelock_schedule_failed`, `sa.timelock_execute_failed`, or
  `sa.timelock_cancel_failed` before anything is signed.
- The pre-signing divergence check of smart-account auth entries compares one
  fingerprint per node of the simulated invocation tree with one per node of
  the signed tree.
- Toolset install records are authenticated by an HMAC-SHA256 under an
  installation key in the platform keyring and carry a mandatory `TOOLSET.md`
  digest, which both the ungated and the gated resolver check. A record that is
  edited, written under another key, or stored under another package's name
  grants nothing. A record written by an earlier build does not verify, so every
  installed toolset is refused with `toolset.pin_unverifiable` until it is
  uninstalled and installed again.
- `stellar_toolset_invoke` is annotated destructive and leaves the mainnet
  read-only tool set, so it is refused on mainnet.
- The toolset documentation states that a toolset narrows only what the
  dispatcher routes, not the native tools the server registers; the caller
  chooses the `toolset` argument, and the operator policy and approvals bound
  native and routed calls alike.
- The approval nonce's HMAC covers its 16-byte salt under a versioned
  preimage. A nonce whose salt was changed after minting fails verification
  with `nonce.expired`, so a consumed nonce cannot pass the replay window a
  second time. A nonce minted before the upgrade does not verify; the boot
  value changes at every process start, so no outstanding nonce survives the
  upgrade anyway.
- `follow-redirects` 1.16.1 to 1.16.2 in the MPP and `@stellar/stellar-sdk`
  17 interoperability harnesses, which resolves one advisory.
  GHSA-mrwp-f3q8-3g9p affects `follow-redirects` before 1.16.2. The
  harnesses compare the wallet's fixtures with the released JavaScript SDKs
  in CI, and no wallet crate depends on them.
- An MPP challenge needs an `expires` parameter at most six minutes ahead; a
  challenge without one, or with a later one, is refused with
  `mpp.challenge_invalid` instead of receiving a default or a shortened expiry.
  A state reset or a prune therefore refuses every challenge whose replay record
  it may have lost for as long as an authorization for it can be live. The
  refusal names the replay horizon and asks for a fresh challenge.
- Every change to a profile's policy window state and policy pin takes one
  lock named by the window-state keyring entry, so store handles that share an
  entry serialize and one approval cannot mint two authorizations through two
  store paths.

- Independent ledger witnesses establish when invocation authority expires. Closure occurs when a later policy check or admission witnesses the required chain progress.
- A closed intent record remains until more than one week has passed since its observation.
- Timelock envelopes carry an exact maximum ledger before signing. A schedule charge closes when both endpoints, above every authorization expiration, report its operation done or unset.
- Only the endpoints stored in the profile authorize charge closure. A refused admission still commits the closures its witness establishes.
- Snapshots containing signed intents or intent links use version 9. Records missing required intent fields refuse as unreadable.
- An open intent without an authenticated purpose permanently blocks reset for this profile. Continue with a new profile.
- `deny.toml` accepts RUSTSEC-2026-0462 on `rmcp` 1.8.0 with its rationale:
  the Streamable HTTP clients before 3.9.0 read non-streaming response bodies
  into memory without a size limit. That code compiles only under two client
  features the workspace does not enable. The MCP server speaks over stdio and
  never runs an rmcp HTTP client. The entry goes when the server moves to
  `rmcp` 3.9 or later.
- `approve revoke` on a mainnet approval whose stored state is pending now
  writes `revoked` and appends its `approval_revoked` audit row at any time,
  also after the waiting expiry. An inbox revocation admitted on a live,
  unconsented record also revokes when the waiting expiry passes before the
  record is read again. Before, a revocation after that expiry reported
  `expired`, wrote nothing, and a consent received before the expiry could
  still commit and be used. A later consent commit refuses with
  `approval.revoked`, and every later mint refuses as revoked.
- A revocation now also refuses the payment authorization of an
  authenticated x402 approval under its used SEP-10 message authorization,
  and the x402 payload-release authorization under a used Soroban intent
  authorization. Before, these legs were still authorized after
  `approve revoke` reported `revoked`. An authorization minted before the
  revocation keeps its lifetime.
- A canonical operation's authorization is now minted only inside its
  attempt's begin, together with the approval's consumption and the
  `sending` attempt. The public mint refuses with
  `network.mainnet_authorization_refused` (logged as `intent_mismatch`) a
  request whose link or approval operation names one. The CLI and MCP
  surfaces still create envelope records only, so no command or tool takes
  the canonical route yet.
- A canonical operation's successor attempt may reuse its approval nonce
  after each earlier attempt's checked non-inclusion. The mint admits the
  nonce only when every earlier holder is such an attempt of the same
  operation or an unused carrier of it: an earlier authorization that was
  never claimed and that no exposure names. The receipt claim and the CLI and
  MCP receipt checks admit it only when every other receipt that holds it
  belongs to such an attempt. Any other holder keeps its refusal.
- On mainnet, where canonical records exist, the approval tombstone of a
  canonical attempt waits until its operation is terminal or past its
  execution expiry. The next repair after that, by the status call or by the
  send recorder, writes the tombstone and acknowledges its receipt and every
  other sent receipt of the nonce.
- A canonical transaction now refuses with `simulation.divergence` when a
  field of its envelope differs from its stored intent. A claim refuses the
  same way when the claimable balance the resolver rereads from the ledger
  differs in asset or amount, or no longer exists. Every other mainnet
  authorization refusal keeps `network.mainnet_authorization_refused`.
- A business id that holds an envelope record keeps that record's exact
  envelope under a canonical preparation: the request resumes or replays it,
  and the record is never rebuilt with a fresh sequence.
- When two preparations open an approval on one profile at the same time,
  the one that finds the producer lock held refuses with
  `approval.writer_locked`, opens nothing, and can be retried with the same
  business id.
- CLI mainnet writes under an approval rule now verify the presented consent
  against its committed durable record before granting authority. A revoked
  record refuses with `approval.revoked` and a missing one with
  `approval.not_found`. A nonce that a submission receipt names, or a record
  of another operation, refuses with `approval.consumed`.
- Check a mainnet transaction authorization's issue time and expiry in the keyring, software, and hardware signers, after the secret read or the device's key answer and immediately before the signature is produced. An authorization that ends during key access produces no signature and refuses with `network.mainnet_authorization_refused`, logging `expired` or `not_yet_valid`.
- On mainnet, an unsigned profile threshold can no longer remove the oracle
  witness requirement. Before, when the signed policy carried no native
  threshold, raising `cross_check_threshold_stroops` in the profile let a
  native payment of any size that carries a memo sign without an oracle
  comparison. The same held for a token whose threshold existed only in
  `[cross_check_thresholds]`.
- A mainnet threshold now never exceeds the value that applies without a
  profile value: the signed threshold in `[mainnet.cross_check_thresholds]`,
  else 1000 XLM for XLM and its SAC. A profile value only lowers a threshold.
  Testnet thresholds are unchanged.
- A mainnet token payment that needs a witness threshold, x402 payments
  included, now needs a signed entry for the token in
  `[mainnet.cross_check_thresholds]`. Without one it refuses whatever the
  profile sets: `network.witness_unavailable` from the caller checks,
  `network.mainnet_authorization_refused` from the resolver. The refusal text
  names the signed table on mainnet and the profile table on other networks.
- MCP mainnet commits verify a supplied approval against its durable record
  and the operation the call continues, never against the approval inbox.
  A collected, locked or edited inbox entry changes no outcome, except that a
  live rejection entry answers `policy.approval_rejected`, and an inbox
  consent without a record refuses with `policy.approval_required`. A revoked
  approval returns `approval.revoked`, and a proof of another operation
  returns `policy.approval_consumed`.
- Mainnet approvals without a durable record refuse with
  `approval_not_found` at the resolver and at the mint, also in a store
  without a file, so no gate admits on inbox material alone. SEP-10 message
  signing checks the record of the operation it names and never links it.
  A used message proof keeps its authenticated payment through a later
  revocation, within the record's bound.
- Transaction and Soroban resolution check retained approval state. The mint
  checks it again under the lock. For retained records, durable consent bounds
  authorizations and operation execution. Retained records refuse in this order:
  revoked, unconsented while waiting, expired, then bound to another operation.
  Receipt mismatches have a distinct refusal.
- `approve revoke` on a mainnet approval consumed inside its window now writes
  `revoked` and appends its `approval_revoked` audit row whatever the state of
  its operation. Before, a consumed record whose operation was closed returned
  its view without a write, and a child mint without an operation link, such
  as the payment under a used SEP-10 message authorization, could still
  succeed. Every later mint under the record now refuses as revoked.
- A consent commit under a revoked mainnet approval now refuses with
  `approval.revoked`, also when it repeats the receipt the record already
  holds. Before, that repeat returned the revoked record as a success and
  wrote nothing.
- Bind every mainnet settlement path to the signed endpoint hosts. `pay`, `claim`, `trustline` and `accounts create` verify the enablement before their reconcile pass and before any client is built. `tx status` and `tx receipt clear` verify it before any client is built and refuse a failed check with `profile.mainnet_enablement_invalid`. The MCP status tool and dispatch-gate pass need the startup enablement record and the per-call freshness check, which refuses with `network.mainnet_write_forbidden`. A mainnet profile without an enablement record runs no reconciliation, recovery or release, and `tx receipt clear` refuses on it. The mainnet write context also refuses a merged `oracle_provider_url` that differs from the stored one. A same-user process that edits the profile file can no longer choose the endpoints whose answers settle a submission.
- Bind the oracle endpoint in the owner-signed policy. The `[mainnet]` section requires `oracle_host`, which `profile enable-mainnet` stages from the host of `oracle_provider_url`; its result reports `endpoint_host` and `oracle_host` as the written policy carries them. Enablement refuses a stored or merged oracle URL on another host with `profile.mainnet_enablement_invalid` naming `on_disk_oracle_host` or `merged_oracle_host`, and a mainnet signature accepts a cross-check witness only from the signed host. A mainnet write builds its post-send oracle client only for the signed host and refuses another stored oracle URL with `network.mainnet_authorization_refused`. A same-user process that edits the profile file can no longer point the witness at another host. A mainnet policy without `oracle_host` refuses with `policy.policy_file_parse_failed` until the owner adds the host and signs it again.
- `url` moves from 2.5.8 to 2.5.9, which resolves RUSTSEC-2026-0592, and
  `form_urlencoded` moves from 1.2.2 to 1.2.3 because `url` 2.5.9 requires it.
  In `url` 2.5.8, `Url::origin()` and `url::quirks::origin()` on a nested
  `blob:` URL recurse until the stack overflows and abort the process. The two
  wallet calls of `Url::origin()` take the origin and resource URLs of an MPP
  challenge's HTTP request context, which comes from an MCP tool argument or
  `mpp charge authorize` input, and run only after both URLs pass a check that
  refuses every scheme other than `https`, so a `blob:` URL never reaches them.
  No wallet crate calls `url::quirks::origin()`.
- The build dependency `zip` moves from 8.6.0 to 9.5.1 through
  `libsodium-sys-stable` 1.24.6, which resolves RUSTSEC-2026-0545,
  RUSTSEC-2026-0546, RUSTSEC-2026-0547, and RUSTSEC-2026-0548. `zip` runs only
  in the `libsodium-sys-stable` build script and is not linked into the
  binaries.
- `deny.toml` accepts RUSTSEC-2026-0543: `chrono` 0.4.45 is unmaintained, and
  no release resolves the advisory. Only `rmcp`, `schemars`, and `serde-aux`
  depend on it, and no wallet crate calls it.

## [0.1.0-alpha.13] - 2026-10-31

The `approval_above` policy criterion requests approval above a per-payment threshold, and `profile halt` and `profile resume` stop and restore the actions of one profile that sign or submit. Value-moving submits can cross-check a witness from an independent RPC endpoint before signing, and the audit log's settlement and receipt-clear lookups report a history they cannot read or verify. A V1 policy signed by an earlier release needs a new signature when its rules carry `reason`, `ttl_secs` or `allow_opaque_signing`. Dependency updates resolve five RustSec advisories in the wallet crates and eight advisories in the JavaScript test harnesses. This release had internal review only; no external security audit has taken place.

Contributions by @canakyuz (#464), @huong8373tt-beep (#446, #449), @jiangyuer018 (#409, #412, #418, #420, #421, #424, #439, #442), @ngybnc (#403, #410, #438) and @norman-bodis (#394).

### Added

- V1 policy criterion `approval_above` requests approval above a positive
  per-payment threshold on `allow` rules. An optional `per_tx_cap` denies
  payments above its higher ceiling on the same asset, including approved payments.
  `stellar_agent_core::policy::v1::criteria::ApprovalAboveCriterion` implements
  the threshold. `Criterion::evaluate_decision` reports criterion escalations.
  `DenyReason::ApprovalAboveExceeded` names a threshold refusal through the
  deny-only interface.
- `stellar_agent_core::audit_log::reader` exposes `try_value_action_settlement`
  and `try_submission_receipt_cleared_exists`, which return
  `AuditLogIntegrityError` when a visited file cannot be read or fails its
  chain check. `AuditWriter::require_anchor_current` repairs a tip anchor left
  behind or refuses. `InMemoryTipAnchorStore::fail_next_writes`,
  `audit_log::test_helpers::rotated_archives_newest_first`, and
  `audit_log::test_helpers::break_newest_archive_link` serve tests under
  `test-helpers`.
- New wire code `profile.key_scope_conflict` refuses mainnet loading and warns
  on testnet for shared wallet or derived keyring entries, self-collisions,
  out-of-scope overlays, or an owner account other than `default`.
  An unreadable selected profile file or profiles directory has the same policy;
  an unreadable sibling only warns. The comparison covers one data root and OS user.
- When the amount reaches the asset's cross-check threshold and an oracle is
  configured, the x402 payment tools obtain the independent-RPC cross-check
  witness before signing.
  The oracle simulates the same unsigned transfer, and the answers are compared.
  Their results carry `cross_check`, and the `x402_payment_authorized` row
  carries the passed witness when the payment required one.
  On testnet with the threshold met and no oracle, `cross_check` reports
  `skipped`.
- `stellar_agent_core::cross_check` gains `WitnessEntry::SorobanSimulation`
  and nine `WitnessField` variants: `SimulationResult`, `AuthorizationCount`,
  `Credentials`, `Address`, `Signature`, `Invocation`, `ResourceFee`,
  `LedgerSkew`, and `Expiration`. Both enums are exhaustive, so downstream
  exhaustive matches must add arms.
  The witness kind serializes as `soroban_simulation`; a binary older than
  this entry refuses an audit log that holds such a row.
- `stellar_agent_network::cross_check` exposes `SorobanCrossCheck` and
  `SorobanWitnessInputs`. `CrossCheckWitness` implements `PartialEq` and `Eq`.
  `stellar_agent_x402::exact` exposes `CreatedPayment` and the `cross_check`
  field of `AuthorizationToTransmit`; `X402Error` gains `CrossCheck`.
- CLI sponsored `accounts create`, `trustline`, and sending `pool init` paths
  obtain a witness before signing. MCP trustline and claim commits do the same.
  Results carry `cross_check`; pending and submitted rows carry a passed witness.
  Sponsored-create table output prints the witness line.

- CLI `pay` and `claim` obtain the oracle witness before signing or sending,
  in the full pipeline, `--sign-only`, and `--submit-only`. Payments are
  witnessed on the source debit leg and compare the source trustline of an
  issued send asset; a full claim compares the claimable-balance record and the
  trustline. Results carry `cross_check`, `--output table` prints a
  `Cross-check:` line, and the pending and submitted audit rows carry the
  witness. `--build-only` obtains no witness.
- The per-operation fee cap is checked before signing or sending.
  CLI `pay` and `claim` check the cap in the full pipeline, `--build-only`,
  `--sign-only`, and `--submit-only`. MCP pay, create-account, trustline, and
  claim check it in both prepare and commit. CLI sponsored `accounts create`,
  `trustline`, and every sending `pool init` path also check the cap.
  Opaque, fee-bump, and multi-operation staged envelopes and the SEP-43 signing
  tools remain outside this coverage.
  At these covered stages, a mainnet profile without
  `classic_max_fee_per_op_stroops` refuses with
  `validation.mainnet_fee_cap_required`.
- Core exposes `FeeSource`, `MemoKind`, and `payment_memo_shape`.
  Network exposes `check_classic_fee_cap`, `check_built_fee_cap`,
  `classic_fee_source`, `CLASSIC_SINGLE_OPERATION_COUNT`, `Asset::to_canonical`,
  and `fetch_trustline_entry`.
- `profile init --network mainnet` writes `classic_max_fee_per_op_stroops = 10000`.
- MCP payment and account-creation commits obtain an oracle witness before signing.
  Results carry `cross_check`; pending and submitted audit rows carry passed witnesses.
- Profiles accept `[cross_check_thresholds]` for per-asset thresholds in base units.
- `network.witness_unavailable` reports a required witness the wallet cannot obtain.
- Core exposes `CanonicalAsset`, `CrossCheckThresholds`, the requirement rule,
  witness labels, `CrossCheckRecord`, and `WitnessUnavailableReason`.
  `CrossCheckThresholds::new` refuses a native key or a negative value with
  `InvalidCrossCheckThresholds`.
  Network exposes classic witness inputs, outcomes, views, and `OracleEndpoint`.
- `AuditEntry::new_value_action_pending`, `new_value_action_submitted`, and
  `new_x402_payment_authorized` take an optional witness parameter.
  `PendingValueAction.witness` preserves evidence during recovery.
  `WalletSubmissionRecorder::with_witness` carries evidence into both submission rows.
- Profiles support file-only secondary and oracle provider attestations containing
  operator, host, and independence from the primary. Core exposes `same_provider_host`.
- `StellarRpcClient::endpoint_identity` returns the checked `EndpointIdentity`,
  with its chain, protocol version, and authority. `check_protocol_version` and
  `SUPPORTED_PROTOCOL_VERSIONS` state the protocol rule.
- Core `Profile::submit_timeout` resolves `submit_timeout_seconds` against
  `DEFAULT_SUBMIT_TIMEOUT_SECS`.
- The endpoint check before a submission reads the RPC endpoint's protocol
  version from its `getNetwork` answer. This release supports protocol 29. On
  testnet and other networks, a version outside that range logs a warning and
  the submission continues. On mainnet such a version refuses with the new code
  `network.unsupported_protocol_version`; while mainnet writes are refused, a
  mainnet endpoint is refused with `network.mainnet_write_forbidden` first.
- `StellarRpcClient::simulate_transaction_envelope` sends an envelope to
  `simulateTransaction` without `authMode` and returns the answer as received,
  with its `error` string scrubbed. A failed request reports
  `network.rpc_unreachable` with a scrubbed reason.
- `StellarRpcClient::get_health_within` reads `getHealth` and retries a failed
  attempt until a deadline, with the classification of the endpoint check.
- `stellar_agent_x402::exact::validate_requirements` runs the local checks of
  an x402 payment without a request and returns its atomic amount.
- `X402Error::EndpointIdentity` carries a refusal of the endpoint check. Its
  wire code is the code of the network error it carries.
- Profiles accept a `[providers.primary]` record with the primary's operator
  and host. Each provider record can name a keyring `credential` and a
  `placement` for its endpoint: a request header, a query parameter, or a path
  segment. Core exposes `Profile::role_url`, `Providers::record_for`, and
  `ProviderRecordView`.
- `stellar-agent profile enroll-rpc-credential` stores an RPC provider key in
  the keyring from a hidden prompt or standard input. It adds the reference and
  the placement to a provider record that names none.
- `StellarRpcClient::with_credential`, `NetworkContext::primary_client`, and
  `rpc_endpoint::profile_rpc_client` build clients that send the configured
  credential. `url()` stays the configured URL, without the credential.
- The error code `network.rpc_credential_refused` reports a stored credential
  the wallet refuses and an endpoint that answers a request
  with HTTP 401 or 403. The audit key purpose `rpc_credential` records a
  credential write.
- `stellar_agent_network::quote_server_text`, `escape_server_text`, and
  `MAX_SERVER_TEXT_CHARS` render server-derived text.
  `stellar_agent_x402::wire::describe_json_error` describes a JSON decode
  failure by its class and position, without its values.
- The release rehearsal workflow `release-rehearsal.yml` builds and packs the
  five release targets of any branch on a dispatch, without a tag or a
  credential, and keeps the unsigned archives for 7 days. The rehearsal
  requires the build lines and the Windows setup scripts to equal those of
  the build job in `release.yml`.
  `check-workflow-invariants.py` refuses an expression in any key or value
  of the rehearsal workflow that reads a secret or the workflow token,
  top-level keys and job IDs included. It also refuses a double quote
  outside a single-quoted string in such an expression.
- `stellar-agent profile halt <NAME> [--reason <REASON>]` stops the agent
  actions on a profile that sign or submit, and `stellar-agent profile resume
  <NAME>` lifts the stop. The halt writes `profiles/<name>.halt` in the data
  directory. While it exists, the MCP server refuses every tool that is not
  read-only with `profile.halted`, from the next call of a running server,
  before any keyring access, policy evaluation, store reload, or network
  request. The CLI verbs that sign or submit, and `accounts create` in its
  Friendbot mode, refuse the same way before they read a signer or send a
  request. A marker that cannot be read refuses with `profile.halt_unreadable`.
  Read-only tools and commands, the resources, `profile sign-policy`, the
  `enroll-*` and `rotate-*` subcommands, the approval surfaces, and the CLI
  verbs that only record or reconcile local state (`mpp receipt record`,
  `mpp settlement reconcile`, `mpp state prune`, `tx status`) keep working.
- `profile halt` and `profile resume` write the audit kinds `profile_halted`
  and `profile_resumed`, and queue them in the audit outbox while a running MCP
  server or `approve serve` inbox holds the log. An older binary cannot replay
  or verify a log holding either row. `profile resume` reads the marker,
  commits its row, and only then removes the marker, so a resume that took
  effect is always recorded. On a halted profile, a marker that cannot be
  read, a row that cannot be written, or a marker that cannot be removed exits
  `1` and leaves the profile halted.
- `profile show` reports `halted`, `halted_at`, and `halt_reason`, plus
  `halt_marker_error` for a marker that cannot be read. The
  `mcp-resource://profiles/<name>` resource reports `halted` and `halted_at`.
- New wire codes `profile.halted`, `profile.halt_unreadable`,
  `validation.reason_invalid`, and `io.halt_marker`.
- `stellar_agent_core::profile::halt` reads, writes, and clears the halt
  marker and maps its state to a refusal. `ValidationError` gains
  `ProfileHalted` and `ProfileHaltUnreadable`, `IoSource` gains `HaltMarker`,
  and `EventKind` gains `ProfileHalted` and `ProfileResumed`; all four enums
  are non-exhaustive. `AuditEntry::new_profile_halted` and
  `AuditEntry::new_profile_resumed` construct the rows.

### Changed

- The opt-in stale-if-error fallback returns expired entries only on transient
  fetch failures and only within one TTL past expiry, and never an entry whose
  fetch time lies more than five minutes in the future. It never writes them back.
  `CounterpartyError::FetchFailed` gains `transient`; code that constructs the
  variant or matches it without `..` must add the field.
- A keyed audit append retries its tip anchor once immediately. A submission
  recorded through the pending row, the window-state reset, and an x402 payment
  refuse to send or wipe while the anchor cannot be written
  (`audit.tip_anchor_unavailable`). A refusal before the pending row writes
  nothing. After the row, the recorder attempts to close it, release the
  reservation, and remove the receipt, each best-effort and logged; a resend
  that the reservation's duplicate check refuses leaves its row open for the
  original submission's settlement. An x402 refusal after the authorized row
  records the withheld stage `anchor_unavailable`, and every x402 refusal keeps
  the admitted spend. MPP's charge row retains its existing flow.
- `WriterError::TipAnchorStore` displays the sub-code
  `audit.tip_anchor_unavailable` ahead of its message.
- Settlement and receipt-clear lookups walk the archives newest first and verify
  each visited file's chain. They stop at the first file with a matching row.
- When the settlement lookup cannot read the retained audit history,
  `tx status` and `stellar_transaction_status` log the error and write no
  settled row. Where the profile has an audit writer, `tx receipt clear`
  refuses with the verifier's code, such as `audit.chain_broken` for a broken
  chain, and keeps the receipt.
- `profile reset-window-state` writes its audit row before wiping the store,
  under the audit writer and store lock. The row carries live wiped accrual,
  per-bucket totals, the generation pair and the profile's chain.
  Bucket identifiers are bounded to 64 serialized bytes.
  A reset whose row cannot be written does not happen on any network.
  The command refuses while a running MCP server holds the audit writer.
- A counterparty cache key this release mints is URL-safe base64 without
  padding, which an older binary cannot decode. An older binary's counterparty
  cache always uses the keyring entry `stellar-agent-counterparty-<profile>`
  under account `default`, whatever `counterparty_cache_key_id` names. The
  older binary reads the profile's cache as empty when that entry is absent or
  holds a key it cannot decode. Its `counterparty refresh` and
  `counterparty warm-up` use a key they can decode at that entry, mint one at
  an absent entry, and refuse otherwise. With a key it can decode, the older
  binary verifies this release's cache files unless they were signed with a
  different key. Its listing skips such a file with a warning. Its
  `counterparty refresh <domain>` rewrites the affected entry, and its
  `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the
  policy allowlist.
- A `policy_window_state_reset` row with `wiped` verifies with this release or later.
  An older binary refuses once a checked root HMAC, later row or tip anchor
  covers that row. It can read an uncovered tail with `wiped` dropped;
  a row it then appends makes this release refuse the extended log at that row.
  Rows without `wiped` retain their serialized form.
- `PersistedWindowStore::reset` takes the time and a recorder and returns
  `ResetOutcome`; `ResetError` is new. `StellarTomlResolver` constructors take
  the counterparty key reference. `AuditEntry::new_policy_window_state_reset`
  takes the chain id and wiped record. `EventKind::PolicyWindowStateReset`
  gains `wiped`; `WipedAccrualRecord`, `WipedBucket` and `PreviousState` are new.
  `ValidationError` gains `ProfileKeyScopeConflict`.
  `stellar_agent_core::profile::key_scope` and `profile::schema::generation_account`
  are new.
- `stellar_agent_x402::exact::create_payment` takes the prepared cross-check and
  returns `CreatedPayment { payload, cross_check }`.
- The log filter keeps the RPC client's raw request and response logging off at
  every level; set levels apply to the wallet's own events.
- Sponsored create, trustline, and pool init cap the selected per-operation fee
  before the witness. Pool fee overflow refuses before a fresh checkpoint or
  signer load, through the shared `stellar_agent_pool::init::total_init_fee`.
- CLI trustline and MCP trustline prepare and commit distinguish an absent issuer
  from other read errors, preserving each error's code and scrubbed text.
- MCP trustline commit re-reads issuer flags and rechecks a verified clawback
  opt-in. A refusal consumes no nonce and mints no approval.

- The fee-cap refusal `fees.percentile_exceeds_cap` names the fee's source and
  its remedy: an auto-selected fee and its percentile, an explicit fee, the
  profile's `classic_fee_per_op_stroops`, a command's default fee, or a
  presented or staged envelope's fee.
- At `stellar_pay_commit` and CLI `pay`, only an absent destination account
  counts as absent; any other failed destination read refuses with its own
  code.
- CLI `pay` and `claim` results carry an optional `cross_check` field; a
  result written without it still deserializes.
- `pay --sign-only` and `pay --submit-only` read the destination's SEP-29 flag
  when the decoded transaction carries no memo and pays a plain G account.
  They refuse with `validation.memo_required` before signing or sending when
  the destination requires a memo.
- Public Rust changes: `stellar_agent_claimable::entry::fetch_trustline_state`
  returns the raw `TrustLineEntry` beside `TrustlineState`; `CrossCheckView`
  owns its `status` and `reason` strings and implements `Deserialize`;
  `PayWitnessInputs` has a `trustline` field.
- `stellar_pay` reads SEP-29 from the primary only. `stellar_pay_commit` re-reads
  the flag and compares it on the oracle whenever an oracle is configured.
- Oracle cross-check faults report `network.witness_unavailable`.
  Cross-check `simulation.divergence` means a disagreement; envelope-decode producers remain.
- `sep29::check_memo_required` takes the primary client only and returns a memo observation.
- `network.rpc_credential_refused` names the request that received HTTP 401 or 403.
- Rows without witnesses preserve their serialized bytes.
  Older binaries refuse a log when a witness row has a following row or a tip anchor.
  An older writer can append to an unanchored log ending in a witness row.
  The newer binary then reports a broken chain.

- Mainnet profile loading requires a matching independence attestation and a host
  distinct from the primary for each configured secondary or oracle endpoint.
  Invalid attestations refuse with `validation.provider_attestation_invalid`.
- Cross-check witnesses compare provider hosts and check oracle identity before reading.
  The degraded-verification warning also covers matching hosts with different paths,
  queries, or ports.
- A mainnet profile refuses a secondary or oracle record whose operator equals
  the primary record's operator after trimming and case folding. On testnet
  such a record loads, and the cross-check warns that it runs degraded.
- A mainnet profile with a secondary or oracle URL requires a
  `[providers.primary]` record.
- A provider record that names a credential refuses an endpoint URL with a
  username or password, and a plain `http` URL to a non-loopback host. It also
  refuses a query placement that repeats a parameter of the URL.
- The endpoint identity check treats an HTTP 401 or 403 answer as final and
  reports `network.rpc_credential_refused` with the status and the endpoint's
  authority.
- `StellarRpcClient::get_health_within` does not retry an HTTP 401 or 403
  answer.

- `trustline` waits 60 seconds for its submission when the profile leaves
  `submit_timeout_seconds` unset, the default the MCP commit tools use.
- A `getNetwork` answer that does not parse, for example one without
  `protocolVersion`, is not retried. The endpoint check reports
  `network.endpoint_identity_unavailable` after that one request.
- A `SUCCESS` or `FAILED` status that arrives after the submission deadline is
  not accepted. The submission reports its timeout, and `tx status` settles the
  transaction hash.
- The `submission.tx_timeout` message names the recovery: the outcome is
  unknown, settle the transaction by its hash and do not resubmit. The
  descriptions of `stellar_pay_commit`, `stellar_claim_commit`,
  `stellar_trustline_commit` and `stellar_create_account_commit` say the same.
- `tx receipt clear --acknowledge` reconciles the submission before it clears
  it. A sent transaction that is still `pending` after that reconciliation,
  with a time bound that has not passed on the endpoint's latest ledger and an
  unconsumed sequence, is refused with `submission.still_pending`. A release on
  chain evidence and a closed retention window are cleared instead. A
  failed ledger-time read refuses sent, timed submissions with
  `network.rpc_unreachable`. Other failed reconciliation reads also refuse.
  Without `--acknowledge`, the refusal names the next step.
- `stellar_transaction_status` settles a submission whose receipt is missing by
  its reservation, as `tx status` does, and returns `reservation`
  `{envelope_hash, operator_required}` when a hold remains. A receipt store
  that cannot be read after reconciliation is reported as
  `submission.record_unavailable`.
- `stellar_transaction_status` refuses with `submission.record_unavailable`
  when the spending-window file cannot be read.
- Reconciliation writes the receipt before settling the window. A failed
  receipt write leaves the reservation pending for a later pass.
  `ReconcileReport` gains `receipt_write_failed` and `receipt_write_error`,
  which carries the first receipt-store error for the clear refusal.
  Struct literals must supply `ReconcileReport.endpoint_failure`,
  `ReconcileReport.receipt_write_failed`, `ReconcileReport.receipt_write_error`,
  and `SettledSubmission.release_code`.
- The `record` of `tx status` and `stellar_transaction_status` carries
  `release_code` for a reservation released on chain evidence.
- A resubmission of signed bytes the spending window already holds is refused
  with `submission.tx_already_submitted` before the pending audit row and the
  send, under a policy with a stateful criterion. The original submission's
  settlement stays owed.
- Submission receipts gain `release_code`. A receipt without it keeps its
  serialized form. An older binary reads a receipt that carries it and drops
  the field when it rewrites the receipt store.
- A `submission_receipt_cleared` row with `evidence` verifies with this release
  or later. An older binary refuses once a checked root HMAC, later row or tip
  anchor covers that row. It can read an uncovered tail with `evidence`
  dropped; a row it then appends makes this release refuse the extended log at
  that row. Rows without `evidence` retain their serialized form.
- `stellar_agent_core::profile::receipt` gains `ReleaseEvidence`,
  `SEQUENCE_CONSUMED_CODE`, and `TIME_BOUND_PASSED_CODE`.
  It adds `ReceiptStore::finalize_released`, `ReceiptStatus::settled_row`, and `SettledRow`;
  `SubmissionReceipt` gains `release_code`.
  `AuditEntry::new_submission_receipt_cleared` takes the evidence, and
  `EventKind::SubmissionReceiptCleared` gains `evidence`. `WindowStoreError`
  gains `DuplicateReservation`. `PersistedWindowStore::holds_reservation` and
  `ReconcileFailure` are new; `ReconcileReport` gains `endpoint_failure` and
  `SettledSubmission` gains `release_code`.
- `pay`, `claim`, sponsored `accounts create`, `trustline`, and `pool init`, and
  the MCP commit tools for pay, create-account, trustline, and claim, check the
  RPC endpoint on the client that sends. The check runs before the fee,
  sequence, or claim entry they sign is read.
- The MCP simulate tools for pay, create-account, trustline, and claim check
  the endpoint before their first read and refuse an endpoint that reports
  mainnet with `network.mainnet_write_forbidden`.
- `pay` and `claim` `--build-only` and `--sign-only` refuse an endpoint that
  fails the check when they read from it. A `--sign-only` envelope the command
  cannot decode is signed without any request.
- An endpoint that cannot be reached or identified refuses `pay`, `claim`,
  sponsored `accounts create`, `trustline`, and the MCP simulate tools with
  `network.endpoint_identity_unavailable`. On `pay`, `claim`, and sponsored
  `accounts create`, `--timeout-seconds` bounds that check, on `--build-only`
  and `--sign-only` too. On `trustline` and the MCP tools, the profile's
  `submit_timeout_seconds` bounds it.
- An endpoint check failure precedes a missing account or claim entry, a policy
  denial, an approval refusal, a rebuild divergence, the audit pre-flight, and
  a malformed nonce. It also precedes the chain, fee, asset, and amount checks
  that follow a read, and the reservation reconcile. Two refusals need no
  request and come first: the audit pre-flight of `pool init`, and the approval
  request of a toolset-gated MCP pay commit that carries no approval. On the MCP
  tools an endpoint failure returns an error result where a later check returns
  an `invalid_params` error. A `claim` or `trustline` refused at the early check
  carries no preview. On the MCP pay, create-account, and claim commits, the
  check's time counts toward the nonce's expiry.
- `pool init` checks the endpoint under `--timeout-seconds` (default 120).
- x402 `create_payment` takes the payment's `StellarRpcClient` and an absolute
  deadline for its endpoint check in place of an RPC URL. Every request of the
  payment goes to that client.
- x402 `create_payment` checks the RPC endpoint before its first simulation.
  An endpoint that serves another network, reports mainnet, or is not
  identified in time refuses with its `network.*` code.
- The x402 MCP payment tools build one RPC client per payment and check the
  endpoint under the profile's `submit_timeout_seconds`. Both tools answer an
  endpoint refusal with its `network.*` code, and a client that cannot be
  built with `network.rpc_unreachable`.
- The x402 MCP payment tools validate the payment requirements in full before
  the dispatch gate. Invalid requirements answer their field-specific `x402.*`
  code before the policy check, the audit pre-flight, and the signer load.
- `stellar_x402_authenticated_payment` answers invalid requirements with their
  field-specific `x402.*` code, before its SEP-10 session, in place of
  `x402.payment_build_failed`.
- An x402 payment call with invalid requirements and a wrong `chain_id` answers
  the requirement's code, not the invalid-params error.
- `NetworkError::EndpointNetworkMismatch.server` is a `ReportedPassphrase` that
  keeps only the passphrase class, so its `Debug` output shows the class.
- `X402Error::UnsupportedScheme` and `X402Error::UnsupportedNetwork` store the
  rejected value quoted, escaped, and cut at 200 characters.
- `Sep10Session::parse` refuses a token longer than 8192 bytes, a token with an
  empty header or payload segment, and a token with a character outside the
  base64url alphabet, with `sep10.jwt_parse_error`.
- `PolicyError::OwnerSignatureInvalid` gains `rules_with_signed_optional_keys`,
  the indexes of the rules that carry a signed optional rule key. A downstream
  pattern or constructor that names the variant's fields must add it.
- `stellar_agent_core::policy::v1` exposes `validate_policy_keys`, which refuses
  a key outside the policy schema, and `validate_unsigned_policy`, which applies
  the loader's body checks to a policy that is not yet signed.
- `profile sign-policy` refuses a policy body the V1 loader would refuse, such
  as an out-of-range `ttl_secs` or a `scope` for another profile, with
  `sign_policy.policy_body_invalid`. A refused file is left unchanged.
- The MCP server's startup message for a V1 policy whose owner signature fails
  asks to review the policy and re-sign it. A policy file that fails a body
  check, such as an unknown key, gets no signing hint.
- The V1 policy loader refuses a policy file without a `[signature]` table with
  a message that names `stellar-agent profile sign-policy` with the profile.

### Removed

- `StellarRpcClient::verify_network_passphrase`, replaced by
  `StellarRpcClient::endpoint_identity`.
- `stellar_agent_core::audit_log::reader::value_action_settlement` and
  `stellar_agent_core::audit_log::reader::submission_receipt_cleared_exists`,
  replaced by `try_value_action_settlement` and
  `try_submission_receipt_cleared_exists`.
- `ProviderAttestationRejection::PrimaryReserved`. A `[providers.primary]`
  record loads.

### Fixed

- The `minimum_reserve` criterion counts the transaction fee of a decoded
  envelope in the MCP pay, create-account, trustline, and claim commits and
  in CLI `pay --sign-only`, `pay --submit-only`, and staged `claim`.
  A debit that leaves exactly the reserve plus `margin_stroops` refuses with
  `policy.deny.minimum_reserve_breached` when the envelope carries a fee.
  The CLI full pipeline and the MCP simulate steps count no fee.
  Thanks to @huong8373tt-beep.
- `counterparty warm-up` skips Stellar strkeys and `CODE:ISSUER` values in
  mixed-kind allowlists.
- A reservation released on chain evidence writes its settled
  `value_action_failed` row under `submission.sequence_consumed` or
  `submission.time_bound_passed`. The receipt keeps the reason, so a later
  `tx status` or `stellar_transaction_status` writes the row when the append
  failed, and a missing receipt is restored with it.
- A release drops only the pending records of a reservation, so confirmed
  spend under the same envelope hash keeps counting.
- A status rerun after audit rotation writes no duplicate settled row.
  A cleared receipt is recognized after rotation.
- The counterparty cache reads and mints its HMAC key at the profile's
  `counterparty_cache_key_id`, the entry `profile rotate-counterparty-key` writes.
  With an explicit reference, cached entries read as absent until a refresh
  rewrites them.
  `counterparty refresh <domain>` rewrites the entry for that domain, and
  `counterparty warm-up` refreshes only the `HOME_DOMAIN` entries of the
  policy allowlist.
  The cache accepts the rotation command's URL-safe base64 encoding and the
  standard encoding of existing cache keys.
- Failed sponsored creation preserves signed bytes for submission error details.
  A confirmation timeout reports the envelope hash without exposing the envelope.

- `stellar_dex_trade`, `stellar_defindex_vault_deposit`,
  `stellar_defindex_vault_withdraw`, `stellar_x402_create_payment`, and
  `stellar_x402_authenticated_payment` preserve keyring and signer-key errors
  with their original `auth.*` codes and messages.
- `pool init` charges the per-operation fee once per operation, three per
  channel. A fee whose total does not fit the transaction's fee field refuses
  with the new code `validation.fee_total_overflow` before anything is built.
- The SEP-29 warning for an unexpected `config.memo_required` value logs the
  value's length and the entry kind, not the bytes the endpoint returned.
- A confirmation poll request that the endpoint holds open ends at the
  submission deadline, and the sleep between polls ends there too. A submission
  returns within its timeout instead of waiting up to 60 seconds more. The
  idempotent submit path's one final retention check adds at most 2 seconds.
- A retry sleep ends at the caller's deadline instead of running up to 4
  seconds past it. A sleep that reaches the deadline ends the retries with the
  last error.
- `trustline` reports keyring and signer-key failures with their own `auth.*`
  codes, as the other keyring-signing verbs do: a missing signer entry is
  `auth.keyring_not_found`, a store failure `auth.keyring_platform_error`.
- The Friendbot refusal names the starting-balance rule: Friendbot funds an
  account only when its balance is below the Friendbot starting balance.
- A SEP-10 challenge with another network passphrase reports the passphrase
  class: the testnet or mainnet passphrase, or `<other network>`. A
  multi-byte character in the server's passphrase cannot panic the client.
- The MCP simulate steps for pay, create-account, trustline, and claim, and MPP
  charge prepare, record a pending approval when policy requires approval only
  for the paired commit tool. Such rulesets reach an approvable request.
- A `KNOWN_ISSUER` criterion that gates inflows checks the trustline commit
  against the trustline's asset, and the commit's audit rows record that asset.
- Invalid x402 payment requirements consume no spending-window headroom. A
  failure after admission, an endpoint refusal included, keeps the admitted
  spend.
- The `chain_id` argument descriptions of the x402 payment tools name
  `stellar:testnet` and `stellar:mainnet`. The x402 requirement spelling
  `stellar:pubnet` is not a valid `chain_id`.

### Security

- An expired binding does not satisfy the `HOME_DOMAIN` kind of a
  `counterparty_allowlist` criterion or `home_domain_resolved`:
  `counterparty list` and the policy snapshot skip cache entries past their TTL.
  An entry whose fetch time lies more than five minutes in the future counts as
  expired. A binding is evidence for one hour from its fetch. Policies that rely
  on the `HOME_DOMAIN` kind need `counterparty warm-up` on a schedule shorter
  than one hour, and policies that use `home_domain_resolved` need a scheduled
  `counterparty refresh <domain>` for each domain they rely on.
- The RPC client removes the stored credential, and the form it sends, from
  every error text it returns, before the URL scrub.
- A credential reference that names the keyring entry of another wallet key,
  or a service in the wallet's key namespace, refuses at load.
- The network crate scrubs server-provided RPC error text before the text enters
  a network error. Each `http`, `https`, `ws`, or `wss` URL in the text, and
  each JSON-escaped form of these URLs, loses its scheme, userinfo, path, and
  query. Such a URL reaches a CLI or MCP error envelope or a wallet log line as
  host and port. The endpoint field of a network error keeps its scheme, host,
  and port. The text then has whitespace runs collapsed, every other control
  character and every non-ASCII character escaped, and is cut at 200
  characters and quoted. The `error` string of a simulation answer gets the
  same scrub.
- A SEP-10 challenge or token answer with a non-2xx status reports the HTTP
  method, the status, and the web-auth endpoint's host. The wallet does not
  read the answer body. A transport failure reports its class and no URL.
- The x402 identity gate quotes SEP-10 and stellar.toml failure text and
  reports a stellar.toml syntax error by line and column. A web-auth answer
  that does not parse reports a fixed text. The counterparty CLI reports a
  stellar.toml syntax error by line and column.
- The x402 tools quote and bound the `scheme`, `network`, `amount`, `asset`,
  and `payTo` values an error names. They report a header that does not decode
  by its JSON error class and position. `stellar_x402_parse_receipt` escapes
  and bounds the receipt fields it returns.
- `fund_with_friendbot`, and with it the `friendbot` command,
  `accounts create --fund-with-friendbot`, and `stellar_friendbot`, accepts a
  Friendbot `hash` of exactly 64 hex characters and refuses any other answer
  with `network.rpc_unreachable`.
- x402 `create_payment` refuses, before signing, a simulation whose payer
  authorization differs from the SAC `transfer` it built or carries nested
  calls. It also refuses a re-simulation that returns authorization entries
  other than the signed entry.
- x402 `create_payment` clamps `maxTimeoutSeconds` to 300 seconds and turns
  it, with a five-second ledger estimate, into a window of 1 to 60 ledgers.
  The window counts ledger advances, not a guaranteed wall-clock lifetime. A
  `maxTimeoutSeconds` of zero and an expiration ledger that overflows refuse.
- x402 `create_payment` reads `getHealth` on the same endpoint and requires
  `healthy`. The unsigned simulation's ledger is at most one ledger ahead of
  the health ledger, and the re-simulation's ledger at most one behind it. The
  health and re-simulation ledgers lie before the expiration ledger. These
  checks compare one endpoint's answers, not independent freshness.
- x402 `create_payment` requires a minimum resource fee between 1 and
  10,000,000 stroops in both simulations, and an embedded resource fee between
  zero and that minimum.
- x402 `create_payment` refuses a restore preamble, and archived entries in the
  transaction data, in either simulation. The wallet has no restore path; a
  restoration made elsewhere unblocks the payment.
- `rustls-webpki` 0.103.15 to 0.103.16, `webpki-roots` 1.0.8 to 1.0.10, and
  `webpki-root-certs` 1.0.8 to 1.0.10, which resolve three advisories.
  RUSTSEC-2026-0382: certificate verification can accept a path through a
  distrusted emSign intermediate whose private key is public.
  RUSTSEC-2026-0381 and RUSTSEC-2026-0383: the bundled root sets hold
  `emSign ECC Root CA - G3`, which can allow such paths. The new versions drop
  this root. `webpki-root-certs` 0.26.11 stays in the lock as a re-export of
  1.0.10. The `reqwest` HTTPS clients verify server certificates with
  `rustls-webpki` against the `webpki-roots` set.
- `ctutils` 0.4.2 to 0.4.5, which resolves RUSTSEC-2026-0385: the mask
  generation of `ctutils::Choice` and its `u128` comparisons were not
  constant-time. The wallet reaches it through `hmac` 0.13 and `sha2` 0.11,
  and through `chacha20poly1305` 0.11 in `stellar-agent-headless-keyring`.
- `tokio` 1.52.3 to 1.54.1, which resolves RUSTSEC-2026-0386: the safe
  `AsyncFd` constructors accepted any raw file descriptor without proof of
  ownership. No wallet crate constructs `AsyncFd`.
- `deny.toml` accepts RUSTSEC-2026-0387 on `crypto-bigint` 0.5.5 with its
  rationale: operations intended to be constant-time can branch on secret
  values. The fix exists only in 0.7.6, which `elliptic-curve` 0.14 uses, and
  `soroban-env-host` still requires `elliptic-curve` 0.13 in its newest
  release, 30.0.0. The wallet reaches `crypto-bigint` only when it parses and
  normalizes an authenticator's P-256 signature, which is public data; passkey
  private keys never enter the wallet. The entry goes when `soroban-env-host`
  accepts `elliptic-curve` 0.14 and the workspace `p256` pin moves to 0.14.
- `mppx` 0.6.31 to 0.8.19 in the MPP interoperability harness, and
  `follow-redirects` 1.16.0 to 1.16.1 in the `@stellar/stellar-sdk` 17
  harness, which resolve four advisories. GHSA-727h-3vm5-qwq6 affects `mppx`
  before 0.8.1 and GHSA-vc9j-9wph-qghj affects `mppx` before 0.8.2.
  GHSA-8r9p-f939-6h3c and GHSA-q3jh-wrc6-jgq8 affect `follow-redirects`
  1.16.0. The harnesses compare the wallet's fixtures with the released
  JavaScript SDKs in CI, and no wallet crate depends on them.
- `toml` 4.3.0 to 5.0.1 in the MPP interoperability harness, which resolves
  GHSA-4qx8-w7c3-pj3p, GHSA-9j65-hcg3-gc64, and GHSA-9qmh-m7c6-f92p.
  The harness checks wallet fixtures against released JavaScript SDKs in CI.
  No wallet crate uses this npm package at runtime.
- `zod` 4.6.5 to 4.6.7 in the MPP interoperability harness, which resolves
  GHSA-mrhx-c7xc-m3w5. Validating an oversized array, set, or map that has a
  maximum size can exhaust memory: `zod` records an issue for every failing
  element before it checks that maximum. `mppx` and `@stellar/mpp` in the
  harness depend on `zod`, and no wallet crate uses this npm package at
  runtime.
- V1 policy signatures cover `reason`, `ttl_secs`, and `allow_opaque_signing`
  on each rule that carries them. A policy signed by an earlier release whose
  rules carry these keys fails verification with
  `policy.owner_signature_invalid`, and the message names those rules. Review
  such a policy and re-sign it with `stellar-agent profile sign-policy`. A
  policy whose rules carry none of them keeps its signature.
- The V1 policy loader refuses a key outside the policy schema with
  `policy.policy_file_parse_failed`, naming the key and its location, before it
  checks the signature. Each criterion kind accepts only its own keys.
  `profile sign-policy` refuses such a key in the policy body with
  `sign_policy.canonicalization_failed` and replaces the `[signature]` table
  whole, dropping any extra key in that table.
- The context-rule reader refuses a `Delegated` signer with more than two
  items and an `External` signer with more than three
  (`SignerDecodeError::TooManyItems`). It requires `policies` and
  `policy_ids` as lists of equal length, every policy an address, and every
  id a `u32`, with no repeated policy or id. Such a rule reads as
  `sa.deployment_failed` wherever a rule is read, and the verifier-migration
  planner refuses it. Thanks to @ngybnc.
- Context-rule listings and the signer and policy cap pre-checks take their
  counts from the shared context-rule decoder. A rule with misaligned or
  malformed signer or policy lists fails with `sa.deployment_failed`, and a
  listing names the rule id. Thanks to @huong8373tt-beep.

## [0.1.0-alpha.12] - 2026-10-15

Consolidated test targets for smaller test builds, trustline approvals stored as trustline changes, read-only smart-account verbs without a signer, a multicall router built from an in-tree contract, and keyring failures reported with their cause. The rustls update to 0.23.46 resolves four advisories.

Contributions by @ngybnc (#351) and @norman-bodis (#380, #383, #386, #390).

### Added

- The `TrustlineSimulated` approval kind names a trustline change and its limit.

### Changed

- The smart-account crate's offline integration tests run from two test targets,
  `smart_account` and `smart_account_test_helpers`; the vendored Wasm configuration
  test and the proxy-isolation test keep their own targets.
- The core crate's integration tests run from one test target, `core`.
- The network crate's offline integration tests run from two test targets,
  `network` and `network_test_helpers`.
- The nonce crate's integration tests run from one test target, `nonce`.
- The MCP crate's offline integration tests run from two test targets, `mcp` and
  `owner_key_rewrite_integration`, and its live suites build only with
  `testnet-acceptance`.
- The CLI crate's offline integration tests run from one test target, `cli`, and its
  live suites build only with `testnet-acceptance`.
- The two-argument `map_keyring_error` and `classify_keyring_error` functions
  in core and network are deprecated. Use their operation-aware counterparts.
- `AuthError::KeyringPlatformError` carries a safe `detail`. Constructors supply
  the detail; matches use `KeyringPlatformError { .. }`. The Display changes;
  `auth.keyring_platform_error` and the auth category stay unchanged.
- Dev and test profiles use workspace line tables and omit dependency debuginfo;
  tests disable incremental caches. The toolchain uses the minimal installation
  profile with rustfmt and clippy.
- Preflight scopes clippy, rustdoc, and tests to changed packages and their direct
  dependents. Contribution guides start local verification with preflight and
  use CI for the offline workspace suite.
- The building guide documents disk use, debugging overrides, and opt-in cleanup.
- Trustline approvals are stored, rendered, listed, and audited as trustline changes.
  The MCP commit gate accepts only the approval kind of its tool.
- An approval file with a `trustline_simulated` entry needs this version or later.
  Processes sharing a store upgrade together.
  Older binaries reject the whole file, including unrelated entries; expiry alone does not restore compatibility.
- Trustline approvals from an earlier version answer `policy.approval_required`.
  Simulate and approve again.
- The three log lines of the CLI's shared value audit writer acquisition end in
  `refusing`, which fits the callers that neither sign nor submit. Two tests pin
  the Enforce binding check at the `approve` site and at the value audit
  pre-flight. The audit log recovery guide names the `audit reanchor` repair rows
  in the plural. Thanks to @ngybnc.
- The smart-account crate's browser, MCP, SEP-48, DeFi, and DeFindex
  acceptance suites live in the unpublished
  `stellar-agent-smart-account-acceptance` crate, so an isolated test build of
  smart-account excludes the browser client, the MCP server, the WebAuthn
  bridge, and those three crates.
- Breaking (CLI and smart-account API): `smart-account rules verify-pins`,
  `signers list`, and `signers refresh` load no signer and accept mainnet
  profiles. They no longer take `--signer-secret-env`, `--sign-with-ledger`, or
  `--account-index`; the optional `--source-account <G>` names an existing
  account as the simulation source. On a persisted profile they need
  `profile rotate-audit-key` first, and otherwise refuse with
  `audit.chain_key_unavailable`. The smart-account crate's
  `ContextRuleManager::verify_rule_wasm_pins` takes an optional source account;
  `None` simulates from the sentinel account without an account lookup.
- The multicall router Wasm that `smart-account multicall` and the live multicall
  suite target builds from the in-tree contract `contracts/multicall-router/`
  with a pinned toolchain, so the vendored router uploads on protocol 29
  networks. `MULTICALL_WASM_SHA256` changes with it: remove an existing
  registration with `smart-account unregister-multicall` (no `--force`), then
  register a router deployed from the new Wasm.

### Fixed

- The MCP refusal tests accept a server that exits before reading stdin.
- Keyring write and store failures report `auth.keyring_platform_error` with
  their cause instead of `auth.keyring_not_found`.
  Read failures other than a missing entry, and construction failures, now
  report `auth.keyring_platform_error`.
- `headless-dpapi` names a failed `CryptProtectData` operation and its numeric
  Windows code when available, with guidance for master-key access failures.
- `profile enroll-signer` refuses an unset secret without touching the profile.
- The approval prompt, `approve list`, and both inboxes name the trustline,
  account, asset, and limit.
- With a pending rule proposal, the rule-create action of
  `stellar_toolset_invoke` queues the first-invoke approval and answers
  `toolset.first_invoke_approval_required`
  instead of `toolset.enforcement_error` with `approval.writer_locked`.
  With a matching grant and a valid attestation, the action proceeds to signing
  instead of answering `policy.approval_required`.
- `smart-account multicall` evaluates the selected profile's signed V1 policy,
  with persisted window state, so a matching allow rule whose criteria pass
  permits the bundle. A Noop profile refuses with `policy.engine_required`, and a
  policy that cannot load refuses with `policy.engine_unavailable`.
- The multicall cross-RPC check accepts two simulations that differ only in
  their authorization nonces, expiration ledgers, signature placeholders, and
  matching footprint nonce keys. A refusal raised during submission, such as a
  cross-RPC divergence, reports its own phase and reason.
- Multicall transactions invoke the registered router's `exec` and carry the
  smart account's authorization.
- The multicall testnet acceptance suites deploy the vendored router and run
  without a hand-set router address or secondary endpoint.
- The RPC error redaction keeps the query of a URL out of the output when the
  query holds a comma or parentheses.

### Security

- `rustls` 0.23.45 to 0.23.46, which resolves four advisories.
  RUSTSEC-2026-0346: the `Debug` output of client session values exposes TLS
  secrets. RUSTSEC-2026-0347: buffered application data reaches the outer
  server after an ECH rejection. RUSTSEC-2026-0348: Brotli certificate
  decompression can allocate up to 1 GiB before authentication.
  RUSTSEC-2026-0349: an unauthenticated ServerHello can downgrade later
  connections to classical key exchange. The remote approval server uses
  `rustls` for its TLS listener. The HTTPS clients use it for Stellar RPC
  calls and for requests to Friendbot, `stellar.toml` files, SEP-6 and SEP-24
  anchors, and SEP-10 and SEP-45 authentication endpoints.

## [0.1.0-alpha.11] - 2026-10-07

A security fix for MCP policy evaluation with chain-bound rules, and the fixes from the alpha.10 release tests on macOS and Windows.

### Security

- In `0.1.0-alpha.1` through `0.1.0-alpha.10`, the MCP server and the CLI
  `smart-account multicall` command match policy rules against an empty chain,
  so a rule with an exact `chain` never applies there. The MCP server now
  evaluates policy rules and records spending with the profile's chain, so an
  exact `chain` rule applies on the MCP path as on the CLI. A wrong `chain_id`
  argument fails with `invalid_params` before any policy decision. SEP-43
  sign-and-submit counts toward the rate limit of its matching rule. The CLI
  `smart-account multicall` command evaluates and records its bundle with the
  profile's chain.

### Added

- `WalletError::Approval(ApprovalFailure)` and `ErrorCategory::Approval` classify approval-specific failures. Library callers of `load_and_validate_entry` and `attest_and_persist` receive the new variant for these failures.
- The shortened README gives an overview, and the getting-started guide holds
  the direct download, the Windows PowerShell steps, the macOS Gatekeeper note,
  and the profile setup details. `docs/verifying-releases.md` shows how to check
  a release archive against `SHA256SUMS`, its cosign signature, and its SLSA
  provenance.

### Changed

- The getting-started sample policy allows testnet payments up to 100 XLM per day and requests operator approval for other calls except balance reads.

### Fixed

- `profile init` lists audit-key rotation before signer enrollment on both engines so the first enrollment writes its audit row.
- `accounts create --profile` help describes the profile's chain and endpoints for either funding mode.
- `audit verify` reports each verifier failure with its `audit.*` code and diagnostic text. A missing log has a remediation message.
- Approval-specific failures from the CLI and shared attestation API use `approval.*` envelope codes. Their messages omit the code prefix and internal wrapper. The MCP server's direct JSON-RPC approval errors are outside this change.
- Multicall submission requires the call chain to match the profile chain at entry, before bundle validation or side effects.

- CLI help names `--account` as required for balances and describes JSON profile-list output and audit sidecar re-signing. The `stellar_balances` MCP description uses `--account` in its CLI equivalent.
- `trustline` and `claim` print one JSON envelope. The typed preview is in `data.preview` on success and in `error.details.preview` when a later step fails.
- An argument the CLI parser refuses prints one `validation.usage_error` envelope on stdout and exits `1`, with nothing on stderr. `--help` and `--version` still print their text and exit `0`.
- Friendbot's refusal to fund an existing account reports `network.friendbot_account_already_funded`, naming the account. The `friendbot` command, `accounts create --fund-with-friendbot`, and `stellar_friendbot` share the code.
- `balances` requires `--account` at the argument parser, so omitting it reports `validation.usage_error`.
- A headless keyring backend that cannot be set up reports `auth.keyring_config_invalid`. A padded or standard-alphabet `STELLAR_AGENT_HEADLESS_KEYRING_KEY` is refused with a message naming that cause.
- `profile init` next steps include `profile rotate-nonce-key` and, for a V1 profile, creating the policy file before `profile sign-policy`.

## [0.1.0-alpha.10] - 2026-10-05

First contributions from outside the maintainers: @Revan0809 (#280), @harshit3355 (#308), @thadidaniel-ctrl (#305, #306), and @abhicodes-007 (#312).

### Added

- Wire codes `profile.network_flag_mismatch`, `auth.enrolled_signer_unpinned`, and `auth.enrolled_signer_mismatch` identify network assertions and signer enrollment refusals.
- Core `check_enrolled_signer` and network `enrolled_keyring_signer` enforce the enrolled identity on mainnet.
- `--profile` selects profiles for `smart-account rules get`, `rules get-spending-limit`, `deploy-policy`, `deploy-ed25519-verifier`, `deploy-spending-limit-policy`, and `deploy-webauthn-verifier`.
- Core `redact::CREDENTIALED_URL_INPUT_REFUSAL` is the refusal text for an RPC URL input that carries credentials.
- Core `check_endpoint_url` and `Profile::validate_endpoint_urls` apply the endpoint rule to a profile's three endpoint fields. A refusal is an `EndpointUrlError` naming the field and an `EndpointUrlRejection`, never the URL. The loader reports one as `ProfileLoadError::InvalidEndpointUrl`, and a mainnet file without `rpc_url` as `ProfileLoadError::MainnetRpcUrlRequired`.
- `stellar_agent_network::NetworkContext` carries the chain identity and RPC endpoints for a command, with a canonical passphrase and redacted `Debug` output.
- Core profile APIs `check_mainnet_selection` and `ResolvedProfileName::from_flag` preserve explicit profile selection. `ProfileLoadError::to_validation_error` maps loader refusals to validation errors.
- Wire codes `profile.non_overlayable_field` and `profile.mainnet_requires_explicit_profile` identify refused overlays and implicit mainnet selection.
- `AttestationBinding` and `ApprovalContext` name the profile and the chain an approval is bound to and rendered under.
- `envelope_source_account` returns the effective source of a single-operation envelope; `approve list` reports it as `source` on payments and `envelope_source` on claims.
- `approve` prints the profile, the network, the endpoint host, the enrolled signer, and the envelope source before the approval prompt; the loopback and remote inbox pages show the same rows.
- The approve hints name the profile; the simulate responses name the profile and the chain id.
- `shell_word` quotes a word for a POSIX shell.
- `test_helpers::HeldRuleLock` and `test_helpers::hold_rule_lock`, under the
  `test-helpers` feature, hold a rule lock until the returned value is dropped.
- `DELEGATED_SIGNER_ADDRESS_REASON` states the G-strkey or C-strkey input requirement.
- `PendingAddStep::new_for_test` constructs a pending add under `test-helpers`.
- `Caip2::from_passphrase` maps a network passphrase to its chain id.
- `stellar_agent_core::redact` holds the URL redaction helpers; the network crate re-exports them.
- `Profile::redacted` returns a `RedactedProfile`, the serialized view with URL fields reduced to scheme, host, and port.
- Four audit event kinds record a version-2 signer-set state:
  `SaSignerSetBaselinedV2`, `SaSignerAddedV2`, `SaSignerRemovedV2` and
  `SaThresholdChangedV2`. Each row carries every signer's full identity (an
  Ed25519 key, an External verifier with the SHA-256 and length of its key
  data, or a delegated contract), a threshold observation that is `null` when
  the rule has no simple-threshold policy, and an account digest that binds
  the smart account to its network passphrase. Their 32-byte fields are
  lowercase hex. The snapshot is the value type `SignerSetSnapshotV2`, built
  from `SignerEntryV2`, `SignerIdentityV2` and `ThresholdObservation`;
  `SignerSetSnapshotV2::validate` refuses unsorted or duplicate signer ids and
  empty External key data with `SignerSetCanonicalBodyError::MalformedSnapshotV2`.
  `AuditEntry::new_sa_signer_set_baselined_v2`, `new_sa_signer_added_v2`,
  `new_sa_signer_removed_v2` and `new_sa_threshold_changed_v2` construct the
  rows. `compute_signer_set_digest_v2` hashes a snapshot under the domain
  `sa.signer_set.v2.divergence`, `account_digest` hashes the account under
  `sa.account_id.v1`, and `BaselineReason` gains `ConfirmedInstall`. The four
  value types, `SignerSetView` and `SignerSetViewPayload` are re-exported from
  `stellar_agent_core::audit_log` and `stellar_agent_smart_account::signers`;
  the digest functions and domain constants from `stellar_agent_core::audit_log`.
- SEP-43 `signAuthEntry` signs CAP-71 envelope type 10
  (`SorobanAuthorizationWithAddress`) preimages, the preimages
  `@stellar/stellar-sdk` v17 builds for `SorobanCredentials::AddressV2`
  entries, beside envelope type 9 (`SorobanAuthorization`). A type 10
  preimage must be bound to the signing key's `ScAddress::Account`; a preimage
  bound to another account, a contract or a muxed account is refused with
  `sep43.invalid_address` before any signing. Every other preimage case is
  refused with `sep43.malformed_auth_entry`.
- The `stellar-agent-soroban-auth` crate maps a `SorobanCredentials` arm to its
  authorization preimage version, builds the envelope type 9 or type 10
  preimage, and hashes it into the signature payload.
- The signers manager observes a rule's signer set in version 2 through both
  RPC endpoints: each endpoint reads the rule, then each attached policy's
  executable, then the simple-threshold value, and the endpoints must agree.
  A rule without a simple-threshold policy observes no threshold. `signers
  list` and `signers refresh` record `SaSignerSetBaselinedV2` rows, and the
  signer verbs record `SaSignerAddedV2`, `SaSignerRemovedV2` and
  `SaThresholdChangedV2` rows.
- `signers list` over an existing baseline compares the chain with it and
  reports `baseline` (`matched`, `diverged` or `not_comparable`, or `none`
  for a first observation). `signers refresh` compares before it re-anchors
  and reports `previous_baseline`; `--accept-divergence` records a changed
  set or a version-1 baseline the chain cannot be compared with.
- `sa.signer_set_baseline_legacy` (`SaError::SignerSetBaselineLegacy`)
  refuses `signers add`, `remove`, `set-threshold`, and `batch-add` on version 1.
  It also refuses `rules add-policy` and `rules remove-policy` for any policy,
  and a `migrate-verifier` removal.
  `sa.baseline_write_failed` (`SaError::BaselineWriteFailed`, stages in
  `BASELINE_WRITE_STAGES`, reason capped at
  `BASELINE_WRITE_REASON_MAX_BYTES`) reports a signer-set state row that was
  not recorded, with the transaction hash when a signer mutation confirmed.
- `ListOutcome`, `RefreshOutcome` and `PreviousBaseline` in
  `stellar_agent_smart_account::managers::signers`, and `Display` for
  `SignerSetView` (`v{version} count={n} threshold={t|none}`).
- A rule the wallet installs is recorded as its own signer-set baseline.
  After the install confirms, both endpoints are read at or past the
  confirmation ledger. The observed signers and simple-threshold policy must
  be the authorized definition, and the wallet writes a
  `SaSignerSetBaselinedV2` row with reason `confirmed_install`. The signer
  verbs work on the new rule without a `signers list` first.
- `sa.install_state_mismatch` (`SaError::InstallStateMismatch`) reports an
  install that confirmed and was not baselined: the observed rule is not the
  definition, or the return value carried no rule id. Its message names the
  transaction and two ways to settle the rule: delete it under rule 0 or
  accept it with `signers refresh`. An install whose baseline is not
  observed or not written reports `sa.baseline_write_failed` with the
  transaction hash.
- `simple_threshold_policy::parse_simple_threshold_install_param` reads the
  threshold from the simple-threshold policy's install parameter.
- The `test_helpers` module (feature `test-helpers`) builds a signers
  manager and a rule manager that share one audit writer.
- `sa.pinned_verifier_absent` (`SaError::PinnedVerifierAbsent`) refuses
  signing under a rule that holds an `External` signer while its pin record
  pins no verifier, since the live verifier would sign unchecked. The
  pinned-hash drift check raises it before anything is simulated, writes no
  drift row, and passes it through unfolded; `multicall` reports it at phase
  `policy_gate`, and `rules verify-pins` reports the verifier as `drift`.
  `signers refresh --rule-id N` repairs the record.
- `signers refresh` pins the live verifier of a rule whose pin record pins
  none while the rule holds `External` signers. Each live verifier is probed
  as `rules create` probes one; the new `--accept-mutable-verifier` and
  `--accept-unknown-verifier` flags admit a mutable or unknown one. After the
  baseline row, the override rows and a `SaContextRulePinsUpdated` row with
  the new reason `baseline_refreshed` record the pin, and the envelope
  reports `verifier_pinned`. Two verifier addresses whose pins are equal, in
  hash and executable reference, share one pin. Live verifiers whose pins
  differ refuse with `sa.multiple_pinned_hashes_unsupported` before the
  baseline or any pin row is written.
- `PinsUpdateReason::BaselineRefreshed` (`baseline_refreshed`), and
  `RefreshOptions` in `stellar_agent_smart_account::managers::signers`, the
  options of `refresh_signer_baseline`. `RefreshOutcome` gains
  `verifier_pinned`.
- `PendingAddStep` (re-exported at the crate root) and
  `MigrationSubmitResult::pending_add`: the add that completes a migration
  pair whose removal was sent. It carries the rule, the removed signer's
  id, the destination verifier and the key data. It also carries the
  removal's hash, whether the removal confirmed, and the add's hash when its
  outcome is unknown. `SignerStepSubmitOutcome::new_signer_id` is the id the
  chain assigned to the restored signer.
- The `migrate-verifier` envelope reports `pending_add` (with
  `recovery_command`, the exact `signers add` with the invocation's
  signer-source, `--profile`, `--network` and `--timeout-seconds` flags),
  each step's `key_data_hex`, and `new_signer_id` for a completed pair. On a
  pair that stopped after its removal was sent, the command prints the line
  that completes it on stderr before the envelope. The line is the
  `signers add`, or the `signers refresh --accept-divergence` then the add
  after `sa.baseline_write_failed` or `sa.signer_set_diverged`, or the wait
  for a transaction whose outcome is unknown. On a rule with remaining
  source signers the line names the re-run of `migrate-verifier` for them
  after the refresh or the wait, and before the add.
- `stellar_agent_network::refuse_mainnet_write` refuses a mainnet passphrase
  or a mainnet-pattern RPC URL with `NetworkError::MainnetWriteForbidden`. It
  performs no I/O.
- `SaError::MainnetWriteForbidden` reports `network.mainnet_write_forbidden`
  from the smart-account crate.
- `DefiAdapterError::MainnetWriteForbidden` carries the same refusal through
  the DeFi adapters.
- `stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL` is the refusal
  detail of every sign-only mainnet refusal, and it carries the canonical
  code.
- Wire code `audit.log_binding_changed` (`ValidationError::AuditLogBindingChanged`)
  reports a profile whose audit log path or audit key differs from its
  recorded audit binding.
- Wire code `validation.key_matches_owner_public_key`
  (`ValidationError::KeyMatchesOwnerPublicKey`) reports a symmetric key that
  is, or may be, the profile's owner public key. `NonceError`,
  `WindowStoreError`, and `CounterpartyError` gain a `KeyMatchesOwnerPublicKey`
  variant, and `NonceError` gains `KeyTooLong` (`nonce.key_too_long`).
- `ValidationError::AuditBindingChangeNotAcknowledged` reports the missing
  `audit reanchor` flag under `validation.acknowledgement_required`.
- `ProfileLoadError::OverlayMayOnlyTighten` and
  `ValidationError::ProfileOverlayMayOnlyTighten` report an `mcp_disabled`
  overlay other than `true` under `profile.non_overlayable_field`.
- `TipAnchorReason::BindingChanged`, wire `binding_changed`, on the
  `audit_tip_anchored` row an acknowledged binding change appends.
- Core `audit_log::binding` with `AuditBinding`, `BindingCheck`,
  `RecordedBinding`, and `AuditBindingParseError`.
- Network `KeyringAuditBindingStore`, the keyring store of a profile's audit
  binding, and `check_audit_binding`.
- `KeyringEntryRef::default_audit_binding`, service
  `stellar-agent-auditbinding-<profile>` and account `default`.
- Core `audit_log::tip_anchor::log_path_sha256`,
  `tip_anchor_account_for_digest`, `reanchor_count_account_for_digest`, and
  network `KeyringTipAnchorStore::for_path_digest`.
- Core `audit_log::verify::check_anchor_against_walk` is public, beside
  `stored_anchor_disagrees_with_walk`. `StoredTipAnchor::from_raw`,
  `AuditWriter::stored_anchor_disagrees`, `ReanchorAcknowledgement`, and
  `AuditWriter::reanchor_acknowledging` back the binding acknowledgement.
- Core `profile::owner_key` decodes both owner key forms, rewrites older-form
  entries, and holds `OwnerKeyContext`, `refuse_owner_key_coordinate`, and
  `refuse_owner_public_key`.
- Core `profile::loader::ProfileOrigin` and
  `load_default_or_testnet_fallback_from_dir`.
- `WalletServer::with_audit_binding_check`.
- MCP `transport::load_selected_profile` resolves the server's startup profile
  with its origin.
- Network `keyring::AUDIT_KEY_FIELD` and `policy_state::POLICY_STATE_KEY_FIELD`,
  core `approval::attest::ATTESTATION_KEY_FIELD`, and nonce
  `mint::NONCE_KEY_FIELD` name the profile fields an owner key refusal
  reports.
- Test support `keyring_mock::install_with_write_error` fails the next write at
  one coordinate.
- `x402_authorization_withheld`, an audit event kind written when an x402
  payment fails after its `x402_payment_authorized` row. It carries the
  network, the scheme, and a `failure_stage` of `resimulation`,
  `response_processing`, or `encoding`, and shares the authorized row's
  `request_id`. `AuditEntry::new_x402_authorization_withheld` constructs it.
- The audit outbox: `<log>.outbox` queues consent rows while a draining writer
  in another process holds the log, beside `<log>.outbox.lock` and
  `<log>.drain.lock`. `AuditOutbox` appends to it; `drain_lock_is_held`,
  `inspect_outbox`, and `OutboxInspection` read its state.
- `ConsentAudit` names where `attest_and_persist` writes the consent row: an
  `AuditWriter` or an `AuditOutbox`.
- `stellar_agent_core::audit_log::audit_writer_refusal` maps an audit-writer
  failure to the wallet error that names it. The consent row, the CLI audit
  pre-flight, and the MCP audit pre-flight all refuse through it.
- `AuditWriter::drain_outbox` appends the queued rows and empties the outbox.
  `AuditWriter::write_built` drains, completes any rotation the append needs,
  builds an entry from the current tip, and appends it with nothing in
  between.
- `audit verify` reports `outbox_pending`, the number of queued rows, and warns
  `outbox_torn_tail`, `outbox_unparseable`, or `outbox_unreadable` without
  changing the chain verdict. An unreadable outbox omits `outbox_pending`. The
  warnings are the `VerifyWarning` variants `OutboxTornTail`,
  `OutboxUnparseable`, and `OutboxUnreadable`.
- `stellar_agent_x402::exact::AuthorizationToTransmit` and
  `X402Error::TransmitGateRefused`, wire code `x402.transmit_gate_refused`.
- Detail sub-codes `audit.outbox_unusable` and `audit.outbox_busy`, under
  `audit.chain_key_unavailable`. `audit.outbox_unusable` names the line, the
  column, and the class of the parse failure, never the line's content.
- `ReanchorReport::outbox_drained` and `ReanchorReport::outbox_refusal`.
- `ApprovalKind` and `RegistrationInput` implement `PartialEq`.

### Changed

- CLI transaction commands read their chain and endpoints from the loaded profile. An unnamed, missing profile uses the zero-config testnet profile.
- `--network` is optional and must match the profile's chain.
- `--rpc-url` and `--secondary-rpc-url` are optional testnet overrides. Mainnet profiles refuse either flag, including equal values.
- An absent `--secondary-rpc-url` uses the profile's secondary endpoint. Smart-account rule commands perform their cross-RPC check when a secondary endpoint is configured.
- An environment or programmatic overlay may set only operational profile fields, in three classes. `submit_timeout_seconds` is overlayable on every chain. `rpc_url`, `secondary_rpc_url`, `oracle_provider_url`, `mcp_signer_default`, `cross_check_threshold_stroops` and its alias `usd_threshold`, `classic_fee_per_op_stroops`, `classic_max_fee_per_op_stroops`, `smart_account_max_context_rule_scan_id`, and `session_rule_max_horizon_ledgers` are overlayable on testnet only. `mcp_disabled` is overlayable on every chain, and only to `true`. Every other profile key is refused on every chain with `profile.non_overlayable_field`, even when the value equals the file. That includes `chain_id`, `version`, every keyring coordinate, `audit_log_path`, `policy`, `wallet`, `remote_approval`, `served_pages`, and the pool fields. A `STELLAR_AGENT_*` variable that names no profile key is ignored.
- A mainnet profile names its RPC endpoint; mainnet has no default endpoint. A mainnet profile file without `rpc_url` refuses to load, and `profile migrate` refuses such a v1 file, both with `validation.mainnet_rpc_url_required`.
- `rpc_url`, `secondary_rpc_url`, and `oracle_provider_url` must be HTTP or HTTPS URLs on every chain, and HTTPS URLs with no userinfo on mainnet. The profile loader, `profile init`, and `profile migrate` refuse a URL that breaks the rule with `validation.config_invalid`. The message names the field, not the URL.
- `profile migrate` reports load refusals with validation codes: `validation.profile_not_found` for a missing file, and `validation.config_invalid` for a file it cannot read. A refused migration writes nothing.
- `pay`, `claim`, `accounts create`, `accounts deploy-c`, `trade`, `vault`, `trustline`, and the four `smart-account deploy-*` commands keep two load refusals typed. A named profile's endpoint URL that breaks the endpoint rule reports `validation.config_invalid`, and a mainnet profile without `rpc_url` reports `validation.mainnet_rpc_url_required`. Their other load failures keep `profile.load_failed` (`trustline.profile_load_failed` on `trustline`).
- `approve operator enroll` and `credentials add-passkey` refuse a mainnet profile without `rpc_url` and a profile whose endpoint URL breaks the endpoint rule.
- `Profile::builder_mainnet` and `Profile::builder_mainnet_named` take the RPC URL. `Caip2::default_rpc_url` returns an `Option`, `None` for mainnet. `ValidationError::MainnetRpcUrlRequired` carries the profile name.
- The `secondary_rpc_url` inputs of `stellar_dex_trade`, `stellar_defindex_vault_deposit`, and `stellar_defindex_vault_withdraw` default to the profile's secondary endpoint. Mainnet profiles refuse these inputs before other handler work.
- Mainnet seed, Ledger, and keyring signers must match the enrolled signer. Missing or malformed enrollment pins are refused.
- `smart-account multicall` refuses a mainnet profile before registry, writer, or signer access.
- RPC URL flags, including `profile init --rpc-url`, and MCP `secondary_rpc_url` inputs refuse URLs containing credentials; the refusal states that only a testnet profile file may hold a credentialed endpoint.
- `pay`, `claim`, and `accounts create` apply the profile's `[wallet]` unlock controls to the signing seed.
- `accounts create --fund-with-friendbot`, `accounts deploy-c`, and `fees stats --profile` read their network from the resolved profile. `accounts deploy-c` opens an audit writer only with `--profile`.
- `accounts deploy-c`, the four smart-account deployment commands, `rules get`, `rules get-spending-limit`, `register-multicall`, and `unregister-multicall` refuse an explicitly named missing profile.
- `NetworkContext::from_profile` copies `secondary_rpc_url`; `NetworkContext::from_flags` is renamed `NetworkContext::new`.
- `SignersManagerConfig` and `ContextRuleManagerConfig` redact endpoint URLs and audit writers in `Debug`. Signers manager construction errors redact endpoint URLs too.
- The MCP tools `stellar_rule_create`, `stellar_rule_create_commit`, `stellar_rules_list`, and `stellar_rules_get` build their smart-account managers with the profile's secondary endpoint. The rule submission's cross-RPC check uses it when one is set.
- A mainnet profile loads only through `--profile <name>`. `STELLAR_AGENT_PROFILE` never selects one, and a mainnet `default.toml` needs `--profile default`. Keep the filename: its identity is bound to its keyring entries.
- Before the first run after upgrading, move every value a refused environment variable sets into the profile file, `STELLAR_AGENT_AUDIT_LOG_PATH` for example. The first keyed use records the audit binding from the file, so the file must name the log the profile writes. Unset the refused variables, remove refused keys from programmatic overlays, then run `stellar-agent profile show --profile <name>` to confirm the file's chain and endpoint.
- MCP tools and CLI transaction verbs read their network identity from one context per invocation.
- A profile under a refused overlay reads as `profile_resource_unloadable` on MCP profile resources. Account enumeration skips profiles whose load is refused.
- The approval attestation binds the profile name and the chain id under a versioned domain tag. The commit refuses an approval attested on an earlier build; the inbox shows it as resolved until it expires, and the agent simulates and approves again. The CLI and the MCP server must run the same build.
- Pending entries without an attestation can be approved under the new layout. The store needs no migration. Earlier blobs receive the existing payment, claim, MPP, or clawback refusal and expire normally.
- Toolset grants recorded on an earlier build keep suppressing the first-invoke prompt; each action still needs its own approval.
- `compute_attestation`, `verify_attestation`, `verify_toolset_gate_attestation`, `attest_and_persist`, `record_first_invoke_grant`, `build_attested_grant`, and `ToolsetGrant::verify_attestation` take the attestation binding. The three `PendingApprovalStore` verifiers, `commit_authorization`, and `verify_pending_approval` also take it. `DecisionContext::new` takes the approval context; `ToolsetGrantRequest` carries the binding.
- `approval_required_indistinguishable` names the profile in its hint.
- `EVENT_KIND_VARIANT_COUNT` increases from 65 to 69.
- Under `test-helpers`, `SignerStepSubmitOutcome::new_for_test` takes
  `new_signer_id`. `MigrationSubmitResult::new_for_test` takes
  `failed_step_remove_tx_hash` and `pending_add` for the failed pair.
- `rules create --signer-delegated` takes `<STRKEY>`.
- `Profile`'s debug output redacts `oracle_provider_url`.
- `profile show`, `profile init` and the MCP profile resource report URL fields as scheme, host, and port only.
- The `rpc_url` parse error names the parse failure and omits the URL text.
- `DecodedOnChainSigner` gains `DelegatedContract` for a `Delegated` signer
  with a contract address and is `#[non_exhaustive]`, its `External` variant
  included. `to_identity_v2` and `to_signer_pubkey_v1` project a decoded
  signer; the second refuses a contract delegate with
  `SignerDecodeError::DelegatedAddressNotAnAccount`. A rule holding a
  contract delegate is readable.
- `SignerDecodeError::ExternalKeyDataEmpty` refuses an `External` signer with
  empty key data, so a rule holding one is unreadable for every signer-set
  read and for the executable pin check of every rule-authorized signing
  verb.
- `SignersManager::get_rule_signers` returns `Vec<SignerEntryV2>`.
  `list_signers` returns `ListOutcome`. `add_signer` and
  `batch_add_signers` take the signer `ScVal`s only and decode each identity
  from it; `batch_add_signers` returns the id the chain assigned to each
  signer, in input order.
- `SaError::SignerSetDiverged` carries a `SignerSetView` on both sides (on the
  wire, `expected` and `observed` gain a `version` tag) and an optional
  `tx_hash`. Its message names `signers list` to inspect and `signers refresh
  --accept-divergence` to accept. `SignerSetMissingBaseline` names `signers
  list --rule-id N`.
- `FrozenChainStateTuple::observed_chain_state` returns a `SignerSetView`, and
  `simulation_ledger` carries the ledger of the observation.
- The `SaSignerSetDiverged` audit row's `expected_threshold` and
  `observed_threshold` are optional and omitted when absent, and a new
  `snapshot_version` is `2` for a version-2 comparison and omitted for version
  1, so existing rows re-serialize unchanged.
  `AuditEntry::new_sa_signer_set_diverged` takes the two views.
- `signers add`, `remove`, `set-threshold` and `batch-add` compare the chain
  with the rule's baseline before they submit and refuse a changed set with
  `sa.signer_set_diverged`. After the transaction confirms they read both
  endpoints at or past the confirmation ledger, require exactly the intended
  change and record it; any other result is `sa.signer_set_diverged` with the
  transaction hash.
- A version 1 baseline needs one `signers refresh --rule-id N` before
  `signers add`, `remove`, `set-threshold`, or `batch-add`. The same step is
  required before `rules add-policy` or `rules remove-policy` for any policy,
  and a `migrate-verifier` removal. Refresh compares the version 1 projection
  and records version 2 state.
- The `signers list` and `signers refresh` envelopes carry `threshold` as
  optional (`null` without a simple-threshold policy) and
  `snapshot_version`; `list` adds `signer_summaries` and `baseline`, and
  `signer_kinds` gains `delegated_contract`.
- `signers list` and `signers refresh` accept a rule without a
  simple-threshold policy. `signers remove` on a rule whose policies include
  none refuses with `sa.threshold_policy_identification_failed`, and `signers
  set-threshold` on a rule without one with `sa.threshold_policy_not_installed`.
  `signers batch-add` accepts a rule without a simple-threshold policy.
- The passkey signing path works on a rule without a simple-threshold policy
  once the rule has a version-2 baseline.
- A passkey signer added to a pinned rule pins its WebAuthn verifier like any
  other `External` verifier. For a passkey, the `signers list` entry in
  `signer_kinds` and a `sa.threshold_unreachable` refusal's
  `requested_op.signer_type` read `external`. The `signers add` envelope
  keeps `signer_source` as `webauthn`.
- A rule whose policy instance is an external reference with no live tag
  entry refuses signer-set reads with `sa.contract_instance_unsupported`.
- `rules add-policy` and `rules remove-policy` observe the policy's
  executable through both endpoints before submission. Attaching the
  simple-threshold policy refuses a rule that already has one with
  `sa.threshold_policy_identification_failed`, and requires a non-zero
  `{ threshold: u32 }` parameter. Once it confirms, a `SaThresholdChangedV2`
  row records the new threshold. Detaching it records the cleared threshold
  the same way. A rule with two simple-threshold policies accepts the detach of one of
  them when it has a version-2 signer-set state row, recorded before the rule
  gained its second policy, and its signers equal the row's; the wallet then
  records the remaining policy's threshold. Such a rule with no state row
  refuses with `sa.signer_set_missing_baseline`, and only `rules delete
  --rule-id N --auth-rule-id 0` removes it; removing a policy other than the
  two from such a rule refuses with
  `sa.threshold_policy_identification_failed`. A confirmed attach or detach
  whose result is not the intended change refuses with
  `sa.signer_set_diverged` and the transaction hash; its pin and policy rows
  are still written.
- `rules add-policy` and `rules remove-policy` lock the target rule and their
  non-zero auth rules. Under the locks they compare the target with its
  version-2 signer-set state, observe the policy, plan the pin record,
  submit, record the threshold change and write the pin rows; the policy and
  raw rows follow. A concurrent `signers add` on the rule runs before or
  after the whole verb. The comparison runs for any policy. A rule without a
  version-2 state therefore refuses an attach or removal of any policy with
  `sa.signer_set_missing_baseline` or `sa.signer_set_baseline_legacy` before
  submission. The row order of a confirmed attach is `SaThresholdChangedV2`
  (simple-threshold policy only), the override rows,
  `SaContextRulePinsUpdated`, `SaPolicyAdded`, `SaRawInvocation`; of a
  confirmed removal `SaThresholdChangedV2` (simple-threshold policy only),
  `SaContextRulePinsUpdated`, `SaPolicyRemoved`, `SaRawInvocation`.
- `rules remove-policy` refuses before submission when the rule has no
  signer-set state (`sa.signer_set_missing_baseline`, before any RPC), and
  when a rule with a state is not on chain (from the comparison's rule read).
  It refuses a policy id the rule does not hold (`sa.deployment_failed`,
  after the comparison), and a policy whose executable cannot be read
  (`sa.deployment_failed`, `sa.contract_instance_unsupported` or
  `network.rpc_divergence`). `rules delete --rule-id N --auth-rule-id 0`
  removes a rule whose policy stays unreadable.
- A confirmed `rules add-policy` whose return value carries no policy id
  returns `sa.baseline_write_failed` at stage `observe` with the transaction
  hash and writes its pin rows, for any policy.
- `SignersManager::refresh_signer_baseline` takes `RefreshOptions` and returns
  `RefreshOutcome`.
- The `sa.verifier_wasm_not_in_allowlist` and
  `sa.policy_wasm_not_in_allowlist` messages name
  `--accept-unknown-verifier`.
- The multicall testnet suite installs a rule other than 0, submits a bundle
  under it, and asserts that a signer added through another audit log makes
  the next bundle refuse with `sa.signer_set_diverged` at phase
  `policy_gate`.
- `ContextRuleManager::install_rule` and `simulate_install_rule` require a
  signers manager and refuse without one with
  `sa.signers_manager_not_configured` before any RPC; so do `add_policy` and
  `remove_policy`. An install and its simulation also refuse before
  submission in three cases. A definition that names a policy address twice
  or attaches more than one simple-threshold policy refuses with
  `sa.deployment_failed` (phase `build`). A simple-threshold install
  parameter that is not a non-zero `{ threshold: u32 }` map refuses with
  `sa.simple_threshold_install_refused`. An `External` signer with empty key
  data refuses with `sa.auth_entry_construction_failed`.
- A rule created under an earlier release has no state row unless that
  release recorded it through `signers list` or `signers refresh` while it
  held a simple-threshold policy. Such a recorded rule holds version 1 state.
  `rules list` reports `none` or `v1`. A non-zero rule reporting `none`
  needs one `signers list --rule-id N` before any signature it authorizes.
  This includes `execute`, `multicall`, `rules set-name`, `rules set-valid-until`,
  and `rules delete`, alongside policy, signer, passkey, and migration paths.
  A rule reporting `v1` signs through the version 1 projection.
  `set-weighted-threshold`, `set-signer-weight`, and `set-spending-limit` use
  that projection. A lost simple-threshold policy or a contract delegate
  makes version 1 incomparable; `signers refresh --accept-divergence`
  records the current state.
- `SaError::SignersManagerNotConfigured.rule_id` is optional. An install's
  refusal omits it on the wire; a refusal scoped to a rule keeps the bare
  number.
- `CredentialsManager::sign_with_passkey_rule` takes `Arc<SignersManager>`.
  Every passkey signing runs the divergence and drift checks and writes its
  `PasskeyAssertion` row through the signers manager's audit writer.
- A context rule can hold a signer delegated to a contract address: `rules
  create --signer-delegated`, `stellar_rule_create`, the rule proposal check
  and `context_rule_definition_from_snapshot` accept a C-strkey beside a
  G-strkey, through `parse_delegated_signer_address`. A contract delegate is
  not the delegated fallback signer of a passkey or Ed25519 rule, so such a
  rule still needs `--accept-no-delegated-fallback`
  (`accept_no_delegated_fallback` in the MCP).
- The signer-set observation after a confirmed transaction reads an endpoint
  again when its read reports a ledger behind the confirmation, whether the
  read succeeded or failed. A lagging endpoint that does not hold a new rule
  or threshold yet is read again until the recording budget ends.
- `smart-account migrate-verifier` runs each pair as two checked signer
  mutations under the rule's lock. The removal compares the rule with its
  version-2 state row, checks the pair's plan and the removal's
  preconditions (`sa.threshold_unreachable`,
  `sa.threshold_policy_identification_failed`) before anything is sent, and
  records `SaSignerRemovedV2`. The pin record then names the destination,
  and the add compares against the removal's row and records
  `SaSignerAddedV2`, then `SaVerifierMigrated`. A migrated rule needs no
  refresh. A failure after a removal was sent returns the pending add; a
  re-run of `migrate-verifier` does not find a removed signer.
- A migration step returns the drift check's policy findings,
  `sa.pin_check_unavailable`, `sa.auth_entry_construction_failed` at every
  stage and an unresolved submission (`submission.*`, with its transaction
  and envelope hashes) as themselves. Every other failure of a step is
  `sa.verifier_migration_failed` at phase `submit_simulate` or
  `submit_send`. A pair whose plan does not match the rule refuses at phase
  `plan_build` before anything is sent.
- `signers add`, `rules add-policy` and `rules create` check the simulated
  return value before signing: a value that is not the id they read refuses
  with `sa.deployment_failed` (phase `simulate`), and nothing is signed or
  sent. The add step of `migrate-verifier` runs the same check and reports
  it as `sa.verifier_migration_failed` at phase `submit_simulate`.
- `signers add` and `signers batch-add` on a pinned rule add no pin for a
  new verifier whose pin equals a recorded one, in hash and executable
  reference; the record keeps one pin per distinct pin.
- `signers refresh` on a pinned rule with no `External` signer drops the
  record's one verifier pin and writes a `SaContextRulePinsUpdated` row
  (reason `baseline_refreshed`) without it, the policy pins unchanged.
- A confirmed `signers add` or `signers batch-add` on a pinned rule writes
  its pin rows before it refuses when its resulting state is not observed or
  not the intended change. When the audit log refuses the state row, the pin
  rows are attempted and are usually refused too.
- `AuditReader::find_latest_signer_set_view` replaces
  `find_latest_signer_set_state`. It takes the account digest beside the
  redacted account and returns the newest state row of either version as a
  versioned `SignerSetView`, with the file and line of the row. A version-2
  row with a malformed snapshot is an audit parse error. The signer-set
  checks compare a rule's newest state row in that row's version.
- `stellar_agent_sep43::signing::sign_soroban_auth_entry` takes the expected
  signer's public key after the signer. The key must be the signer's own; the
  function checks a type 10 preimage's address against it.
- Every submission signed under a rule other than rule 0 runs four checks
  for each such rule before anything is simulated or signed, under one
  pre-submit deadline: the rule's lock, its signer-set baseline read with no
  RPC, the pinned-hash drift check, and the comparison of the rule's signer
  set through both endpoints with the baseline. A version-1 baseline is
  compared through its version-1 projection. This covers `execute`,
  `multicall`, `rules create`, `set-name`, `set-valid-until`,
  `delete`, `add-policy`, `remove-policy`, `set-spending-limit`,
  `set-weighted-threshold`, `set-signer-weight`, the signer verbs and the
  passkey signing path.
- When the checks find several faults, the refusal follows their order:
  `sa.auth_entry_construction_failed` at stage `rule_lock`, then
  `sa.audit_log` or `sa.signer_set_missing_baseline`, then the pin
  refusals, then `sa.signer_set_diverged` or `network.rpc_divergence`. An
  audit-log integrity error under a rule other than rule 0 is reported as
  `sa.audit_log` by the baseline read, under the migrating rule of
  `migrate-verifier` too.
- `sa.auth_entry_construction_failed` has five signer-set check stages:

  - `rule_lock`: the rule's lock was not acquired within the pre-submit deadline
    or the locking verb's timeout.
  - `baseline_read`: the pre-submit deadline elapsed during or immediately after
    a baseline read.
  - `signer_set_compare`: the pre-submit deadline elapsed during comparison.
  - `rule_lock_missing`: the caller's held-lock context lacks an authorizing rule.
  - `rule_locks_without_pin_check`: a held-lock context has no pin check.

  The last two stages are submit API invariant violations a correct build
  never emits; CLI and MCP inputs cannot reach them.
  Signer mutations and migration pairs hold their caller-held locks through
  confirmation.
  A concurrent verb waits for a held lock until its budget ends.
  A submission that acquires its own locks releases them before sending.
- `set-spending-limit`, `set-weighted-threshold` and `set-signer-weight`
  lock their `--auth-rule-id` rules beside the target rule, and the
  submission compares those rules with their baselines.
- The passkey signing path runs its checks in the same order under one
  deadline, the signers manager's timeout: the rule locks, the baseline
  reads, the pinned-hash drift check and the signer-set comparison. Every
  refusal of the locks, the baseline reads, and the comparisons is
  `CredentialsError::SignerSetDivergence`, a deadline elapse included.
- `signers list`, `signers refresh` and the other signer verbs wait for the
  rule's lock at most the manager's timeout (`--timeout-seconds`), then
  refuse with `sa.auth_entry_construction_failed` at stage `rule_lock`.
- `PinCheck::migrating_rule` is `Option<MigratingRule>`. Only the migration
  step constructs a `MigratingRule`; its rule is exempt from the verifier
  check, and the migration compares it under the lock it holds.
- `rules list`, `list-rules`, `stellar_rules_list` and `stellar_rules_get`
  report each rule's signer-set baseline in the audit log as `baseline`:
  `none`, `v1`, `v2`, `unreadable` or `unknown`. `ContextRuleSummary`
  carries it as `BaselineState`. The two MCP tools read the profile's audit
  log and report `unknown` for every rule when they cannot open it.
- `multicall` reports a refusal of its rule's signer-set checks at phase
  `policy_gate`: `sa.signer_set_missing_baseline`,
  `sa.signer_set_baseline_legacy`, `sa.signer_set_diverged`,
  `sa.audit_log`, `network.rpc_divergence`, the threshold identification
  and read refusals, and `sa.auth_entry_construction_failed` at the lock
  and signer-set stages.
- On a mainnet profile, the DeFi, sign-and-submit, commit, and rule-commit
  MCP tools answer a `network.mainnet_write_forbidden` business envelope at
  entry, before the policy gate and any RPC request. The toolset route
  refuses its signing actions the same way and queues no approval.
- CLI `vault deposit`, `vault withdraw`, `trade`, `trustline`, `pool init`,
  and `smart-account rules verify-pins` report
  `network.mainnet_write_forbidden` on a mainnet profile, before signer access
  and any request.
- A submit-layer mainnet refusal inside the smart-account crate reports
  `network.mainnet_write_forbidden`. `MigrationPlan::submit` and
  `submit_multicall_bundle` return it unwrapped, and the DeFi adapters
  return `DefiAdapterError::MainnetWriteForbidden`.
- `submit_signed_invoke`, `timelock::schedule_upgrade`, `timelock::cancel`,
  and `timelock::execute` refuse a mainnet passphrase or a mainnet-pattern
  primary RPC URL before any signing call and any request.
- `stellar_agent_x402::exact::create_payment` and
  `submit_fee_bump_idempotent` refuse mainnet inputs before any signing call
  and any request. `submit_fee_bump_idempotent` serves no cached receipt on
  mainnet.
- `cargo binstall` of the wallet crates fails on a host for which no release
  archive exists, including any target outside the five release targets. Use
  `cargo install --locked` there.
- A CI check covers the documented install commands, the secret-seed
  procedures, and the binstall metadata on every pull request and every push
  to `main`, including changes that touch only Markdown.
- The release workflow signs and notarizes the macOS binaries in a separate
  `sign-macos` job, which runs in the `release-signing` environment. The
  build job holds no Apple secret.
- The notarization smoke workflow builds in one job and signs in another,
  which runs in the `release-signing` environment.
- The publish workflow runs a `verify` job, which builds every crate without
  credentials, and a `publish` job, which uploads without building. Both jobs
  install the exact toolchain that `RELEASE_TOOLCHAIN` in `publish.yml` names.
- The publish workflow takes a `verify_only` input that runs only the
  `verify` job.
- `keyed_audit_access` takes the selected profile name and a `BindingCheck`,
  and checks the audit binding before the audit key loads. The MPP store
  openers `open_for_prepare`, `open_for_read`, and `reset_for_profile` take a
  `BindingCheck`. MCP `build_server` and `transport::run` take the check the
  profile's origin implies.
- `load_default_or_testnet_fallback` returns the profile with its
  `ProfileOrigin`: a `default.toml` that exists is persisted, and only the
  synthesized fallback is synthesized.
- The CLI audit helpers `open_audit_writer_read_only`,
  `acquire_best_effort_audit_writer`, `acquire_value_audit_writer`, and
  `reconcile_open_reservations` take the profile's origin, and
  `emit_value_audit_row_strict` takes its binding check.
- `load_attestation_key` and `DecisionContext::new` take the owner context,
  an `OwnerKeyContext`. `NonceMint::from_profile` takes the profile name.
- `AuditWriter::reanchor` is `reanchor_acknowledging` with one rollback
  acknowledgement; `reanchor_acknowledging` takes the acknowledged conditions
  and the previous binding's anchor, and bumps the re-anchor counter once.
- `audit reanchor --acknowledge-binding-change` accepts a changed or
  unreadable audit binding. With an absent or agreeing anchor it needs that
  flag alone and appends `binding_changed`; with a disagreeing or unusable
  anchor it needs both flags and appends `rollback_acknowledged`, then
  `binding_changed`. On an equal or absent binding it requires
  `--acknowledge-rollback`, appends `rollback_acknowledged`, and records an
  absent binding. The envelope gains `acknowledged`,
  `recorded_binding`, and `previous_binding_anchor`.
- The read-only smart-account verbs (`rules get-spending-limit`,
  `list-rules`, `timelock list-pending`, and the `migrate-verifier` dry run)
  refuse a changed audit binding with `audit.log_binding_changed` and create
  nothing at the path the profile names. `audit verify --profile` and
  `profile rotate-audit-key` refuse it the same way.
- On the synthesized zero-config profile, `pay`, `claim`, `accounts create`,
  and `tx receipt clear` refuse a recorded audit binding that differs with
  `audit.log_binding_changed` before they sign or clear anything, and record no
  binding. The window reconciliation these verbs run records none either.
- `profile enroll-owner-key` stores the owner public key as its G-strkey.
  Every owner reader accepts the G-strkey and the older base64 form. The first
  V1 engine build in a process, and `enroll-owner-key`, rewrite the older-form
  owner entry of every profile in the profile directory, best effort.
- Symmetric-key loaders refuse a coordinate in the owner key namespace before
  any keyring read, and a loaded key equal to the profile's owner public key.
  The MCP approval gate keeps answering `policy.approval_required` and logs
  the new code. `profile rotate-attestation-key`, `rotate-audit-key`,
  `rotate-nonce-key`, `rotate-counterparty-key`, `rotate-policy-state-key`,
  and `counterparty rotate-hmac-key` refuse such a coordinate with
  `validation.key_matches_owner_public_key` and write nothing, so no rotation
  overwrites an owner entry.
- The nonce key loader requires exactly 32 decoded bytes; a longer value is
  refused, never truncated.
- An older binary cannot replay or verify a log holding a `binding_changed`
  row, and cannot read an owner entry stored as a G-strkey.
- `deploy_smart_account` returns `SaError::DeploymentFailed` with phase
  `build` when `MULTISIG_ACCOUNT_WASM` does not hash to
  `MULTISIG_ACCOUNT_WASM_SHA256`, in every build profile.
- The vendored Wasm records name the exact rustc and stellar-cli versions,
  how each stellar-cli binary is built, and the command that rebuilds the
  file. The multicall record states that its source is not in the
  repository.
- The coverage gate runs in its own Coverage workflow: weekly on main, on a
  pull request that carries the `coverage` label, and on demand.
- `stellar_agent_x402::exact::create_payment` takes a fifth argument,
  `before_transmit`. It is called with an `AuthorizationToTransmit`
  immediately before the signed re-simulation, and an error from it returns at
  once with nothing sent.
- `stellar_x402_create_payment` and `stellar_x402_authenticated_payment` write
  `x402_payment_authorized` in that gate. When the row cannot be written they
  answer the `audit.*` code of the refusal and return no signature.
- The `mpp_authorization_withheld` row of a failed sponsored commit records
  `failure_stage` `pre_signing` with `key_access_began` `false`, `signing`, or
  `resimulation`, naming the side of the signed re-simulation send.
  `sign_or_resimulation` is not written. A withheld row that cannot be written
  is logged at `error` with its code, and the primary error is returned.
- `approve --id` writes `approval_attested` before it persists the approval.
  Beside a running MCP server or `approve serve` that drains the outbox it
  queues the row there. Beside a writer that does not drain it refuses with
  `audit.writer_locked`.
- `approve --id` refuses, persists nothing, and exits 1 on any other audit
  failure, including a missing audit key, a rolled-back log, and
  `audit.outbox_busy`. Its envelope carries `audit`: `"written"` or `"queued"`.
- The approval inbox and the remote inbox write each decision's row before
  persisting the decision. When the row cannot be written, or the writer mutex
  is poisoned, they answer `unavailable` and leave the entry pending. A
  poisoned mutex refuses every later decision until the inbox restarts.
- `attest_and_persist` takes a required `ConsentAudit` sink in place of
  `Option<&mut AuditWriter>`. It re-reads the entry under the store lock and
  writes the consent row before persisting; a refused row persists nothing.
- `WriterError` gains `OutboxBusy` and `OutboxUnusable`. The enum is not
  `#[non_exhaustive]`, so an exhaustive match on it needs the two arms.
- A writer opened with a tip-anchor store, through `AuditWriter::open` with
  access or `AuditWriter::open_with_tip_anchor`, holds `<log>.drain.lock` and
  drains the outbox at open, in `AuditWriter::verify_tip_anchor`, and before
  each of its own rows. The open and `verify_tip_anchor` return the drain's
  errors, and every registry cache hit runs `verify_tip_anchor`. When either
  adopts the log, the adoption row is appended even if the drain refuses.
- `stellar_mpp_charge_commit`, `mpp charge authorize`,
  `stellar_rule_create_commit`, and CLI `trustline` acquire the audit writer
  after reading their approval and before loading the signing key. The
  acquisition drains the outbox, and a failure refuses with its `audit.*` code.
- `audit reanchor` drains the outbox after its repair rows, with either
  acknowledgement, and reports `outbox_drained`. A drain refusal leaves the
  repair in force, omits `outbox_drained`, and is listed under `warnings`.
- A binary that predates `x402_authorization_withheld` refuses to replay or
  verify a log that holds one.
- After upgrading, restart a running MCP server and `approve serve`.
  `approve --id` refuses beside an older one, which does not drain the outbox.

### Removed

- `trustline --chain-id`; the chain comes from the profile.
- Transaction commands' clap defaults for `--network` and `--rpc-url`.
- The `rules verify-pins` endpoint fallback by network; endpoints come from the profile.
- `MigrationSubmitResult::new_for_test_with_failed_remove_tx_hash`; use
  `MigrationSubmitResult::new_for_test` under `test-helpers`.

- `MAINNET_RPC_URL`, `Profile::validate_rpc_url`, `RpcUrlParseError`, and `ProfileLoadError::InvalidRpcUrl`; use `Profile::validate_endpoint_urls`, `EndpointUrlError`, and `ProfileLoadError::InvalidEndpointUrl`.
- `SignersManager::identify_threshold_policy`; the signer-set observation
  identifies the simple-threshold policy through both endpoints.
- The install-time pin-check skip of a rule manager without a signers
  manager: install and its simulation refuse instead.
- The rule verbs' own signer-set check before submission, with its separate
  budget; the submission's checks cover their authorizing rules.

### Fixed

- `approve --id`, `mpp charge authorize --approval-id`, and `approve operator enroll --credential-id` accept a value that starts with `-` in the space-separated form.
- The friendbot funding debug log records the URL authority only.
- The baseline emitter gate rejects macro variant arguments, constructions
  after test modules, and constructions with a brace on a later line.
- The cross-RPC consumer audit scans production code after individual
  `#[cfg(test)]` items.
- A policy removal confirmed beside a concurrent signer add on the same rule
  keeps the add's verifier pin. The removal reads the pin record and writes
  its row under the rule's lock, so it plans from the record the add left.
- The `stellar_sep43_sign_auth_entry` MCP tool, its server instructions and
  the skill references described the `auth_entry_xdr` argument as a full
  `SorobanAuthorizationEntry`. They describe it as the base64 `HashIdPreimage`
  of the entry, which is what the tool signs, and the result as the raw
  signature the requester assembles into the entry.
- The README and the getting-started guide described the macOS release
  binaries as ad-hoc signed and gave a quarantine override. They describe the
  Developer ID signature and the notarization, and how to check both with
  `codesign` and `spctl`.
- The `profile enroll-owner-key` reference said the operator keeps the owner
  seed offline. It says that `enroll-owner-key` and `sign-policy` read the
  owner seed from the environment of the shell that runs them, and that the
  MCP server holds only the enrolled owner public key.
- The smart-account verbs registered no keyring store before opening their
  audit writer. A persisted profile's signing verbs refused with
  `audit.chain_key_unavailable` even with a minted audit key, and the read-only
  verbs opened an unkeyed writer. These verbs register the platform keyring
  store, or the headless store `STELLAR_AGENT_KEYRING_BACKEND` names, when none
  is registered. The read-only verbs read the keyring and record an absent
  audit binding for a persisted profile.
- A file in the audit directory whose name put a multi-byte character across
  the ninth byte of a rotated-sibling suffix panicked the writer's open, its
  rotation, and `audit verify`. Such a name is not a rotated sibling.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, approving a trustline clawback
  opt-in made the profile's approval store unloadable. The approval stored its
  attestation on the opt-in entry, and the store refused that field for the
  opt-in kind when it reopened. Every later approval read on the profile then
  failed, the trustline gate included, until the entry was removed by hand.
  An attested opt-in reloads with its attestation, and the trustline gate
  verifies it.

### Security

- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, the DeFindex vault deposit and
  withdraw commands and MCP tools could sign Soroban authorization entries on
  a mainnet profile. This required the V1 policy engine and an operator-signed
  rule allowing the operation. The wallet sent the signed entries to the RPC
  endpoint in a simulation request before its mainnet refusal, so the
  endpoint operator could submit them on mainnet. A profile on the Noop engine
  refused them with `policy.engine_required` before signing. Library callers
  of the public `submit_signed_invoke` that passed mainnet inputs sent signed
  entries the same way. So did callers of the public functions built on it:
  `DefindexVaultAdapter::submit`, the smart-account manager writes,
  `MigrationPlan::submit`, and `submit_multicall_bundle`.
  `submit_multicall_bundle` did so with a multicall router registered for
  mainnet and a caller-supplied policy engine allowing the bundle. Callers of
  the timelock functions and `create_payment` sent them as well, and
  `create_payment` also returned a signed mainnet payment. These commands,
  tools, and functions refuse mainnet with `network.mainnet_write_forbidden`
  before any signing call. All but the functions built on
  `submit_signed_invoke`, which may read state first, also refuse before any
  request.
- The documented `cargo install` of the wallet crates resolved current
  dependency versions and ignored the `Cargo.lock`. This affects
  `0.1.0-alpha.1`, `0.1.0-alpha.3`, and `0.1.0-alpha.4`, whose docs name
  `cargo install --git` of this repository, and `0.1.0-alpha.5` through
  `0.1.0-alpha.9`, whose docs pin the crates.io versions. For `--git`, cargo
  asks for a package name, and the command that names one ignores the
  repository's `Cargo.lock`. The docs of `0.1.0-alpha.2` give bare crate names,
  which match no prerelease, so cargo installs nothing while crates.io holds
  only prereleases. This required a malicious release within a dependency's
  version range to be live on crates.io at install time. For example, `arrayref`
  0.3.10 was published on 2026-08-20 with a malicious dependency whose build
  script ran on install, and was removed about 86 minutes later
  (RUSTSEC-2026-0260). The documented commands pass `--locked`. For any version
  up to `0.1.0-alpha.9`, use `cargo install --locked`, whatever its docs or its
  crates.io page say.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, the documented procedures had the
  reader type secret seeds into `export` lines. This required an interactive
  shell that saves its history to a file, the default for bash and for zsh on
  macOS. The procedures read each seed without echo, export it only for the
  commands that need it, and unset it afterwards. If you typed a seed into a
  command line, follow "Remove a seed from shell history" in the getting-started
  guide.
- `cargo binstall` could fall back to a third-party binary host or to an
  unlocked source build. This affects `0.1.0-alpha.3` and `0.1.0-alpha.4`, whose
  docs name `cargo binstall --git` of this repository, and `0.1.0-alpha.5`
  through `0.1.0-alpha.9`, whose docs pin the crates.io versions. In
  `0.1.0-alpha.1` and `0.1.0-alpha.2`, the docs give bare crate names, which
  match no prerelease, so binstall stops at version resolution while crates.io
  holds only prereleases. This required that binstall could not download a
  release archive for the host's target, including on a target outside the five
  release targets and for a version without published archives. Both wallet
  crates set `disabled-strategies = ["quick-install", "compile"]`, which applies
  from the next published version and needs cargo-binstall 1.8.0 or later. For
  any version up to `0.1.0-alpha.9`, pass
  `--locked --disable-strategies quick-install,compile`, which needs
  cargo-binstall 0.17.0 or later.
- In `0.1.0-alpha.6` through `0.1.0-alpha.9`, the macOS release builds ran
  dependency build scripts in the job that held the Developer ID certificate
  and the notarization key. This required a dependency release with a
  malicious build script that a release then built. Signing and notarization
  run in a separate job that compiles nothing and validates the unsigned
  binaries it receives.
- In `0.1.0-alpha.5` through `0.1.0-alpha.9`, the crates.io publish job ran
  the verify build of every crate while it could mint a registry token. This
  required a dependency release with a malicious build script. A job without
  credentials runs the verify builds, and the upload job compiles nothing.
- In `0.1.0-alpha.5` through `0.1.0-alpha.9`, the publish workflow
  interpolated the tag input into a shell step of the job that could mint a
  registry token. In `0.1.0-alpha.1` through `0.1.0-alpha.9`, the release
  workflow interpolated the tag-derived version into a shell step. This
  required a user who can dispatch workflows or push a tag. Both workflows
  validate these values and read them through the environment.
- In `0.1.0-alpha.5` through `0.1.0-alpha.9`, the publish script counted a
  crate as published when crates.io reported its version as already
  uploaded, without comparing bytes. This required a version of the same name
  uploaded from other bytes, for example by an earlier run from another
  commit. The script compares the published checksum with the checksum the
  verify job recorded.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, the release workflow accepted a
  tag on any commit. In `0.1.0-alpha.5` through `0.1.0-alpha.9`, the publish
  workflow could check out a branch named like the tag. This required a
  repository writer. Both workflows check that the tag's commit is on `main`,
  and the publish workflow checks out the tag by its full ref. The release
  checks bind tags whose commit carries them, and the publish checks bind
  dispatches from `main`. The tag ruleset, the environment settings, and the
  trusted-publisher setting in the maintainer documentation bind the rest.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, an environment or programmatic
  overlay could set any profile field, trust roots included. Anyone who could
  set the wallet process's environment could repoint `audit_log_path`, any
  keyring coordinate, the policy engine, the `[wallet]` posture, or the
  remote-approval settings without editing the profile file. Overlays accept
  only the operational fields of the three overlay classes, and refuse every
  other key with `profile.non_overlayable_field`.
- In `0.1.0-alpha.7` through `0.1.0-alpha.9`, a profile whose
  `audit_log_path` or audit key changed started a fresh tip anchor at the new
  coordinate and adopted whatever file it found there. This required write
  access to the profile file or to the wallet process's environment. A file
  copied or rolled back before that first use became the baseline, and an
  empty file left no row. The keyring records each persisted profile's audit
  binding, and every keyed audit writer refuses a changed binding with
  `audit.log_binding_changed` until the operator runs `audit reanchor
  --acknowledge-binding-change`, which records the change in the log. Signing
  verbs and tools refuse before signing; a command whose audit row is best
  effort skips the row.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, a symmetric-key loader accepted
  the profile's owner public key as its key, because the owner entry held the
  key's 32 bytes in the encoding the loaders read. A coordinate overlay could
  point the attestation key at the owner entry on every release. Under
  `headless-dpapi` (`0.1.0-alpha.4` onward), anyone who could write the
  headless keyring file could copy an owner entry to another coordinate, where
  it opened. A party who knew the owner public key could then compute approval
  attestations. Loaders refuse an owner-namespace coordinate and a key equal to
  the owner public key, and the rotate verbs refuse to write at an
  owner-namespace coordinate. Owner keys are stored as G-strkeys.
  Under `headless-dpapi` an older-form owner entry stays relocatable until it
  is rewritten: run one V1 verb, or `enroll-owner-key`, after upgrading, which
  rewrites every profile's entry.
- With a headless keyring backend, the audit anchor, the re-anchor counter,
  the audit binding, and the policy window state live in a file on the same
  host. Anyone who can write that file can restore older entries or delete
  one.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, the vendored contract Wasm
  files that the wallet deploys or recognizes were pinned only by digests
  inside this repository. Several of their build records, and the
  smart-account crate's documentation, described a CI check of those digests
  that did not exist. A merged pull request could replace a Wasm file
  together with its pins and pass every check. The vendored files are
  unchanged since they were added, and every file except the multicall
  router rebuilds byte for byte from its source. The `vendored-wasm`
  workflow rebuilds every vendored Wasm file except the multicall router
  from its pinned source with pinned tools. It fails unless the rebuilt
  bytes equal the vendored file and the file matches its record and, where
  one exists, its `build.rs` pin. Unit tests bind every embedded Wasm
  constant and every pinned digest to its vendored file. The multicall
  router Wasm is not rebuilt, since its source is not in the repository;
  its digest remains pinned only inside the repository. In those versions,
  release builds of `deploy_smart_account` uploaded the embedded
  smart-account Wasm without comparing it with
  `MULTISIG_ACCOUNT_WASM_SHA256`. This needed a build from a tree whose own
  unit tests fail. Such a build could upload the differing bytes; the deploy
  then failed, or created the account from the Wasm that the constant names.
  The deploy checks the digest in every build profile, before any network
  request.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, the x402 payment tools sent
  the signed payment authorization to the profile's RPC endpoint, in the
  re-simulation request, before any audit row recorded it. This needed only a
  testnet profile whose policy allowed the payment. `0.1.0-alpha.1` and
  `0.1.0-alpha.2` wrote no row for an x402 authorization. Later releases wrote
  `x402_payment_authorized` after the re-simulation, logged a failure to write
  it, and returned the signature anyway. A failed re-simulation, or a failure
  after it, left no row for an authorization the endpoint had already
  received. The x402 tools write `x402_payment_authorized` before the signed
  authorization leaves the wallet, and withhold it when that row cannot be
  written.
- In `0.1.0-alpha.1` through `0.1.0-alpha.9`, an approval took effect before
  its audit row was written. `approve --id` persisted the attestation or the
  grant, then wrote `approval_attested` best-effort. With the audit writer
  unavailable it wrote no row and exited 0, which was the ordinary case beside
  a running MCP server or `approve serve`. The approval inbox persisted
  approvals and rejections before their rows, and skipped the row without a
  log line when its writer mutex was poisoned. An approval or a rejection
  takes effect only after its row is durable, in the log or in the log's
  outbox. A queued row reaches the log before the process that consumes the
  approval loads a signing key.

## [0.1.0-alpha.9] - 2026-09-30

### Added

- The contract Wasm-hash fetch resolves Protocol 28 external-reference
  executables (CAP-85). It reads the owner's executable-tag entry from the
  endpoint that returned the instance and reports the owner, the tag and the
  resolved hash, or no hash when there is no live tag entry. Both endpoints
  must agree on the resolved hash. An instance or tag entry with an unexpected
  shape is reported as malformed, not as an absent contract.
- Smart-account audit rows, errors and envelopes carry external-reference
  details. `SaContextRuleCreated` gains `pinned_verifier_executable_refs` and
  `pinned_policy_executable_refs`, aligned with the first-8 hash lists;
  `SaMutableContractOverride` gains `executable_owner_redacted` and
  `executable_tag`; `SaVerifierHashDrift`, `SaPolicyHashDrift`,
  `sa.verifier_hash_drift` and `sa.policy_hash_drift` gain
  `observed_executable`; `sa.verifier_mutable` and `sa.policy_mutable` gain
  `detail`; the `smart-account rules create` and `stellar_rule_create`
  envelopes gain `pinned_verifier_executable_refs` and
  `pinned_policy_executable_refs`. Every new field is optional, and rows
  without it keep reading. A pin record whose reference lists are misaligned
  with its hash lists or disagree with them is refused as an audit parse
  error. Passkey signing reports that refusal, and any other audit-log
  integrity failure while reading the pin record, as
  `failure:drift_check_unavailable` with the integrity error as its source.
- `sa.contract_instance_unsupported` has the reasons
  `external reference with no live tag entry` and
  `executable changed during install`.
- The `SaContextRulePinsUpdated` audit row records a pinned rule's whole pin
  record after a wallet mutation changed its verifiers or policies: both first-8 hash
  lists, their aligned executable-reference lists, the override flags and a
  `reason` (`verifier_migrated`, `signer_added`, `policy_added` or
  `policy_removed`); the entry's request id
  joins it to the mutation's other rows. A rule's pin record is the newest
  `SaContextRuleCreated` or `SaContextRulePinsUpdated` row for it; logs
  without the new row keep reading.

### Changed

- Every smart-account operation authorized by a context rule other than `0`
  checks that rule against its pin record before anything is simulated or
  signed: `smart-account execute`, `smart-account multicall`, the
  `smart-account rules` and `smart-account signers` write verbs,
  `smart-account migrate-verifier` (the migrating rule's policies only) and
  the `stellar_rule_create_commit` MCP tool. A live verifier or policy that
  differs from its pin refuses with `sa.verifier_hash_drift` /
  `sa.policy_hash_drift` and writes the drift audit row with the operation's
  request id. A check that cannot run (RPC failure, audit-log integrity
  error, a record with more than one verifier or policy pin, an unreadable
  instance) refuses with the new `sa.pin_check_unavailable`, whose reason
  leads with the inner wire code. A rule without a pin record is not
  checked; rule `0` never is. `multicall` reports these refusals as
  `sa.multicall_failed` at phase `policy_gate`. In the library,
  `SubmitInvokeArgs` takes `pin_check` and refuses a non-zero rule without
  one (stage `pin_check_required`); `MulticallSubmitArgs` takes
  `signers_manager`; a `ContextRuleManager` without a signers manager
  refuses a non-zero authorizing rule with
  `sa.signers_manager_not_configured`; a `multicall_check` without
  `"multicall"` in `required_checks` is refused with stage
  `multicall_check_undeclared` in every build.
- `smart-account migrate-verifier` and `smart-account signers add` /
  `signers batch-add` keep a pinned rule's pin record in step. After each
  confirmed migration pair, a `SaContextRulePinsUpdated` row names the
  destination verifier's hash as the rule's verifier pin. An External signer
  added on a verifier the rule does not use yet is identified and probed
  first, under the allowlist and mutability rules of `rules create` and its
  new `--accept-mutable-verifier` / `--accept-unknown-verifier` flags on
  `signers add` and `signers batch-add`; after the add confirms, the row
  records one verifier pin per distinct verifier address. A second distinct
  verifier yields a two-pin record, which every checked signing verb refuses
  with `sa.pin_check_unavailable` (`sa.multiple_pinned_hashes_unsupported`),
  as for a rule installed with two verifiers. A rule without a pin record
  stays unpinned. `SignersManager::add_signer` and `batch_add_signers` take
  the two override flags.
- `smart-account rules add-policy` and `rules remove-policy` keep a pinned
  rule's policy pins in step. A policy the rule does not hold yet is probed
  first, under the policy allowlist and the mutability rules of
  `rules create`, with the new `--accept-mutable-verifier` /
  `--accept-unknown-verifier` flags on `rules add-policy`; after the add
  confirms, a `SaContextRulePinsUpdated` row (reason `policy_added`) appends
  its pin. After a removal confirms, the row (reason `policy_removed`) drops
  the pin equal to the removed policy's hash, or the single pin of a rule's
  only policy even when the policy differs from its pin or cannot be read.
  A second policy pin yields a record every checked signing verb refuses, as
  for a rule installed with two policies. `ContextRuleManager::add_policy` takes the two override flags.
- A rule whose pin record holds policy pins while the rule has no policy on
  chain is refused before signing with the new `sa.pinned_policy_absent`,
  and `smart-account rules verify-pins` reports its policy status as
  `drift`. `rules add-policy` on a pinned rule with no policy on chain
  replaces the policy pins with the added policy's pin, so an add authorized
  under rule `0` repairs the rule.
- The policy pin allowlist accepts every policy Wasm the wallet vendors: the
  simple-threshold, weighted-threshold and spending-limit policies. It
  applies to `rules create` and `rules add-policy`.
- Protocol 28 crate versions: `stellar-xdr` 28.0.0, `stellar-baselib` 0.6.0,
  `stellar-rpc-client` 28.0.0, `soroban-spec-tools` 28.0.0 and
  `stellar-ledger` 28.0.0.
- SEP-48 argument previews and SEP-47 discovery read the code a contract
  currently runs. An external-reference contract resolves through its owner's
  executable-tag entry; one with no live tag entry is refused with a message
  naming the owner and the tag. The parsed spec is cached per Wasm hash: every
  call resolves the contract's current Wasm hash first, so a contract whose
  code changes returns the spec of its new code, and contracts running the
  same code share one cached spec and one code fetch.
  Only the code entry returned under the requested hash is read, and code
  whose bytes do not hash to it is refused and not cached.
- Transaction status reads do not decode the result meta. Status, ledger
  and created-at are read as received, so a transaction whose meta the
  wallet's XDR cannot decode still confirms. The result is decoded only for
  a failed transaction; a failed result that does not decode is reported as
  `ledger.op_failed` naming the undecodable result. Contract events and the
  envelope are decoded on demand under the wallet's untrusted-decode bounds:
  timelock event confirmation reads contract events independently of the
  meta and fails closed on an event that does not decode, and MPP
  reconciliation refuses an undecodable envelope with
  `mpp.reconciliation_unavailable`.
- The wallet refuses a contract whose executable is an owner-managed external
  reference, even when the owner's tag entry currently holds the expected
  hash, because the owner can repoint it at any time. DeFi pin checks refuse
  with `defi.pin.external_ref`. DeFindex vault, Soroswap router and multicall
  router checks and post-deploy verification refuse with a message naming the
  owner and the tag. Smart-account verifier and policy installation treats
  such a contract as mutable: it refuses with
  `sa.verifier_mutable` / `sa.policy_mutable`, reason
  `owner-managed external reference`, naming the owner and the tag, unless
  `--accept-mutable-verifier` is set, and then pins the owner, the tag and
  the resolved hash; `--accept-unknown-verifier` is also required when the
  resolved hash is outside the allowlist. Signing refuses with
  `sa.verifier_hash_drift` / `sa.policy_hash_drift` when the owner repoints
  the tag, the reference changes or the executable kind changes, and also
  when a contract pinned by its Wasm hash becomes an external reference. An
  external reference with no live tag entry is refused with
  `sa.contract_instance_unsupported` whatever the flags. On-chain policy
  identification for signer, threshold and spending-limit changes resolves an
  external-reference policy to the allowlisted code its tag points at.
  Verifier migration refuses an external-reference destination as mutable,
  and refuses an unresolved or undecodable destination with
  `sa.contract_instance_unsupported`.
- `WasmHashDivergenceError` names its fields `primary_summary` and
  `secondary_summary`; each holds a bounded summary of that endpoint's outcome.
- Verifier and policy installation refuses an undecodable instance entry while
  identifying the contract, before any override flag applies, so no override
  audit row is written for it.
- Errors that describe an unexpected ledger value name its variant through
  `stellar_agent_core::scval::scval_variant_name` and never render the value
  itself: in `stellar-agent-smart-account` for rule-context, signer-weight,
  threshold, migration and timelock reads, and in `stellar-agent-defindex`
  for vault storage and role reads. An unknown context-type tag renders
  escaped and bounded, so a large or hostile payload yields a short reason.
  `scval_variant_name` moves to `stellar_agent_core::scval`;
  `stellar_agent_defi::simulate` does not export it.
- The panic hook logs at most 256 bytes of the panic message, followed by
  the `...[TRUNCATED]` marker when it is cut. Secret strkeys are redacted on
  the full message before the cut, so no fragment of a strkey that straddles
  the limit is logged.
- The contract-instance mutability probe treats a response entry whose key
  does not decode, or that was returned under a key the wallet did not
  request, as an undecodable instance at every requested position, so rule
  installation refuses the contract with `sa.contract_instance_unsupported`.
  The multicall router Wasm-hash fetch reads only the entry returned under
  the requested instance key and refuses a response whose key does not
  decode or that has no entry under that key.
- `smart-account rules verify-pins` names external-reference executables:
  `observed_verifier_executable` and `observed_policy_executable` hold the
  bounded summary of each observed external reference (or `no code`),
  aligned with the observed first-8 lists, and
  `pinned_verifier_executable_refs` and `pinned_policy_executable_refs`
  carry the pinned owner and tag, aligned with the pinned first-8 lists.
  The four fields are omitted when empty.
- The passkey signing diversification gate counts parties, not pins: each
  distinct Wasm hash is one party, and all external-reference verifiers whose
  tags one owner manages are one party together. A high-value rule whose
  pinned verifiers belong to one party requires the `accept_single_verifier`
  opt-in of `sign_with_passkey_rule`.
- `sa.verifier_mutable`, `sa.policy_mutable`,
  `sa.contract_instance_unsupported`, `sa.verifier_wasm_not_in_allowlist`,
  `sa.policy_wasm_not_in_allowlist` and `network.rpc_divergence` carry
  `rule_id` only when the refusal names a rule. A refusal raised while a rule
  is being installed, before it has an on-chain id, and a divergence on a
  query no rule scopes (a timelock query) omit it, and the message omits the
  rule. `detect_contract_mutability` and `pin_referenced_contracts` take the
  rule id as `Option<u32>`.
- `SaMutableContractOverride` and `SaUnknownContractOverride` are written
  after the rule install or the verifier or policy add confirms, carry the
  rule id and the operation's `request_id`, and precede the row that records
  the rule's pins: `SaContextRuleCreated` on install,
  `SaContextRulePinsUpdated` on an add. A refused operation writes no
  override row, and proposing a rule through `stellar_rule_create` writes
  none; the rows are written when the rule is installed.
  `pin_referenced_contracts` writes no audit row and takes no audit writer
  or chain id; `PinResult` gains `pending_overrides`, the overrides the
  install writes once it confirms. The audit-entry constructors take the
  rule id as `Option<u32>`, and rows without it keep reading.
- Every read of a rule's signer set decodes the whole set. A rule holding a
  signer the wallet cannot decode (an unknown signer kind, a malformed
  signer, or a delegated signer with a contract address), a missing or
  non-list `signer_ids` or `signers` field, a `signer_ids` entry that is not
  a `u32`, or `signer_ids` and `signers` lists of different lengths is
  refused with `sa.deployment_failed`, and the reason names the offending
  field or index. This covers `smart-account signers list` and `refresh`,
  the signer-set baseline and divergence checks, the signer verbs, policy
  identification, the pinned-hash drift check, passkey signing and the MCP
  `stellar_rules_get` tool. `smart-account migrate-verifier` refuses the
  whole plan with `sa.verifier_migration_failed` at phase `plan_build`,
  naming the rule; `rules_skipped_count` counts only rule IDs the
  enumeration skipped. Delete such a rule with `smart-account rules delete`,
  authorized by a rule the wallet can read.
  `decode_signer_scval_full` returns `Result<DecodedOnChainSigner,
  SignerDecodeError>`, and `DecodedOnChainSigner::External` gains
  `verifier_address`.
- `stellar_rule_create` accepts a delegated signer as a G-strkey only; a
  C-strkey delegated signer is refused with `invalid_params` naming its
  index. A pending rule proposal whose delegated signer is a C-strkey fails
  validation when the approval store loads it, and approving it refuses.

### Fixed

- The startup advisory and `smart-account list-verifiers` render verifier
  hashes in the 16-character first-8 form of the pin records.

## [0.1.0-alpha.8] - 2026-09-25

### Added

- `profile reset-mpp-state <NAME> --acknowledge --reason <REASON>` recovers MPP
  authorization state by discarding replay history, rotating its HMAC key, and
  resetting the generation. The audit row names the discarded generation.

### Changed

- MPP authorization state uses wire format version 2 with a generation field
  and a `default-generation` counter beside its state key in the keyring.
  Verified version 1 state is adopted once under the store lock with an audit
  row and enters the protected format at generation one. A version 2 file
  without its counter refuses.
  `MppAuthorizationStore::at_path` requires the trusted generation entry;
  profile openers require the profile's audit configuration.

### Fixed

- Verifier and policy installation refuses a contract whose instance entry is
  undecodable or has a non-Wasm executable with
  `sa.contract_instance_unsupported`, naming the reason. The wallet cannot pin
  such a contract's code, so `--accept-mutable-verifier` does not override the
  refusal.
- Policy loading requires approval TTLs from one second through seven days
  and limits approval reasons to 512 characters.
- MPP state writes recheck the trusted generation before advancing it and
  refuse when another writer has moved the counter.
- MPP and spending-window reset commands reject blank reasons before changing
  state, keyring entries or audit logs.
- MPP policy refusals emit a withheld audit row when refusal persistence fails,
  with the budget unconsumed and the persistence failure identified.
- MPP state reads and mutations refuse deleted or stale authorization history
  against the keyring generation, naming rollback in the refusal. A minted key
  at generation zero with no file remains a valid empty store. Rolled-back
  refusals name `profile reset-mpp-state` as the acknowledged recovery.
- Ledger-dated spending-window confirmations count toward caps when the host
  clock trails the chain. Pending reservations retain the 30-second clock check,
  and clock refusals identify the host-clock offset.
- MPP and x402 authorized settlement check the shared spending cap under the
  store lock before releasing a credential. A refused authorization records no
  spend and reports the governing policy denial through CLI and MCP.
- An MPP authorization refused by the spending window ends in the `refused`
  status with its budget recorded as not consumed; an accounting failure keeps
  the authorization indeterminate.
- Value-action pending and outcome audit rows retain the policy gate decision
  and the approval nonce for approved submissions, including delayed settlement.
  An allowed commit records no approval nonce and spends no pending approval.
- Rule approval TTLs and reasons reach pending approvals, MCP responses and
  CLI approval displays, and a commit is refused once the rule's TTL has passed.
  Rules without a TTL use the 24-hour approval default.

## [0.1.0-alpha.7] - 2026-09-19

### Added

- The MCP server warns at startup when a v1 policy names tools explicitly and
  carries no rule for `stellar_transaction_status`, the tool that settles a
  timed-out submission.
- `docs/maintainers/stability-tiers.md`: per-crate support tiers (stable
  core, supported optional, experimental, internal, removed), the mainnet
  posture of each surface, and the intended-but-unimplemented feature groups
  and facades. The four internal crates' descriptions now state that they
  carry no API stability promise.

### Changed

- `stellar-agent-pool`: `InitParams` requires a `SubmissionRecorder` reference
  and an `attempt` memo ID; `submit_pooled` requires a recorder argument before
  its operation closure, and `InitParams` carries the confirmation deadline.
  Each submission records its receipt and audit state before transmission.
  Initialization attempt IDs distinguish retry receipts. `pool init` gains
  `--timeout-seconds`, default 120.

### Removed

- The Blend lending integration: the `stellar-agent-blend` crate, the CLI
  `lend` command, the MCP `stellar_blend_lend` tool, and the two Blend testnet
  acceptance suites. The wallet's lending verb depended on Blend's backstop for
  depositor protection; the August 2026 Comet pool exploit drained that
  backstop and the protocol's pools are winding down, so the integration does
  not ship while the insurance layer is unavailable. DeFindex vault Blend-
  strategy disclosure is unaffected, as are the DeFindex and Soroswap
  integrations. Published `stellar-agent-blend` crate versions remain on
  crates.io; no new versions are published.

### Security

- `rustls` 0.23.41 to 0.23.45 and `rustls-webpki` 0.103.13 to 0.103.15
  (RUSTSEC-2026-0285: TLS 1.3 handshake messages were accepted across
  encryption level boundaries). The remote approval server is the only
  consumer.

### Fixed

- A spending-window reservation is admitted under the store's lock: the write
  that reserves a submission's spend re-applies the governing criterion's
  comparison against the state on disk at that moment, and refuses a
  submission the window can no longer admit under the same
  `policy.deny.per_period_cap_exceeded` or `policy.deny.rate_limit_exceeded`
  code the policy gate reports. Two callers on one profile can no longer each
  pass the gate against the same window state and both spend against it.
  Nothing is sent and no record is left behind for a refused submission.

- `pool init` persists its seed and profile checkpoint before sending sponsored
  channel creation. `pool status` reports pending creation and its transaction
  hash; `pool init --resume` completes confirmed creation without another send,
  or retries a failed creation with the same keys. Pending initialization
  refuses seed replacement through `--force`. A creation whose receipt settles
  as ambiguous is retried only after `tx receipt clear --acknowledge` records
  that it did not apply; `pool status` names that command in `clear_with`.

- An unresolved submission holds its spending-window headroom until it
  settles, whatever its age. Confirmed spend ages from the close time of the
  ledger that applied it.
- Time-bound reconciliation releases a reservation only on an observed ledger
  close time past the bound and a fresh transaction answer, never on the host
  clock.
- `tx receipt clear --acknowledge` recovers an absent receipt from its
  authenticated reservation when the endpoint no longer retains the
  transaction, and `tx status` reports the holds that need that recovery.
- The spending-window store writes wire format version 3 and anchors each
  generation in the keyring together with a SHA-256 digest of the committed
  body. A build that reads only version 2 refuses a store this build has
  written once; on that build `profile reset-window-state` is the only
  recovery, and it discards the accumulated history.

- A value submission that proceeds under an approval carries the audit legs the
  policy sized and reserves its contribution to the spending caps before the
  send, the same as one that proceeds under an allow.

- The submission recorder reports `audit.tip_anchor_mismatch` with the writer's reason and the reanchor recovery command when a pre-send audit append detects rollback.
- Friendbot funding requests have a 20-second deadline covering connection, response headers, and response body.
- The startup verifier advisory scans the selected profile's configured
  `audit_log_path`, including a non-default location.
- Multicall reserves policy-sized bundle spend and writes its value legs before
  submission. Confirmation settles that reservation once, and timeouts retain
  the full transaction hash for reconciliation. Timelock execution writes a
  submission receipt and pending audit row and preserves unresolved-submission
  details.
- Reconciliation checks the transaction again after observing a consumed source
  sequence. A transaction confirmed during those reads keeps its counted spend.
  Reservations with missing receipt files use the same chain and retention
  checks, and confirmed outcomes restore the receipt identity.
- Submission receipts durably hold the approval nonce until a definitive send
  refusal releases it. The commit gate refuses a held approval while its
  consumption is owed; transaction status retries the tombstone and records
  completion. Receipt replacement also syncs the directory on Unix.
- A multicall bundle of two or more inner calls is submitted. The submit path
  required one authorization rule per inner call while multicall passes the one
  rule the verb takes, so every bundle past a single call was refused as it was
  built. The rule count is now checked against the simulated invocation tree,
  which is what the authorization entries are expanded across.

- A submission that lands but is not confirmed within the poll deadline is now
  recorded. It was recorded nowhere: every post-submit record sat in the
  success arm, so a timeout left no audit row, no spend against the operator's
  caps, a burned commit nonce, and a live attested approval entry for a
  transaction whose bytes had already been sent. The agent's only signal was a
  redacted error, and re-simulating was the only thing it could do, at a
  sequence the sent transaction might already be consuming.

  Before `sendTransaction`, the submit layer now records the signed transaction
  as submitted with an unknown outcome: a submission receipt keyed on the
  envelope hash, a reservation in the spending-window file, and a
  `value_action_pending` audit row carrying the value legs the policy gate
  sized. The receipt and the reservation fail closed; the audit row fails closed
  on a persisted profile. The record is settled by what the network answers: a
  confirmed transaction records its spend and its `value_action_submitted` row,
  a refused or on-chain-failed one releases the reservation and records
  `value_action_failed`, and a timeout or a transport failure after the send
  leaves everything standing. Nothing clears a record on a transport error. The
  transaction hash is computed locally from the envelope before the send and
  used for polling, recording and reporting; an endpoint that answers with a
  different hash is reported as `submission.hash_mismatch` and the record
  stands.

  `submission.tx_timeout` is terminal for the agent: the error now carries an
  `error.details` object with the full transaction hash, the envelope hash,
  `outcome: "unknown"` and the verb or tool that reconciles it, while the
  message stays redacted. Two other codes carry the same object:
  `submission.tx_already_submitted`, which refuses a second submission for a
  source account and sequence a pending record already holds, and
  `submission.hash_mismatch`. New refusal classes `submission.record_unavailable`
  (the record could not be written, so nothing was sent) and
  `policy.approval_consumed` (the approval was already spent on a submission)
  join them.

  Two new surfaces settle a record: `stellar_transaction_status` (MCP) and
  `stellar-agent tx status <HASH>` (CLI) reconcile one submission against the
  chain, and `stellar-agent tx receipt clear <ENVELOPE_HASH> --acknowledge` is
  the operator's way out of the two states reconciliation cannot settle.
  Reconciliation is repeatable: a submission a settled row already accounts for
  is owed no second row. `tx receipt clear` evaluates the record's own state
  first, then asks the endpoint what became of the transaction, and refuses when
  the chain has answered for it or cannot be reached; every precondition is
  checked before anything is released or written, and a re-run appends no second
  clear row. It accepts a record for a submission that was never sent, which is
  what a process killed between the record and the send leaves behind. A
  reservation whose record is gone is released once its sequence is consumed or
  its time bound has passed. Every value verb also settles the oldest open reservations, bounded
  at five per pass, only those older than five minutes, and skipping the ones
  whose receipt already records an unknown outcome so younger reservations are
  reached. A pass that settles a submission writes the value-action row it was
  owed. The MCP tool count moves from 42 to 43.

  The DeFi and smart-account verbs report an unresolved submission in the same
  vocabulary as the classic ones: `stellar_dex_trade`, both vault tools,
  `stellar-agent trade`, `stellar-agent vault`, `smart-account execute` and
  `smart-account multicall` carry the `submission.*` code and the `details`
  object. They reported a generic submit failure with no hash.
  `stellar_sep43_sign_and_submit_transaction` records its submission too: it
  takes no spending-window reservation, because the envelope is the caller's and
  the policy engine sizes no value for it, but it writes a receipt and a pending
  row and its timeout is reconcilable like any other. A confirmed submission
  writes one settled row, the opaque-action row that carries the tool's own
  contract, and the tool reports the `submission.*` codes.

  A submission the wallet cannot fully record is unwound: the receipt is
  removed, a reservation already taken is released, and the retry the refusal
  invites is admitted at the same sequence. `submission.record_unavailable`
  therefore means what it says, and carries no `details`, because nothing was
  sent and there is no transaction to reconcile.

  A spent approval entry is now kept as a `Consumed` tombstone (it was removed).
  The tombstone keeps its attestation and names the transaction it was spent
  on, and the commit gate refuses it with `policy.approval_consumed`. A send the
  network refuses outright leaves the approval untouched, because no value moved
  and the agent is expected to make a fresh attempt.

  The window-state file is written as version 2. Its records now carry the
  identity of the submission that wrote them: the envelope hash, the transaction
  hash, the source account, the sequence number, the time bound, and when the
  reservation was taken. The file is HMAC-tagged and 0600 on Unix, as before; it
  is not encrypted, and it now holds account identifiers and sequence numbers.
  A version 1 file reads as fully confirmed, and alpha.6 reads a version 2 file
  and counts pending records as confirmed spend. A file written by a newer build
  is refused.

  Submission receipts gain a `cleared_by_operator` status. `ReceiptStatus` is a
  serde-tagged non-exhaustive enum, so a reader older than this release treats
  the new tag as an error; no production path read the receipt store before this
  release.

- Submit derives the target network from the RPC endpoint instead of the
  caller's declaration, and verifies which network the envelope's signatures
  were made for. It previously trusted the declared passphrase and checked
  nothing about the signatures it was sending, so `pay --submit-only` and
  `claim --submit-only` would relay an envelope signed for one network onto
  whatever chain `--rpc-url` pointed at, and a consumer of the published crate
  could do the same with no CLI involved.

  Before sending, the layer asks the endpoint which network it serves, on the
  client instance that will send, and treats that answer as authoritative. The
  probe is retried under the caller's own timeout and is fail-closed: it never
  falls back to the declaration. It then fetches the ed25519 signer sets of the
  transaction source and every distinct operation-level source in one
  `getLedgerEntries` call, rebuilds the SEP-23 signing payload under the
  endpoint's network id, and requires every decorated signature to verify
  against it. On a fee-bump the fee source answers for the outer signatures and
  the inner transaction's sources for the inner ones. An operation source that
  the same transaction creates is verified against its own master key, so a
  sponsored-creation sandwich still submits.

  New wire codes: `network.endpoint_network_mismatch`,
  `network.endpoint_identity_unavailable`,
  `network.envelope_signed_for_mainnet`,
  `network.envelope_signature_unverifiable` and `network.envelope_unsigned`. An
  endpoint reporting mainnet still answers `network.mainnet_write_forbidden`,
  and a source account absent from the ledger `network.account_not_found`.

  A declared mainnet passphrase and a known mainnet RPC URL are still refused
  with zero RPC calls; every other submission costs two reads before the send.
  `pay --submit-only` and `claim --submit-only` probe ahead of the policy gate
  and the audit pre-flight. `stellar_pay_commit`, `stellar_claim_commit`,
  `stellar_trustline_commit` and `stellar_create_account_commit` probe before
  the nonce is burned, so a mismatch does not consume it. Handing an unsigned
  envelope to `--submit-only`, the natural mistake after `--build-only`, is
  refused with `network.envelope_unsigned` before anything is sent.

- The audit log's tip anchor is now checked on every keyed acquisition and on
  every append. Two paths skipped it: the MPP commit tools appended through a
  helper that took the cached writer without checking the anchor, so a running
  server kept writing to a log truncated or restored in place; and the check
  read the file through the writer's own handle, so a log replaced by rename
  under a live writer passed as current while later rows went to the unlinked
  file. The registry now reconciles the anchor before handing out a keyed
  writer, and the append verifies that the file at the path is the one the
  writer holds, is no shorter than its last append, and still ends with that
  entry. A refusal is `audit.tip_anchor_mismatch` with the reason named, evicts
  the writer, and anchors the row it owed, so every later open refuses until
  `stellar-agent audit reanchor --acknowledge-rollback`, whose report shows one
  more anchored entry than the log holds. Anchoring the owed row is best-effort,
  like every other anchor write: a keyring that rejects it leaves the refusal
  standing for that writer and its callers, but not past the process. The MPP
  verbs surface these refusals under their own `audit.*` codes, and an
  append-time refusal carries `audit.tip_anchor_mismatch` and its reason. A keyed writer cannot be constructed without
  an anchor store. `docs/maintainers/audit-log-recovery.md` now states that two
  profiles on one log path hold one anchor each and that the configuration is
  unsupported.

- The audit log's chain tip is anchored in the platform keyring, so restoring an
  older copy of the active log file, or truncating it, no longer verifies clean.
  The chain linkage and the per-file `.root_hmac` signature both verify a PREFIX
  and the tip lived only in the writer's memory, so an older copy passed
  `audit verify` and every value-verb pre-flight.

  For each log path the keyring now holds the active file's entry count,
  last-entry hash, and byte offset, advanced on every append. Writer open, the
  value-verb pre-flight on every acquisition, and `audit verify --profile` all
  check the file against it and refuse with the new wire code
  `audit.tip_anchor_mismatch`. A log that moved forward past its anchor is
  absorbed and re-anchored, so writers opened without the audit key keep
  appending as before. Upgrading needs no operator action: an unanchored log is
  adopted once its chain verifies, recording an `audit_tip_anchored` row.

  Recovery is the new `stellar-agent audit reanchor --profile <name>
  --acknowledge-rollback`; without the flag it reports both anchors and exits 1.
  `audit verify` gained an `anchor` field. A rotation leaves the anchor on the
  outgoing file's handoff entry until the new file's first append, so a restore
  of the whole audit directory is refused rather than absorbed. The anchor
  detects rollback, truncation, and substitution of a log at rest, not forgery.
  It is also not continuous in time: it lags between an entry's fsync and its
  anchor write, and it is inactive on a log path nothing has anchored yet and on
  a freshly rotated file until its first append. See
  `docs/maintainers/audit-log-recovery.md`.

- `profile rotate-audit-key` takes the audit writer's exclusive lock for the
  whole rotation. It re-signed every per-file chain-root sidecar without holding
  it, so a concurrent writer could append or rotate between the file walk and the
  rewrite and leave a sidecar signed with the destroyed key.

- Reopening an audit log whose active file was created by a rotation no longer
  refuses. The writer seeded its chain replay from the zero-block hash
  unconditionally, while such a file's first entry chains off the outgoing file's
  handoff entry, so any restart after a rotation reported a broken chain and the
  writer would not open. The replay now seeds from the newest archive's handoff,
  the same cross-file bridge `audit verify` walks.

## [0.1.0-alpha.6] - 2026-08-12

### Security

- `webbrowser` is bumped `1.2.1` to `1.2.4` (RUSTSEC advisory
  GHSA-2ph8-5cr8-hr33: a URL could smuggle extra arguments, such as
  `--remote-debugging-port` or `--proxy-server`, into the browser named by a
  `BROWSER` environment-variable template). The crate's `hardened` feature is
  also enabled: the passkey-registration handoff URL is the only thing this
  workspace ever opens, and it is always http(s), so launches of any other
  scheme are now refused by the dependency itself.

- The approval pages neutralise bidirectional and invisible-format code points
  in every rendered value: U+061C, U+200B-200F, U+202A-202E, U+2066-2069, and
  U+FEFF become U+FFFD before HTML escaping. A memo or asset code carrying
  U+202E reverses the rendering of everything after it, so an operator could
  read a different destination or amount than the one being signed while the
  page stayed well-formed.
- Both approval surfaces branch on the decision response's HTTP status. A
  refused decision (a rejected passkey assertion, a stale CSRF value, an entry
  already resolved) rendered as "Status: unknown" and could be read as
  success. It now renders in its own refusal treatment and states that nothing
  was recorded.

### Added

- `stellar_agent_core::profile::name` gained the profile-name reconciliation
  both binaries apply: `OWNER_KEY_SERVICE_PREFIX` (previously duplicated in each
  binary), `derive_profile_name_from_owner_key`,
  `profile_name_mismatch_refusal`, and the `ProfileNameMismatch` refusal with
  `requested()` / `derived()` / `service()` accessors and a `message()` renderer
  taking a `ProfileStateLayout`. `stellar-agent-mcp`'s `transport` module
  re-exports `ProfileNameMismatch` and `profile_name_mismatch_refusal`, so its
  public surface keeps both names, and adds
  `pub const STARTUP_STATE_LAYOUT: ProfileStateLayout` naming the layout that
  server renders under. `ValidationError::ProfileNameMismatch` carries the
  refusal on the wire as `profile.name_mismatch`. `ProfileStateLayout` is
  `#[non_exhaustive]`, so a third surface's layout stays additive.
- **API note on the re-exported `ProfileNameMismatch`.** Its `Display` is now
  layout-independent: it renders which profile was selected, the offending
  `policy_owner_key_id.service`, and which profile that names. It omits the per-profile-state consequence and the recovery text, because both differ between the two binaries. Callers that relied on `to_string()` for the full
  refusal, including the recovery sentence, call
  `message(ProfileStateLayout::DerivedThroughout)` to get the previous
  `stellar-agent-mcp` wording.
- `stellar-agent-mcp` now selects its profile per invocation. It accepts
  `--profile <NAME>` and `--profile=<NAME>`, and honours `STELLAR_AGENT_PROFILE`
  when the flag is absent, resolving flag > environment > `default`, the order
  the CLI already documented. The selected profile binds at startup and stays
  bound for the life of the process. `--help` documents both inputs. The
  resolved name and which input supplied it are logged at startup.
  Closes #105.
- The MCP server refuses to start when the profile file's
  `policy_owner_key_id.service` names a different profile than the one selected.
  The server derives the name it uses for the signed policy file, the
  pending-approval store, and the policy-window state from that field, so a
  profile file renamed or copied from another profile would otherwise read and
  write another profile's state under the selected name. The check runs for
  every policy engine, including `noop`, and names both profiles, the offending
  field, and the way out.
- The MCP server's refusals for an incomplete V1 startup ceremony now name the
  command that clears them. An absent owner key, an owner key that is not a
  usable ed25519 public key, and a missing or unverifiable signed policy file
  each point at `profile enroll-owner-key` or `profile sign-policy`, rather than
  reporting only the wall that was hit.

### Changed

- An MPP identifier lookup that matches no stored authorization now returns
  `mpp.authorization_not_found` instead of `mpp.state_unavailable`, on both
  binaries. This covers `mpp authorization status`, `mpp receipt record`,
  `mpp settlement reconcile`, `mpp charge authorize --approval-id`, and their
  `stellar_mpp_*` tool counterparts, whether the identifier is simply unknown
  or the profile has no MPP state at all. A malformed identifier stays
  `mpp.state_unavailable` on every store state, so the answer cannot be used to
  probe whether a profile has MPP state. `mpp.state_unavailable` now means the
  durable state, or a prerequisite of it, exists and cannot be used. Agents
  routing on `mpp.state_unavailable` to detect an unknown authorization must
  route on the new code.
- `stellar-agent-mpp` API: `MppAuthorizationStore::from_profile_keyring` is
  removed in favour of `open_for_prepare` (its minting form) and
  `open_for_read`, which returns `Ok(None)` for a profile that has never minted
  MPP state. `MppError::authorization_not_found` and the
  `absent_state_lookup_error` / `absent_state_approval_lookup_error`
  classifiers are added for adapters that must answer a lookup without a store
  handle. `MppErrorCode` gains an `AuthorizationNotFound` variant; the enum is
  not `#[non_exhaustive]` and is not being made so, since that would itself be
  breaking. An exhaustive `match` on it downstream needs one new arm.
- The operator-facing web pages now render the project's visual design. This covers the WebAuthn bridge's registration and approval pages, the approval inbox and detail pages, and the operator-enrollment page. It also covers the remote-approval sign-in, enrollment, inbox, detail, and message pages. `stellar-agent-loopback-http`
  gained a `brand` module carrying what the pages emit inline: `BRAND_STYLE`,
  `BUDDY_MARK_SVG`, `TRUST_LINE_LOOPBACK`, and `TRUST_LINE_SELF_HOSTED`. The
  pages fetch no external font, stylesheet, or image; the
  Content-Security-Policy and the data-island escaping are unchanged, and no
  status or result write reaches an HTML-interpreting sink.
- The served pages carry no identity unless the deployment configures one. An
  unconfigured wallet serves every page with a plain title, no display name,
  and no project mark; the design is unchanged in every case. The wallet is a
  self-hosted runtime that third parties deploy, so an identity default put
  this project's name and mark inside somebody else's deployment. The new
  optional profile block names the deployment instead:

  ```toml
  [served_pages]
  display_name = "Acme Ops"
  show_project_mark = false
  ```

  `display_name` renders in the page title and above each page's heading; it is
  HTML-escaped wherever it appears and is refused at profile load past 64
  characters (`ProfileLoadError::InvalidServedPageDisplayName`). Absent or
  empty means no name, never a fallback to the project's own.
  `show_project_mark` renders the project mark and defaults to `false`.

  Page styling is NOT configurable, and neither is anything the approval page
  says about a transaction: the amount, the destination, the facts grid, the
  approve and reject controls, the caution line, and the expiry sentence render
  from the approval entry alone, identically under every identity. The approval
  page is a consent surface, and configured CSS, markup, or asset URLs would
  let anything able to write the profile make it misstate what is being signed
  without touching a signing key.

  API: `stellar-agent-loopback-http` gains `brand::PageIdentity`,
  `brand::MAX_DISPLAY_NAME_CHARS`, and an `escape` module holding
  `html_escape`: the one escaping definition every served page now applies,
  re-exported unchanged as `stellar_agent_approval_ui::html_escape`. The
  `brand::CARD_BRAND_HEADER` constant is removed in favour of
  `PageIdentity::card_header_html`. `ServeConfig` and `RemoteServeConfig` gain
  a `page_identity` field with a `with_page_identity` setter, defaulting to
  `PageIdentity::neutral`; `start_bridge_register_only`,
  `start_bridge_with_pubkey_lookup`, and `start_operator_enroll_server` take
  the identity as a new trailing argument. `stellar-agent-core` gains
  `profile::schema::ServedPagesConfig`,
  `profile::schema::MAX_SERVED_PAGE_DISPLAY_NAME_CHARS`, and the
  `Profile::served_pages` field.
- The approval inbox lists each request as a row carrying its kind, a readable
  headline, its identifying detail, and a countdown that turns red under ten
  minutes. All nine approval kinds have a headline and a kind label, with a
  plain fallback for a kind a future build adds. An inbox with nothing pending
  shows an empty state rather than an empty page.
- Both approval servers now serve the row-and-decision rendering from one file,
  `stellar-agent-approval-ui`'s `APP_SHARED_JS`, at `GET /static/app-shared.js`,
  and render the decision card through that crate's `render_summary_html`,
  `kind_pill`, `approve_button_label`, and `html_escape`. The remote surface
  previously carried its own copies. Pages load the shared script before their
  own; both remain same-origin under `script-src 'self'`.
- The approval detail pages render a payment's or claim's amount in its human
  denomination alongside the stroop count, and the destination in full rather
  than inside a label/value row. An MPP charge stays in the token contract's
  own base units, whose decimal scale the wallet does not have at render time.
- The approval pages render the created and expiry timestamps as readable text
  ("today 12:41", "in 4 minutes (12:52)") instead of raw unix milliseconds, and
  the inbox shows a per-entry countdown. The absolute values remain on the page
  in `data-` attributes, so a page whose script does not run still shows them.
- The WebAuthn bridge reports a request that could not reach the wallet as
  "could not reach the wallet. The link has likely expired." rather than the
  browser's transport error; the raw reason goes to the browser console.
- **Wire-contract change.** `stellar-agent profile init` refuses an unusable
  `--profile` name with `validation.config_invalid` and the component
  `profile`, instead of `validation.address_invalid`. The refusal is about
  profile configuration, not a Stellar account address, and `profile show`
  already reports the same input class under the same code. An agent routing on
  `error.code` saw an address-parse failure for a name-validation refusal.
  Closes #119.
- **Behaviour change.** Every `stellar-agent` command that loads a profile now
  refuses a profile file whose `policy_owner_key_id.service` names a different
  profile than the one selected, with the wire code `profile.name_mismatch`.
  A `<name>.toml` copied or renamed from another profile used to load. The
  signed policy file and the owner-key keyring entry resolve through the name
  the FILE carries. The pending-approval store, the audit log, and the
  policy-window state key on the name the operator ASKED for. So the run was
  governed by one profile's policy and accounted against another's state, and
  every message named the profile that was asked for. `profile sign-policy` and
  `profile enroll-owner-key` were the sharpest edge: run against such a file
  they overwrote a DIFFERENT profile's signed policy or owner-key entry. The
  reconciliation is engine-independent, so `noop` profiles are checked too, and
  it applies to a file selected by `--profile`, by `STELLAR_AGENT_PROFILE`, or
  by the `default` fallback. A file that exists and mismatches is refused rather
  than replaced by the zero-config synthesised profile. `stellar-agent profile
  show <name>` is the one exemption: it displays the offending field, which is
  what the recovery needs. `stellar-agent-mcp` already refused the same input at
  startup; the check is now one implementation in `stellar-agent-core`, shared
  by both binaries, with a per-surface message because the two lay their
  per-profile state out differently. Closes #107.
- **Behaviour change.** `pay`, `claim`, and `accounts create` now refuse a
  profile that was named but has no file, where they previously ran under a
  synthesised permissive profile. Naming a profile that does not exist (a
  mistyped `--profile`, or a stale `STELLAR_AGENT_PROFILE` in a shell rc or a
  CI job) used to substitute the in-memory zero-config profile. That is a
  testnet, `noop`-engine configuration with no policy gate. The run signed
  and submitted under it. The substitution is now keyed on where the name came
  from, not on the name: it fires only when no profile was named at all, so the
  documented zero-config quickstart is unchanged, and `--profile default` on a
  host with no `default.toml` refuses like any other named profile. The same
  rule governs the smart-account audit-writer surface. These three verbs also
  gained `STELLAR_AGENT_PROFILE` resolution in this change, deliberately in
  the same commit as the refusal, since honouring the variable without it would
  have widened the substitution rather than closing it. Closes #112.

### Fixed

- `profile show` no longer reports an operator-correctable profile fault as
  `internal.unexpected_state`. An out-of-bounds cap, an unparseable `rpc_url`, a
  missing `[policy]` section, an over-long served-page display name, or a
  malformed TOML file now answer `validation.config_invalid` with the cause. The path in a path-bearing message is redacted as it already was on every
  other verb. `show` loads directly rather than through the profile-access choke point. It exists to display a profile the other verbs refuse. So the same
  malformed profile answered `internal.unexpected_state` from `show` and
  `validation.config_invalid` from everything else, sending an operator to the
  issue tracker over a file they could have edited. The disposition now lives
  beside `ProfileLoadError` in `stellar-agent-core`, where the match is
  exhaustive: because the enum is `#[non_exhaustive]`, no consumer crate can
  match it exhaustively, so a variant added without a classification previously
  fell into whichever catch-all the consumer had. Closes #124.
- MPP read verbs no longer report a profile with no MPP history as a broken
  store. `mpp authorization status` on a profile that has never prepared a
  charge answers `mpp.authorization_not_found`, and `mpp state prune` succeeds
  with `pruned: 0` while still recording the maintenance request and its reason
  digest in the audit log. The state key is minted only on the prepare path, so
  every read verb refused with `mpp.state_unavailable` until the first charge,
  indistinguishable from a genuinely unreadable store. A store that exists
  without a usable key still fails closed: only the provable never-minted state
  (no key and no state file) reads as first run, so deleting or rotating the
  key cannot reset replay protection. Closes #106.
- An MPP read against a store whose key is minted but whose first record was
  never written reported `mpp.state_unavailable` because the store directory did not exist yet. A prepare denied by policy leaves this state behind. Lock
  acquisition now establishes the directory on every path, so the read answers
  from the empty store it actually has.
- A symlink whose target does not exist at the MPP store's state or lock path
  no longer escapes the store's symlink refusal. Existence tests follow links,
  so a dangling one read as absent: the state path answered from an empty store
  instead of refusing, and the lock path skipped its check and then created and
  locked the file the link pointed at, because opening with `O_CREAT` follows
  symlinks. Both paths now treat only a proven absence as absent. The store
  directory is inspected before it is created for the same reason, though a
  symlinked directory path was already refused.
- The operator-enrollment page keeps the accurate status line when an
  authenticator returns no usable public key. That branch skips the POST, and
  the response handler then replaced its message with the generic "Passkey
  creation failed. Try again." A request that cannot reach the wallet now says
  so, rather than reporting a passkey-creation failure for a passkey that was
  already created.
- `profile enroll-owner-key`, `profile enroll-signer`, `profile sign-policy`,
  and `profile rotate-nonce-key` no longer report an unloadable profile as
  `internal.unexpected_state`. `internal.*` means the wallet is broken; an
  absent or malformed profile is operator-correctable input, and an agent that
  routes on the code family treated these as unrecoverable. An absent profile
  is now `validation.profile_not_found`, matching their sibling commands, and a
  malformed one is `validation.config_invalid` with the parse cause carried in
  the message rather than flattened into "not found". Closes #109.
- CLI policy-window state is read and written under one profile name. The
  rolling-window store was hydrated from the file for the name derived from
  `policy_owner_key_id.service` and appended to the file for the name the
  operator requested. On a `v1` profile whose owner coordinate names a
  different profile the two never met: the first value-moving command evaluated
  its caps against an empty window and recorded into a file the engine would
  not read, and every command after it refused to build the engine at all,
  because the store's anti-rollback generation counter had advanced while the
  file the read selects still did not exist. The refusal named the derived
  profile in its `profile reset-window-state` hint while the reset resets the
  requested profile's store, so following it did not clear the condition. The
  read now selects the requested name's file, the one both write paths
  (`record_confirmed_window_state`, `record_authorized_window_state`) already
  use and the one `profile reset-window-state` resets, and the hint names that
  same profile. Only the file selector moved: the name attached to hydrated
  entries and the engine's lookup namespace stay derived and stay equal to each
  other, so hydration still lands in the namespace the engine queries. Closes
  #114.
- `STELLAR_AGENT_PROFILE` selects the profile for the CLI verbs that
  substituted the literal `"default"` for an absent `--profile`.
  `trustline`, `lend`, `trade`, `vault deposit`, `vault withdraw`, the four
  `mpp` subcommands, the five `counterparty` subcommands, `profile init`,
  `profile enroll-signer`, `profile enroll-owner-key`, `profile sign-policy`,
  and `pool init` / `list` / `status` now resolve flag > environment >
  `default`, the order `docs/cli-reference/index.md` documents. Two shapes
  defeated it: a clap `default_value`, which substitutes the literal before the
  command runs (the DeFi, `mpp`, `counterparty`, and `profile` verbs), and a
  handler-side `.unwrap_or("default")` on an optional flag (the three `pool`
  verbs). A source-scan test refuses both, for any field named `profile` or
  declaring `long = "profile"`; its allow-set, which carried `pay`, `claim`,
  and `accounts create` while their synthesis fallback still accepted any
  absent profile, is now empty and asserted empty. Closes #113.
- The CLI's startup advisory scans the audit log of the profile the command
  itself uses, taking the name from the parsed subcommand and resolving it the
  way that subcommand does. It resolved the profile through a private argv scan
  that fell back to the literal `"default"` and never read
  `STELLAR_AGENT_PROFILE`. So under that variable the advisory read, and
  appended its advisory rows to, one profile's log while the command operated
  on another's. Closes #108.
- Profile names are validated as filesystem path components inside the profile
  loader, before the path is built, on both the read and the write half. A name
  carrying `..`, a path separator, or a control character is refused with a
  typed error instead of being joined into a path. The guard previously sat at individual call sites. Subcommands that did not call it reached the loader with an unvalidated operator-supplied name. These included `profile show`,
  `pool list`, `pool init`, `counterparty refresh`, `counterparty list`,
  `approve serve`, `audit verify`, `fees stats`, `mpp`, and
  `profile rotate-audit-key` among others.
- A profile named through `--profile` or `STELLAR_AGENT_PROFILE` is never
  replaced by the MCP server's synthesised first-run profile. That fallback is a
  testnet, `noop`-engine configuration, so substituting it for a named-but-
  missing profile answered on the wrong network and downgraded a `v1` profile's
  fail-closed governance to an unsigned-policy engine. The fallback now applies
  only when no profile was named at all, keyed on where the name came from
  rather than on the name itself, so `--profile default` on a host with no
  `default.toml` refuses like any other named profile.
- `stellar-agent-mcp` refuses arguments it does not recognise instead of
  ignoring them. A mistyped `--profil mainnet-prod` in a client configuration
  started the server on `default`, which is the silent wrong-profile start the
  selection flag exists to prevent. The flag is also read from the whole
  argument list rather than only the first position.
- `docs/mcp.md` no longer states that startup exits non-zero without a keyring
  backend; it warns and continues, with signing tools refusing at call time.
  `docs/profiles.md` no longer refers to a `stellar-agent mcp` subcommand, which
  does not exist.
- A profile name that names a Windows reserved device (`CON`, `PRN`, `AUX`,
  `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`) or begins with `-` is refused by both
  binaries. `<profile_dir>/NUL.toml` opens the NUL device on Windows rather than
  a file, so a write to that path is discarded and a read returns nothing while
  the path itself still reports as present; a name beginning with `-` is read as
  the next flag by every argument parser that has to take it, so `--profile -x`
  selects no profile at all. The device comparison is case-insensitive and
  reduces the name the way Windows does: cut at the first `.`, then drop trailing spaces. So `NUL.toml`, `nul `, and `nul .toml` are all refused, while
  `COM0`, `COM10`, and `LPT0` are not reserved and remain valid names. The
  audit-log and policy-window path builders, which sanitise such a stem rather
  than refusing it, now read the same reserved-name table, so the two surfaces
  cannot disagree about what is reserved. The console devices `CONIN$` and
  `CONOUT$` are refused as whole names only, matching the exact-name rule
  Windows resolves them under: a profile name reaches the filesystem unprefixed
  as the per-profile counterparty-cache directory, while `conin$.toml` and
  `myconin$` are ordinary files and remain valid names. Closes #110.
- **Behaviour change.** A profile literally named e.g. `con` or `-x` stops
  working after the change above. On Unix both are legal file names and such a
  profile may exist; on Windows a `-x` profile can exist, while a reserved-name
  profile never had a file. Recover with `stellar-agent profile init --profile
  <new-name>` and the enrollment steps it prints, or by renaming the file and
  correcting its `policy_owner_key_id.service` to
  `stellar-agent-owner-<new-name>`. A `v1` profile then also needs `profile
  enroll-owner-key` and `profile sign-policy` re-run under the new name. This is because
  the owner key is stored under the old name's coordinate and the signed policy
  file carries the old name in its signed scope.

## [0.1.0-alpha.5] - 2026-07-26

### Added

- Added testnet-only sponsored Machine Payments Protocol charges for classic
  G-account payers. The CLI and five MCP tools validate HTTP or native MCP
  challenges, simulate and authorize one SEP-41 transfer, use the existing
  value-policy and approval spine, return a one-shot credential, record trusted
  host receipts, and independently reconcile final direct or fee-bump
  transactions.
- Added a per-profile, keyring-HMAC-protected MPP authorization state file with
  cross-process locking, atomic writes, replay protection, terminal retention,
  and audited explicit pruning. The file stores prepared authorization material
  and digests, never credentials or raw receipts.
- Added `stellar-agent profile init`, which creates and persists a new profile
  TOML with per-profile-derived keyring entry references. `--profile` defaults
  to `default`, `--network` to `testnet`, `--engine` to `v1`. `--rpc-url` is
  optional for testnet (defaults to the built-in testnet endpoint) but
  required, and required to be `https://`, for `--network mainnet`. The
  built-in mainnet default requires an API key and answers HTTP 401
  unauthenticated, so persisting it would mint a broken configuration. Mainnet without `--rpc-url` is refused with
  `validation.mainnet_rpc_url_required`, and a plaintext mainnet endpoint
  with `validation.config_invalid`. Refuses without writing or modifying
  anything if the named profile already exists
  (`validation.profile_already_exists`); the write itself is no-clobber, so a
  file appearing concurrently is never overwritten. Mints no key material and
  emits no audit row; docs and the MCP server's first-run guidance, which
  already referenced this command, now match an implemented one.
- Every `profile` subcommand now accepts a `--profile <NAME>` flag. `show`,
  `migrate`, the `rotate-*` subcommands, and `reset-window-state` previously took only a positional `<NAME>`. They now accept either the positional
  `<NAME>` or `--profile <NAME>` (exactly one; supplying both, or neither, is a
  usage error). So a single profile-naming convention works across the group.
  The positional forms remain valid, and these subcommands still require a
  target with no default.

### Changed

- `stellar-agent profile enroll-signer` now pins the profile's
  `mcp_signer_default.account` to the enrolled seed's derived G-strkey when
  the on-disk account is the literal placeholder `init` mints, patching only
  that key in the profile TOML before the keyring write. Classification and
  the pin operate on the raw on-disk document, so `STELLAR_AGENT_*`
  environment overlays stay load-time-only and can never be persisted into
  the trust root. A profile whose account already pins a different G-strkey
  is unaffected: enrollment still refuses on a mismatch and never rewrites
  it; an account value that is neither the placeholder nor a valid G-strkey
  is refused with the new `enroll_signer.account_malformed` code instead of
  being replaced. Every refusal path leaves the profile unmodified. This
  closes the gap that made an `init`-minted profile otherwise unable to ever
  enroll a working signer. The success envelope adds `account_populated`,
  reporting which case a given run took.

- Renamed the profile field `usd_threshold` to `cross_check_threshold_stroops`
  (the accessor to `effective_cross_check_threshold_stroops()` and the builder
  method to `cross_check_threshold_stroops(...)`) because the value is
  compared against stroop-denominated transaction amounts, not a USD figure.
  The floor remains 1000 XLM (10^10 stroops). Profile TOML files carrying the
  legacy `usd_threshold` key still load via a serde alias; saved profiles now
  write only the new key. A profile rewritten by a save is read by alpha.4
  binaries as having no threshold, so their effective value falls back to the
  1000 XLM floor (the cross-check fires more often, never less).
  `stellar-agent profile show` and the MCP `mcp-resource://profiles/<name>`
  resource now emit `cross_check_threshold_stroops` in their JSON output.

- Breaking: every value-moving signing verb (`pay`, `claim`, `accounts create`
  sponsored mode, `trustline`, `trade`, `lend`, `vault` deposit and withdraw,
  the x402 authorizers, and `stellar_sep43_sign_and_submit_transaction`, CLI
  and MCP alike) now proves the active profile's audit chain-root key is
  acquirable BEFORE the signing key is touched or a transaction is
  submitted, refusing `audit.chain_key_unavailable` if not. Previously, a
  missing or unopenable audit writer logged a `tracing::warn!` and the
  action proceeded unaudited, silently, with no `value_action_submitted`
  row, and `lend`/`vault` had no pre-flight or audit row at all. `profile
  init` mints the audit-log keyring coordinate only, no key material, so an
  init-minted profile now requires `stellar-agent profile rotate-audit-key
  <name>` before any of these verbs will sign or submit, on both policy
  engines; `next_steps` in the `profile init` success payload names it,
  right after `enroll-signer`. This pre-flight fails closed only for a
  persisted `<name>.toml` profile. `pay`, `claim`, and `accounts create`
  keep their documented zero-config posture. The in-memory profile
  synthesized when no profile file exists stays fail-open on this specific
  check, so the no-setup quickstart is unaffected. The post-confirm
  `value_action_submitted` emission itself stays non-fatal. The transaction
  has already committed by then, so refusing would help nobody.
  `stellar_mpp_charge_commit` is unaffected: it already failed closed on the
  same condition via its own stricter authorization-withholding mechanism.
  The distinct failure mode of a key that loaded but whose writer could not
  be opened (e.g. a registry path/key mismatch) now carries its own error
  variant (`audit.chain_key_unavailable` wire code, distinct message) that
  does not suggest `rotate-audit-key` as a remedy, since rotating the key
  does not fix a path/key mismatch. (#88)

### Removed

- Breaking (CLI): the `smart-account migrate-verifier --confirm-mainnet-migrate`
  flag. The flag could never lead to a successful submit. The network layer
  forbids mainnet writes unconditionally in this alpha. So the command now
  structurally refuses mainnet submit up front with
  `network.mainnet_write_forbidden`, matching every other write surface.
  Mainnet dry-run stays available (read-only). The `mainnet_confirm_missing`
  migration phase is removed from the `sa.verifier_migration_failed` closed
  phase set, and comments referencing a nonexistent `--accept-mainnet` flag
  are removed.

### Fixed

- The MCP single-shot signing tools (`stellar_sep43_sign_transaction`,
  `stellar_sep43_sign_auth_entry`, `stellar_sep43_sign_and_submit_transaction`,
  `stellar_x402_create_payment`, `stellar_x402_authenticated_payment`) now
  evaluate the policy gate before the audit pre-flight, so a policy denial or
  approval escalation surfaces its own wire code instead of
  `audit.chain_key_unavailable` when the audit chain-root key is unminted. The
  pre-flight still precedes every signing-key access. Ordering is pinned by a
  per-tool test.

- Failures on non-keyring signing paths now report failure-domain-accurate
  error codes instead of being wrapped as `auth.keyring_not_found` (and, at
  eight signer-source sites, `auth.keyring_locked`). Ledger-availability
  failures during deployer and signer resolution report the classified
  `wallet_state.hardware_not_found` (or the timeout / wrong-app variant); a
  missing or malformed secret-env variable reports
  `validation.secret_env_not_set` / `validation.secret_env_invalid` (naming the
  variable, never its value); a failed wallet unlock reports
  `wallet_state.unlock_failed`; and invoking a value-moving verb with no
  signer-source flag reports `validation.signer_source_required`. The network
  library's public `signer_from_env` is retyped to the same
  `validation.secret_env_*` codes. Genuine keyring conditions still report
  `auth.keyring_not_found` / `auth.keyring_locked`.
- Keyring failures on the audit-HMAC and attestation-key READ paths are now
  classified instead of being reported as `auth.keyring_not_found` or
  discarded. `stellar-agent audit verify`, `accounts deploy-c`, the CLI, core,
  and MCP attestation-key loaders, the `profile sign-policy` owner-key read,
  and the MCP server's owner-key read now surface the precise cause. Most importantly, this includes `auth.keyring_interactive_session_required` for a non-interactive Windows session. Key absence still maps to
  `auth.keyring_not_found` (and to `OwnerKeyAbsent` for the MCP owner key).
  The fail-closed and indistinguishable read paths (the trustline opt-in
  verify, the MPP state-key read, the MCP attestation gate, the
  `credentials add-passkey` audit emission, the v1 policy-gate owner-key read,
  and the channel-pool master-seed read) keep their outward contract unchanged
  and now log the classified cause at debug for operator forensics. The single
  keyring classifier (`classify_keyring_error` / `map_keyring_error`) now lives
  in `stellar-agent-core` and is re-exported from `stellar_agent_network::keyring`,
  so no call site or wire code changed for existing callers.
- An unset `audit_log_path` now resolves to the per-profile location the
  field documents (`<root>/audit/<name>.jsonl`) in the profile builder, the
  loader, and the v1 migration. This replaces a host-global `audit.log` shared
  by every profile on the machine. Hash-chained logs from unrelated profiles no longer interleave. Explicit `audit_log_path` values are
  unchanged. The test-gated `STELLAR_AGENT_HOME` override now reaches every
  canonical-data-root-derived path, including the audit directory.
- Every audit-writer acquisition now registers the profile's configured
  `audit_log_path` under the profile's audit chain-root key discipline.
  `stellar_rule_create`/`stellar_rule_create_commit` and the smart-account,
  approve, and timelock command families previously registered a name-derived default path with no HMAC key. The first such open pinned the
  process-lifetime writer-registry entry and bricked every later keyed open
  for the same profile name. Rows written unkeyed fell outside
  `stellar-agent audit verify` coverage. For a persisted profile, every audit-writing signing verb in these families now fails closed. These include `smart-account execute`,
  `smart-account multicall`, the timelock `schedule`/`execute`/`cancel`
  commands, the rules write path, `migrate-verifier`'s submit path,
  `approve serve`, `rule_create`, and `pool init`. They report `audit.chain_key_unavailable` until `profile rotate-audit-key` mints the
  chain key. Read-only surfaces (`list-rules`, `timelock list-pending`,
  `rules get-spending-limit`, `migrate-verifier --dry-run`), `approve run`'s
  post-approval emission, and the local multicall registry commands
  (`register-multicall`, `unregister-multicall`) stay best-effort: they
  degrade with a warning. Their acquisition now goes through the same
  keyed-first discipline, so a failure never poisons the registry. The
  zero-config synthesized testnet profile keeps its quickstart behavior.
  Source-scan tests pin the discipline in both the CLI and the MCP server.
- The SEP-43 sign-only pair (`stellar_sep43_sign_transaction`,
  `stellar_sep43_sign_auth_entry`) now proves the audit writer acquirable
  before signing and records an `opaque_payload_signed` audit row. It records the redacted payload digest and redacted signer address, never the signature
  or payload, at the point the signature is produced. The caller broadcasts
  externally, so the row records signature production, not on-chain
  confirmation. `pool init` likewise acquires the audit writer before any
  seed generation or on-chain submit and reuses it for the post-confirm
  `channel_pool_initialised` row.
- Every value verb evaluates the operator policy gate BEFORE the audit
  pre-flight: a policy denial is a clean refusal that signs and submits
  nothing, so it no longer requires a minted audit chain key to be reported.
  `pay` and `claim` reorder all three stages (one-shot, `--sign-only`,
  `--submit-only`); `trustline` and `accounts create` reorder their single
  gated path; `trade`, `lend`, and `vault` already evaluated policy first.
  The MCP tools are unchanged: policy denials fire at the simulate stage,
  which has no pre-flight, and the commit-stage pre-flight stays ahead of
  nonce consumption. The pre-flight still runs before any signing key is
  touched or transaction submitted, pinned by a source-order test that
  checks every pre-flight call site per verb.
- Keyring write failures now classify through the same mapping as reads:
  `profile enroll-signer`, `profile enroll-owner-key`, the rotate commands
  (`rotate-nonce-key`, `rotate-audit-key`, `rotate-attestation-key`,
  `rotate-counterparty-key`, `rotate-policy-state-key`,
  `counterparty rotate-hmac-key`), the nonce-mint key
  load, and `pool init`'s existence probe and post-confirmation seed write
  report `auth.keyring_interactive_session_required` from a non-interactive
  Windows session and `auth.keyring_platform_error` for other backend
  failures, instead of collapsing every failure into
  `auth.keyring_not_found`. First-run setup over SSH on Windows now names
  the actual cause. The interactive-session message also names the
  `STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi` escape hatch.
- The `windows-storage` CI job again runs the smart-account wire-code suite
  and the MCP rule-tool suite (which exercises the audit path end-to-end on
  Windows). The job provisions the same native Perl the release workflow's
  Windows target uses, which is all the vendored OpenSSL build in that
  closure needs on a `windows-latest` runner.
- `pool init` now persists its pool bookkeeping by patching only
  `pool_master_key_id` and `[pool_config]` on the raw on-disk profile document
  (`loader::set_pool_state`), instead of re-saving the loaded profile struct.
  The previous load-merge-save round trip wrote the env-merged view into the
  profile TOML: a transient `STELLAR_AGENT_*` environment override present
  during the one-time pool initialization became persistent configuration, and
  loader-derived defaults (`rpc_url`, `network_passphrase`, `audit_log_path`,
  derived key references) the file never held were baked in. A profile updated
  by `pool init` now differs from its previous on-disk form only in the two
  pool keys.
- Documentation: `docs/agents.md`, `docs/profiles.md`, and the agent skill no
  longer imply that key rotation plus V1 opt-in unlocks mainnet writes. The
  alpha refuses every mainnet write structurally at the network layer
  regardless of policy engine or enrolled keys; the docs now state both
  refusal layers and their wire codes. The `network.mainnet_write_forbidden`
  envelope message likewise no longer attributes the refusal to a missing
  policy-engine configuration.

### Security

- MPP mainnet, unsponsored, push, smart-account, transport-automation, channel,
  and toolset-routing modes are structurally unsupported. The wallet returns a
  credential but does not send the paid request or submit the server-sponsored
  transaction.
- The idempotent-submission retention-poll write path now carries the same
  URL-heuristic defence-in-depth mainnet guard as the primary submit path,
  which it previously lacked (the passphrase guard, the primary control, was
  already present on both paths). The idempotent entry point additionally
  refuses mainnet before decoding the envelope or writing any receipt state,
  so a refused mainnet submission no longer strands a pending receipt.

## [0.1.0-alpha.4] - 2026-07-11

### Fixed

- Windows: the audit-log writer acquired its exclusive lock on one file handle
  and performed reads/writes against the SAME active log file through separate
  handles (the partial-rotation last-entry scan, the chain-recovery read at
  open, and the append handle itself). `LockFileEx`'s exclusive lock is
  enforced against I/O issued through any OTHER handle to the same file,
  including a second handle opened by the SAME process. This differs from POSIX
  advisory locks, which never restrict I/O through a different descriptor.
  Re-opening a non-empty audit log (the common case once a profile has any
  history) failed with `ERROR_ACCESS_DENIED`, surfaced through the smart-account
  MCP flow as a misattributed `"networks.toml I/O error"` at the audit path.
  `AuditWriter` now locks a sidecar file (`<log>.lock`) instead of the log itself. The log file carries no OS lock on any platform. The writer keeps a
  single handle for every read and write against the active log. Adds
  `SaError::AuditWriterIo` so an audit-writer-open failure is attributed to
  the audit subsystem rather than the networks-registry subsystem. Adds a
  `windows-storage` CI job running the audit-log and touched-crate tests on
  `windows-latest`. (#59)
- Windows: audit-log READERS (`audit verify`, the `find_*` state scans) failed
  wholesale, and one blocked indefinitely, while any writer was alive. The writer's exclusive lock lived on the log file itself. Windows enforces such a lock against reads through every other handle. With
  the writer's lock on the sidecar, readers never contend with it. Readers
  and `verify` additionally tolerate the transient active-file absence during
  a concurrent rotation (bounded re-scan, gated on a live writer holding the
  sidecar lock; a genuine gap is still reported, only its detection is
  delayed by the bound). The blocking reader path was a line iterator
  treating per-read lock violations as ordinary items and never reaching
  end-of-file; readers now complete regardless of writer liveness, pinned by
  a dedicated concurrency test on the `windows-storage` CI job, which runs
  the full audit-log module again. (#64)
- Windows: Credential Manager refuses access from a non-interactive session
  (a service, an SSH session, a scheduled task) with Win32
  `ERROR_NO_SUCH_LOGON_SESSION`. The keyring error mapping surfaced this as
  the generic `auth.keyring_platform_error`; it now maps to a dedicated
  `auth.keyring_interactive_session_required` code whose message states the
  cause and the deployment implication. The headless-secret-path design for
  non-interactive deployments remains a separate, open item. (#57)
- Windows: `PendingApprovalStore` (the approval spine, including
  `credentials add-passkey`'s registration flow) and `ToolsetGrantStore`
  (toolset first-invoke grants) durably persist a write by renaming a temp file into place. They then open the PARENT DIRECTORY as a file to fsync it, a POSIX idiom. `std::fs::File::open` on a directory path requires
  `FILE_FLAG_BACKUP_SEMANTICS` on Windows (not set by the stable API) and
  fails with `ERROR_ACCESS_DENIED`, even though the content write and rename
  immediately before it succeed. Both stores now skip the directory fsync on
  non-Unix, matching the pattern already used by the policy-window store and
  the audit-log rotation sidecar writer. The `windows-storage` CI job now
  also runs the approval-store and toolset-grant-store persist tests. (#61)

### Changed

- Every SEP MCP tool (`stellar_sep43_*`, `stellar_sep7_parse_uri`,
  `stellar_sep53_sign_message`, `stellar_sep53_verify_message`,
  `stellar_sep47_discover`, `stellar_sep48_preview_invocation`,
  `stellar_sep6_deposit_info`, `stellar_sep24_interactive_url`) and the CLI
  `toolsets` and `credentials` command groups now use the standard
  `{ok:true,data,request_id}` / `{ok:false,error:{code,message},request_id}`
  result envelope. Business and validation failures that previously surfaced
  as bare objects, ad-hoc `{"status":...}` shapes, or (for SEP-43) the raw
  SEP-43 `{code,message}` object now carry a stable dotted wire code
  (`sep43.*`, `sep7.*`, `sep53.*`, `sep24.*`, `anchor.*`, `sep47.*`,
  `sep48.*`, `toolsets.*`/`toolset.*`, `credentials.*`); the structural
  mainnet-signing refusal on every sign-only tool now shares the canonical
  `network.mainnet_write_forbidden` code instead of a SEP-43-specific one.
  Docs (`docs/mcp.md`, `docs/toolsets.md`,
  `docs/cli-reference/profile-and-governance.md`) and the knowledge skill
  under `skills/stellar-agent-wallet/` are updated to match; the packaged
  skill zip is regenerated. The x402 tools' success payloads
  (`stellar_x402_create_payment`, `stellar_x402_authenticated_payment`,
  `stellar_x402_parse_receipt`) are wrapped under `data` for the same
  consistency; their business errors were already normalised. The agent-facing
  contract (one envelope shape, one dotted-code taxonomy) now holds across
  every MCP tool and CLI verb these fixes touch. (#60)
- `credentials add-passkey`'s declined-RP-ID-binding-warning outcome no longer
  leaks the internal requirement-tracking tag into the wire code: renamed to
  the semantic `credentials.rp_id_binding_warning_declined` (and the internal
  helper functions to matching names). The closed set of `credentials.*`
  wire codes is documented in `docs/cli-reference/profile-and-governance.md`
  and the knowledge skill's `cli-reference.md`. (#62)
- The MCP server's confirmed-sequence floor (`stellar_pay_commit`,
  `stellar_claim_commit`, `stellar_create_account_commit`,
  `stellar_trustline_commit`, sep43 sign-and-submit) now also covers the DeFi
  adapter submit paths (`stellar_dex_trade`, `stellar_blend_lend`,
  `stellar_defindex_vault_deposit`/`_withdraw`): `DefiAdapterCtx` and
  `SubmitInvokeArgs` gain an optional `sequence_floor` hook so the shared
  `submit_signed_invoke` substrate's own account fetch benefits from the same
  bounded catch-up poll, and a confirmed DeFi submit advances the same
  process-local tracker a classic commit verb for the same source account
  would consult next. Advisory only, as before: never fabricates a sequence,
  never blocks beyond the bounded window. (#55)
- `pay_policy_v1_testnet_acceptance.rs` now enrolls the operator owner key
  through the real OS keyring via the production `stellar-agent profile
  enroll-owner-key` subprocess (uniquely namespaced per run, cleaned up by an
  RAII guard) instead of a test-only file source, so the suite covers the
  full production owner-key path: profile load, keyring registration,
  keyring read, policy-signature verification, `per_tx_cap` evaluation,
  sign, submit, confirm. (#56)
- Every wallet-state platform-directory derivation now routes through one
  canonical root, `directories::ProjectDirs::from("", "Soneso",
  "stellar-agent").data_local_dir()`
  (`stellar_agent_core::profile::schema::canonical_data_root`; the
  `stellar-agent-headless-keyring` crate replicates the same derivation
  locally, pinned to the core function by a dev-dependency byte-equality
  test, to avoid pulling core's dependency closure into a minimal
  headless-deployment crate). The audit-log directory and the
  policy-window-state directory move off their prior `BaseDirs`-derived
  roots onto the canonical one; `networks.toml` moves from the OS config
  directory to the canonical data root, and its four independent
  derivations collapse to one shared helper,
  `stellar_agent_smart_account::verifiers::default_networks_toml_path`. No
  migration: no installation predates this change. `STELLAR_AGENT_HOME`
  override behaviour is unchanged everywhere it already applied. (#63)

### Added

- The getting-started guide documents the macOS Gatekeeper behavior for the
  prebuilt release binaries (ad-hoc signed, not notarized): verify the
  download against `SHA256SUMS` or its Sigstore bundle, then approve the
  binary once via `xattr -d com.apple.quarantine` or Finder's right-click
  Open. Developer-ID signing and notarization remain open. (#58)

- An opt-in, file-backed headless keyring store
  (`stellar-agent-headless-keyring`) for deployments where the platform
  keyring is unavailable or unusable. This covers a Windows service, an SSH/WinRM
  session, or a scheduled task (Windows Credential Manager requires an
  interactive logon session), and Linux services/CI. Activated via
  `STELLAR_AGENT_KEYRING_BACKEND=headless-env` (XChaCha20-Poly1305, key from
  `STELLAR_AGENT_HEADLESS_KEYRING_KEY`) or `STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi`
  (Windows only; DPAPI CurrentUser scope via a new `stellar-agent-windows-identity`
  `dpapi_protect`/`dpapi_unprotect` wrapper). The platform keyring remains the
  default; the headless store never activates implicitly and never falls
  back to the platform keyring on any initialisation failure. Slots in
  behind the same `KeyringEntryRef` coordinates every existing enroll/rotate/
  sign call site already uses, so every existing keyring-consuming code path
  works unchanged once activated. See
  `docs/maintainers/security-internals.md`'s "Headless keyring store" section
  for the trust model and `docs/getting-started.md` / `docs/mcp.md` for the
  activation surface. (#57)

## [0.1.0-alpha.3] - 2026-07-10

### Added

- `counterparty_allowlist`'s `KNOWN_ISSUER` kind gains an opt-in `gate_inflows`
  flag (default `false`, so existing policy files parse and behave unchanged).
  When `true`, `KNOWN_ISSUER` evaluates every leg of the descriptor, debit
  and inflow alike, instead of debit legs only, so tokens received from an
  un-allowlisted issuer (Blend withdraw/borrow proceeds, vault withdrawals)
  are gated too. An inflow leg whose asset is unresolvable denies fail-closed,
  the same posture as the existing debit handling. The other counterparty
  kinds (`G_ACCOUNT` / `C_ACCOUNT` / `HOME_DOMAIN`) are unaffected. (#39)

- `profile enroll-owner-key` enrols the policy-file owner ed25519 PUBLIC key
  from an operator-held seed, and `profile sign-policy` signs a V1 policy file
  with that seed so the engine accepts it. Together they make
  `policy.engine = "v1"` usable end to end: no shipped command previously
  produced the `[signature]` table the engine requires, so selecting `v1`
  failed closed. (#30)
- `stellar_agent_core::policy::v1::signature::sign`, the owner-signature
  primitive that is the exact inverse of `verify`. (#30)
- Value-moving verbs now write a hash-chained, HMAC-signed
  `value_action_submitted` audit row after a confirmed on-chain submit,
  recording the SAME value legs the policy gate sized (single-derivation
  invariant), the redacted transaction hash, and the ledger. This covers the MCP
  `stellar_pay` / `stellar_create_account` / `stellar_claim` / `stellar_trustline`
  commit tools, the Blend / DEX / DeFindex adapters, the opaque
  `stellar_sep43_sign_and_submit_transaction` path, and the CLI `pay` /
  `claim` / `accounts create` (sponsored) / `trustline` verbs. The x402
  payment authorizers write their own `x402_payment_authorized` row at
  authorization signing (there is no on-chain submit on that path), carrying
  the gate-sized legs plus the settle network and scheme. A
  DeFi adapter that fails on submit records a `sa_raw_invocation` row instead.
  Emission is non-fatal post-submit: a row-write failure logs a warning and
  never changes the result. (#21)
- `PolicyEngine` gains `evaluate_full` / `evaluate_with_value_full`, which return
  an `Evaluation { decision, value_effects }` surfacing the value descriptor the
  gate sized on the allow path; the decision-only `evaluate` /
  `evaluate_with_value` remain as thin views. Value-verb dispatch uses the
  `_full` methods so the post-submit audit row records exactly the legs the gate
  evaluated rather than re-deriving them. (#21)
- The six key-writing profile commands (`enroll-signer`, `enroll-owner-key`,
  `rotate-nonce-key`, `rotate-attestation-key`, `rotate-counterparty-key`, and
  `rotate-audit-key`) now write a `keyring_key_written` audit row recording the
  key purpose and, where applicable, the redacted public address. (#34)
- `profile rotate-audit-key` rotates the audit chain-root HMAC key and re-signs
  every per-file chain-root sidecar with the new key so `audit verify` stays
  green across the rotation; the new key is persisted before any sidecar is
  re-signed. (#34)
- Offline envelope-shape regression coverage for the `nonce.mint_failed`
  business error on the four two-phase simulate handlers (`stellar_pay`,
  `stellar_create_account`, `stellar_claim`, `stellar_trustline`) and for the
  RPC-dependent `sep48.spec_fetch_failed` / `sep48.render_failed` /
  `sep47.discovery_failed` arms of `stellar_sep48_preview_invocation` /
  `stellar_sep47_discover`, each asserting the full normalised envelope
  (`ok:false`, the documented wire code, a non-empty `request_id`,
  `is_error == Some(true)`). (#36)
- Testnet acceptance coverage for a sponsored `stellar_create_account` /
  `stellar_create_account_commit` two-phase call: the destination account
  exists on-chain afterward with the sponsored starting balance, and the
  commit recorded a `value_action_submitted` audit row. (#43)
- Testnet acceptance coverage for a classic `stellar_trustline` /
  `stellar_trustline_commit` two-phase call against the pinned testnet USDC
  issuer, run under a `minimum_reserve` policy rule the funded source account
  satisfies: the simulate and commit steps both reaching `ok:true` (rather
  than `policy.criterion_evaluation_failed`) is on-chain proof that both
  dispatch points supply a genuinely populated `account_view` (#47). Asserts
  the on-chain trustline limit and the commit's `value_action_submitted`
  audit row. (#43)
- `profile rotate-audit-key` gained the `run_with_dependencies` seam already
  used by the other key-writing profile commands, so its unit coverage now
  drives the actual persist → re-sign → emit sequence rather than a parallel
  reimplementation of it; reordering the three steps turns the test red. A
  V1-engine testnet acceptance variant of the `stellar_pay_commit` flow now
  asserts the confirmed commit's `value_action_submitted` audit row's leg
  content (`action`, `amount`, `asset`, redacted `destination`) equals exactly
  the values submitted on-chain, not merely that a row of the right kind
  exists. (#44)

### Changed

- CLI `pay --sign-only` / `--submit-only` and `claim --sign-only` /
  `--submit-only` now evaluate operator policy on the supplied envelope before
  signing or broadcasting, instead of running unconditionally under
  `policy.engine = "v1"`. Each stage decodes the envelope through the same
  decoder the MCP `stellar_pay_commit` / `stellar_claim_commit` path uses and
  evaluates the decoded amount/asset/destination. Sizing comes from the
  envelope, not caller-supplied args. `--submit-only` gates even though the
  envelope arrives pre-signed, because broadcasting still spends funds. An
  envelope the decoder cannot classify into a sized shape follows the
  opaque-signing posture: denies `policy.deny.unsizable_value_effect` under a
  matched value rule unless it sets `allow_opaque_signing = true`, mirroring
  the `stellar_sep43_*` tools' posture. `policy.engine = "noop"` is unaffected. The staged flows remain ungated there, as before. The staged flows
  match policy rules under the `stellar_pay_commit` / `stellar_claim_commit`
  tool names (the same names the MCP commit phase matches), not `stellar_pay` / `stellar_claim`. A ruleset that names only the base tools default-denies
  the staged flows, so operators cover both names, or use `tool = "*"`, for
  uniform behavior across invocation modes. (#40)
- The per-period rolling-window accumulator (`PolicyStateStore`) is now
  `i128`-width: cumulative recorded spend within a rolling window is exact
  across the full `i128` range, superseding the previous `i64`-width
  accounting and its fail-closed refusal above `i64::MAX` (#20). The
  accumulator is in-process state only (no persistence across restarts, as
  before), so there is no legacy on-disk form to migrate. (#42)
- Documented that `minimum_reserve` and identity-class criteria
  (`home_domain_resolved`) are inapplicable to the smart-account verbs
  (`stellar_blend_lend`, `stellar_dex_trade`, `stellar_defindex_vault_deposit`,
  `stellar_defindex_vault_withdraw`, and the CLI `lend`/`trade`/`vault`
  equivalents): the acting account is a smart-account contract with no classic
  `AccountEntry`, so `account_view` and `identity_view` stay unset permanently
  on these tools, by design. A rule configuring either criterion on one of
  these verbs fails closed on every call. (#38)
- Value criteria (`per_tx_cap`, `per_period_cap`, `minimum_reserve`,
  `counterparty_allowlist`) now size a call through a typed value descriptor
  derived at the dispatch gate, instead of matching hard-coded tool names. A
  rule that matches a value-moving tool constrains every debit leg it carries
  (classic pay/create, Blend supply/repay, DEX trades, vault deposits, x402
  payments), and per-asset caps aggregate across the legs of a multi-leg call.
  A value rule that matches a call whose value cannot be sized now denies fail closed with `policy.deny.unsizable_value_effect` rather than passing silently. This covers a tool that reached the gate without resolved effects, or a raw signing tool (`stellar_sep43_*`). A rule may
  opt a signing tool back in with `allow_opaque_signing = true`.
  `minimum_reserve` now counts only native-XLM outflow legs; a token-only move
  no longer reduces the native reserve. Operators with existing value rules
  should expect previously-unconstrained value tools to be gated. (#18, #19,
  #20)
- CLI `pay`, `claim`, and `accounts create` (sponsored mode) now evaluate
  operator policy before signing, through the same `PolicyEngine::evaluate`
  path the `trade`/`lend`/`vault`/`trustline` CLI verbs already use and with
  value descriptors identical to their `stellar_pay` / `stellar_claim` /
  `stellar_create_account` MCP twins. Previously these three verbs signed and
  submitted unconditionally, bypassing the engine entirely. All three verbs
  gain a `--profile` flag (default `"default"`). With no persisted profile
  file, an in-memory `Noop`-engine testnet profile is synthesized, so the verbs
  keep working without an authored profile and `policy.engine = "noop"`
  behavior on testnet is unchanged. The gate only bites when `--profile`
  resolves to a
  persisted profile with `policy.engine = "v1"`. `accounts create` Friendbot
  mode is not gated (it debits no wallet funds). (#19)
- CLI `trade`, `lend`, and `vault` now size their policy gate with the same
  value descriptor their `stellar_dex_trade` / `stellar_blend_lend` /
  `stellar_defindex_vault_deposit` / `stellar_defindex_vault_withdraw` MCP
  twins use: each verb builds its value legs from the same parsed inputs it
  submits and evaluates them through `PolicyEngine::evaluate_with_value`, so
  `per_tx_cap` / `per_period_cap` / `minimum_reserve` constrain CLI DeFi debits
  exactly as they constrain the MCP calls. Previously these verbs gated on the
  tool name alone, with `trade` classified read-only, leaving the traded,
  lent, and deposited amounts unconstrained. CLI `trustline` gates through the
  shared args-path descriptor builder; its refusals now carry the shared
  `policy.deny.<code>` / `policy.approval_required` / `policy.unexpected_decision`
  / `policy.engine_required` wire codes instead of the previous
  `trustline.policy_denied.<code>` / `trustline.policy_*` codes (a
  wire-observable parity change). Operators with `policy.engine = "v1"` value
  rules should expect CLI DeFi debits to be gated. (#20)
- Value caps (`per_tx_cap`, `per_period_cap`, `minimum_reserve`, and their
  `bundle_*` variants) and the amount fields of their deny reasons
  (`max_stroops`, `attempted_stroops`, `period_used_stroops`,
  `reserve_required_stroops`, `balance_stroops`) are `i128`: the comparison
  path and the emitted deny-reason amounts are exact across the full `i128`
  range and are no longer clamped to `i64::MAX`, so a cap or an attempted
  single-transaction debit above `i64::MAX` is represented exactly instead of
  saturating. These amounts cross the MCP wire as decimal strings
  (JSON-number-unsafe beyond 2^53); consumers must parse them as `i128` /
  decimal strings rather than `i64`. (The per-period window accumulator's own
  width is covered separately above, (#42).) (#20)
- Breaking (policy file behavior): `counterparty_allowlist`'s `HOME_DOMAIN`
  kind now requires the destination's on-chain `home_domain` to be
  independently VERIFIED through the operator's counterparty cache before the
  allowlist is even consulted. This requires a resolved cache entry for that domain, whose
  cached `stellar.toml` `ACCOUNTS` list names the counterparty account.
  Previously a bare self-asserted `home_domain` match sufficed: any account
  could set `home_domain` to an allowlisted string via `SetOptions` at zero
  cost and pass. Existing `HOME_DOMAIN` rules now deny until the operator
  populates the cache for the domains they allowlist. `stellar-agent
  counterparty warm-up` refreshes every domain already in the policy file's
  `HOME_DOMAIN` allowlists in one pass; `stellar-agent counterparty refresh
  <domain>` refreshes one domain. `G_ACCOUNT` / `C_ACCOUNT` / `KNOWN_ISSUER`
  are unaffected. `CounterpartyCacheView` gains `is_account_listed`
  (default `false`, fail-closed) and `StellarTomlBinding` gains an `accounts`
  field carrying the cached `stellar.toml`'s `ACCOUNTS` G-strkeys. (#49)

### Removed

- Breaking (policy file): the `soroban_resource_fee_cap` criterion. It gated on
  a `stellar_invoke*` tool-name prefix that no registered tool matches, so it
  never constrained a real call. A policy file that references
  `soroban_resource_fee_cap` now fails to load with the unknown-criterion
  error. A future contract-invocation tool should reintroduce a
  descriptor-based resource criterion sized against `ContractInvoke` value
  legs. (#22)
- The remaining hard-coded per-tool arms inside the value criteria. A criterion
  now sizes a call solely from its typed value legs, never from the tool name.
  (#22)

### Fixed

- MCP `stellar_pay_commit`, `stellar_claim_commit`, and
  `stellar_create_account_commit` now supply the source account (and, for
  `stellar_pay_commit`, the destination) as the policy gate's
  `account_view`/`identity_view`, mirroring `stellar_trustline_commit`. So a
  `minimum_reserve` criterion configured on these verbs is actually evaluated
  at commit instead of failing closed on every call, even when the same rule
  passed at simulate. The account fetch each commit path already made for the
  sequence number is reused; no second fetch. `identity_view` stays `None` for
  `stellar_claim_commit` / `stellar_create_account_commit`, matching their
  simulate phases. (#48)
- `ContextRuleManager::check_divergence_for_auth_rule_ids`,
  `deploy_smart_account` (and its five sibling deploy flows:
  `deploy_ed25519_verifier`, `deploy_webauthn_verifier`, `deploy_policy`,
  `deploy_spending_limit_policy`, `deploy_timelock_controller`), and
  `retry_with_backoff` each now enforce a collective wall-clock budget across
  their fixed-count multi-stage RPC sequence, instead of leaving each stage
  bounded only by the transport's own per-call timeout. A `SignersManager`
  divergence check across up to 50 `auth_rule_ids`, a deploy flow's
  fetch/simulate/submit/verify sequence, and a blind-backoff retry loop could
  previously run for up to (stage count) × (transport timeout) with no total
  cap; each now refuses with a "collective budget elapsed" error once its
  budget (the manager's/flow's existing configured timeout) is exhausted.
  `retry_with_backoff` additionally races each attempt against the shared
  deadline, so one hung attempt cannot overshoot the deadline by the
  transport's own bound; a deadline cutoff surfaces as the SAME
  `TransactionSubmissionTimeout` variant the existing poll-timeout path
  returns and is never retried. (#46)
- MCP `stellar_trustline` / `stellar_trustline_commit` and CLI `trustline` now
  supply the source account as the policy gate's `account_view` (previously
  `None`), so a `minimum_reserve` criterion configured on `stellar_trustline`
  is actually evaluated instead of failing closed on every call. The source
  fetch was already made by the existing ordered gate (for the sequence
  number); the policy gate now runs after it. `identity_view` stays `None` on
  this verb: the only counterparty account is the asset issuer, whose on-chain
  `home_domain` is self-asserted. Supplying it to `counterparty_allowlist`
  HOME_DOMAIN matching would let an issuer alias an allowlisted domain. So
  identity-class criteria configured on `stellar_trustline` fail closed by
  design. (#47)
- `approve --id` writes the human-readable approval summary and the y/n prompt
  to stderr; stdout carries exactly one JSON envelope, so
  `approve --id <ID> --yes > out.json` yields parseable JSON with the
  `approval_attestation`, as the output contract documents. Summary field
  lines are consistently indented. (#32)
- `audit verify` no longer doubles the wire-code prefix in error details, and
  a missing primary log file is classified as the actionable
  `audit.log_not_found` validation error instead of an internal error. (#29)
- CLI `pay`, `claim`, and `accounts create` now initialize the platform
  keyring store before reading the owner key on the `policy.engine = "v1"`
  path, so v1 policy evaluation works on a real install (previously failed
  `policy.engine_unavailable` with `NoDefaultStore`). (#41)
- A rule carrying any value-summing bundle cap (`bundle_aggregate_cap`,
  `bundle_per_tx_cap`, or `bundle_per_period_cap`) now implicitly enforces the
  `restrict_bundle_to_recognised_kinds` Generic-rejection check at evaluation
  time, regardless of whether that criterion is configured on the rule or its
  `enabled` value. These caps sum only `TokenTransfer` inners, so a multicall
  bundle containing a `Generic` inner now denies under a cap-only rule instead
  of bypassing the cap. (#23)
- `ContextRuleManager::list_active_context_rules`, Blend's
  `query_oracle_lastprice_timestamps`, and the timelock `list_pending` scan
  each now enforce a collective wall-clock budget across their per-item RPC
  loop, instead of only bounding iteration COUNT. A large scan bound, request
  batch, or scheduling history against a slow RPC endpoint previously had no
  total time cap; each of the three now refuses with a "collective ... budget
  elapsed" message once its budget (the manager's configured `timeout` for
  the rule scan; a fixed constant for the other two) is exhausted, rather
  than continuing to probe for up to iteration-count times the transport's
  60s per-call bound. (#33)
- `cargo build --workspace --tests` (and any bare `cargo test`/`cargo build
  --tests` invocation omitting `--features test-helpers`) no longer fails to
  compile `stellar-agent-approval-remote`: its `test_helpers` module was
  gated on `cfg(any(test, feature = "test-helpers"))`, which let `cfg(test)`
  alone compile the module's `p256` imports without the optional `p256`
  dependency they need (gated solely on the `test-helpers` feature). The
  module is now gated on the feature alone. (#37)
- CLI `pay`, `claim`, and `accounts create` (sponsored) now supply the same
  `account_view` / `identity_view` their MCP twins supply. `pay` supplies a source
  `account_view` plus a destination-derived `identity_view`; `claim` and
  `accounts create` supply a source/sponsor `account_view` only. So a `minimum_reserve`
  or identity-class criterion configured on these verbs is actually evaluated
  instead of failing closed on every call. `trustline` is unchanged: its MCP
  twin supplies no views at all, so the CLI mirrors that exactly. The
  `AccountReservesView` / `AccountIdentityView` bridge adapter
  (`AccountViewAdapter`) moved from `stellar-agent-mcp::policy_adapter` to
  `stellar-agent-network::policy_view` (re-exported from its former path for
  compatibility) so the CLI can use it without a new dependency on the MCP
  crate. (#45)
- `per_period_cap` and `rate_limit` (and their bundle counterparts,
  `bundle_per_period_cap` / `bundle_rate_limit`) now actually accumulate
  across calls: a new HMAC-protected, single-writer, atomically-written
  per-profile window-state store (`<state>/stellar-agent/policy/<profile>.window`,
  keyed by the new `policy_window_state_key_id` profile coordinate) persists
  the rolling-window history that was previously reconstructed empty on every
  invocation, so these criteria evaluated every call against zero history and
  never actually capped anything across calls. `profile rotate-policy-state-key`
  rotates the HMAC key (re-signing the store so history is preserved, not
  invalidated); `profile reset-window-state` recovers from an unreadable,
  tampered, or unparseable store by re-initialising it to empty (audited via
  a new `PolicyWindowStateReset` audit row). The multicall bundle path's
  per-invocation throwaway state store is replaced with the persisted one.
  (#50)
- `stellar_pay` / `stellar_pay_commit` path-payment envelopes
  (`PathPaymentStrictReceive` / `PathPaymentStrictSend`) now size the policy
  gate's debit leg from the SEND side (`send_max` / `send_amount`), not the
  destination side (`dest_amount`). The SEND side is the wallet's actual spendable-balance
  debit. `PathPaymentStrictSend` additionally now uses `send_asset` (not
  `dest_asset`) for the debit's asset. The destination side is still
  surfaced, as a separate non-debit informational leg, so counterparty checks
  continue to see the recipient. (#51)

### Changed

- Breaking (MCP wire): tool business errors now use one uniform result envelope
  `{ ok: false, error: { code, message }, request_id }` with `is_error` set, in
  place of the previous mix of JSON-RPC `ErrorData`, bare `{ error, detail }`
  (SEP-53), and `{ code: "x402.error" }` shapes. Branch on `error.code`. x402
  errors carry per-variant codes (`x402.<reason>`); SEP-53 failures use
  `sep53.keyring_load_failed` / `sep53.sign_failed` / `sep53.verify_failed`; a
  keyring-unavailable nonce mint at simulate time returns `nonce.mint_failed`;
  and a trustline to a clawback-enabled issuer returns the
  `trustline.clawback_opt_in_required` business error instead of an `ok` result.
  Genuine protocol faults (malformed arguments, internal invariants) remain
  JSON-RPC errors. The six `stellar_sep43_*` tools keep the SEP-43 v1.2.1
  `{ code, message }` object (numeric codes) for signing results and their
  protocol, mainnet, and keyring-unlock errors to preserve wire compatibility;
  the one case those tools use the standard envelope is a policy
  `RequireApproval` verdict, refused as `policy.approval_required_unsupported`.
  The SEP-43 sign-and-submit submit-layer mainnet backstop now reports the
  unified `MainnetSigningForbidden` (SEP-43 code -3) instead of the generic
  rpc-error code (-2). (#35)
- Breaking: removed `profile rotate-owner-key`. The policy owner keyring entry
  now holds the owner PUBLIC key that the always-online engine verifies
  against, not the private seed. Enrol the public key with
  `profile enroll-owner-key` and sign policy files with `profile sign-policy`,
  keeping the owner seed offline. Profiles that relied on `rotate-owner-key`
  must re-enrol the owner public key and re-sign their policy files. (#30)

### Changed

- Testnet acceptance CI now provisions a headless Linux Secret Service
  (gnome-keyring under a private D-Bus session) for the CLI's `pay` v1-policy
  acceptance suite, which registers the platform keyring store before its
  policy gate. The suite's self-skip on missing keyring is removed. Keyring init failure now fails the suite instead of silently skipping it. (#52)
- Acceptance-suite environmental-flake hardening, none of it weakening any
  assertion: the shared test-support Friendbot funding helper re-requests
  funding once and re-confirms if the account is still absent after the
  confirm wait; the MCP high-value independent-RPC cross-check retries a
  rebuild FAILURE (not a byte mismatch) up to 3 times over a bounded window
  before treating it as divergence, distinguishing "the independent RPC
  hasn't caught up yet" from "the two RPCs disagree"; and browser-driven
  acceptance suites (WebAuthn, remote-approval, rule-proposal, operator
  enrollment) get one additional retry with a longer cooldown in the
  testnet-acceptance driver script, on top of the universal retry-once
  default. (#53)

### Fixed

- `fund_with_friendbot` (the CLI `friendbot` command, the MCP
  `stellar_friendbot` tool, and `accounts create --fund-with-friendbot`) now
  polls the RPC endpoint until the funded account is actually queryable
  before reporting success, instead of returning as soon as Friendbot's HTTP
  response arrives; a funded account that never becomes visible within the
  bounded window returns the new `network.friendbot_funding_not_confirmed`
  error instead of a premature success. `FriendbotResult` gains
  `funding_confirmed_after_ms`. The MCP server now tracks, per source
  account, the highest sequence number a confirmed submit in this process
  consumed; when a build-time account fetch observes a sequence below that
  floor, it re-polls within a bounded window before proceeding, removing
  avoidable read-after-write propagation lag on the `stellar_pay_commit` /
  `stellar_claim_commit` / `stellar_trustline_commit` /
  `stellar_create_account_commit` build paths (and their simulate-phase
  twins). Neither mitigation invents a sequence number or blocks
  indefinitely: a genuinely stale build still fails typed
  `submission.sequence_number_stale` exactly as before. (#54)

## [0.1.0-alpha.2] - 2026-07-07

### Added

- Remote operator approval: `approve serve --remote` binds a TLS-protected,
  passkey-authenticated listener so an operator can approve or reject pending
  wallet actions from another device, with per-entry WebAuthn assertions on
  every decision.
- Bounded agent delegation: context rules can be scoped to a single contract
  (`--context call-contract:<C>`) or wasm hash, first-class External-Ed25519
  signers attach to rules via a registered verifier, and a spending-limit
  policy enforces a per-rule rolling-window budget on-chain.
- Spending-limit observability and retuning: `smart-account rules
  get-spending-limit` reads an installed policy's live budget state,
  `set-spending-limit` retunes the limit without resetting spend history, and
  the read-only MCP tools `stellar_rules_list` / `stellar_rules_get` expose
  rule and budget state to agents.
- Agent-proposed context rules: the two-phase `stellar_rule_create` /
  `stellar_rule_create_commit` MCP pair routes rule installation through the
  operator-approval spine, with the fully resolved rule rendered on every
  approval surface before consent and the proposal digest bound into the
  attestation.
- Smart-account ergonomics: typed simple-threshold and weighted-threshold
  policy builders, a unified `deploy-policy --kind` verb, weighted-threshold
  mutators (`set-weighted-threshold`, `set-signer-weight`), batch signer
  addition, passkey/Ed25519/external genesis signers on `accounts deploy-c`,
  and new rule/signer read APIs.
- Interactive WebAuthn operator enrollment: `approve operator enroll
  --interactive` runs the passkey registration ceremony in the browser against
  a one-shot loopback server (bootstrap-token gated) and persists the
  credential without it passing through the shell; the argument mode remains
  the import path for credentials created on a remote listener's domain.
- `smart-account execute`: submit a CallContract invocation against an
  external contract, authorized by named context rules and signed by an
  External-Ed25519 rule key, with a separate fee-paying envelope signer.
  `rules create` gains `--signer-ed25519` / `--verifier` so an Ed25519-only
  rule can be installed entirely from the CLI.
- A provisional audit status in the verifier allowlist taxonomy: the vendored
  OpenZeppelin verifier entries now report `provisional` (named-party internal
  review) rather than overstating an external audit; `list-verifiers` carries
  the attestor and date as additive fields.

### Changed

- Value-denominated fields on the machine-readable JSON wire are decimal
  strings, never JSON numbers: all i128 token quantities (dex, blend, vault,
  spending-limit budgets) and the residual i64/u64 stroop and fee fields
  (payment, account-creation, claim, trustline amounts and limits, fee-stats
  percentiles, served approval summaries). Raw JSON numbers on the migrated
  input fields are rejected. This is a breaking wire change; JSON numbers are
  exact only up to 2^53 in f64-backed parsers, and trustline limits routinely
  carry i64::MAX. The policy cap and reserve criteria now read the resolved
  stroop amounts on every dispatch shape, and pay's simulate gate arguments
  include the asset, so cap and reserve policies evaluate calls they
  previously refused or under-counted.
- Every CLI secret-env signing path handles the seed through an
  mlock-protected unlock window with explicit residue zeroization; when mlock
  is unavailable and the profile policy allows degraded operation, the
  degradation is recorded in the audit log as a `wallet_mlock_failed` event.
- Renamed the `wallet` CLI command group to `smart-account` (with `sa` as a
  shorter alias), and flattened the former nested `sa` admin subgroup so its
  verbs (`deploy-webauthn-verifier`, `migrate-verifier`, `list-verifiers`,
  `list-rules`, `register-multicall`, `unregister-multicall`, `timelock`) are now
  direct children of `smart-account` alongside `rules`, `signers`, and
  `multicall`. This is a breaking change to the CLI command surface.
- Bumped the vendored OpenZeppelin `stellar-accounts` and `stellar-governance`
  dependencies from `0.7.1` to `0.7.2` (a `soroban_sdk` 26.1.0 fix upstream, no
  entrypoint or ABI changes) and rebuilt all five vendored OZ WASM artifacts at
  the new tag. New smart-account, threshold-policy, timelock-controller, and
  WebAuthn-verifier deployments now use the `0.7.2` artifacts. Verifier and
  threshold-policy contracts already deployed from the `0.7.1` artifacts remain
  recognized and valid; nothing on-chain is redeployed.

## [0.1.0-alpha.1] - 2026-07-03

First public alpha of the Stellar Agent Wallet: a Stellar wallet for AI agents.
It provides a `stellar-agent` CLI and a `stellar-agent-mcp` MCP server over a shared
policy engine, operator-approval spine, and tamper-evident audit log.

### Added

- `stellar-agent` CLI for accounts, payments, balances, trustlines,
  claimable-balance claims, Friendbot funding, fee stats, counterparty identity,
  smart-account governance, DeFi, the channel-account pool, profiles,
  credentials, approvals, audit verification, and agent toolsets.
- `stellar-agent-mcp` MCP stdio server exposing the wallet capabilities as tools
  to an MCP client. It starts on hosts without an OS keyring backend (for example
  headless servers), serving read-only and simulate tools; signing tools are
  refused with a keyring error until a backend is configured.
- Policy engine with a no-op gate and a typed first-match, default-deny V1 engine
  evaluating each action to allow, deny, or require operator approval.
- Operator-approval spine: a per-profile pending-approval store and an
  HMAC attestation binding each approval to the executed envelope and the
  approving OS user.
- Hash-chained, append-only JSONL audit log that records key names only (never
  argument values), with `audit verify` chain and HMAC-sidecar verification.
- Key custody via the platform keyring with a TTL-bounded, zeroize-on-drop,
  memory-locked unlock window; profiles name keyring entries and hold no secrets.
- OpenZeppelin smart-account governance: context rules, ed25519 and WebAuthn
  passkey signers, quorum, verifier/policy WASM-hash pinning, multicall, and an
  upgrade timelock.
- DeFi adapters: Blend lending (`lend`), Soroswap swaps (`trade`/`quote`), and
  DeFindex vaults (`vault`), each with venue pinning and fail-closed guardrails.
- Protocol support: SEP-7, SEP-10, SEP-24 and SEP-6, SEP-43, SEP-45, SEP-47,
  SEP-48, and SEP-53.
- Operator approval inbox: `approve list` enumerates pending approvals with
  their wallet-controlled summaries, and `approve serve` runs a loopback-only
  web inbox that lists pending approvals live, notifies the operator, and
  approves (minting the same attestation as `approve --id`) or rejects.
  Rejection records a short-lived marker so the agent's commit is refused
  with `policy.approval_rejected` instead of waiting out the TTL. Session
  bootstrap is a single-use URL token exchanged for an HttpOnly cookie;
  actions require a per-session CSRF header. Approvals now emit audit
  events from both the terminal and inbox surfaces. For a remote agent
  host, the inbox is reached through an SSH port-forward; the approving
  user must be the wallet's OS user.
- Claimable-balance claims by ID (CLI `claim`, MCP `stellar_claim` /
  `stellar_claim_commit` two-phase pair): RPC-backed preview with claimant,
  predicate, clawback, and trustline pre-flight guards. Balance IDs are taken
  as 72-hex, bare 64-hex, or `B...` strkey; listing balances by claimant is a
  Horizon-only query and stays out of scope for the RPC-only wallet.
- x402 v2 Exact Stellar agent payments with an optional SEP-10 counterparty
  identity gate.
- Signed agent toolsets with capability isolation, publisher-signature verification,
  a first-invoke gate, and unconditional per-action approval for toolset-routed
  payments.
- `approve` returns the `approval_attestation` for a payment approval so the agent
  surface can present it to the matching `*_commit` tool, completing the
  simulate-approve-commit flow over MCP.
- An agent knowledge skill under `skills/` (agentskills.io format, with a Claude
  Code marketplace plugin and a downloadable archive) that teaches an AI agent to
  operate the wallet's CLI and MCP server without cloning the repository.
- An agent integration guide (`docs/agents.md`) and capability-isolation example
  toolsets under `examples/toolsets/`.

[Unreleased]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.2.0-alpha.3...HEAD
[0.2.0-alpha.3]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.2.0-alpha.2...v0.2.0-alpha.3
[0.2.0-alpha.2]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.2.0-alpha.1...v0.2.0-alpha.2
[0.2.0-alpha.1]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.13...v0.2.0-alpha.1
[0.1.0-alpha.13]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.12...v0.1.0-alpha.13
[0.1.0-alpha.12]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.11...v0.1.0-alpha.12
[0.1.0-alpha.11]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.10...v0.1.0-alpha.11
[0.1.0-alpha.10]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.9...v0.1.0-alpha.10
[0.1.0-alpha.9]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.8...v0.1.0-alpha.9
[0.1.0-alpha.8]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.7...v0.1.0-alpha.8
[0.1.0-alpha.7]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.6...v0.1.0-alpha.7
[0.1.0-alpha.6]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.5...v0.1.0-alpha.6
[0.1.0-alpha.5]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.4...v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.3...v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/Soneso/stellar-agent-wallet/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/Soneso/stellar-agent-wallet/releases/tag/v0.1.0-alpha.1
