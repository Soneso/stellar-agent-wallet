- Remote approval limits login assertions by the rate limit of the login challenges and answers 429 `rate_limited` beyond it. A login takes two of the 20 tokens. Previously, login assertions had no limit.

- Remote approval refuses a `remote_approval.rp_id` with an uppercase letter or a numeric last label, such as `Wallet.internal` or `127.1`. Previously, the listener started, and no browser could log in under such a name.

- A remote approval listener that refuses to start because the profile's passkey policy does not support it reports `approval.presence_remote_unsupported`. Previously, it reported `internal.unexpected_state`.

- A signed consent answers `approval.presence_policy_busy` when another request holds the passkey records, and the `store_busy` answer carries a message for the approval page. Trying again then succeeds. Previously, the page asked the owner to reload it, or said that the ceremony could not complete. The local inbox gives the same `store_busy` answer for a decision, where its body said `status: busy`.

- A remote login or decision answers 503 `store_unavailable` when the passkey records fail after the passkey is verified, and the log names the cause. Previously, it answered 400 `webauthn_assertion_invalid`.

- The remote approval listener creates a new certificate, with a new fingerprint, after `remote_approval.rp_id` changes. It refuses a stored certificate that is not valid and names its path. Previously, it served the certificate of the old name.

- The local and the remote approval inbox approve x402 payments on standard testnet, and their list shows the amount of such a payment. Previously, such a payment needed `approve --id`. An x402 payment whose invocation is not a token transfer is inconsistent on every surface and cannot be approved, where `approve --id` previously showed `Invocation cannot be decoded` and approved it when the stored digest matched. For library callers, `payee`, `amount` and `asset` of `ApprovalSummaryView::X402Payment` are no longer optional.

- The remote approval listener of a standard testnet profile checks `Host` and `Origin` as the signed listener does, and it offers HTTP/1.1 only. A request for another host gets 421, and a write without `Origin` gets 403. An invalid certificate pair answers `approve.remote_tls_unavailable`; for library callers, `RemoteServeStartError::TlsConfigLoad` is removed.
