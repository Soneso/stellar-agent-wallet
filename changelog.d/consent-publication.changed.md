- A mainnet approval refuses with `approval.presence_changed` when the pending approval differs from the request the passkey ceremony covered in kind, subject, process UID, creation time, or expiry.
  The refusal writes no audit row and leaves the approval pending.
- A mainnet write accepts a queued consent row as delivered only when the audit evidence matches its queue generation, sequence, and digest.
  Any other reference refuses before signing.
