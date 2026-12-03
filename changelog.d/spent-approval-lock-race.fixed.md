- Report `policy.approval_consumed` when a concurrent approval commit reads its protected nonce marker while the winner still holds the spent-record lock.
  An unavailable lock still refuses when no matching marker is readable.
  Rule commits and toolset invoke check that evidence before opening pending.
  Audit access, signer access, and local install checks run without approval store locks; final validation and consume hold both locks.
  A clock read failure during final validation returns JSON-RPC error -32603 with a `clock_error:` message and leaves the stored record unchanged.
