- A pool channel whose submission fails, times out, or is canceled serves the
  next call. `submit_pooled` then reads the channel's sequence number from the
  network before it builds the transaction, and sends nothing when that read
  fails. The error of a failed submission stays the one the caller gets.
- A classic transaction with more than 100 operations is refused with
  `validation.operation_count_exceeded`, and one whose total fee exceeds the fee
  field with `validation.fee_total_overflow`. Neither stops the program.
- The result of `pool init` has a `note`: a new channel cannot pay a transaction
  fee before someone sends XLM to it.
- A vault read refuses the ledger entry of another contract that an endpoint
  returns for the vault. The code check of a contract refuses it too.
- The Blend strategies of a vault on `stellar:mainnet` are compared with the
  mainnet hash.
- The audit rows of one `trade` or `vault` call carry the same request ID, which
  is no longer the address of the contract. `smart-account execute` and
  `smart-account timelock schedule` and `execute` also use one ID for all rows.
- The preview of a swap names the expected output beside the minimum.
- A swap refused because the endpoint gives no usable quote or simulation says
  that the network failed, not that the arguments are invalid.
- Library callers adapt to these signatures:
  - The `build_ops` closure of `submit_pooled` returns `Result<(), WalletError>`,
    so an operation it cannot add ends the call with that error.
  - `ChannelLease::sequence_number` returns `Option<i64>`, with `None` for a
    number the pool does not know. `ChannelPool::update_sequence` is gone.
  - `ChannelPool::release` and `allocator::release` take no fresh sequence number.
    `allocator::release` is a plain function without a client and returns nothing.
  - `is_blend_strategy` takes a `Caip2`. `inspect_vault` needs a known chain in
    its context, and `VaultInspectionError` has the variant `UnknownChain`.
  - `RecorderInputs` and `SubmitRecord` have the field `request_id`.
  - `AuthGuardError` has the variant `InvalidRouterAddress`, and
    `MalformedEntryReason` has `EntryForAnotherKey`.
