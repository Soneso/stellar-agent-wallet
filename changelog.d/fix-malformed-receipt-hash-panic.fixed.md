- `submit_transaction_idempotent` and `reconcile_receipt` return
  `ProtocolError::XdrCodecFailed` when a stored transaction hash they decode
  is not 64 hexadecimal characters, and `redact_tx_hash` accepts any string
  without panicking. Before this change, including in 0.2.0-alpha.1, a stored
  hash with multibyte UTF-8 characters could make these functions panic, and
  a hash written with plus signs, such as `+a+a...`, decoded as valid.
  Thanks to @badrisatyam1-ctrl.
