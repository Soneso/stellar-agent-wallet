- Counterparty `stellar.toml` responses, anchor responses, and the responses
  of the `test-helpers` base-URL fetch of `StellarTomlResolver` are read only
  up to their 64 KiB limit. A larger body, including one without
  `Content-Length` that never ends, is refused before more than the limit is
  buffered.
