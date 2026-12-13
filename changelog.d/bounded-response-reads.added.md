- `stellar_agent_core::http_body::read_capped` reads a response body up to a
  byte limit and refuses a body that would pass it before buffering more than
  the limit. It borrows a `ChunkSource` whose chunk futures are `Send`.
  `CappedBodyError` tells an over-the-limit body from a read failure.
