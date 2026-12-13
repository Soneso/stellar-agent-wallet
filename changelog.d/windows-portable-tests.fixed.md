- `StellarTomlResolver` keeps cached entries live when its TTL reaches past
  the platform's time range and reports their `expires_at` as
  9999-12-31T23:59:59Z. A cached entry whose signed fetch time lies past that
  range reads as an invalid cache entry. Before this change, both cases
  panicked on Windows, and Linux and macOS reported such an expiry as an
  instant 10^13 seconds after 1970. The CLI and the MCP server use a one-hour
  TTL and are not affected.
