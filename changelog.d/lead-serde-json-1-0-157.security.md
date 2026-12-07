- `serde_json` moves from 1.0.150 to 1.0.157 in the lock. Release 1.0.157 checks
  that a raw JSON value read from an already parsed JSON map holds exactly one
  JSON value. Crafted input therefore cannot add fields to the document the raw
  value is written into. No wallet code takes that path: the wallet reads its
  only raw value, the recovery run in the policy state file, directly from JSON
  text. Release 1.0.157 also holds crafted JSON text parsed into a generic JSON
  value to the nesting limit, so such text cannot crash the process with a stack
  overflow. The wallet parses answers from Stellar RPC servers, tool arguments
  from MCP clients, and x402 payment data into such values.
