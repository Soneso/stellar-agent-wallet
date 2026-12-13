- Require an explicit G-account simulation source for protected CLI rule enumeration and MCP rule list/get, including admitted toolset reads.
  Validate sources before read-handler audit and RPC work; MCP source validation also precedes full dispatch.
  Standard testnet keeps its default source when omitted. These reads do not sign or debit the source account.
  CLI missing-source wording names protected enumeration instead of mainnet enumeration.
  MCP rule get honors the profile's rule-scan bound, with 50 as the default. List retains its fixed range of IDs 0 through 49.
  The outer toolset gate still precedes the inner source check, and actual-mainnet toolsets retain their non-payment refusal.
