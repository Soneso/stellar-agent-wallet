- An MCP commit call checks the expiry of its nonce again when it records it, against the clock at that moment. Before, a commit that waited for the keyring past the expiry could use a consumed nonce a second time. A clock that cannot be read then refuses every commit with `wallet.clock_error`, and the nonce stays unused.

- A slow keyring no longer stops the other requests of the MCP server while a tool prepares a transaction or an MPP charge. The answer 421 of the local web servers carries the security headers.

- A key change that finds the headless key store locked by another process says so and asks to try again, with `auth.keyring_platform_error`. Before, it reported that the store is not readable. For library callers, `stellar_agent_network::keyring::classify_keyring_operation_error` names a held lock, a store folder the system denies, and a failed DPAPI call.

- On Unix, each write to the headless key store closes its directory (0700) and its lock file (0600) to other accounts, also when they exist. Before, another account that could enter the home directory could hold the lock and stop every key change. A folder that is a link keeps its mode. A lock file that is a link, or a mode that cannot be narrowed, refuses the write. If the system denies access to the folder, the error says so and what to do.

- A value of `STELLAR_AGENT_KEYRING_BACKEND` that is not valid Unicode refuses with `auth.keyring_config_invalid`. Before, the wallet used the platform keyring. A `STELLAR_AGENT_HEADLESS_KEYRING_KEY` that is not valid Unicode is reported as such, not as missing. For library callers, `stellar_agent_headless_keyring::requested_backend` returns a `Result`.
