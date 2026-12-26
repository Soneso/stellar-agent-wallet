# stellar-agent-loopback-http

Internal support crate for the stellar-agent-wallet.

This crate is the single implementation of what the workspace's browser-facing HTTP listeners share. Its consumers are the WebAuthn bridge and the loopback approval UI, both bound to the loopback interface, and the remote-approval surface, which is served over TLS on a private network and shares the same browser-facing threat model.

It provides tower/axum middleware layers: a `Host:` header allowlist for DNS-rebinding defense, an `Origin:` header allowlist on state-changing methods, and hardened response headers with a Content-Security-Policy on every response. A loopback consumer applies all three with `guard_layers` and its own bound socket address; the allowlists read only the port. The response headers sit outermost, so a refusal of either allowlist carries them. The `signed_origin` module holds the `Host:` and `Origin:` layers of a listener served at one HTTPS origin, which admit that origin's exact bytes.

The `loopback_pair` module is the server surface of a ceremony the browser reaches at `http://localhost:<port>`. `LoopbackPair` binds `127.0.0.1` and `[::1]` on one port before the ceremony creates any token, and `PairServer` serves one router on both sockets and closes both together. A browser can resolve `localhost` to either address, so a ceremony that cannot hold both does not start.

The `brand` module carries the presentation those listeners' pages share: `BRAND_STYLE` (the stylesheet with the design tokens and the common components), `BUDDY_MARK_SVG` (the inline brand mark), and the card fragments the single-card pages repeat. They are constants emitted inline rather than served assets, because the Content-Security-Policy above admits no external origin and a self-hosted wallet has no CDN to fall back to. Nothing in the module emits a script, an event-handler attribute, or an external URL.

The `request_trace` module gives each listener's request span the matched route template, such as `/register/{nonce}`, instead of the request path. A path on these listeners can carry a bootstrap token or a nonce, so the raw path never reaches a log.

It is published as part of the stellar-agent-wallet workspace to complete the dependency graph on crates.io and is not designed for standalone use.

## Status

Pre-release alpha. APIs may change between alpha releases without notice.

## License

Apache-2.0. See the repository LICENSE file.

https://github.com/Soneso/stellar-agent-wallet
