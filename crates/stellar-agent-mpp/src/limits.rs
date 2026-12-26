//! Limits for MPP input and output that the wallet does not control.

/// Most challenges in one input.
pub const MAX_CHALLENGES: usize = 8;
/// Most bytes in one `WWW-Authenticate` value.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Most bytes in all challenges of one input.
pub const MAX_CHALLENGE_BYTES: usize = 64 * 1024;
/// Most bytes in the decoded `request` of a challenge.
///
/// Only an MCP challenge can reach it. [`MAX_HEADER_BYTES`] leaves an HTTP
/// request about 12 KiB after decoding.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Deepest nesting of JSON. The outermost value has depth 1.
pub const MAX_JSON_DEPTH: usize = 32;
/// Most bytes in a short field, such as an identifier.
pub const MAX_FIELD_BYTES: usize = 512;
/// Most bytes in a description or an external reference.
pub const MAX_LONG_FIELD_BYTES: usize = 2 * 1024;
/// Most bytes in a decoded receipt.
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024;
/// Most characters in an encoded receipt, checked before decoding.
///
/// Base64 makes four characters of three bytes, so twice the byte limit is
/// enough for every allowed receipt.
pub const MAX_ENCODED_RECEIPT_BYTES: usize = MAX_RECEIPT_BYTES * 2;
/// Most bytes in the JSON of a credential.
pub const MAX_CREDENTIAL_BYTES: usize = 128 * 1024;
/// Most bytes in a decoded XDR value.
pub const MAX_XDR_BYTES: usize = 128 * 1024;
/// Most characters in an encoded XDR value, checked before decoding.
pub const MAX_ENCODED_XDR_BYTES: usize = MAX_XDR_BYTES * 2;
/// How far ahead a challenge may expire when it is prepared, in seconds.
///
/// It is the five minutes that the reference server uses by default, and one
/// minute for a clock difference between payee and wallet.
pub const MAX_CHALLENGE_LIFETIME_SECS: i64 = 6 * 60;
/// The seconds that must remain when a challenge is read, claimed or signed.
pub const MIN_CHALLENGE_LIFETIME_SECS: i64 = 30;
