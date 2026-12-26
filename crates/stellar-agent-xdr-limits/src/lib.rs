//! Depth and length bounds for decoding XDR from untrusted sources.
//!
//! Decode XDR from a caller, a contract or an endpoint with
//! [`untrusted_decode_limits`], never with `Limits::none()`. A site with its own
//! size cap may set `len` to that cap, but keeps the depth bound.
//!
//! The crate is a leaf, so a SEP crate shares the bounds without a dependency on
//! `stellar-agent-core`.
use stellar_xdr::Limits;

/// Maximum recursion depth for decoding XDR from an untrusted source.
///
/// The decoder recurses at each nesting level. Without a bound, a crafted
/// `SorobanAuthorizedInvocation::sub_invocations` chain exhausts the stack and
/// aborts the process. The value is `DEFAULT_XDR_RW_LIMITS.depth` of
/// `soroban-env-host`.
pub const XDR_DECODE_MAX_DEPTH: u32 = 500;

/// Limits for decoding untrusted XDR whose encoded input is `input_len` bytes long.
///
/// The decoder charges a byte string against `len` before it allocates, so all byte
/// strings together allocate at most `input_len` bytes. It grows a vector as elements
/// decode, so a forged element count alone does not reserve the whole vector.
///
/// For base64, pass the length of the text. It is never shorter than the decoded
/// bytes, so the bound refuses no valid input.
#[must_use]
pub fn untrusted_decode_limits(input_len: usize) -> Limits {
    Limits {
        depth: XDR_DECODE_MAX_DEPTH,
        len: input_len,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use stellar_xdr::Limits;

    use super::*;

    #[test]
    fn xdr_decode_max_depth_is_500() {
        assert_eq!(XDR_DECODE_MAX_DEPTH, 500);
    }

    #[test]
    fn untrusted_decode_limits_sets_both_fields() {
        assert_eq!(
            untrusted_decode_limits(123),
            Limits {
                depth: 500,
                len: 123,
            }
        );
    }

    #[test]
    fn untrusted_decode_limits_zero_len() {
        assert_eq!(untrusted_decode_limits(0), Limits { depth: 500, len: 0 });
    }
}
