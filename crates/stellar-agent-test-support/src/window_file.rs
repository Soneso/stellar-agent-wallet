//! The JSON body of a policy window file, for tests that compare two files.

/// The length of the HMAC tag in front of the JSON body.
const TAG_LEN: usize = 32;

/// Returns the body of a window file without the fields that change when the
/// wallet establishes native coverage.
///
/// These are the coverage marker, the close-time floor, the generation, and the
/// version, which rises on a file of an earlier build. The tag is not verified.
///
/// # Panics
///
/// Panics when `bytes` is shorter than the tag or holds no JSON object after it.
#[allow(
    clippy::expect_used,
    reason = "documented panic paths of a test helper"
)]
#[must_use]
pub fn body_without_coverage(bytes: &[u8]) -> serde_json::Value {
    let mut body: serde_json::Value =
        serde_json::from_slice(&bytes[TAG_LEN..]).expect("a tagged JSON body");
    let fields = body.as_object_mut().expect("a JSON object");
    for field in [
        "native_coverage",
        "admissible_floor_close_time_ms",
        "generation",
        "version",
    ] {
        fields.remove(field);
    }
    body
}
