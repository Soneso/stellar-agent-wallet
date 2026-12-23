//! The JSON body of a policy window file, for tests that compare whole files.

/// The length of the HMAC tag in front of the body.
const TAG_LEN: usize = 32;

/// Returns the body of the window file `bytes` without the fields that
/// establishing native coverage sets: the marker, the close-time floor, the
/// generation, and the version, which rises on a file of an earlier build.
///
/// # Panics
///
/// Panics when `bytes` holds no tagged JSON object.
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
