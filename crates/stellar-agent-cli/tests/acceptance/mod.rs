//! Provider, platform, browser, and consent prerequisites shared by acceptance tests.
#[path = "../../src/common/approval_fixture.rs"]
#[allow(dead_code, reason = "shared across acceptance targets")]
pub(crate) mod approval_fixture;
#[allow(dead_code, reason = "shared across acceptance targets")]
pub(crate) mod browser;
#[allow(dead_code, reason = "shared across acceptance targets")]
pub(crate) mod consent;
#[allow(dead_code, reason = "shared across acceptance targets")]
pub(crate) mod ephemeral;
#[path = "../../src/common/payment_proof.rs"]
#[allow(dead_code, reason = "shared across acceptance targets")]
pub(crate) mod payment_proof;
#[allow(dead_code, reason = "shared across acceptance targets")]
pub(crate) mod platform;
#[allow(dead_code, reason = "shared across acceptance targets")]
pub(crate) mod providers;
