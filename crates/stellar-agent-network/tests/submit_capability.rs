//! Submission authority cannot change its checked chain at the public seam.

#[test]
fn checked_submit_rejects_cross_chain_grants() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/submit-capability/checked.rs");
    cases.compile_fail("tests/submit-capability/cross_chain.rs");
}

#[test]
#[cfg(not(feature = "mainnet-write"))]
fn mainnet_off_authority_has_no_constructor() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/submit-capability/checked.rs");
    cases.compile_fail("tests/submit-capability/mainnet_off.rs");
}
