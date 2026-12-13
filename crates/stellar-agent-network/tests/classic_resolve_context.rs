//! Classic resolution requires checked chain identity at both public entries.

#[test]
fn ordinary_resolution_rejects_raw_context_substitution() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/resolve-context/checked.rs");
    cases.compile_fail("tests/resolve-context/raw_ordinary.rs");
}

#[test]
fn canonical_resolution_rejects_raw_context_substitution() {
    let cases = trybuild::TestCases::new();
    cases.pass("tests/resolve-context/checked.rs");
    cases.compile_fail("tests/resolve-context/raw_canonical.rs");
}
