//! Reads pin rows written by the v0.2.0-alpha.2 release, which have no account
//! digest.
//!
//! The fixture under `tests/fixtures/audit_log_v0_2_0_alpha2_pins/` is one file
//! written by that release's constructors and writer. It holds, in order: the
//! created rows of rules 1 and 2, a pins-updated row of rule 1 that adds a
//! policy, the deletion of rule 2, all on `stellar:testnet`, and a created row
//! of rule 1 on `stellar:mainnet`. Every row names the account
//! `CAAAA...ABSC4`.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "integration harness treats setup failures as test failures"
)]

use std::sync::{Arc, Mutex};

use stellar_agent_core::audit_log::reader::{AuditReader, ContextRulePinRecord};
use stellar_agent_core::audit_log::schema::WasmHashPin;
use stellar_agent_core::audit_log::signer_set::RuleAccount;
use stellar_agent_core::audit_log::test_helpers::COLLIDING_ACCOUNTS;
use stellar_agent_core::audit_log::verify::verify_log;
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::profile::caip2::Caip2;

const FIXTURE: &str = "audit_log_v0_2_0_alpha2_pins";
const ACTIVE: &str = "audit.jsonl";

#[test]
fn alpha2_pin_rows_verify_and_re_serialize_byte_identically() {
    let dir = crate::audit_fixture_copy(FIXTURE, &[ACTIVE]);
    let ok = verify_log(&dir.path().join(ACTIVE), None).unwrap();
    assert_eq!(ok.entries_verified, 5);
    assert_eq!(
        crate::assert_rows_re_serialize_byte_identically(dir.path(), &[ACTIVE]),
        5
    );
}

/// Each network reads its own newest row of rule 1, and the deletion of rule
/// 2 still removes it.
#[test]
fn alpha2_pin_rows_are_read_by_account_and_network() {
    let dir = crate::audit_fixture_copy(FIXTURE, &[ACTIVE]);
    let writer = AuditWriter::open(dir.path().join(ACTIVE), None).unwrap();
    let reader = AuditReader::new(Arc::new(Mutex::new(writer)), None);
    let pins = |byte: u8| vec![WasmHashPin::new([byte; 32])];

    for (chain, verifier, policies, installed) in [
        (Caip2::Testnet, 0xaa, pins(0x11), vec![1]),
        (Caip2::Mainnet, 0xcc, vec![], vec![1]),
    ] {
        let account = RuleAccount::new(
            chain.network_passphrase(),
            chain.caip2_str(),
            COLLIDING_ACCOUNTS[0],
        );
        let Some(ContextRulePinRecord::Complete(record)) = reader
            .find_latest_context_rule_pinned_hashes(1, &account)
            .unwrap()
        else {
            panic!("rule 1 has a complete record on {chain}");
        };
        assert_eq!(record.pinned_verifier_hashes, pins(verifier), "{chain}");
        assert_eq!(record.pinned_policy_hashes, policies, "{chain}");
        assert_eq!(
            reader.find_installed_context_rule_ids(&account).unwrap(),
            installed,
            "{chain}"
        );
    }
}
