thread_local! {
    static AUTHORING_PHASE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("") };
    static AUTHORING_SEEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn observe_authoring(phase: &str, path: &Path) {
    if AUTHORING_PHASE.get() == phase {
        AUTHORING_SEEN.set(true);
        assert_eq!(
            acquire(path).err().map(|failure| failure.0),
            Some("sign_policy.authoring_lock_busy")
        );
    }
}

struct AuthoringWatch;
impl Drop for AuthoringWatch {
    fn drop(&mut self) {
        AUTHORING_PHASE.set("");
    }
}

fn held_through(phase: &'static str) {
    let fixture = Fixture::new();
    AUTHORING_PHASE.set(phase);
    AUTHORING_SEEN.set(false);
    let _watch = AuthoringWatch;
    fixture.run().unwrap();
    assert!(AUTHORING_SEEN.get());
    assert!(acquire(&fixture.path()).is_ok());
}

#[test]
#[serial]
fn enablement_holds_the_guard_through_pin() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    held_through("pin");
}

#[test]
#[serial]
fn enablement_holds_the_guard_through_nonce() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    held_through("nonce");
}

#[test]
#[serial]
fn enablement_holds_the_guard_through_replace() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    held_through("replace");
}

#[test]
#[serial]
fn enablement_takes_the_guard() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let fixture = Fixture::new();
    let before = std::fs::read(fixture.path()).unwrap();
    let _guard = acquire(&fixture.path()).unwrap();
    let (code, detail) = fixture.run().unwrap_err();
    assert_eq!(code, "sign_policy.authoring_lock_busy");
    assert!(fixture.preview.borrow().is_empty(), "{detail}");
    assert_eq!(fixture.pin(), PinState::Absent);
    assert!(get(&fixture.nonce_ref()).is_none());
    assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
}

fn changed_during_preview(fixture: &Fixture, action: impl FnOnce(), detail: &str) {
    let failure = read_failure_during_preview(fixture, action);
    assert_eq!(failure.0, "profile.policy_changed_during_edit");
    assert!(failure.1.contains(detail), "{failure:?}");
}

#[test]
#[serial]
fn enablement_refuses_a_changed_body() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.yes = false;
    changed_during_preview(
        &fixture,
        || {
            atomic_write_string(&fixture.path(), "changed body").unwrap();
        },
        "policy_file: changed during edit",
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path()).unwrap(),
        "changed body"
    );
    assert_eq!(fixture.pin(), PinState::Absent);
    assert!(get(&fixture.nonce_ref()).is_none());
}

#[test]
#[serial]
fn enablement_refuses_a_changed_nonce() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.yes = false;
    let before = std::fs::read(fixture.path()).unwrap();
    changed_during_preview(
        &fixture,
        || {
            put(&fixture.nonce_ref(), "concurrent-nonce");
        },
        "enablement nonce: changed during edit",
    );
    assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
    assert_eq!(fixture.pin(), PinState::Absent);
    assert_eq!(
        get(&fixture.nonce_ref()).as_deref(),
        Some("concurrent-nonce")
    );
}

#[test]
#[serial]
fn enablement_refuses_a_changed_pin() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.yes = false;
    let before = std::fs::read(fixture.path()).unwrap();
    changed_during_preview(
        &fixture,
        || {
            fixture.put_pin(9);
        },
        "policy_state: changed during edit",
    );
    assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
    assert!(matches!(fixture.pin(), PinState::Present(pin) if pin.sequence() == 9));
    assert!(get(&fixture.nonce_ref()).is_none());
}

#[test]
#[serial]
fn enablement_check_takes_no_guard() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.check = true;
    let _guard = acquire(&fixture.path()).unwrap();
    assert!(fixture.run().is_ok());
    assert!(fixture.preview.borrow().is_empty());
}

#[test]
#[serial]
fn enablement_state_takes_no_guard() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.state = true;
    let _guard = acquire(&fixture.path()).unwrap();
    assert_eq!(fixture.run().unwrap()["state"], "absent");
    assert!(fixture.preview.borrow().is_empty());
}

#[test]
#[serial]
fn read_pin_checked_refuses_missing_lock() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let fixture = Fixture::new();
    let coordinate = stellar_agent_core::profile::schema::policy_pin_entry_ref(
        &fixture.profile.policy_window_state_key_id,
    );
    put(&coordinate, "pin entry");
    let failure = read_pin_checked("operator", &fixture.profile, &fixture.window).unwrap_err();
    assert_eq!(
        failure,
        ("policy.pin_absent", missing_pin_lock_detail("operator"))
    );
    assert_eq!(
        fixture.listing(),
        vec![
            std::path::PathBuf::from(stellar_agent_test_support::sandbox::MARKER),
            std::path::PathBuf::from("policy.toml"),
            "profiles".into(),
            "profiles/operator.profile.lock".into(),
            "profiles/operator.toml".into()
        ]
    );
}

#[test]
#[serial]
fn read_pin_checked_uses_pin_read_failure() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let fixture = Fixture::new();
    fixture.put_pin(1);
    let coordinate = stellar_agent_core::profile::schema::policy_pin_entry_ref(
        &fixture.profile.policy_window_state_key_id,
    );
    put(&coordinate, "invalid pin");
    let error = read_pin_without_creating(&fixture.window, &fixture.profile).unwrap_err();
    assert_eq!(
        read_pin_checked("operator", &fixture.profile, &fixture.window).unwrap_err(),
        pin_read_failure("operator", error)
    );
}

#[test]
#[serial]
fn authoring_nonce_recheck_refuses_concurrent_state() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    use std::sync::atomic::{AtomicUsize, Ordering};
    let profile = Fixture::profile();
    let coordinate = protections_enablement_entry_ref(&profile.policy_window_state_key_id);
    let hook_coordinate = coordinate.clone();
    let probes = Arc::new(AtomicUsize::new(0));
    let count = probes.clone();
    keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
        &coordinate.service,
        &coordinate.account,
        Arc::new(move || {
            if count.fetch_add(1, Ordering::SeqCst) == 1 {
                put(&hook_coordinate, "concurrent-nonce");
            }
        }),
    )])
    .unwrap();
    let fixture = Fixture::seeded(profile);
    fixture.sign(&unbound_body(false));
    let before = std::fs::read(fixture.path()).unwrap();
    let failure = fixture.run().unwrap_err();
    assert_eq!(failure.0, "profile.policy_changed_during_edit");
    assert_eq!(probes.load(Ordering::SeqCst), 4);
    assert_eq!(fixture.pin(), PinState::Absent);
    assert_eq!(
        get(&fixture.nonce_ref()).as_deref(),
        Some("concurrent-nonce")
    );
    assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
    assert!(!fixture.dir.path().join("audit.jsonl").exists());
}

fn read_failure_during_preview(fixture: &Fixture, action: impl FnOnce()) -> TestFailure {
    let _tty = crate::common::tty::tests::test_tty(true, true);
    let _trap = super::super::sign_policy::tests::SecretTrapGuard::arm();
    let window_state = if fixture.window.exists() {
        "recorded"
    } else {
        "no_history"
    };
    let failure = fixture
        .answer(|| {
            assert_eq!(
                acquire(&fixture.path()).err().unwrap().0,
                "sign_policy.authoring_lock_busy"
            );
            action();
            Ok(Some("yes".into()))
        })
        .unwrap_err();
    let shown = fixture.shown.borrow();
    let preview = shown.as_ref().unwrap();
    assert_eq!(preview["window_state"], window_state);
    assert!(preview["signing_details"].is_array());
    assert_eq!(
        preview["spending_summary"]["authority_status"],
        "requires_signature"
    );
    assert!(!fixture.dir.path().join("audit.jsonl").exists());
    assert!(acquire(&fixture.path()).is_ok());
    failure
}

#[test]
#[serial]
fn authoring_nonce_read_error_keeps_its_detail() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.yes = false;
    let before = std::fs::read(fixture.path()).unwrap();
    let coordinate = fixture.nonce_ref();
    let failure = read_failure_during_preview(&fixture, || {
        keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account).unwrap();
    });
    assert_eq!(failure.0, "profile.protections_enablement_invalid");
    assert_eq!(fixture.pin(), PinState::Absent);
    assert!(get(&coordinate).is_none());
    assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
}

fn fixture_with_optional_nonce(present: bool) -> Fixture {
    let mut fixture = Fixture::new();
    fixture.args.yes = false;
    if present {
        fixture.put_pin(1);
        put(&fixture.nonce_ref(), "existing-nonce");
        fixture.args.rotate = true;
    }
    fixture
}

#[test]
#[serial]
fn authoring_busy_state_lock_keeps_its_code() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    for present in [false, true] {
        let fixture = fixture_with_optional_nonce(present);
        let before = std::fs::read(fixture.path()).unwrap();
        let pin = fixture.pin();
        let nonce = get(&fixture.nonce_ref());
        let held = RefCell::new(None);
        let failure = read_failure_during_preview(&fixture, || {
            *held.borrow_mut() = Some(
                WindowStoreLock::acquire_for(
                    &fixture.window,
                    &fixture.profile.policy_window_state_key_id,
                )
                .unwrap(),
            );
        });
        assert_eq!(failure.0, "policy.state_lock_busy");
        drop(held);
        assert_eq!(fixture.pin(), pin);
        assert_eq!(get(&fixture.nonce_ref()), nonce);
        assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
    }
}

#[test]
#[serial]
fn authoring_unusable_pin_keeps_its_recovery() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    for present in [false, true] {
        let fixture = fixture_with_optional_nonce(present);
        let before = std::fs::read(fixture.path()).unwrap();
        let nonce = get(&fixture.nonce_ref());
        let coordinate = stellar_agent_core::profile::schema::policy_pin_entry_ref(
            &fixture.profile.policy_window_state_key_id,
        );
        let failure = read_failure_during_preview(&fixture, || {
            fixture.put_pin(1);
            put(&coordinate, "invalid pin");
        });
        let error = read_pin_without_creating(&fixture.window, &fixture.profile).unwrap_err();
        let expected = pin_read_failure("operator", error);
        assert_eq!(failure, (expected.0.into(), expected.1));
        assert_eq!(failure.0, "policy.pin_unusable");
        assert!(
            failure
                .1
                .contains("Rerun this command once the keyring is reachable")
        );
        assert_eq!(get(&coordinate).as_deref(), Some("invalid pin"));
        assert_eq!(get(&fixture.nonce_ref()), nonce);
        assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
    }
}

#[test]
#[serial]
fn authoring_policy_and_profile_read_errors_keep_their_details() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.yes = false;
    let profiles = fixture.dir.path().join("profiles");
    let before = std::fs::read(fixture.path()).unwrap();
    let failure = read_failure_during_preview(&fixture, || {
        std::fs::remove_file(profiles.join("operator.toml")).unwrap();
    });
    assert_eq!(failure.0, "validation.profile_not_found");
    assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
    assert_eq!(fixture.pin(), PinState::Absent);
    assert!(get(&fixture.nonce_ref()).is_none());

    loader::save_to_dir("operator", &fixture.profile, &profiles).unwrap();
    let failure = read_failure_during_preview(&fixture, || {
        std::fs::write(fixture.path(), [0xff]).unwrap();
    });
    let error = std::fs::read_to_string(fixture.path()).unwrap_err();
    assert_eq!(failure.0, "sign_policy.policy_file_unreadable");
    assert!(failure.1.contains(&error.to_string()));
    assert_eq!(fixture.pin(), PinState::Absent);
    assert!(get(&fixture.nonce_ref()).is_none());
    assert_eq!(std::fs::read(fixture.path()).unwrap(), [0xff]);
}

#[test]
#[serial]
fn confirmation_precedes_the_key_and_every_write() {
    use super::super::sign_policy::tests::SecretTrapGuard;
    use crate::common::tty::tests::test_tty;
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let mut fixture = Fixture::new();
    fixture.args.yes = false;
    drop(acquire(&fixture.path()).unwrap());
    let before = wallet_state(&fixture);
    for (terminal, reply) in [
        (true, Ok(Some("no"))),
        (true, Ok(Some(""))),
        (true, Ok(None)),
        (true, Err(std::io::Error::other("terminal closed"))),
        (false, Ok(None)),
    ] {
        let canceled = terminal && reply.is_ok();
        let _tty = test_tty(terminal, terminal);
        let _trap = SecretTrapGuard::arm();
        let failure = fixture
            .answer(|| {
                assert!(terminal);
                reply.map(|line| line.map(str::to_owned))
            })
            .unwrap_err();
        if canceled {
            assert_eq!(failure.0, "sign_policy.canceled");
            let text = String::from_utf8(fixture.preview.take()).unwrap();
            assert!(text.ends_with(super::super::sign_policy::tests::CANCELED_END));
        } else {
            assert_eq!(failure.0, "sign_policy.confirmation_required");
            super::super::sign_policy::tests::assert_confirmation_retry(&failure.1, terminal);
        }
        assert_eq!(wallet_state(&fixture), before);
    }
    let _tty = test_tty(false, false);
    fixture.args.yes = true;
    fixture.run().unwrap();
    fixture.verify_signed(2);
}

#[test]
#[serial]
fn enablement_warns_before_confirming_older_rules() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    let _tty = crate::common::tty::tests::test_tty(true, true);
    for older in [true, false] {
        let mut fixture = Fixture::new();
        fixture.put_pin(7);
        if !older {
            let mut draft =
                parse_policy_body(&std::fs::read_to_string(fixture.path()).unwrap()).unwrap();
            draft.remove("sequence");
            std::fs::write(fixture.path(), draft.to_string()).unwrap();
        }
        fixture.args.yes = false;
        let trap = super::super::sign_policy::tests::SecretTrapGuard::arm();
        let result = fixture
            .answer(|| {
                drop(trap);
                Ok(Some("yes".into()))
            })
            .unwrap();
        let preview = String::from_utf8(fixture.preview.borrow().clone()).unwrap();
        let before = preview.split_once("Sign these rules?").unwrap().0;
        assert_eq!(before.contains("older than the ones signed last"), older);
        assert_eq!(result.get("warnings").is_some(), older);
        assert_eq!(result["sequence"], 8);
    }
}

#[test]
#[serial]
fn enablement_rechecks_owner_profile_key_scope_and_history() {
    let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
    use stellar_agent_core::policy::v1::criteria::state_store::{
        StateKey, WindowEntry, WindowLimit,
    };
    for (field, recorded) in [
        ("enrolled owner", false),
        ("profile", false),
        ("key_scope", false),
        ("spending history", false),
        ("spending history", true),
    ] {
        let mut fixture = Fixture::new();
        fixture.args.yes = false;
        let before = std::fs::read(fixture.path()).unwrap();
        let profiles = fixture.dir.path().join("profiles");
        let record = || {
            PersistedWindowStore::at_path(fixture.window.clone())
                .record_and_persist(
                    &fixture.profile,
                    &[WindowEntry::new(
                        StateKey::new("operator", 1, "native", 86_400),
                        stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                        50,
                        WindowLimit::Amount {
                            asset: "native".into(),
                            window: "1d".into(),
                            max_stroops: 1_000,
                        },
                    )],
                )
                .unwrap();
        };
        if recorded {
            record();
        }
        changed_during_preview(
            &fixture,
            || match field {
                "enrolled owner" => {
                    super::super::sign_policy::tests::enroll_owner_pubkey("operator", &[12; 32])
                }
                "profile" => {
                    let mut profile = fixture.profile.clone();
                    profile.wallet.unlock_ttl_seconds += 1;
                    loader::save_to_dir("operator", &profile, &profiles).unwrap();
                }
                "key_scope" => std::fs::copy(
                    profiles.join("operator.toml"),
                    profiles.join("another.toml"),
                )
                .map(|_| ())
                .unwrap(),
                _ => record(),
            },
            field,
        );
        assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
        assert_eq!(fixture.pin(), PinState::Absent);
        assert!(get(&fixture.nonce_ref()).is_none());
    }
}
