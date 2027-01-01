//! `profile policy-check`: validates a policy draft before the owner signs it.
//!
//! The approval commands also use these checks to choose between a local and a
//! remote approval page. Nothing here verifies a signature, so no result here
//! is an authority.

use std::io::Read as _;

use clap::Args;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::policy::PolicyError;
use stellar_agent_core::policy::v1::{
    approval_origin::validate_bootstrap,
    presets::{AuthorityStatus, contract_transfer_fee_report},
    refuse_unmeetable_criteria, validate_unsigned_policy,
};
use stellar_agent_core::profile::schema::Profile;

use super::policy_authoring::{installed_path, is_v2};
use crate::common::help;
use crate::common::profile_access::{load_profile_reconciled, profile_access_envelope};
use crate::common::render::render_json;
use crate::common::resolve_profile_name;

const INPUT_UNAVAILABLE: (&str, &str) = (
    "profile.policy_input_unavailable",
    "The policy body cannot be read.",
);
const PROTECTED_REQUIRED: (&str, &str) = (
    "approve.operator_open_protected_required",
    "Operator-open requires a protected profile.",
);

#[derive(Debug, Args)]
pub(crate) struct PolicyCheckArgs {
    #[arg(long, value_name = "NAME", help = help::PROFILE_REQUIRED)]
    pub(super) profile: String,
    /// Only report where approvals happen: exit code 3 means that the draft names an approval
    /// address. A rule that needs a login session is not refused.
    #[arg(long)]
    origin: bool,
}

/// How an unverified policy text routes approvals. `SignedOrigin` means that
/// the text names an approval origin, not that its signature was checked.
#[derive(Debug, PartialEq, Eq)]
enum Classification {
    LocalOnly,
    SignedOrigin,
    /// The code and the text of the validation error.
    Invalid(&'static str, String),
}

/// A policy text that passed the unsigned checks, with its approval origin and
/// the certificate pin of that origin.
pub(in crate::commands) struct BootstrapPolicy {
    pub document: toml_edit::DocumentMut,
    pub(in crate::commands) origin:
        Option<stellar_agent_core::policy::v1::approval_origin::ApprovalOrigin>,
    pub(in crate::commands) pin: Option<[u8; 32]>,
}

/// Validates a policy text and its approval origin without a signature check.
///
/// A version 2 text may omit `sequence`, because `sign-policy` assigns it. The
/// check then runs on a copy with a sequence, and the returned document stays
/// without one.
///
/// # Errors
///
/// Returns the refusals of [`validate_unsigned_policy`] and of the origin
/// rules. A protections table on a profile without protections is refused,
/// because that profile would never enforce it.
pub(super) fn validate_bootstrap_policy(
    body: &str,
    name: &str,
    profile: &Profile,
    origin_only: bool,
) -> Result<BootstrapPolicy, PolicyError> {
    let doc = body
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| PolicyError::toml_syntax(body, &e))?;
    let validated = if is_v2(&doc) && doc.get("sequence").is_none() {
        let mut with_sequence = doc.clone();
        with_sequence["sequence"] = toml_edit::value(1);
        std::borrow::Cow::Owned(with_sequence.to_string())
    } else {
        std::borrow::Cow::Borrowed(body)
    };
    validate_unsigned_policy(&validated, name, &profile.network_passphrase)?;
    let table_key = stellar_agent_core::policy::v1::schema::protections_table_key(&doc)?;
    let (origin, pin) = if let Some(key) = table_key {
        if !profile.protection_requirements().is_protected() {
            return Err(PolicyError::ProtectionsTableOnStandard);
        }
        let table = doc[key]
            .as_table_like()
            .ok_or_else(|| PolicyError::PolicyFileParseFailed {
                detail: "the protections entry must be a table".into(),
            })?;
        stellar_agent_core::policy::v1::verified::check_signed_chain(
            table,
            profile.protection_requirements(),
        )?;
        validate_bootstrap(table)?
    } else {
        (None, None)
    };
    // An origin query routes a page even for a policy with a session criterion.
    if !origin_only {
        refuse_unmeetable_criteria(&doc)?;
    }
    Ok(BootstrapPolicy {
        document: doc,
        origin,
        pin,
    })
}

fn classify(body: &str, name: &str, profile: &Profile) -> Classification {
    match validate_bootstrap_policy(body, name, profile, true) {
        Ok(BootstrapPolicy {
            origin: Some(_), ..
        }) => Classification::SignedOrigin,
        Ok(_) => Classification::LocalOnly,
        Err(error) => Classification::Invalid(error.wire_code(), error.to_string()),
    }
}

/// Tells whether the installed policy text names an approval origin.
///
/// The text is not verified. Use the result only to select a mode or a printed
/// line, never as authority. The remote listener loads the signed policy with
/// its signature check before it binds, and refuses one without
/// `approval_origin`.
///
/// A missing, unreadable or invalid policy counts as no origin.
pub(crate) fn has_signed_origin(name: &str, profile: &Profile) -> bool {
    installed_path(name)
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .is_some_and(|body| classify(&body, name, profile) == Classification::SignedOrigin)
}

fn report(body: &str, args: &PolicyCheckArgs, profile: &Profile) -> i32 {
    let checked = validate_bootstrap_policy(body, &args.profile, profile, args.origin);
    match checked {
        Err(error) => {
            render_json(&Envelope::<()>::err_raw(
                error.wire_code(),
                error.to_string(),
            ));
            super::INVALID_INPUT_EXIT_CODE
        }
        Ok(validated) => {
            let signed_origin = validated.origin.is_some();
            let contract_transfer_fee_cap = contract_transfer_fee_report(
                &validated.document,
                &profile.network_passphrase,
                AuthorityStatus::Draft,
                profile.protection_requirements().is_protected(),
            );
            render_json(&Envelope::ok(serde_json::json!({
                "valid": true,
                "signature_checked": false,
                "signed_origin": signed_origin,
                "contract_transfer_fee_cap": contract_transfer_fee_cap,
            })));
            if args.origin && signed_origin { 3 } else { 0 }
        }
    }
}

/// Runs the subcommand. Exit code `65` is a refused draft, `1` an unreadable
/// profile or input, and `3` a valid draft with an origin under `--origin`.
pub(super) fn run(args: &PolicyCheckArgs) -> i32 {
    let profile = match load_profile_reconciled(&resolve_profile_name(Some(&args.profile))) {
        Ok(profile) => profile,
        Err(error) => {
            render_json(&profile_access_envelope(&error));
            return 1;
        }
    };
    let mut body = String::new();
    if std::io::stdin().read_to_string(&mut body).is_err() {
        render_json(&Envelope::<()>::err_raw(
            INPUT_UNAVAILABLE.0,
            INPUT_UNAVAILABLE.1,
        ));
        return 1;
    }
    report(&body, args, &profile)
}

/// Checks that the operator may open the approval page on this host.
///
/// Consent goes through one place only. When the policy names an approval
/// origin, a page on this host is refused. A missing policy passes this routing
/// check. Enrollment requires a readable draft even for the first passkey.
///
/// The text is not verified here. The approval page loads the signed policy and
/// refuses a local page again when that policy names an origin.
pub(in crate::commands) fn guard_consent_operator_open(
    name: &str,
    profile: &Profile,
) -> Result<(), Envelope<()>> {
    if !profile.protection_requirements().is_protected() {
        return Err(Envelope::err_raw(
            PROTECTED_REQUIRED.0,
            PROTECTED_REQUIRED.1,
        ));
    }
    let path = installed_path(name)
        .map_err(|_| Envelope::err_raw(INPUT_UNAVAILABLE.0, INPUT_UNAVAILABLE.1))?;
    let body = match std::fs::read_to_string(path) {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Envelope::err_raw(INPUT_UNAVAILABLE.0, INPUT_UNAVAILABLE.1)),
    };
    match classify(&body, name, profile) {
        Classification::LocalOnly => Ok(()),
        Classification::SignedOrigin => {
            Err(Envelope::err(&stellar_agent_core::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::OriginSignedRemote,
            )))
        }
        Classification::Invalid(code, text) => Err(Envelope::err_raw(code, text)),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    use super::*;
    use crate::common::render::take_rendered_for_test;
    use crate::common::test_support::{capture, tree};
    use clap::Parser;
    use stellar_agent_core::approval::protected_fixtures::{
        ProtectedConsentFixture, SIGNED_CERT_SPKI_SHA256, SIGNED_ORIGIN, policy_body_with_origin,
    };
    use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker_in_text};

    fn body(origin: bool) -> String {
        let body = policy_body_with_origin(
            "main",
            "rpc.example.invalid",
            1,
            &[],
            origin.then_some((SIGNED_ORIGIN, &SIGNED_CERT_SPKI_SHA256)),
        );
        let mut doc: toml_edit::DocumentMut = body.parse().unwrap();
        doc["mainnet"]
            .as_table_mut()
            .unwrap()
            .remove("approval_credentials");
        doc.to_string()
    }

    #[test]
    #[serial_test::serial]
    fn contract_fee_policy_check_protected_testnet_requires_cap() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("fee-test", "s", "a", "n", "b")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();
        take_rendered_for_test();
        assert_eq!(
            report(
                "version = 2\nscope = \"profile:fee-test\"\nsequence = 1\n",
                &PolicyCheckArgs {
                    profile: "fee-test".into(),
                    origin: false
                },
                &profile,
            ),
            0
        );
        let rendered = take_rendered_for_test();
        assert_eq!(rendered[0]["data"]["signature_checked"], false);
        assert_eq!(
            rendered[0]["data"]["contract_transfer_fee_cap"],
            serde_json::json!({"configured_stroops": null, "effective_stroops": null, "status": "required"})
        );
    }

    #[test]
    #[serial_test::serial]
    fn contract_fee_policy_check_reports_unsigned_input() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("fee-test", "s", "a", "n", "b").build();
        for version in [1, 2] {
            let sequence = if version == 2 { "sequence = 1\n" } else { "" };
            let base = format!("version = {version}\nscope = \"profile:fee-test\"\n{sequence}");
            for cap in [None, Some(0), Some(1_000_000), Some(u32::MAX)] {
                let body = cap.map_or_else(
                    || base.clone(),
                    |value| format!("contract_transfer_max_fee_stroops = {value}\n{base}"),
                );
                for text in [
                    body.clone(),
                    format!("{body}\n[signature]\nsig = \"altered\"\n"),
                ] {
                    take_rendered_for_test();
                    assert_eq!(
                        report(
                            &text,
                            &PolicyCheckArgs {
                                profile: "fee-test".into(),
                                origin: false
                            },
                            &profile
                        ),
                        0
                    );
                    let rendered = take_rendered_for_test();
                    assert_eq!(rendered[0]["data"]["signature_checked"], false);
                    assert_eq!(
                        rendered[0]["data"]["contract_transfer_fee_cap"],
                        match cap {
                            Some(value) =>
                                serde_json::json!({"configured_stroops": value, "effective_stroops": null, "status": "requires_signature"}),
                            None =>
                                serde_json::json!({"configured_stroops": null, "effective_stroops": 1_000_000, "status": "testnet_default"}),
                        }
                    );
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn policy_check_exit_codes() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let profile = Profile::builder_testnet_named("main", "s", "a", "n", "b").build();
        let v1 = "version = 1\nscope = \"profile:main\"\n[[rules]]\nmatch = { tool = \"stellar_balances\", chain = \"*\" }\ncriteria = []\ndecision = \"allow\"\n";
        let v2 = v1.replace("version = 1", "version = 2\nsequence = 1");
        for valid in [
            v1.to_owned(),
            v2,
            format!("{v1}\n[signature]\nstale = true\n"),
        ] {
            take_rendered_for_test();
            assert_eq!(
                report(
                    &valid,
                    &PolicyCheckArgs {
                        profile: "main".into(),
                        origin: false
                    },
                    &profile
                ),
                0
            );
            assert_eq!(take_rendered_for_test()[0]["ok"], true);
        }
        for invalid in [
            "[".to_owned(),
            format!("unknown = true\n{v1}"),
            v1.replace("profile:main", "profile:foreign"),
        ] {
            let code = validate_unsigned_policy(&invalid, "main", &profile.network_passphrase)
                .unwrap_err()
                .wire_code();
            take_rendered_for_test();
            assert_eq!(
                report(
                    &invalid,
                    &PolicyCheckArgs {
                        profile: "main".into(),
                        origin: false
                    },
                    &profile
                ),
                65
            );
            assert_eq!(take_rendered_for_test()[0]["error"]["code"], code);
        }
    }

    /// `policy-check` refuses a criterion that no call can meet and names its
    /// rule. With `--origin` it still reports the approval address of the
    /// installed signed policy, and the policy keeps its signed origin, so the
    /// deployment wrapper, the listener mode and the operator-open guard stay
    /// as they are.
    #[test]
    #[serial_test::serial]
    fn a_session_criterion_fails_the_check_and_keeps_the_signed_origin() {
        let fixture = ProtectedConsentFixture::new("main");
        fixture.write_signed(&body(true).replacen(
            "criteria = [",
            "criteria = [{ kind = \"sep10_session_active\" },",
            1,
        ));
        let installed = std::fs::read_to_string(fixture.policy_path()).unwrap();
        assert!(has_signed_origin("main", fixture.profile()));
        let check = |origin| {
            take_rendered_for_test();
            let args = PolicyCheckArgs {
                profile: "main".into(),
                origin,
            };
            let exit = report(&installed, &args, fixture.profile());
            (exit, take_rendered_for_test().remove(0))
        };
        let (exit, envelope) = check(true);
        assert_eq!(exit, 3, "{envelope}");
        assert_eq!(envelope["data"]["signature_checked"], false, "{envelope}");
        assert_eq!(envelope["data"]["signed_origin"], true, "{envelope}");
        let (exit, envelope) = check(false);
        assert_eq!(exit, super::super::INVALID_INPUT_EXIT_CODE, "{envelope}");
        let error = &envelope["error"];
        assert_eq!(error["code"], "policy.policy_file_parse_failed");
        assert_eq!(
            error["message"],
            "policy file parse failed: rule[0].criteria[0]: sep10_session_active can never be \
             met, because this wallet keeps no login session; remove the criterion"
        );
    }

    #[test]
    #[serial_test::serial]
    fn bootstrap_policy_checks_actual_chain_without_runtime_authority() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("main", "s", "a", "n", "b")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();
        let raw = body(true);
        for key in ["mainnet", "protections"] {
            for chain in [
                None,
                Some("stellar:testnet"),
                Some("stellar:mainnet"),
                Some("malformed"),
            ] {
                let mut doc: toml_edit::DocumentMut = raw.parse().unwrap();
                doc.remove("sequence");
                doc.remove("signature");
                let mut table = doc.remove("mainnet").unwrap();
                for field in [
                    "profile",
                    "endpoint_host",
                    "oracle_host",
                    "installation_nonce_sha256",
                    "approval_credentials",
                ] {
                    table.as_table_like_mut().unwrap().remove(field);
                }
                if let Some(chain) = chain {
                    table["chain"] = toml_edit::value(chain);
                }
                doc[key] = table;
                let text = doc.to_string();
                if chain == Some("stellar:testnet") {
                    assert_eq!(
                        classify(&text, "main", &profile),
                        Classification::SignedOrigin
                    );
                    let validated =
                        validate_bootstrap_policy(&text, "main", &profile, true).unwrap();
                    assert!(validated.origin.is_some());
                    assert!(doc.get("sequence").is_none());
                } else {
                    assert!(matches!(
                        classify(&text, "main", &profile),
                        Classification::Invalid(..)
                    ));
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn policy_check_origin_classification() {
        let mut fixture = ProtectedConsentFixture::new("main");
        fixture.sign_signed_origin_policy(
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            &SIGNED_CERT_SPKI_SHA256,
        );
        let signed = std::fs::read_to_string(fixture.policy_path()).unwrap();
        for (text, exit) in [
            (body(false), 0),
            (body(true), 3),
            (signed, 3),
            ("[".into(), super::super::INVALID_INPUT_EXIT_CODE),
        ] {
            assert_eq!(
                report(
                    &text,
                    &PolicyCheckArgs {
                        profile: "main".into(),
                        origin: true
                    },
                    fixture.profile()
                ),
                exit
            );
        }
        for key in ["approval_origin", "approval_cert_spki_sha256"] {
            let unpaired = body(true)
                .lines()
                .filter(|line| !line.starts_with(&format!("{key} =")))
                .collect::<Vec<_>>()
                .join("\n");
            for origin in [false, true] {
                assert_eq!(
                    report(
                        &unpaired,
                        &PolicyCheckArgs {
                            profile: "main".into(),
                            origin
                        },
                        fixture.profile()
                    ),
                    super::super::INVALID_INPUT_EXIT_CODE
                );
            }
        }
    }

    async fn native(args: &[&str]) -> (i32, serde_json::Value) {
        let cli = crate::Cli::try_parse_from(
            std::iter::once("stellar-agent").chain(args.iter().copied()),
        )
        .unwrap();
        let crate::Commands::Approve(args) = cli.command else {
            panic!("approval command")
        };
        take_rendered_for_test();
        let exit = crate::commands::approve::dispatch(args).await;
        let rendered = take_rendered_for_test();
        assert_eq!(rendered.len(), 1, "{rendered:?}");
        (exit, rendered[0].clone())
    }

    const MODES: [&[&str]; 3] = [
        &[
            "approve",
            "serve",
            "--profile",
            "main",
            "--open-by-operator",
        ],
        &[
            "approve",
            "credential",
            "enroll",
            "--profile",
            "main",
            "--open-by-operator",
        ],
        &[
            "approve",
            "--id",
            "pending",
            "--profile",
            "main",
            "--open-by-operator",
        ],
    ];

    /// The text of the refusal of a protections table on a standard testnet profile.
    const TABLE_ON_STANDARD: &str = "policy.protections_table_on_standard: a standard testnet \
         profile takes no [protections] or [mainnet] table; remove the table from the policy";

    /// Mainnet bodies that are valid apart from one fault, each with a planted
    /// credential, and the code and text that refuse them.
    fn faulty_bodies() -> Vec<(String, &'static str, &'static str)> {
        const PARSE: &str = "policy.policy_file_parse_failed";
        let mut base: toml_edit::DocumentMut = body(true).parse().unwrap();
        base["mainnet"]["profile"] = toml_edit::value(CREDENTIAL_MARKER);
        let base = base.to_string();
        let swap = |from: &str, to: &str| {
            assert!(base.contains(from), "{from}");
            base.replacen(from, to, 1)
        };
        vec![
            (
                format!("secret = {CREDENTIAL_MARKER} here\n{base}"),
                PARSE,
                "policy file parse failed: not valid TOML: line 1, column 10",
            ),
            (
                swap(
                    "ttl_secs = 3600",
                    &format!("{CREDENTIAL_MARKER} = \"{CREDENTIAL_MARKER}\""),
                ),
                PARSE,
                "policy file parse failed: rule[0]: unknown key; a rule accepts match, criteria, \
                 decision, reason, ttl_secs, allow_opaque_signing",
            ),
            (
                swap("profile:main", &format!("profile:{CREDENTIAL_MARKER}")),
                PARSE,
                "policy file parse failed: policy scope does not match the selected profile",
            ),
            (
                swap(
                    "window = \"1d\"",
                    &format!("window = \"{CREDENTIAL_MARKER}\""),
                ),
                PARSE,
                "policy file parse failed: rule[0].criteria[3]: `window` is not accepted; valid \
                 values: 1m, 5m, 1h, 1d, 1w",
            ),
            (
                swap(
                    "[mainnet]\n",
                    &format!("[mainnet]\nchain = \"{CREDENTIAL_MARKER}\"\n"),
                ),
                "policy.protections_chain_mismatch",
                "policy.protections_chain_mismatch: the protections table must carry chain = \
                 \"stellar:mainnet\"",
            ),
            (
                swap(
                    &format!(
                        "approval_cert_spki_sha256 = \"{}\"\n",
                        stellar_agent_core::hex::encode(&SIGNED_CERT_SPKI_SHA256)
                    ),
                    "",
                ),
                "policy.protected_minimum_unmet",
                "policy.protected_minimum_unmet: \
                 requirement=approval.origin_without_cert_pin, rule=None",
            ),
        ]
    }

    /// The refusal of a faulty body names the fault and repeats no value of
    /// the file, with and without `--origin`.
    #[test]
    #[serial_test::serial]
    fn a_faulty_body_is_refused_with_its_cause() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mainnet = Profile::builder_mainnet_named(
            "main",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "b",
        )
        .build();
        for (text, code, message) in faulty_bodies() {
            for origin in [false, true] {
                take_rendered_for_test();
                let args = PolicyCheckArgs {
                    profile: "main".into(),
                    origin,
                };
                assert_eq!(report(&text, &args, &mainnet), 65, "{code}");
                let envelope = take_rendered_for_test().remove(0);
                assert_no_marker_in_text(&envelope.to_string(), CREDENTIAL_MARKER);
                assert_eq!(envelope["error"]["code"], code);
                assert_eq!(envelope["error"]["message"], message);
            }
        }
    }

    async fn assert_guard(
        body: &str,
        (code, message): (&str, &str),
        fixture: &ProtectedConsentFixture,
    ) {
        std::fs::write(fixture.policy_path(), body).unwrap();
        let before = tree(fixture.home());
        let private = &MODES[1][..MODES[1].len() - 1];
        for args in MODES.into_iter().chain([private]) {
            let (exit, envelope) = native(args).await;
            assert_eq!(exit, 1);
            assert_no_marker_in_text(&envelope.to_string(), CREDENTIAL_MARKER);
            assert_eq!(envelope["error"]["code"], code, "{args:?}: {envelope}");
            assert_eq!(envelope["error"]["message"], message, "{args:?}");
            assert_eq!(
                tree(fixture.home()),
                before,
                "no ceremony file changes: {args:?}"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn native_open_by_operator_refused_under_signed_origin() {
        if let Some((stdout, stderr)) =
            capture("native_open_by_operator_refused_under_signed_origin")
        {
            assert!(!stdout.contains("http://") && !stderr.contains("http://"));
            assert!(
                !stderr.contains("Create the passkey"),
                "guard precedes enrollment startup: {stderr}"
            );
            return;
        }
        let _tty = crate::common::tty::tests::test_tty(true, true);
        let mut fixture = ProtectedConsentFixture::new("main");
        fixture.sign_signed_origin_policy(
            &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            &SIGNED_CERT_SPKI_SHA256,
        );
        let signed = std::fs::read_to_string(fixture.policy_path()).unwrap();
        let refusal = (
            "approval.origin_signed_remote",
            "The owner-signed policy serves protected consent at its approval origin; approve there.",
        );
        assert_guard(&body(true), refusal, &fixture).await;
        assert_guard(&signed, refusal, &fixture).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn native_guard_refuses_an_invalid_installed_body() {
        let _tty = crate::common::tty::tests::test_tty(true, true);
        let fixture = ProtectedConsentFixture::new("main");
        for (text, code, message) in faulty_bodies() {
            assert_guard(&text, (code, message), &fixture).await;
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrollment_rejects_both_tables_version_one_and_full_list_before_opening() {
        use stellar_agent_core::approval::presence::PRESENCE_APPROVAL_CREDENTIALS_MAX;
        use stellar_agent_test_support::webauthn::TestAuthenticator;
        let _tty = crate::common::tty::tests::test_tty(true, true);
        let fixture = ProtectedConsentFixture::new("main");
        let keys: Vec<_> = (0..PRESENCE_APPROVAL_CREDENTIALS_MAX)
            .map(|id| TestAuthenticator::from_seed([1; 32], vec![u8::try_from(id).unwrap(); 16]))
            .collect();
        let full = fixture.policy_body(2, &keys.iter().collect::<Vec<_>>());
        for (text, code) in [
            (
                format!("{}\n[protections]\n", body(false)),
                "policy.policy_file_parse_failed",
            ),
            (
                "version = 1\nscope = \"profile:main\"\n".into(),
                "policy.policy_file_parse_failed",
            ),
            (full, "approve.credential_enroll_list_full"),
        ] {
            std::fs::write(fixture.policy_path(), &text).unwrap();
            let (exit, envelope) = native(MODES[1]).await;
            assert_eq!(exit, 1);
            assert_eq!(envelope["error"]["code"], code, "{envelope}");
            assert_eq!(
                std::fs::read_to_string(fixture.policy_path()).unwrap(),
                text
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn only_enrollment_requires_an_installed_body_for_local_open() {
        let _tty = crate::common::tty::tests::test_tty(true, true);
        let fixture = ProtectedConsentFixture::new("main");
        std::fs::rename(
            fixture.policy_path(),
            fixture.home().join("saved-policy.toml"),
        )
        .unwrap();
        assert!(guard_consent_operator_open("main", fixture.profile()).is_ok());
        for args in [MODES[0], MODES[2]] {
            let (exit, envelope) = native(args).await;
            assert_eq!(exit, 1);
            assert_ne!(envelope["error"]["code"], "approval.origin_signed_remote");
            assert_ne!(
                envelope["error"]["code"],
                "approval.presence_browser_required"
            );
        }
        let mut args = MODES[1].to_vec();
        args.extend(["--timeout-seconds", "1"]);
        let (exit, envelope) = native(&args).await;
        assert_eq!(exit, 1);
        assert_eq!(
            envelope["error"]["code"],
            "sign_policy.policy_file_unreadable"
        );
    }

    #[test]
    #[serial_test::serial]
    fn operator_open_flag_conflicts() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for args in [
            vec!["approve", "serve", "--open-by-operator", "--remote"],
            vec!["approve", "serve", "--open-by-operator", "--no-open"],
            vec!["approve", "--open-by-operator", "--yes"],
        ] {
            assert!(
                crate::Cli::try_parse_from(std::iter::once("stellar-agent").chain(args)).is_err()
            );
        }
        let profile = Profile::builder_testnet_named("main", "s", "a", "n", "b").build();
        assert_eq!(
            guard_consent_operator_open("main", &profile)
                .unwrap_err()
                .error
                .unwrap()
                .code,
            "approve.operator_open_protected_required"
        );
    }

    /// `profile policy-check` accepts a version 2 body without `sequence`
    /// (validating an absent sequence with one without writing it) while
    /// still refusing invalid explicit sequences and version 1 sequences.
    #[test]
    #[serial_test::serial]
    fn policy_check_accepts_v2_body_without_sequence() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let testnet = Profile::builder_testnet_named("main", "s", "a", "n", "b").build();
        let mainnet = Profile::builder_mainnet_named(
            "main",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "b",
        )
        .build();

        let v2_no_seq = "version = 2\nscope = \"profile:main\"\n[[rules]]\n\
             match = { tool = \"stellar_balances\", chain = \"*\" }\n\
             criteria = []\ndecision = \"allow\"\n";
        assert_eq!(
            classify(v2_no_seq, "main", &testnet),
            Classification::LocalOnly
        );
        take_rendered_for_test();
        assert_eq!(
            report(
                v2_no_seq,
                &PolicyCheckArgs {
                    profile: "main".into(),
                    origin: false
                },
                &testnet
            ),
            0
        );
        assert_eq!(take_rendered_for_test()[0]["ok"], true);

        // Mainnet body with `[mainnet]` and approval origin omitting `sequence` exits 3 with `--origin`.
        let mainnet_origin_no_seq = body(true)
            .lines()
            .filter(|line| !line.starts_with("sequence ="))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            classify(&mainnet_origin_no_seq, "main", &mainnet),
            Classification::SignedOrigin
        );
        take_rendered_for_test();
        assert_eq!(
            report(
                &mainnet_origin_no_seq,
                &PolicyCheckArgs {
                    profile: "main".into(),
                    origin: true
                },
                &mainnet
            ),
            3
        );
        let rendered = take_rendered_for_test();
        assert_eq!(rendered[0]["ok"], true);
        assert_eq!(rendered[0]["data"]["signature_checked"], false);
        assert_eq!(rendered[0]["data"]["signed_origin"], true);

        // Explicit invalid sequences on v2 and any sequence on v1 stay refused.
        let v2_zero_seq = format!("sequence = 0\n{v2_no_seq}");
        let v2_str_seq = format!("sequence = \"1\"\n{v2_no_seq}");
        let v1_with_seq = v2_no_seq.replace("version = 2", "version = 1\nsequence = 1");
        for invalid in [v2_zero_seq, v2_str_seq, v1_with_seq] {
            take_rendered_for_test();
            assert_eq!(
                report(
                    &invalid,
                    &PolicyCheckArgs {
                        profile: "main".into(),
                        origin: false
                    },
                    &testnet
                ),
                super::super::INVALID_INPUT_EXIT_CODE,
                "invalid sequence must be refused: {invalid}"
            );
        }
    }

    /// `profile policy-check` refuses a `[mainnet]` table on a testnet profile
    /// with `policy.protections_table_on_standard`, matching signing.
    #[test]
    #[serial_test::serial]
    fn policy_check_refuses_protections_table_on_standard() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let testnet = Profile::builder_testnet_named("main", "s", "a", "n", "b").build();
        let mainnet = Profile::builder_mainnet_named(
            "main",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "b",
        )
        .build();

        let plain_mainnet_table = "version = 2\nsequence = 1\nscope = \"profile:main\"\n\
             [[rules]]\nmatch = { tool = \"stellar_balances\", chain = \"*\" }\n\
             criteria = []\ndecision = \"allow\"\n\n[mainnet]\n\
             classic_max_fee_per_op_stroops = 10000\n";
        let mut origin_mainnet_table: toml_edit::DocumentMut = body(true).parse().unwrap();
        origin_mainnet_table["mainnet"]["profile"] = toml_edit::value(CREDENTIAL_MARKER);
        let origin_mainnet_table = origin_mainnet_table.to_string();

        for text in [plain_mainnet_table, origin_mainnet_table.as_str()] {
            assert_eq!(
                classify(text, "main", &testnet),
                Classification::Invalid(
                    "policy.protections_table_on_standard",
                    TABLE_ON_STANDARD.to_owned()
                )
            );
            for origin in [false, true] {
                take_rendered_for_test();
                assert_eq!(
                    report(
                        text,
                        &PolicyCheckArgs {
                            profile: "main".into(),
                            origin
                        },
                        &testnet
                    ),
                    super::super::INVALID_INPUT_EXIT_CODE
                );
                let rendered = take_rendered_for_test();
                assert_eq!(
                    rendered[0]["error"]["code"], "policy.protections_table_on_standard",
                    "origin={origin}: {rendered:?}"
                );
                assert_eq!(rendered[0]["error"]["message"], TABLE_ON_STANDARD);
            }
        }

        // Control: the same bodies pass on a mainnet profile.
        assert_eq!(
            classify(plain_mainnet_table, "main", &mainnet),
            Classification::LocalOnly
        );
        assert_eq!(
            classify(&origin_mainnet_table, "main", &mainnet),
            Classification::SignedOrigin
        );
    }

    #[test]
    #[serial_test::serial]
    fn policy_check_accepts_protections_table_on_protected_profiles_only() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let standard = Profile::builder_testnet_named("main", "s", "a", "n", "b").build();
        let protected = Profile::builder_testnet_named("main", "s", "a", "n", "b")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .build();
        let mainnet = Profile::builder_mainnet_named(
            "main",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "b",
        )
        .build();

        let origin_no_seq = body(true)
            .lines()
            .filter(|line| !line.starts_with("sequence ="))
            .collect::<Vec<_>>()
            .join("\n");
        let mut alias_doc: toml_edit::DocumentMut = origin_no_seq.parse().unwrap();
        let table = alias_doc.remove("mainnet").unwrap();
        alias_doc.insert("protections", table);
        let alias = alias_doc.to_string();

        assert_eq!(
            classify(&alias, "main", &mainnet),
            Classification::SignedOrigin
        );
        assert_eq!(
            classify(&alias, "main", &standard),
            Classification::Invalid(
                "policy.protections_table_on_standard",
                TABLE_ON_STANDARD.to_owned()
            )
        );
        assert!(matches!(
            classify(&alias, "main", &protected),
            Classification::Invalid("policy.protections_chain_mismatch", _)
        ));
        alias_doc["protections"]["chain"] = toml_edit::value("stellar:testnet");
        assert_eq!(
            classify(&alias_doc.to_string(), "main", &protected),
            Classification::SignedOrigin
        );

        let mut both_doc: toml_edit::DocumentMut = origin_no_seq.parse().unwrap();
        let copy = both_doc.get("mainnet").unwrap().clone();
        both_doc.insert("protections", copy);
        assert!(matches!(
            classify(&both_doc.to_string(), "main", &mainnet),
            Classification::Invalid("policy.policy_file_parse_failed", _)
        ));
    }
}
