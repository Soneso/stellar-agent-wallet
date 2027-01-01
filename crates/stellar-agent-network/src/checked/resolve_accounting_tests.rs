//! Shared accounting with checked protected Testnet and authenticated store admission.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::{accounting_checks::*, checks::descriptor, *};
use crate::checked::{
    AccountingRefusal, CheckedPrecondition as P, restriction::ToolsetRestriction,
};
use crate::policy_state::{
    CheckedFloor, DomainBinding, MintAuthority, MintRequest, NativeReservation, WindowStoreError,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use stellar_agent_core::{
    approval::protected_fixtures::{ALLOWED_DESTINATION, ProtectedConsentFixture},
    asset_id::CanonicalAsset,
    policy::{DenyReason, Evaluation, PolicyEngine},
    profile::{ProtectionRequirements, caip2::Caip2, name::ResolvedProfileName},
    protected::toolset_grant::{ToolsetGrantEvidence, ToolsetGrantFacts},
};

fn checked(f: &ProtectedConsentFixture) -> CheckedWriteContext<crate::Testnet> {
    crate::NetworkContext::testnet_write(
        f.profile(),
        &ResolvedProfileName::from_flag(f.name()),
        &f.home().join("profiles"),
        crate::CheckedEndpointFlags::default(),
    )
    .unwrap()
}

#[derive(Clone)]
pub(crate) struct Evidence {
    profile: String,
    chain: String,
    requirements: ProtectionRequirements,
    destination: String,
    asset: String,
    amount: i64,
    end: u64,
    action: String,
    toolset: String,
    grant: String,
    install: String,
    version: String,
    shasum: String,
    releases: Arc<AtomicUsize>,
}

impl Evidence {
    pub(crate) fn counted_payment<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        args: &serde_json::Value,
        end: u64,
    ) -> (ToolsetRestriction, Arc<AtomicUsize>) {
        let mut evidence = Self::new(context, end);
        evidence.destination = args["destination"].as_str().unwrap().into();
        evidence.asset = args["asset"].as_str().unwrap().into();
        evidence.amount = args["amount_stroops"].as_str().unwrap().parse().unwrap();
        let releases = Arc::clone(&evidence.releases);
        (evidence.restriction(), releases)
    }
    fn new<C: CheckedChain>(context: &CheckedWriteContext<C>, end: u64) -> Self {
        Self {
            profile: context.profile_name().into(),
            chain: context.chain().caip2_str().into(),
            requirements: context.profile().protection_requirements(),
            destination: ALLOWED_DESTINATION.into(),
            asset: "native".into(),
            amount: 10,
            end,
            action: "stellar_pay_commit".into(),
            toolset: "payment".into(),
            grant: "grant".into(),
            install: "install".into(),
            version: "1.0".into(),
            shasum: "digest".into(),
            releases: Arc::new(AtomicUsize::new(0)),
        }
    }
    pub(super) fn payment<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        args: &serde_json::Value,
        end: u64,
    ) -> ToolsetRestriction {
        let mut evidence = Self::new(context, end);
        evidence.destination = args["destination"].as_str().unwrap().into();
        evidence.asset = args["asset"].as_str().unwrap().into();
        evidence.amount = args["amount_stroops"].as_str().unwrap().parse().unwrap();
        evidence.restriction()
    }
    fn restriction(self) -> ToolsetRestriction {
        ToolsetRestriction::new(Box::new(self))
    }
}
impl Drop for Evidence {
    fn drop(&mut self) {
        self.releases.fetch_add(1, Ordering::SeqCst);
    }
}
impl ToolsetGrantEvidence for Evidence {
    fn facts(&self) -> ToolsetGrantFacts<'_> {
        ToolsetGrantFacts {
            grant_id: &self.grant,
            expires_at_unix_ms: self.end,
            install_id: &self.install,
            package_version: &self.version,
            package_shasum: &self.shasum,
            profile_name: &self.profile,
            chain_id: &self.chain,
            toolset_name: &self.toolset,
            action: &self.action,
            destination: &self.destination,
            asset: &self.asset,
            amount_stroops: self.amount,
        }
    }
    fn requirements(&self) -> ProtectionRequirements {
        self.requirements
    }
}

fn args() -> serde_json::Value {
    serde_json::json!({"asset":"native", "amount_stroops":"10", "destination":ALLOWED_DESTINATION, "total_fee_stroops":1})
}
fn unread<T: std::fmt::Debug>(result: Result<T, WindowStoreError>) {
    match result {
        Err(WindowStoreError::PolicyDenied { reason }) => {
            assert_eq!(*reason, DenyReason::AccountUnread)
        }
        other => panic!("expected account.unread, got {other:?}"),
    }
}

#[test]
#[serial_test::serial]
fn restriction_binding_requires_exact_chain_scope_and_payment() {
    let f = ProtectedConsentFixture::on_chain("restriction-scope", Caip2::Testnet);
    let context = checked(&f);
    let evidence = Evidence::new(&context, 1000);
    let mut detail = None;
    let bind = |evidence: Evidence, consumer, args: &serde_json::Value, now| {
        evidence
            .restriction()
            .bind(&context, consumer, args, now, &mut None)
    };
    let bound = evidence
        .clone()
        .restriction()
        .bind(&context, CheckedConsumer::McpPay, &args(), 999, &mut detail)
        .unwrap();
    assert_eq!(bound.profile_name(), context.profile_name());
    assert_eq!(bound.chain(), Caip2::Testnet);
    assert_eq!(bound.end_ms(), 1000);
    assert_eq!(
        bound.fact_digest(),
        evidence.facts().fact_digest(&CanonicalAsset::Native)
    );
    for profile_name in ["restriction-scope", "restriction-comparator"] {
        let f = ProtectedConsentFixture::on_chain(profile_name, Caip2::Testnet);
        let context = checked(&f);
        let evidence = Evidence::new(&context, 1000);
        let bind = |evidence: Evidence, consumer, args: &serde_json::Value, now| {
            evidence
                .restriction()
                .bind(&context, consumer, args, now, &mut None)
        };
        assert_eq!(
            bind(evidence.clone(), CheckedConsumer::CliPay, &args(), 999),
            Err(CheckedAuthorizationError::Refused(
                P::ToolsetRestrictionConsumer
            )),
            "{profile_name} consumer before expiry"
        );
        for field in [
            "profile",
            "chain",
            "requirements",
            "destination",
            "asset",
            "malformed",
            "amount",
            "action",
        ] {
            let mut changed = evidence.clone();
            match field {
                "profile" => changed.profile.push('x'),
                "chain" => changed.chain = "stellar:mainnet".into(),
                "requirements" => {
                    changed.requirements =
                        stellar_agent_core::profile::Profile::builder_testnet_named(
                            profile_name,
                            "s",
                            "a",
                            "n",
                            "a",
                        )
                        .build()
                        .protection_requirements()
                }
                "destination" => {
                    changed.destination = stellar_strkey::ed25519::PublicKey([19; 32])
                        .to_string()
                        .to_string()
                }
                "asset" => changed.asset = format!("USD:{ALLOWED_DESTINATION}"),
                "malformed" => changed.asset = "invalid".into(),
                "amount" => changed.amount += 1,
                "action" => changed.action = "stellar_pay".into(),
                _ => unreachable!(),
            }
            // A scope fault keeps precedence over expiry; consumer precedes scope.
            let expected = if field == "action" {
                P::ToolsetRestrictionConsumer
            } else {
                P::ToolsetRestrictionMismatch
            };
            assert_eq!(
                bind(changed.clone(), CheckedConsumer::McpPay, &args(), 999),
                Err(CheckedAuthorizationError::Refused(expected)),
                "{profile_name} {field} before expiry"
            );
            assert_eq!(
                bind(changed.clone(), CheckedConsumer::McpPay, &args(), 1000),
                Err(CheckedAuthorizationError::Refused(expected)),
                "{profile_name} {field}"
            );
            assert_eq!(
                bind(changed, CheckedConsumer::CliPay, &args(), 1000),
                Err(CheckedAuthorizationError::Refused(
                    P::ToolsetRestrictionConsumer
                )),
                "{profile_name} {field}"
            );
        }
        for now in [1000, 1001] {
            assert_eq!(
                bind(evidence.clone(), CheckedConsumer::McpPay, &args(), now),
                Err(CheckedAuthorizationError::Refused(P::ToolsetGrantExpired)),
                "{profile_name} end {now}"
            );
        }
    }
    let mut equivalent = evidence.clone();
    equivalent.asset = "XLM".into();
    assert_eq!(
        bind(equivalent, CheckedConsumer::McpPay, &args(), 999).unwrap(),
        bound
    );
    let base = stellar_strkey::ed25519::PublicKey::from_string(ALLOWED_DESTINATION)
        .unwrap()
        .0;
    let muxed = |id| {
        stellar_strkey::ed25519::MuxedAccount { ed25519: base, id }
            .to_string()
            .to_string()
    };
    let mut muxed_args = args();
    muxed_args["destination"] = muxed(7).into();
    let mut muxed_grant = evidence.clone();
    muxed_grant.destination = muxed(7);
    assert!(
        bind(
            muxed_grant.clone(),
            CheckedConsumer::McpPay,
            &muxed_args,
            999
        )
        .is_ok()
    );
    muxed_args["destination"] = muxed(8).into();
    assert_eq!(
        bind(muxed_grant, CheckedConsumer::McpPay, &muxed_args, 999),
        Err(CheckedAuthorizationError::Refused(
            P::ToolsetRestrictionMismatch
        ))
    );
    let mut credit = evidence.clone();
    credit.asset = format!("USD:{ALLOWED_DESTINATION}");
    let mut credit_args = args();
    credit_args["asset"] = credit.asset.clone().into();
    assert!(bind(credit.clone(), CheckedConsumer::McpPay, &credit_args, 999).is_ok());
    credit_args["asset"] = format!("USD:{}", stellar_strkey::ed25519::PublicKey([19; 32])).into();
    assert_eq!(
        bind(credit, CheckedConsumer::McpPay, &credit_args, 999),
        Err(CheckedAuthorizationError::Refused(
            P::ToolsetRestrictionMismatch
        ))
    );
    for field in ["grant", "install", "version", "shasum", "toolset", "end"] {
        let mut changed = evidence.clone();
        match field {
            "grant" => changed.grant.push('x'),
            "install" => changed.install.push('x'),
            "version" => changed.version.push('x'),
            "shasum" => changed.shasum.push('x'),
            "toolset" => changed.toolset.push('x'),
            "end" => changed.end += 1,
            _ => unreachable!(),
        }
        assert_ne!(
            bind(changed, CheckedConsumer::McpPay, &args(), 999)
                .unwrap()
                .fact_digest(),
            bound.fact_digest(),
            "{field}"
        );
    }
    let mut escaped = evidence.clone();
    escaped.toolset = "tool\n\"".into();
    escaped.action = "action\n\"".into();
    assert_eq!(
        escaped
            .restriction()
            .bind(&context, CheckedConsumer::McpPay, &args(), 999, &mut detail),
        Err(CheckedAuthorizationError::Refused(
            P::ToolsetRestrictionConsumer
        ))
    );
    assert_eq!(
        detail.as_deref(),
        Some("toolset \"tool\\n\\\"\" action \"action\\n\\\"\"")
    );
}

#[test]
#[serial_test::serial]
fn resolver_reservations_preserve_classification_and_actual_network() {
    let f = ProtectedConsentFixture::on_chain("reservation", Caip2::Testnet);
    let context = checked(&f);
    let native = CanonicalAsset::Native
        .sac_contract_id(context.network_passphrase())
        .unwrap();
    for amount in [0, 10, i128::from(i64::MAX)] {
        assert_eq!(
            intent_native_reservation(&context, &native, amount).unwrap(),
            NativeReservation {
                debit_stroops: amount as i64,
                fee_stroops: 0
            }
        );
    }
    assert_eq!(
        intent_native_reservation(&context, &native, -1),
        Err(CheckedAuthorizationError::Accounting(
            AccountingRefusal::Invalid
        ))
    );
    assert_eq!(
        intent_native_reservation(&context, &native, i128::from(i64::MAX) + 1),
        Err(CheckedAuthorizationError::Accounting(
            AccountingRefusal::Overflow
        ))
    );
    for other in [
        CanonicalAsset::Native
            .sac_contract_id(Caip2::Mainnet.network_passphrase())
            .unwrap(),
        stellar_strkey::Contract([12; 32]).to_string().to_string(),
    ] {
        assert_eq!(
            intent_native_reservation(&context, &other, i128::MAX).unwrap(),
            NativeReservation::default()
        );
    }
    let credit =
        CanonicalAsset::parse_payment_asset(&format!("USD:{ALLOWED_DESTINATION}")).unwrap();
    for asset in [None, Some(&CanonicalAsset::Native), Some(&credit)] {
        assert_eq!(
            classic_native_reservation(asset, 10, 123).unwrap(),
            NativeReservation {
                debit_stroops: if asset == Some(&CanonicalAsset::Native) {
                    10
                } else {
                    0
                },
                fee_stroops: 123
            }
        );
    }
    assert_eq!(
        classic_native_reservation(Some(&CanonicalAsset::Native), i128::MAX, 1),
        Err(CheckedAuthorizationError::Refused(P::EnvelopeShape))
    );
}

struct Fixture {
    f: ProtectedConsentFixture,
    context: CheckedWriteContext<crate::Testnet>,
    signer: EnrolledSigner,
    policy: VerifiedPolicy,
    store: PersistedWindowStore,
    now: u64,
}

impl Fixture {
    fn new(inner: &[i64], outer: &[i64]) -> Self {
        Self::with_name_and_rule_specs(
            "accounting",
            &[
                ("stellar_pay_commit", "allow", inner),
                ("stellar_toolset_invoke", "allow", outer),
            ],
        )
    }
    fn with_rule_specs(specs: &[(&str, &str, &[i64])]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("accounting-{}", NEXT.fetch_add(1, Ordering::SeqCst));
        Self::with_name_and_rule_specs(&name, specs)
    }
    fn with_name_and_rule_specs(name: &str, specs: &[(&str, &str, &[i64])]) -> Self {
        use stellar_agent_test_support::webauthn::fixture_authenticator;
        let f = ProtectedConsentFixture::with_profile(name, |profile| {
            let audit_path = profile.audit_log_path.clone();
            *profile = stellar_agent_core::profile::Profile::builder_testnet_named(
                name,
                &format!("stellar-agent-signer-{name}"),
                &stellar_strkey::ed25519::PublicKey([62; 32]).to_string(),
                "nonce",
                "default",
            )
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://rpc.example.invalid")
            .build();
            profile.audit_log_path = audit_path;
            stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(profile);
        });
        let context = checked(&f);
        let mut doc = f
            .policy_body(2, &[&fixture_authenticator()])
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        let rules = doc["rules"].as_array_of_tables_mut().unwrap();
        let template = rules.get(0).unwrap().clone();
        for &(name, decision, floors) in specs {
            let mut rule = template.clone();
            rule["match"]["tool"] = toml_edit::value(name);
            rule["decision"] = toml_edit::value(decision);
            if decision == "allow" {
                rule.remove("ttl_secs");
            } else {
                rule["ttl_secs"] = toml_edit::value(600_i64);
            }
            for minimum in floors {
                let mut criterion = toml_edit::InlineTable::new();
                criterion.insert("kind", "balance_floor".into());
                criterion.insert("min_stroops", minimum.to_string().into());
                rule["criteria"].as_array_mut().unwrap().push(criterion);
            }
            rules.push(rule);
        }
        f.write_signed(&doc.to_string());
        let policy = f.current_policy();
        let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        let entry = stellar_agent_core::profile::schema::signer_identity_entry_ref(
            &f.profile().mcp_signer_default,
        );
        let record =
            stellar_agent_core::profile::signer_identity::SignerIdentityRecord::signed_for_test(
                [62; 32],
                f.name(),
                f.profile(),
                &owner,
            );
        crate::keyring::write_keyring_string(&entry, &record.render().unwrap()).unwrap();
        let signer = crate::keyring::enrolled_signer(
            f.name(),
            &f.home().join("profiles"),
            f.profile(),
            crate::keyring::EnrolledRole::Agent,
            &[62; 32],
            &owner.verifying_key().to_bytes(),
        )
        .unwrap();
        let store = PersistedWindowStore::at_path(f.home().join("accounting-window"));
        let now = crate::clock::now_ms().unwrap();
        Self {
            f,
            context,
            signer,
            policy,
            store,
            now,
        }
    }
    fn request(&self, tag: u8) -> MintRequest {
        MintRequest {
            pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
            chain: self.context.chain(),
            consumer: CheckedConsumer::McpPay,
            binding: DomainBinding::Transaction {
                unsigned_envelope_sha256: [tag; 32],
                tx_hash: [tag; 32],
                source: stellar_strkey::ed25519::PublicKey(self.signer.public_key())
                    .to_string()
                    .to_string(),
                sequence: i64::from(tag),
                max_time: None,
            },
            policy_sequence: self.policy.sequence(),
            policy_digest: self.policy.digest(),
            authority: MintAuthority::Policy(crate::policy_state::PolicyAuthorityBinding {
                policy_digest: self.policy.digest(),
                policy_sequence: self.policy.sequence(),
                rule_index: 3,
                evaluated_at_ms: self.now,
                governing_until_ms: self.now + 60_000,
                scope: stellar_agent_core::protected::decision::AuthorityScope::Classic,
            }),
            chain_deadline_ms: None,
            restriction_end_ms: None,
            authorization_ttl_ms: 60_000,
            bindings: crate::checked::digest::BindingFacts {
                endpoint: None,
                signer: self.signer.fact_digest(),
                policy: self.policy.fact_digest(),
                enablement: [4; 32],
                witness: None,
                reservation: None,
                authority: [5; 32],
                audit: [6; 32],
                restriction: None,
            },
            holds: vec![],
            parent: None,
            operation: None,
            intent_digest: None,
            predecessor: None,
            approval_operation: None,
            native_reservation: Some(NativeReservation {
                debit_stroops: 10,
                fee_stroops: 1,
            }),
            floor: None,
        }
    }
    fn observed(
        &self,
        balance: i64,
    ) -> stellar_agent_core::policy::v1::ObservedAccount<crate::account::AccountView> {
        use crate::account::{AccountView, AssetView, BalanceView, ThresholdsView};
        stellar_agent_core::policy::v1::ObservedAccount::new(
            AccountView::new(
                stellar_strkey::ed25519::PublicKey(self.signer.public_key())
                    .to_string()
                    .to_string(),
                1,
                0,
                vec![BalanceView::new(
                    AssetView::native(),
                    format!("{}.{:07}", balance / 10_000_000, balance % 10_000_000),
                    None,
                    "0".into(),
                    "0".into(),
                )],
                ThresholdsView::new(1, 1, 1, 1),
                vec![],
                None,
                None,
            ),
            100,
            self.now,
            self.now - 5000,
        )
    }
    fn evaluation(
        &self,
        name: &'static str,
        observed: &stellar_agent_core::policy::v1::ObservedAccount<crate::account::AccountView>,
    ) -> Evaluation {
        let input = stellar_agent_core::policy::v1::FloorInput {
            observed,
            effective_reservations_stroops: 0,
        };
        self.evaluation_with_view(name, &input)
    }
    fn evaluation_with_view(
        &self,
        name: &'static str,
        account_view: &dyn stellar_agent_core::policy::v1::AccountReservesView,
    ) -> Evaluation {
        let snapshot = stellar_agent_core::policy::PolicyEvaluationSnapshot::new(
            stellar_agent_core::policy::v1::PolicyStateStore::new(),
            self.now,
        );
        self.policy
            .engine()
            .evaluate_in_snapshot(
                stellar_agent_core::policy::PolicyEvaluationInputs {
                    tool: &descriptor(&self.context, name),
                    args: &args(),
                    profile: self.f.profile(),
                    value: Some(stellar_agent_core::policy::v1::value::derive_value_class(
                        "stellar_pay_commit",
                        &args(),
                    )),
                    account_view: Some(account_view),
                    identity_view: None,
                    counterparty_cache: None,
                    sep10_sessions: None,
                    sep45_sessions: None,
                    provisional: false,
                },
                &snapshot,
            )
            .unwrap()
    }
    fn retain_approval(
        &mut self,
    ) -> (
        stellar_agent_core::approval::witness::ApprovalWitness,
        crate::policy_state::OperationLink,
    ) {
        use crate::policy_state::*;
        use base64::Engine as _;
        struct Rows;
        impl OperationAudit for Rows {
            fn append(
                &mut self,
                _: stellar_agent_core::audit_log::AuditEntry,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let (proof, entry) = super::final_tests::consent(&self.f);
        crate::keyring::load_or_mint_secret_32(&self.f.profile().audit_log_hash_chain_key_id)
            .unwrap();
        let _audit =
            crate::checked::audit_readiness::audit_readiness(self.f.profile(), self.f.name())
                .unwrap();
        let ttl = proof.expires_at_ms() - proof.created_at_ms();
        let intent_digest = [1; 32];
        let OpenOutcome::New(handle) =
            OperationRecorder::new(&self.store, self.f.profile(), &mut Rows, "open")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(proof.nonce()).unwrap()),
                    tool: OperationTool::StellarPay,
                    kind: OperationKind::Pay,
                    intent: IntentSlot::Envelope {
                        intent_digest,
                        unsigned_envelope_sha256: proof.subject(),
                        max_time: 0,
                    },
                    envelope_xdr: None,
                    prepared_decision: None,
                    rule_ttl_ms: Some(ttl),
                })
                .unwrap()
        else {
            unreachable!()
        };
        let mut rows = Rows;
        let mut recorder = ApprovalRecorder::new(&self.store, self.f.profile(), &mut rows, "open");
        let view = recorder
            .open_pending(
                handle.id(),
                &PendingApprovalFacts {
                    nonce: proof.nonce().into(),
                    kind: proof.kind(),
                    subject_kind: proof.subject_kind(),
                    subject: proof.subject(),
                    intent_digest,
                    created_at_ms: proof.created_at_ms(),
                    waiting_expires_at_ms: proof.expires_at_ms(),
                    rule_ttl_ms: ttl,
                },
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
            )
            .unwrap();
        let blob = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(entry.attestation_blob_b64.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        recorder
            .record_consent(
                view.record.id,
                &proof,
                &ConsentPayload::new(
                    blob,
                    entry.mainnet_presence.clone().unwrap(),
                    entry.process_uid.clone(),
                    ConsentRow::Written,
                ),
            )
            .unwrap();
        self.now = crate::clock::now_ms().unwrap().max(proof.created_at_ms());
        (
            proof,
            OperationLink {
                operation_id: handle.id(),
                attempt_index: 1,
            },
        )
    }
    fn decision(
        &self,
        decision: stellar_agent_core::policy::Decision,
    ) -> stellar_agent_core::protected::decision::ProtectedDecision {
        stellar_agent_core::protected::decision::ProtectedDecision::for_test(
            decision,
            None,
            self.policy.digest(),
            self.policy.sequence(),
            3,
            self.f.name(),
            self.context.chain().caip2_str(),
            self.now,
            600_000,
            stellar_agent_core::protected::decision::AuthorityScope::Classic,
        )
    }
    fn cover(&self) {
        let clock = crate::clock::set_now_ms_for_test(self.now - 600_000);
        self.store
            .record_and_persist(self.f.profile(), &[])
            .unwrap();
        drop(clock);
    }
    fn composed(
        &self,
        request: &MintRequest,
        binding: &crate::checked::restriction::RestrictionBinding,
        inner: &Evaluation,
        outer: &Evaluation,
        balance: i64,
    ) -> Result<Option<CheckedFloor>, WindowStoreError> {
        CheckedFloor::for_restricted_mint(
            &self.context,
            &self.policy,
            (&descriptor(&self.context, "stellar_pay_commit"), inner),
            (&descriptor(&self.context, "stellar_toolset_invoke"), outer),
            binding,
            &self.signer,
            &self.observed(balance),
            None,
            &crate::operational::OperationalReport {
                latest_ledger: 100,
                close_time_unix: (self.now - 5000) / 1000,
                close_lag_seconds: 5,
            },
            request,
        )
    }
}

/// The locked mint admits the confirmed balance at the confirmed ledger, also
/// where its caller evaluated and passes a richer account.
#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn a_locked_mint_admits_only_the_confirmed_account() {
    use crate::cross_check::CrossCheckWitness;
    // The request spends 11 of the balance.
    const FLOOR: i64 = 89;
    for composed in [false, true] {
        for (balance, ledger, expected) in [
            (100, 100, None),
            (
                99,
                100,
                Some(DenyReason::AccountFloorRefused {
                    min_stroops: i128::from(FLOOR),
                    balance_after_stroops: i128::from(FLOOR - 1),
                }),
            ),
            (100, 99, Some(DenyReason::AccountUnread)),
        ] {
            let f = if composed {
                Fixture::new(&[], &[FLOOR])
            } else {
                Fixture::new(&[FLOOR], &[])
            };
            f.cover();
            let _clock = crate::clock::set_now_ms_for_test(f.now);
            f.store.reseal_edited_for_test(f.f.profile(), |wire| {
                wire["admissible_floor_ledger"] = 100.into();
            });
            let witness = CrossCheckWitness::for_crate_tests("oracle", ledger, [3; 32], vec![])
                .source_for_crate_tests(f.observed(balance).view(), None);
            let inflated = f.observed(1_000);
            let routed_tool = descriptor(&f.context, "stellar_pay_commit");
            let routed = f.evaluation("stellar_pay_commit", &inflated);
            let readiness = crate::operational::OperationalReport {
                latest_ledger: 100,
                close_time_unix: (f.now - 5_000) / 1_000,
                close_lag_seconds: 5,
            };
            let mut request = f.request(1);
            request.floor = if composed {
                let binding = Evidence::new(&f.context, f.now + 30_000)
                    .restriction()
                    .bind(
                        &f.context,
                        CheckedConsumer::McpPay,
                        &args(),
                        f.now,
                        &mut None,
                    )
                    .unwrap();
                request.bindings.restriction = Some(binding.fact_digest());
                request.restriction_end_ms = Some(binding.end_ms());
                CheckedFloor::for_restricted_mint(
                    &f.context,
                    &f.policy,
                    (&routed_tool, &routed),
                    (
                        &descriptor(&f.context, "stellar_toolset_invoke"),
                        &f.evaluation("stellar_toolset_invoke", &inflated),
                    ),
                    &binding,
                    &f.signer,
                    &inflated,
                    witness.source(),
                    &readiness,
                    &request,
                )
            } else {
                CheckedFloor::for_mint(
                    &f.context,
                    &f.policy,
                    &routed_tool,
                    &routed,
                    &f.signer,
                    &inflated,
                    witness.source(),
                    &readiness,
                    &request,
                )
            }
            .unwrap();
            assert!(request.floor.is_some());
            let refusal = match f.store.mint_authorization(f.f.profile(), &request) {
                Ok(_) => None,
                Err(WindowStoreError::PolicyDenied { reason }) => Some(*reason),
                Err(other) => panic!("{other:?}"),
            };
            assert_eq!(
                refusal, expected,
                "composed {composed}, {balance}, {ledger}"
            );
        }
    }
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn restricted_resolution_binds_inner_and_outer_floors() {
    for (inner, outer) in [
        (&[][..], &[][..]),
        (&[20][..], &[][..]),
        (&[][..], &[30][..]),
        (&[20][..], &[20][..]),
        (&[40][..], &[30][..]),
        (&[20, 40][..], &[50, 30][..]),
    ] {
        let f = Fixture::new(inner, outer);
        f.cover();
        let mut request = f.request(1);
        let restriction = Evidence::new(&f.context, f.now + 30_000).restriction();
        let binding = restriction
            .bind(
                &f.context,
                CheckedConsumer::McpPay,
                &args(),
                f.now,
                &mut None,
            )
            .unwrap();
        request.bindings.restriction = Some(binding.fact_digest());
        request.restriction_end_ms = Some(binding.end_ms());
        let observed = f.observed(100);
        let routed = f.evaluation("stellar_pay_commit", &observed);
        let outer_eval = f.evaluation("stellar_toolset_invoke", &observed);
        request.floor = f
            .composed(&request, &binding, &routed, &outer_eval, 100)
            .unwrap();
        let minimum = inner.iter().chain(outer.iter()).max();
        assert_eq!(request.floor.is_some(), minimum.is_some());
        for field in [
            "digest",
            "end",
            "missing_digest",
            "missing_end",
            "chain",
            "consumer",
        ] {
            let mut changed = request.clone();
            match field {
                "digest" => changed.bindings.restriction = Some([0; 32]),
                "end" => changed.restriction_end_ms = Some(binding.end_ms() + 1),
                "missing_digest" => changed.bindings.restriction = None,
                "missing_end" => changed.restriction_end_ms = None,
                "chain" => changed.chain = Caip2::Mainnet,
                "consumer" => changed.consumer = CheckedConsumer::CliPay,
                _ => unreachable!(),
            }
            unread(f.composed(&changed, &binding, &routed, &outer_eval, 100));
        }
        for field in ["provisional", "ordinal", "denied"] {
            let mut wrong = outer_eval.clone();
            match field {
                "provisional" => wrong.provisional = true,
                "ordinal" => wrong.rule_ordinal = Some(0),
                "denied" => {
                    wrong.decision =
                        stellar_agent_core::policy::Decision::Deny(DenyReason::AccountUnread)
                }
                _ => unreachable!(),
            }
            unread(f.composed(&request, &binding, &routed, &wrong, 100));
        }
        unread(CheckedFloor::for_mint(
            &f.context,
            &f.policy,
            &descriptor(&f.context, "stellar_pay_commit"),
            &routed,
            &f.signer,
            &observed,
            None,
            &crate::operational::OperationalReport {
                latest_ledger: 100,
                close_time_unix: (f.now - 5000) / 1000,
                close_lag_seconds: 5,
            },
            &request,
        ));
        if request.floor.is_some() {
            let before = std::fs::read(f.store.path()).unwrap();
            for field in [
                "digest",
                "end",
                "missing_digest",
                "missing_end",
                "amount",
                "content",
                "signer",
            ] {
                let mut changed = request.clone();
                match field {
                    "digest" => changed.bindings.restriction = Some([0; 32]),
                    "end" => changed.restriction_end_ms = Some(binding.end_ms() + 1),
                    "missing_digest" => changed.bindings.restriction = None,
                    "missing_end" => changed.restriction_end_ms = None,
                    "amount" => changed.native_reservation.as_mut().unwrap().debit_stroops += 1,
                    "content" => changed.binding = f.request(2).binding,
                    "signer" => changed.bindings.signer = [0; 32],
                    _ => unreachable!(),
                }
                unread(f.store.mint_authorization(f.f.profile(), &changed));
                assert_eq!(
                    std::fs::read(f.store.path()).unwrap(),
                    before,
                    "{field} stays atomic"
                );
            }
        }
        f.store.mint_authorization(f.f.profile(), &request).unwrap();
    }
}

#[tokio::test]
#[serial_test::serial(clock)]
#[serial_test::serial]
async fn shadowed_later_rule_floor_is_neither_read_nor_checked() {
    use crate::policy_state::{
        ClassicFloorRequest, floor_rule_matches, floor_rule_minimum, read_classic_floor,
    };
    use stellar_agent_core::policy::{Decision, v1::FloorInput};

    const SHADOWED_FLOOR: i64 = 1_000_000;

    // 1. Neither first matching rule carries a floor; later matching rules for
    // both descriptors carry an unfunded floor that must be neither read nor checked.
    let f = Fixture::with_rule_specs(&[
        ("stellar_pay_commit", "allow", &[]),
        ("stellar_toolset_invoke", "allow", &[]),
        ("stellar_pay_commit", "allow", &[SHADOWED_FLOOR]),
        ("stellar_toolset_invoke", "allow", &[SHADOWED_FLOOR]),
    ]);
    let _clock = crate::clock::set_now_ms_for_test(f.now);
    let engine = f.policy.engine();
    let routed_tool = descriptor(&f.context, "stellar_pay_commit");
    let outer_tool = descriptor(&f.context, "stellar_toolset_invoke");
    assert!(!floor_rule_matches(&engine, &routed_tool));
    assert!(!floor_rule_matches(&engine, &outer_tool));
    assert_eq!(floor_rule_minimum(&engine, &routed_tool), None);
    assert_eq!(floor_rule_minimum(&engine, &outer_tool), None);

    // Without native history coverage and with an unreachable primary endpoint,
    // read_classic_floor returns Ok(None) because the shadowed floor is never read.
    let client = f.context.primary_client().unwrap();
    let source = stellar_strkey::ed25519::PublicKey(f.signer.public_key()).to_string();
    let floor_read = read_classic_floor(ClassicFloorRequest {
        client: &client,
        profile: f.f.profile(),
        store: &f.store,
        engine: &engine,
        tools: &[routed_tool.clone(), outer_tool.clone()],
        source: &source,
        trustline_assets: &[],
        deadline: crate::operational::readiness_deadline(),
        write_admitted: true,
        confirmed: None,
    })
    .await;
    assert!(
        floor_read.unwrap().is_none(),
        "a shadowed later rule floor must not trigger a floor read"
    );

    let observed = f.observed(100);
    let plain = crate::policy_view::AccountViewAdapter::new(observed.view());
    let routed = f.evaluation_with_view("stellar_pay_commit", &plain);
    let outer_eval = f.evaluation_with_view("stellar_toolset_invoke", &plain);
    assert_eq!(routed.decision, Decision::Allow);
    assert_eq!(outer_eval.decision, Decision::Allow);
    let policy_decision = f.decision(Decision::Allow);
    let policy_auth = ProtectedAuthority::from_decision(&policy_decision, None).unwrap();
    assert!(checks::check_evaluation(&engine, &routed, &policy_auth, &plain).is_ok());
    assert!(checks::check_evaluation(&engine, &outer_eval, &policy_auth, &plain).is_ok());

    let mut request = f.request(1);
    let binding = Evidence::new(&f.context, f.now + 30_000)
        .restriction()
        .bind(
            &f.context,
            CheckedConsumer::McpPay,
            &args(),
            f.now,
            &mut None,
        )
        .unwrap();
    request.bindings.restriction = Some(binding.fact_digest());
    request.restriction_end_ms = Some(binding.end_ms());
    request.floor = f
        .composed(&request, &binding, &routed, &outer_eval, 100)
        .unwrap();
    assert!(
        request.floor.is_none(),
        "shadowed later rules bind no CheckedFloor"
    );
    f.store.mint_authorization(f.f.profile(), &request).unwrap();

    // 2. First matching rules carry funded floors while later matching rules
    // carry an unfunded floor; only the first-rule maximum constrains evaluation
    // and locked mint.
    for (inner, outer, expected_min) in [
        (&[20][..], &[][..], 20_i64),
        (&[][..], &[30][..], 30_i64),
        (&[20][..], &[30][..], 30_i64),
    ] {
        for competing in [100 - 11 - expected_min, 100 - 11 - expected_min + 1] {
            let f = Fixture::with_rule_specs(&[
                ("stellar_pay_commit", "allow", inner),
                ("stellar_toolset_invoke", "allow", outer),
                ("stellar_pay_commit", "allow", &[SHADOWED_FLOOR]),
                ("stellar_toolset_invoke", "allow", &[SHADOWED_FLOOR]),
            ]);
            f.cover();
            let _clock = crate::clock::set_now_ms_for_test(f.now);
            let engine = f.policy.engine();
            let routed_tool = descriptor(&f.context, "stellar_pay_commit");
            let outer_tool = descriptor(&f.context, "stellar_toolset_invoke");
            assert_eq!(
                floor_rule_minimum(&engine, &routed_tool),
                inner.iter().copied().max().map(i128::from)
            );
            assert_eq!(
                floor_rule_minimum(&engine, &outer_tool),
                outer.iter().copied().max().map(i128::from)
            );

            let observed = f.observed(100);
            let input = FloorInput {
                observed: &observed,
                effective_reservations_stroops: 0,
            };
            let routed = f.evaluation("stellar_pay_commit", &observed);
            let outer_eval = f.evaluation("stellar_toolset_invoke", &observed);
            assert_eq!(routed.decision, Decision::Allow);
            assert_eq!(outer_eval.decision, Decision::Allow);
            let policy_decision = f.decision(Decision::Allow);
            let policy_auth = ProtectedAuthority::from_decision(&policy_decision, None).unwrap();
            assert!(checks::check_evaluation(&engine, &routed, &policy_auth, &input).is_ok());
            assert!(checks::check_evaluation(&engine, &outer_eval, &policy_auth, &input).is_ok());

            let mut request = f.request(1);
            let binding = Evidence::new(&f.context, f.now + 30_000)
                .restriction()
                .bind(
                    &f.context,
                    CheckedConsumer::McpPay,
                    &args(),
                    f.now,
                    &mut None,
                )
                .unwrap();
            request.bindings.restriction = Some(binding.fact_digest());
            request.restriction_end_ms = Some(binding.end_ms());
            request.floor = f
                .composed(&request, &binding, &routed, &outer_eval, 100)
                .unwrap();
            assert!(request.floor.is_some());

            let mut competitor = f.request(2);
            competitor.native_reservation = Some(NativeReservation {
                debit_stroops: competing,
                fee_stroops: 0,
            });
            let store = f.store.clone();
            let profile = f.f.profile().clone();
            let _race = crate::policy_state::ledger::mint_test_seam::before_next_mint(move |_| {
                store.mint_authorization(&profile, &competitor).unwrap();
            });
            let result = f.store.mint_authorization(f.f.profile(), &request);
            let after = 100 - competing - 11;
            if after >= expected_min {
                assert!(
                    result.is_ok(),
                    "first-rule floor {expected_min} admits exact equality: {result:?}"
                );
            } else {
                assert!(
                    matches!(
                        result,
                        Err(WindowStoreError::PolicyDenied { ref reason })
                            if **reason
                                == DenyReason::AccountFloorRefused {
                                    min_stroops: i128::from(expected_min),
                                    balance_after_stroops: i128::from(after),
                                }
                    ),
                    "first-rule floor {expected_min} governs locked refusal: {result:?}"
                );
            }
        }
    }
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn outer_floor_with_approval_authority_refuses_like_policy() {
    use crate::policy_state::ApprovalStatus;
    use stellar_agent_core::approval::witness::ApprovalDisposition;
    use stellar_agent_core::policy::{Decision, v1::FloorInput};
    use stellar_agent_core::protected::decision::{
        EvaluationScope, ProtectedEvaluationRequest, evaluate_protected,
    };

    let expected_floor_err = DenyReason::AccountFloorRefused {
        min_stroops: 50,
        balance_after_stroops: 49,
    };

    for (inner, outer) in [(&[][..], &[50][..]), (&[40][..], &[50][..])] {
        for rule_decision in ["allow", "require_approval"] {
            // 1. Fresh evaluation + locked mint refusal at competing exposure 40:
            // funded passes under genuine approval authority; uncovered and unfunded
            // outer floors refuse identically to policy authority, and locked mint
            // after competing exposure 40 refuses with the exact same error as policy
            // authority while leaving authenticated state and approval unconsumed.
            {
                let mut f = Fixture::with_rule_specs(&[
                    ("stellar_pay_commit", rule_decision, inner),
                    ("stellar_toolset_invoke", rule_decision, outer),
                ]);
                f.cover();
                let (proof, link) = f.retain_approval();
                let _clock = crate::clock::set_now_ms_for_test(f.now);
                let engine = f.policy.engine();
                let funded = f.observed(100);
                let funded_input = FloorInput {
                    observed: &funded,
                    effective_reservations_stroops: 0,
                };
                let decision = evaluate_protected(
                    &f.policy,
                    EvaluationScope::Classic,
                    f.now,
                    ProtectedEvaluationRequest {
                        chain_id: f.context.chain().caip2_str(),
                        tool: &descriptor(&f.context, "stellar_pay_commit"),
                        args: &args(),
                        profile: f.f.profile(),
                        value: Some(stellar_agent_core::policy::v1::value::derive_value_class(
                            "stellar_pay_commit",
                            &args(),
                        )),
                        account_view: Some(&funded_input),
                        identity_view: None,
                        counterparty_cache: None,
                        sep10_sessions: None,
                        sep45_sessions: None,
                    },
                )
                .unwrap();
                let approval_auth =
                    ProtectedAuthority::from_decision(&decision, Some(&proof)).unwrap();
                let policy_decision = f.decision(Decision::Allow);
                let policy_auth =
                    ProtectedAuthority::from_decision(&policy_decision, None).unwrap();

                let routed_funded = f.evaluation("stellar_pay_commit", &funded);
                let outer_funded = f.evaluation("stellar_toolset_invoke", &funded);
                assert!(
                    checks::check_evaluation(
                        &engine,
                        &routed_funded,
                        &approval_auth,
                        &funded_input
                    )
                    .is_ok(),
                    "{inner:?}/{outer:?} {rule_decision}: funded routed admits under approval"
                );
                assert!(
                    checks::check_evaluation(&engine, &outer_funded, &approval_auth, &funded_input)
                        .is_ok(),
                    "{inner:?}/{outer:?} {rule_decision}: funded outer admits under approval"
                );
                if rule_decision == "require_approval" {
                    assert_eq!(
                        checks::check_evaluation(
                            &engine,
                            &outer_funded,
                            &policy_auth,
                            &funded_input
                        ),
                        Err(CheckedAuthorizationError::Refused(
                            P::FreshDecisionRequiresApproval
                        ))
                    );
                }

                // Uncovered plain view refuses AccountUnread identically under approval and policy.
                let plain = crate::policy_view::AccountViewAdapter::new(funded.view());
                let approval_uncovered =
                    checks::check_evaluation(&engine, &outer_funded, &approval_auth, &plain);
                let policy_uncovered =
                    checks::check_evaluation(&engine, &outer_funded, &policy_auth, &plain);
                assert_eq!(
                    approval_uncovered,
                    Err(CheckedAuthorizationError::PolicyDenied(Box::new(
                        DenyReason::AccountUnread
                    )))
                );
                assert_eq!(approval_uncovered, policy_uncovered);

                // Balance 60 -> after 49: passes inner 40 (when present), fails outer 50.
                let unfunded = f.observed(60);
                let unfunded_input = FloorInput {
                    observed: &unfunded,
                    effective_reservations_stroops: 0,
                };
                let routed_unfunded = f.evaluation("stellar_pay_commit", &unfunded);
                let outer_unfunded = f.evaluation("stellar_toolset_invoke", &unfunded);
                assert!(
                    checks::check_evaluation(
                        &engine,
                        &routed_unfunded,
                        &approval_auth,
                        &unfunded_input
                    )
                    .is_ok(),
                    "{inner:?}/{outer:?} {rule_decision}: routed rule does not fail at balance 60"
                );
                let approval_unfunded = checks::check_evaluation(
                    &engine,
                    &outer_unfunded,
                    &approval_auth,
                    &unfunded_input,
                );
                let policy_unfunded = checks::check_evaluation(
                    &engine,
                    &outer_unfunded,
                    &policy_auth,
                    &unfunded_input,
                );
                assert_eq!(
                    approval_unfunded,
                    Err(CheckedAuthorizationError::PolicyDenied(Box::new(
                        expected_floor_err.clone()
                    ))),
                    "{inner:?}/{outer:?} {rule_decision}: approval cannot waive unfunded outer floor"
                );
                assert_eq!(
                    approval_unfunded, policy_unfunded,
                    "{inner:?}/{outer:?} {rule_decision}: approval refuses with same error as policy"
                );

                // Locked mint race at competing exposure 40: approval refuses with exact same
                // error as policy authority and leaves store and approval record unchanged.
                let ProtectedAuthority::Approval(approval) = approval_auth else {
                    unreachable!()
                };
                let binding = Evidence::new(&f.context, f.now + 30_000)
                    .restriction()
                    .bind(
                        &f.context,
                        CheckedConsumer::McpPay,
                        &args(),
                        f.now,
                        &mut None,
                    )
                    .unwrap();
                let mut approval_req = f.request(1);
                approval_req.authority = MintAuthority::Approval {
                    nonce: approval.witness().nonce().to_owned(),
                    expires_at_ms: approval.expires_at_ms(),
                };
                approval_req.bindings.authority = approval.witness().fact_digest();
                approval_req.operation = Some(link);
                approval_req.bindings.restriction = Some(binding.fact_digest());
                approval_req.restriction_end_ms = Some(binding.end_ms());
                approval_req.floor = f
                    .composed(&approval_req, &binding, &routed_funded, &outer_funded, 100)
                    .unwrap();
                assert!(approval_req.floor.is_some());

                let mut competitor = f.request(2);
                competitor.native_reservation = Some(NativeReservation {
                    debit_stroops: 40,
                    fee_stroops: 0,
                });
                let store = f.store.clone();
                let profile = f.f.profile().clone();
                let committed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
                let snapshot = committed.clone();
                let _race =
                    crate::policy_state::ledger::mint_test_seam::before_next_mint(move |_| {
                        store.mint_authorization(&profile, &competitor).unwrap();
                        *snapshot.borrow_mut() = std::fs::read(store.path()).unwrap();
                    });
                let result = f.store.mint_authorization(f.f.profile(), &approval_req);
                assert!(!committed.borrow().is_empty());
                let approval_reason = match result {
                    Err(WindowStoreError::PolicyDenied { reason }) => *reason,
                    other => panic!(
                        "{inner:?}/{outer:?} {rule_decision}: expected floor refusal, got {other:?}"
                    ),
                };
                assert_eq!(approval_reason, expected_floor_err);
                assert_eq!(
                    std::fs::read(f.store.path()).unwrap(),
                    *committed.borrow(),
                    "refused approval mint leaves authenticated store unchanged"
                );
                let record = ApprovalStatus::new(&f.store, f.f.profile())
                    .facts_by_nonce(proof.nonce())
                    .unwrap()
                    .unwrap();
                assert_eq!(
                    record.record().disposition,
                    ApprovalDisposition::Pending,
                    "refused approval mint leaves approval record unconsumed"
                );
                assert!(
                    record.record().consent.is_some(),
                    "refused approval mint retains recorded consent"
                );

                // Policy authority against the same committed exposure 40 refuses identically.
                let mut policy_req = f.request(1);
                policy_req.bindings.restriction = Some(binding.fact_digest());
                policy_req.restriction_end_ms = Some(binding.end_ms());
                policy_req.floor = f
                    .composed(&policy_req, &binding, &routed_funded, &outer_funded, 100)
                    .unwrap();
                let policy_reason = match f.store.mint_authorization(f.f.profile(), &policy_req) {
                    Err(WindowStoreError::PolicyDenied { reason }) => *reason,
                    other => panic!("expected policy floor refusal, got {other:?}"),
                };
                assert_eq!(
                    approval_reason, policy_reason,
                    "locked mint refuses approval authority with the same error as policy authority"
                );
                assert_eq!(
                    std::fs::read(f.store.path()).unwrap(),
                    *committed.borrow(),
                    "refused policy mint also leaves authenticated store unchanged"
                );
            }

            // 2. Locked mint after competing exposure 39 (exact boundary 50 == 50) admits
            // under genuine approval authority and consumes the durable approval record.
            {
                let mut f = Fixture::with_rule_specs(&[
                    ("stellar_pay_commit", rule_decision, inner),
                    ("stellar_toolset_invoke", rule_decision, outer),
                ]);
                f.cover();
                let (proof, link) = f.retain_approval();
                let _clock = crate::clock::set_now_ms_for_test(f.now);
                let observed = f.observed(100);
                let input = FloorInput {
                    observed: &observed,
                    effective_reservations_stroops: 0,
                };
                let decision = evaluate_protected(
                    &f.policy,
                    EvaluationScope::Classic,
                    f.now,
                    ProtectedEvaluationRequest {
                        chain_id: f.context.chain().caip2_str(),
                        tool: &descriptor(&f.context, "stellar_pay_commit"),
                        args: &args(),
                        profile: f.f.profile(),
                        value: Some(stellar_agent_core::policy::v1::value::derive_value_class(
                            "stellar_pay_commit",
                            &args(),
                        )),
                        account_view: Some(&input),
                        identity_view: None,
                        counterparty_cache: None,
                        sep10_sessions: None,
                        sep45_sessions: None,
                    },
                )
                .unwrap();
                let ProtectedAuthority::Approval(approval) =
                    ProtectedAuthority::from_decision(&decision, Some(&proof)).unwrap()
                else {
                    unreachable!()
                };
                let routed = f.evaluation("stellar_pay_commit", &observed);
                let outer_eval = f.evaluation("stellar_toolset_invoke", &observed);
                let binding = Evidence::new(&f.context, f.now + 30_000)
                    .restriction()
                    .bind(
                        &f.context,
                        CheckedConsumer::McpPay,
                        &args(),
                        f.now,
                        &mut None,
                    )
                    .unwrap();
                let mut request = f.request(1);
                request.authority = MintAuthority::Approval {
                    nonce: approval.witness().nonce().to_owned(),
                    expires_at_ms: approval.expires_at_ms(),
                };
                request.bindings.authority = approval.witness().fact_digest();
                request.operation = Some(link);
                request.bindings.restriction = Some(binding.fact_digest());
                request.restriction_end_ms = Some(binding.end_ms());
                request.floor = f
                    .composed(&request, &binding, &routed, &outer_eval, 100)
                    .unwrap();
                assert!(request.floor.is_some());

                let mut competitor = f.request(2);
                competitor.native_reservation = Some(NativeReservation {
                    debit_stroops: 39,
                    fee_stroops: 0,
                });
                let store = f.store.clone();
                let profile = f.f.profile().clone();
                let committed = std::rc::Rc::new(std::cell::RefCell::new(false));
                let flag = committed.clone();
                let _race =
                    crate::policy_state::ledger::mint_test_seam::before_next_mint(move |_| {
                        store.mint_authorization(&profile, &competitor).unwrap();
                        *flag.borrow_mut() = true;
                    });
                let result = f.store.mint_authorization(f.f.profile(), &request);
                assert!(*committed.borrow());
                assert!(
                    result.is_ok(),
                    "{inner:?}/{outer:?} {rule_decision}: exact equality admits: {result:?}"
                );
                let disposition = ApprovalStatus::new(&f.store, f.f.profile())
                    .facts_by_nonce(proof.nonce())
                    .unwrap()
                    .unwrap()
                    .record()
                    .disposition;
                assert_eq!(
                    disposition,
                    ApprovalDisposition::Consumed,
                    "admitted approval mint consumes its approval record"
                );
            }
        }
    }
}

fn no_floor_half_restriction(path: &str, binding_only: bool) {
    let f = Fixture::new(&[], &[]);
    let observed = f.observed(100);
    let tool = descriptor(&f.context, "stellar_pay_commit");
    let evaluation = f.evaluation("stellar_pay_commit", &observed);
    let outer = descriptor(&f.context, "stellar_toolset_invoke");
    let outer_evaluation = f.evaluation("stellar_toolset_invoke", &observed);
    let restriction = Evidence::new(&f.context, f.now + 30_000).restriction();
    let binding = restriction
        .bind(
            &f.context,
            CheckedConsumer::McpPay,
            &args(),
            f.now,
            &mut None,
        )
        .unwrap();
    let bind = |request: &MintRequest| match path {
        "singleton" => bind_floor(
            None,
            (&f.context, &f.policy, &f.signer),
            &tool,
            &evaluation,
            request,
        ),
        "classic" => bind_classic_floor(
            None,
            (&f.context, &f.policy, &f.signer),
            (&tool, &evaluation),
            None,
            None,
            request,
        ),
        "composed" => bind_classic_floor(
            None,
            (&f.context, &f.policy, &f.signer),
            (&tool, &evaluation),
            Some((&outer, &outer_evaluation)),
            Some(&binding),
            request,
        ),
        _ => unreachable!(),
    };
    let mut request = f.request(1);
    assert!(request.floor.is_none());
    assert_eq!(bind(&request), Ok(None), "both fields unset");
    request.bindings.restriction = Some(binding.fact_digest());
    request.restriction_end_ms = Some(binding.end_ms());
    assert_eq!(bind(&request), Ok(None), "both fields set");
    if binding_only {
        request.restriction_end_ms = None;
    } else {
        request.bindings.restriction = None;
    }
    let result = bind(&request).and_then(|floor| {
        request.floor = floor;
        f.store
            .mint_authorization(f.f.profile(), &request)
            .map_err(crate::checked::refusal::store_error)
    });
    assert_eq!(
        result.map(|_| ()),
        Err(CheckedAuthorizationError::PolicyDenied(Box::new(
            DenyReason::AccountUnread
        )))
    );
    assert!(
        !f.store.path().exists(),
        "no reservation or grant is persisted"
    );
    assert_eq!(
        bind(&request),
        Err(CheckedAuthorizationError::PolicyDenied(Box::new(
            DenyReason::AccountUnread
        )))
    );
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn bind_floor_without_floor_refuses_binding_without_end() {
    no_floor_half_restriction("singleton", true);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn bind_floor_without_floor_refuses_end_without_binding() {
    no_floor_half_restriction("singleton", false);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn bind_classic_floor_without_floor_refuses_binding_without_end() {
    no_floor_half_restriction("classic", true);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn bind_classic_floor_without_floor_refuses_end_without_binding() {
    no_floor_half_restriction("classic", false);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn bind_composed_classic_floor_without_floor_refuses_binding_without_end() {
    no_floor_half_restriction("composed", true);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn bind_composed_classic_floor_without_floor_refuses_end_without_binding() {
    no_floor_half_restriction("composed", false);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn checked_resolver_accounting_is_available_on_both_chains() {
    let f = Fixture::new(&[], &[]);
    super::identity_tests::classic_identity(&f.context);
    let observed = f.observed(100);
    let evaluation = f.evaluation("stellar_pay_commit", &observed);
    let request = f.request(1);
    let tool = descriptor(&f.context, "stellar_pay_commit");
    let outer = descriptor(&f.context, "stellar_toolset_invoke");
    let outer_evaluation = f.evaluation("stellar_toolset_invoke", &observed);
    let restriction = Evidence::new(&f.context, f.now + 1000).restriction();
    let binding = restriction
        .bind(
            &f.context,
            CheckedConsumer::McpPay,
            &args(),
            f.now,
            &mut None,
        )
        .unwrap();
    for (outer_pair, binding) in [
        (None, None),
        (Some((&outer, &outer_evaluation)), Some(&binding)),
        (Some((&outer, &outer_evaluation)), None),
        (None, Some(&binding)),
    ] {
        let result = bind_classic_floor(
            None,
            (&f.context, &f.policy, &f.signer),
            (&tool, &evaluation),
            outer_pair,
            binding,
            &request,
        );
        if outer_pair.is_some() == binding.is_some() {
            assert!(result.unwrap().is_none());
        } else {
            assert_eq!(
                result,
                Err(CheckedAuthorizationError::PolicyDenied(Box::new(
                    DenyReason::AccountUnread
                )))
            );
        }
    }
    assert!(
        Evidence::payment(&f.context, &args(), f.now + 1000)
            .bind(
                &f.context,
                CheckedConsumer::McpPay,
                &args(),
                f.now,
                &mut None
            )
            .is_ok()
    );
    assert!(
        bind_floor(
            None,
            (&f.context, &f.policy, &f.signer),
            &descriptor(&f.context, "stellar_pay_commit"),
            &evaluation,
            &request
        )
        .unwrap()
        .is_none()
    );
    assert!(
        CheckedFloor::for_mint(
            &f.context,
            &f.policy,
            &descriptor(&f.context, "stellar_pay_commit"),
            &evaluation,
            &f.signer,
            &observed,
            None,
            &crate::operational::OperationalReport {
                latest_ledger: 100,
                close_time_unix: (f.now - 5000) / 1000,
                close_lag_seconds: 5
            },
            &request
        )
        .unwrap()
        .is_none()
    );
    let cases = [
        (
            WindowStoreError::TotalEpochStale,
            CheckedAuthorizationError::TotalEpoch(crate::checked::TotalEpochRefusal::Stale),
        ),
        (
            WindowStoreError::AccountingInvalid,
            CheckedAuthorizationError::Accounting(AccountingRefusal::Invalid),
        ),
        (
            WindowStoreError::AccountingOverflow,
            CheckedAuthorizationError::Accounting(AccountingRefusal::Overflow),
        ),
        (
            WindowStoreError::UnlistedApprovalRequired,
            CheckedAuthorizationError::Accounting(AccountingRefusal::ApprovalRequired),
        ),
        (
            WindowStoreError::AuthorizationRefused {
                precondition: P::NotOpen,
            },
            CheckedAuthorizationError::Refused(P::NotOpen),
        ),
        (
            WindowStoreError::PolicyDenied {
                reason: Box::new(DenyReason::AccountUnread),
            },
            CheckedAuthorizationError::PolicyDenied(Box::new(DenyReason::AccountUnread)),
        ),
        (
            WindowStoreError::WriterLocked,
            CheckedAuthorizationError::Refused(P::StoreUnavailable),
        ),
        (
            WindowStoreError::Io {
                kind: std::io::ErrorKind::PermissionDenied,
            },
            CheckedAuthorizationError::Refused(P::StoreUnavailable),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(
            floor_refusal(crate::policy_state::FloorSourceError::Store(error)),
            expected
        );
    }
    assert_eq!(
        floor_refusal(crate::policy_state::FloorSourceError::Read(
            stellar_agent_core::WalletError::from(CheckedAuthorizationError::Refused(
                P::ClockUnavailable
            ))
        )),
        CheckedAuthorizationError::Refused(P::AccountUnavailable)
    );
    assert_eq!(
        invalidate_unconsumed(
            &f.store,
            &f.context,
            AuthorizationId::from_bytes([99; 32]),
            InvalidationStage::SignRefused
        ),
        Err(CheckedAuthorizationError::Refused(P::UnknownAuthorization))
    );
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn composed_floor_rechecks_locked_exposure_atomically() {
    for (inner, outer) in [
        (&[50][..], &[][..]),
        (&[][..], &[50][..]),
        (&[40][..], &[50][..]),
        (&[50][..], &[40][..]),
    ] {
        for competing in [39, 40] {
            let f = Fixture::new(inner, outer);
            f.cover();
            let _clock = crate::clock::set_now_ms_for_test(f.now);
            let mut request = f.request(1);
            let binding = Evidence::new(&f.context, f.now + 30_000)
                .restriction()
                .bind(
                    &f.context,
                    CheckedConsumer::McpPay,
                    &args(),
                    f.now,
                    &mut None,
                )
                .unwrap();
            request.bindings.restriction = Some(binding.fact_digest());
            request.restriction_end_ms = Some(binding.end_ms());
            let observed = f.observed(100);
            let routed = f.evaluation("stellar_pay_commit", &observed);
            let outer = f.evaluation("stellar_toolset_invoke", &observed);
            request.floor = f
                .composed(&request, &binding, &routed, &outer, 100)
                .unwrap();
            let mut competitor = f.request(2);
            competitor.native_reservation = Some(NativeReservation {
                debit_stroops: competing,
                fee_stroops: 0,
            });
            let store = f.store.clone();
            let profile = f.f.profile().clone();
            let committed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let snapshot = committed.clone();
            let _race = crate::policy_state::ledger::mint_test_seam::before_next_mint(move |_| {
                store.mint_authorization(&profile, &competitor).unwrap();
                *snapshot.borrow_mut() = std::fs::read(store.path()).unwrap();
            });
            let result = f.store.mint_authorization(f.f.profile(), &request);
            if competing == 39 {
                assert!(result.is_ok(), "exact equality: {result:?}");
            } else {
                assert!(
                    matches!(result,Err(WindowStoreError::PolicyDenied {ref reason}) if **reason == DenyReason::AccountFloorRefused{min_stroops:50,balance_after_stroops:49}),
                    "{result:?}"
                );
                assert_eq!(
                    std::fs::read(f.store.path()).unwrap(),
                    *committed.borrow(),
                    "loser makes no authenticated change"
                );
            }
            assert!(
                !committed.borrow().is_empty(),
                "the competitor committed before the lock"
            );
        }
    }
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn resolver_lifetime_and_restriction_ownership_do_not_extend() {
    for cap in [
        "ttl",
        "authority",
        "deadline",
        "restriction",
        "equal",
        "zero",
        "ended",
        "overflow",
    ] {
        let f = Fixture::new(&[], &[]);
        let _clock = crate::clock::set_now_ms_for_test(f.now);
        let mut request = f.request(1);
        let end = f.now + 1000;
        match cap {
            "ttl" => request.authorization_ttl_ms = 1000,
            "authority" => {
                if let MintAuthority::Policy(ref mut authority) = request.authority {
                    authority.governing_until_ms = end;
                }
            }
            "deadline" => request.chain_deadline_ms = Some(end),
            "restriction" => request.restriction_end_ms = Some(end),
            "equal" => {
                request.chain_deadline_ms = Some(end);
                request.restriction_end_ms = Some(end);
                request.authorization_ttl_ms = 1000;
            }
            "zero" => request.authorization_ttl_ms = 0,
            "ended" => request.restriction_end_ms = Some(f.now),
            "overflow" => request.authorization_ttl_ms = u64::MAX,
            _ => unreachable!(),
        }
        request.bindings.restriction = request.restriction_end_ms.map(|_| [0x91; 32]);
        let result = f.store.mint_authorization(f.f.profile(), &request);
        if matches!(cap, "zero" | "ended" | "overflow") {
            assert!(
                matches!(
                    result,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: P::LifetimeInvalid
                    })
                ),
                "{cap}: {result:?}"
            );
        } else {
            assert_eq!(result.unwrap().expires_at_ms, end, "{cap}");
        }
    }
    let f = Fixture::new(&[], &[]);
    let evidence = Evidence::new(&f.context, f.now + 1000);
    let releases = evidence.releases.clone();
    let restriction = evidence.restriction();
    let first = restriction
        .bind(
            &f.context,
            CheckedConsumer::McpPay,
            &args(),
            f.now,
            &mut None,
        )
        .unwrap();
    let next = restriction
        .bind(
            &f.context,
            CheckedConsumer::McpPay,
            &args(),
            f.now + 999,
            &mut None,
        )
        .unwrap();
    assert_eq!(first, next, "rebinding cannot renew a grant");
    assert_eq!(
        releases.load(Ordering::SeqCst),
        0,
        "binding only borrows evidence"
    );
    assert_eq!(
        restriction.bind(
            &f.context,
            CheckedConsumer::McpPay,
            &args(),
            f.now + 1000,
            &mut None
        ),
        Err(CheckedAuthorizationError::Refused(P::ToolsetGrantExpired))
    );
    drop(restriction);
    assert_eq!(releases.load(Ordering::SeqCst), 1);
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn checked_invalidation_preserves_claims_and_primary_refusal() {
    for (stage, reason) in [
        (InvalidationStage::SignerUnavailable, "signer_unavailable"),
        (InvalidationStage::SignRefused, "sign_refused"),
        (InvalidationStage::PreSendRefused, "pre_send_refused"),
        (InvalidationStage::SubmitGateRefused, "submit_gate_refused"),
        (
            InvalidationStage::IntentPreTransmitRefused,
            "intent_pre_transmit_refused",
        ),
        (
            InvalidationStage::IntentConsumeRefused,
            "intent_consume_refused",
        ),
        (
            InvalidationStage::PayloadReleaseRefused,
            "payload_release_refused",
        ),
        (InvalidationStage::ConsumeRefused, "consume_refused"),
    ] {
        let f = Fixture::new(&[], &[]);
        let clock = crate::clock::set_now_ms_for_test(f.now);
        let mut request = f.request(1);
        request.holds = crate::checked::holds::size_evaluated_holds(
            &f.policy.engine(),
            f.f.profile(),
            (
                &descriptor(&f.context, "stellar_pay_commit"),
                &f.evaluation("stellar_pay_commit", &f.observed(100)),
            ),
            None,
            f.now,
        )
        .unwrap();
        assert!(!request.holds.is_empty());
        let minted = f.store.mint_authorization(f.f.profile(), &request).unwrap();
        let mut other_request = f.request(2);
        other_request.holds = request.holds.clone();
        let other = f
            .store
            .mint_authorization(f.f.profile(), &other_request)
            .unwrap();
        assert_eq!(stage.reason(), reason);
        invalidate_unconsumed(&f.store, &f.context, minted.id, stage).unwrap();
        let bytes = std::fs::read(f.store.path()).unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
        assert_eq!(
            wire["holds"].as_array().unwrap().len(),
            other_request.holds.len(),
            "only the target's holds disappear"
        );
        let reopened = PersistedWindowStore::at_path(f.store.path().to_owned());
        assert_eq!(
            reopened
                .open_authorizations(f.f.profile(), f.now)
                .unwrap()
                .len(),
            1
        );
        assert!(String::from_utf8_lossy(&bytes).contains(reason));
        assert_eq!(
            invalidate_unconsumed(&f.store, &f.context, minted.id, stage),
            Err(CheckedAuthorizationError::Refused(P::NotOpen))
        );
        invalidate_after_refused_consume(&f.store, &f.context, minted.id);
        invalidate_after_refused_consume(
            &f.store,
            &f.context,
            AuthorizationId::from_bytes([99; 32]),
        );
        assert_eq!(std::fs::read(f.store.path()).unwrap(), bytes);
        clock.set(other.expires_at_ms);
        assert_eq!(
            invalidate_unconsumed(&f.store, &f.context, other.id, stage),
            Err(CheckedAuthorizationError::Refused(P::NotOpen))
        );
        let expired = std::fs::read(f.store.path()).unwrap();
        assert_ne!(bytes, expired, "an independent expiry sweep commits");
        let mut malformed = f.f.profile().clone();
        malformed.network_passphrase = "unsupported network".into();
        assert!(matches!(
            f.store
                .invalidate_authorization(&malformed, minted.id, reason),
            Err(WindowStoreError::ChainUnverifiable)
        ));
    }
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn checked_invalidation_retains_claimed_holds_and_warns_once() {
    let f = Fixture::new(&[], &[]);
    let _clock = crate::clock::set_now_ms_for_test(f.now);
    let mut request = f.request(1);
    request.holds = crate::checked::holds::size_evaluated_holds(
        &f.policy.engine(),
        f.f.profile(),
        (
            &descriptor(&f.context, "stellar_pay_commit"),
            &f.evaluation("stellar_pay_commit", &f.observed(100)),
        ),
        None,
        f.now,
    )
    .unwrap();
    let audit_key = &f.f.profile().audit_log_hash_chain_key_id;
    crate::keyring::load_or_mint_secret_32(audit_key).unwrap();
    let audit =
        crate::checked::audit_readiness::audit_readiness(f.f.profile(), f.f.name()).unwrap();
    request.bindings.audit = audit.fact_digest();
    let minted = f.store.mint_authorization(f.f.profile(), &request).unwrap();
    let id = minted.id;
    // Existing shared Header assembly supplies the store claim from this data-level mint.
    let header = crate::checked::authorization::Header::assemble(
        &f.context,
        &f.store,
        &request,
        minted,
        None,
        crate::checked::authorization::SignerBinding {
            public_key: f.signer.public_key(),
            role: crate::checked::SignerRole::AgentSigner,
        },
        [0; 32],
        None,
        audit,
    )
    .unwrap();
    header.claim().unwrap();
    let before = std::fs::read(f.store.path()).unwrap();
    assert_eq!(
        invalidate_unconsumed(&f.store, &f.context, id, InvalidationStage::SignRefused),
        Err(CheckedAuthorizationError::Refused(P::NotOpen))
    );
    assert_eq!(std::fs::read(f.store.path()).unwrap(), before);
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
    invalidate_after_refused_consume(&f.store, &f.context, id);
    invalidate_after_refused_consume(&f.store, &f.context, AuthorizationId::from_bytes([99; 32]));
    assert!(capture.seen().is_empty());
    let obstacle = f.f.home().join("not-a-directory");
    std::fs::write(&obstacle, b"occupied").unwrap();
    let unavailable = PersistedWindowStore::at_path(obstacle.join("window"));
    invalidate_after_refused_consume(&unavailable, &f.context, id);
    let warnings = capture.seen();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    for (field, expected) in [
        ("message", "protected authorization cleanup failed"),
        ("path", "consume_message_sign"),
        ("precondition", "store_unavailable"),
    ] {
        assert_eq!(warnings[0][field].trim_matches('"'), expected);
    }
    assert_eq!(
        std::fs::read(f.store.path()).unwrap(),
        before,
        "claimed obligations survive failed cleanup"
    );
}

#[test]
#[serial_test::serial(clock)]
#[serial_test::serial]
fn composed_floor_rejects_foreign_scope_and_bad_observation() {
    use stellar_agent_core::policy::v1::ObservedAccount;
    let f = Fixture::new(&[20], &[30]);
    f.cover();
    let _clock = crate::clock::set_now_ms_for_test(f.now);
    let mut request = f.request(1);
    let restriction = Evidence::new(&f.context, f.now + 30_000).restriction();
    let binding = restriction
        .bind(
            &f.context,
            CheckedConsumer::McpPay,
            &args(),
            f.now,
            &mut None,
        )
        .unwrap();
    request.bindings.restriction = Some(binding.fact_digest());
    request.restriction_end_ms = Some(binding.end_ms());
    let observed = f.observed(100);
    let inner = f.evaluation("stellar_pay_commit", &observed);
    let outer = f.evaluation("stellar_toolset_invoke", &observed);
    let routed_tool = descriptor(&f.context, "stellar_pay_commit");
    let outer_tool = descriptor(&f.context, "stellar_toolset_invoke");
    let readiness = crate::operational::OperationalReport {
        latest_ledger: 100,
        close_time_unix: (f.now - 5000) / 1000,
        close_lag_seconds: 5,
    };
    let bind = |tool: &stellar_agent_core::policy::ToolDescriptor,
                observed: &ObservedAccount<crate::account::AccountView>,
                readiness: &crate::operational::OperationalReport,
                request: &MintRequest| {
        CheckedFloor::for_restricted_mint(
            &f.context,
            &f.policy,
            (&routed_tool, &inner),
            (tool, &outer),
            &binding,
            &f.signer,
            observed,
            None,
            readiness,
            request,
        )
    };
    for wrong in ["name", "chain"] {
        let mut tool = outer_tool.clone();
        if wrong == "name" {
            tool.name = "stellar_pay".into();
        } else {
            tool.chain_id = "stellar:mainnet".into();
        }
        unread(bind(&tool, &observed, &readiness, &request));
    }
    for wrong in ["ledger", "close", "source", "overflow"] {
        let mut view = observed.view().clone();
        if wrong == "source" {
            view.account_id = ALLOWED_DESTINATION.into();
        }
        let changed = ObservedAccount::new(
            view,
            if wrong == "ledger" { 99 } else { 100 },
            f.now,
            if wrong == "close" { 0 } else { f.now - 5000 },
        );
        let readiness = crate::operational::OperationalReport {
            latest_ledger: 100,
            close_time_unix: if wrong == "overflow" {
                u64::MAX
            } else {
                (f.now - 5000) / 1000
            },
            close_lag_seconds: 5,
        };
        unread(bind(&outer_tool, &changed, &readiness, &request));
    }
    for wrong in [
        "policy",
        "sequence",
        "signer",
        "missing_amount",
        "negative_debit",
        "negative_fee",
    ] {
        let mut changed = request.clone();
        match wrong {
            "policy" => changed.policy_digest = [0; 32],
            "sequence" => changed.policy_sequence += 1,
            "signer" => changed.bindings.signer = [0; 32],
            "missing_amount" => changed.native_reservation = None,
            "negative_debit" => changed.native_reservation.as_mut().unwrap().debit_stroops = -1,
            "negative_fee" => changed.native_reservation.as_mut().unwrap().fee_stroops = -1,
            _ => unreachable!(),
        }
        let result = bind(&outer_tool, &observed, &readiness, &changed);
        if wrong.starts_with("negative") {
            assert!(matches!(result, Err(WindowStoreError::AccountingInvalid)));
        } else {
            unread(result);
        }
    }
    let before = std::fs::read(f.store.path()).unwrap();
    for future in [true, false] {
        let age =
            stellar_agent_core::policy::v1::criteria::balance_floor::MAX_OBSERVATION_AGE_MS + 1;
        let seen = if future { f.now + 1 } else { f.now - age };
        let changed = ObservedAccount::new(observed.view().clone(), 100, seen, f.now - 5000);
        request.floor = bind(&outer_tool, &changed, &readiness, &request).unwrap();
        let result = f.store.mint_authorization(f.f.profile(), &request);
        if future {
            unread(result);
        } else {
            assert!(
                matches!(result, Err(WindowStoreError::PolicyDenied { reason }) if *reason == DenyReason::AccountStale { age_ms: age })
            );
        }
        assert_eq!(std::fs::read(f.store.path()).unwrap(), before);
    }
    let foreign = ProtectedConsentFixture::on_chain("foreign-accounting", Caip2::Testnet);
    let context = checked(&foreign);
    let other = Evidence::new(&context, binding.end_ms())
        .restriction()
        .bind(&context, CheckedConsumer::McpPay, &args(), f.now, &mut None)
        .unwrap();
    request.bindings.restriction = Some(other.fact_digest());
    unread(CheckedFloor::for_restricted_mint(
        &f.context,
        &f.policy,
        (&routed_tool, &inner),
        (&outer_tool, &outer),
        &other,
        &f.signer,
        &observed,
        None,
        &readiness,
        &request,
    ));
}

#[test]
#[serial_test::serial]
fn checked_accounting_reporting_preserves_result_and_fields() {
    let (capture, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
    let error = CheckedAuthorizationError::Refused(P::ClockUnavailable);
    assert_eq!(
        report_detail::<()>("accounting-test", Err(error.clone()), Some("bound detail")),
        Err(error)
    );
    let warnings = capture.seen();
    assert_eq!(warnings.len(), 1);
    for (field, expected) in [
        ("message", "protected authorization refused"),
        ("path", "accounting-test"),
        ("precondition", "clock_unavailable"),
        ("detail", "bound detail"),
    ] {
        assert_eq!(warnings[0][field].trim_matches('"'), expected);
    }
    let policy = CheckedAuthorizationError::PolicyDenied(Box::new(DenyReason::AccountUnread));
    assert_eq!(
        report::<()>("accounting-test", Err(policy.clone())),
        Err(policy)
    );
    assert_eq!(report("accounting-test", Ok(123)), Ok(123));
    assert_eq!(
        capture.seen().len(),
        1,
        "success and policy denials add no refusal log"
    );
}
