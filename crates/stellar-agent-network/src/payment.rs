//! Classic payment inputs, observations and execution.

use std::ops::ControlFlow;
use stellar_agent_core::{
    StellarAmount,
    approval::IntentPayload,
    cross_check::{CrossCheckValue, ThresholdSet},
    envelope::Envelope,
    envelope_decode::{
        ClassicMemo, EnvelopeDecodeError, MemoKind, decode_pay_envelope, payment_memo_shape,
    },
    error::{NetworkError, ValidationError, WalletError},
    mainnet::verified_policy::VerifiedPolicy,
    payment_accounts::PaymentAccount,
    policy::{
        PolicyEngine,
        v1::{AccountIdentityView, AccountReservesView, PolicyEngineV1, ValueEffects},
    },
    profile::{Profile, ProtectionRequirements, loader::ProfileOrigin, schema::PolicyEngineKind},
};
use stellar_xdr::Memo;

use crate::{
    AccountView, Asset, CLASSIC_SINGLE_OPERATION_COUNT, CheckedChain, CheckedWriteContext,
    ClassicFeeChoice, ClassicFeeSelection, NetworkContext, Signer, StellarRpcClient,
    SubmissionResult, SubmissionSignerKind,
    builder::ClassicOpBuilder,
    check_built_fee_cap, check_classic_fee_cap,
    counterparty::{CounterpartyCacheSnapshot, resolver_for_profile},
    cross_check::{
        AccountObservation, CrossCheckOutcome, DestinationObservation, MemoObservation,
        PayWitnessInputs, TrustlineObservation, obtain_classic_witness,
        obtain_classic_witness_bound,
    },
    fees::{
        check_classic_fee_cap_signed, default_classic_fee, effective_classic_fee_cap,
        parse_classic_fee_choice, resolve_classic_fee_selection,
    },
    operation_entry::{
        IdentityFacts, entry_business_id, envelope_facts, intent_asset,
        preparation::{
            Bound, ClassicStart, RebuildInputs, Signing, Staging, bind_signing, classic_start,
            mainnet_business_id,
        },
    },
    operational::{
        OperationalReport, operational_check, read_within_readiness_deadline, readiness_deadline,
    },
    policy_state::{
        FloorRequest, FloorSource, OperationKind, OperationTool, OperationView, read_floor_source,
    },
    policy_view::{
        AccountViewAdapter, LoadedPolicyEngine, MainnetEvaluation, MainnetPolicy, pay_policy_args,
        with_total_fee,
    },
    signing::envelope_signing::{attach_signature, check_envelope_address_forms},
    submission_flow::{
        SubmitRecord, build_recorder, observe_and_refresh_intents, observe_intents,
        reconcile_open_reservations, settlement_oracle_in,
    },
    submission_record::record_unavailable,
};

/// Borrowed payment terms. Supplied envelopes carry their own value facts.
pub struct Payment<'a> {
    /// Stage selected by the command.
    pub mode: Mode<'a>,
    /// Required for protected execution and echoed on standard testnet.
    pub business_id: Option<&'a str>,
    /// Source for assembly.
    pub source: Option<&'a str>,
    /// Complete G or M destination.
    pub destination: &'a str,
    /// Quantity including its unit.
    pub amount: &'a str,
    /// Original asset spelling for policy.
    pub asset: &'a str,
    /// Explicit bid or percentile.
    pub fee: Option<&'a str>,
    /// Text memo.
    pub memo_text: Option<&'a str>,
    /// Numeric memo.
    pub memo_id: Option<u64>,
    /// Hash memo in hex.
    pub memo_hash_hex: Option<&'a str>,
    /// Return hash memo in hex.
    pub memo_return_hex: Option<&'a str>,
}

/// An unsigned payment with its primary observations.
#[derive(Debug)]
pub struct BuiltPaymentEnvelope {
    /// Unsigned transaction.
    pub envelope_xdr: String,
    /// Memo in policy form.
    memo: ClassicMemo,
    /// Bid and selection label.
    pub fee_selection: ClassicFeeSelection,
    /// Bid source before selection.
    fee_choice: ClassicFeeChoice,
    /// Debit asset.
    asset: Asset,
    /// Observed memo requirement.
    memo_observation: MemoObservation,
    /// Debit in base units.
    amount_stroops: i64,
    /// Source supplying the sequence.
    source_account_view: AccountView,
    /// Destination identity if present.
    dest_account_view: Option<AccountView>,
}

/// Inputs validated before fee selection.
#[derive(Debug)]
pub struct BuildInputs<'a> {
    /// The `--source` account.
    source: &'a str,
    /// The parsed `--fee` choice.
    fee_choice: ClassicFeeChoice,
    /// The parsed payment asset.
    asset: Asset,
    /// The amount validated against the asset's unit.
    amount: StellarAmount,
}

impl<'a> Payment<'a> {
    /// Parses the asset and its quantity together.
    ///
    /// # Errors
    /// Refuses invalid assets and missing or mismatched units.
    pub fn parse_asset_and_amount(&self) -> Result<(Asset, StellarAmount), WalletError> {
        let asset = Asset::parse(self.asset)?;
        let amount = asset
            .parse_amount(self.amount)
            .map_err(|error| match error {
                WalletError::Validation(ValidationError::AmountUnitMismatch {
                    expected, ..
                }) => WalletError::Validation(ValidationError::AmountUnitMismatch {
                    field: "--amount".into(),
                    expected,
                }),
                _ => WalletError::Validation(ValidationError::AmountMalformed {
                    field: "--amount".into(),
                }),
            })?;
        Ok((asset, amount))
    }

    /// Checks the source and parses the bid at the mode's input boundary.
    ///
    /// # Errors
    /// Refuses a missing source or invalid bid.
    pub fn build_inputs(
        &self,
        asset: Asset,
        amount: StellarAmount,
    ) -> Result<BuildInputs<'a>, WalletError> {
        let source = self.source.ok_or_else(|| {
            WalletError::Validation(ValidationError::address_check(
                "--source is required for building a transaction",
            ))
        })?;
        let fee_choice = parse_classic_fee_choice(self.fee)?;
        Ok(BuildInputs {
            source,
            fee_choice,
            asset,
            amount,
        })
    }

    /// Parses the memo for both XDR and policy.
    ///
    /// # Errors
    /// Refuses invalid lengths, encoding and control characters.
    pub fn parse_memo(&self) -> Result<(Memo, ClassicMemo), WalletError> {
        crate::memo::parse_memo_with_fact(
            self.memo_text,
            self.memo_id,
            self.memo_hash_hex,
            self.memo_return_hex,
        )
    }

    /// On a contract recipient, amount errors take precedence.
    fn contract_destination_refusal(&self) -> Result<(), WalletError> {
        let memo = self.memo_text.is_some()
            || self.memo_id.is_some()
            || self.memo_hash_hex.is_some()
            || self.memo_return_hex.is_some();
        stellar_agent_core::sac_payment::refuse_contract_destination(self.destination, memo)
            .map_err(|reason| self.parse_asset_and_amount().err().unwrap_or(reason.into()))
    }

    /// Assembles a single payment and reads the destination for policy.
    ///
    /// # Errors
    /// Propagates fee, account, memo, deadline and assembly refusals.
    pub async fn build_unsigned_envelope(
        &self,
        client: &StellarRpcClient,
        context: &NetworkContext,
        profile: &Profile,
        inputs: BuildInputs<'_>,
        readiness_deadline: Option<tokio::time::Instant>,
    ) -> Result<BuiltPaymentEnvelope, WalletError> {
        let BuildInputs {
            source,
            fee_choice,
            asset,
            amount,
        } = inputs;
        let fee_selection =
            resolve_classic_fee_selection(client, default_classic_fee(profile), fee_choice).await?;

        let source_read = crate::fetch_account(client, source, &[]);
        let source_account = match readiness_deadline {
            Some(deadline) => read_within_readiness_deadline(deadline, source_read).await?,
            None => source_read.await?,
        };

        let (memo, memo_fact) = self.parse_memo()?;
        let memo_present = !matches!(memo, Memo::None);

        let memo_observation =
            crate::sep29::check_memo_required(client, self.destination, memo_present).await?;

        let mut builder = ClassicOpBuilder::new(
            source,
            source_account.sequence_number,
            context.network_passphrase(),
            fee_selection.per_op_stroops,
        );

        builder.payment(self.destination, amount, &asset)?;
        builder.memo(&memo)?;

        builder.with_protection_deadline(profile.protection_requirements())?;
        let envelope_xdr = builder.build()?;

        let dest_account_view = read_destination(client, self.destination).await?;

        Ok(BuiltPaymentEnvelope {
            envelope_xdr,
            memo: memo_fact,
            fee_selection,
            fee_choice,
            asset,
            memo_observation,
            amount_stroops: amount.as_stroops(),
            source_account_view: source_account,
            dest_account_view,
        })
    }
}

/// Only an absent account can be presented to the witness as missing.
async fn read_destination(
    client: &StellarRpcClient,
    destination: &str,
) -> Result<Option<AccountView>, WalletError> {
    match crate::fetch_account(client, &payment_account_address(destination), &[]).await {
        Ok(view) => Ok(Some(view)),
        Err(WalletError::Network(NetworkError::AccountNotFound { .. })) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Account reads and witnesses address the G account underlying an M destination.
///
/// Input that is neither G nor M passes unchanged, so the read refuses it.
fn payment_account_address(destination: &str) -> String {
    PaymentAccount::parse(destination).map_or_else(
        |_| destination.to_owned(),
        |address| address.base_account().to_owned(),
    )
}

/// Primary facts used for the independent read.
struct PaymentObservations<'a> {
    /// The source account view the build or the staged gate read.
    source_view: &'a AccountView,
    /// The destination as built; the witness observes its G base account.
    destination: &'a str,
    /// The destination view, `None` when the destination does not exist.
    dest_view: Option<&'a AccountView>,
    /// The SEP-29 observation.
    memo: MemoObservation,
    /// The asset the source sends.
    asset: &'a Asset,
    /// The source debit in the send asset's base units.
    amount_stroops: i64,
}

async fn witness_payment(
    client: &StellarRpcClient,
    context: &NetworkContext,
    profile: &Profile,
    observed: PaymentObservations<'_>,
    tool: &'static str,
) -> Result<CrossCheckOutcome, WalletError> {
    let witness = payment_witness_inputs(client, observed).await?;
    obtain_classic_witness(
        profile,
        context,
        CrossCheckValue::Amount {
            asset: &witness.asset,
            base_units: witness.base_units,
        },
        witness.inputs,
        tool,
    )
    .await
}

/// What a payment's witness is valued on and compares.
struct PaymentWitness {
    /// The send asset.
    asset: stellar_agent_core::asset_id::CanonicalAsset,
    /// The source debit in the send asset's base units.
    base_units: i128,
    /// The primary observations the oracle compares.
    inputs: PayWitnessInputs,
}

async fn payment_witness_inputs(
    client: &StellarRpcClient,
    observed: PaymentObservations<'_>,
) -> Result<PaymentWitness, WalletError> {
    let asset = observed.asset.to_canonical()?;
    let source = AccountObservation::from_view(observed.source_view)?;
    let trustline = TrustlineObservation::read_send_asset(
        client,
        &observed.source_view.account_id,
        observed.asset,
    )
    .await?;
    Ok(PaymentWitness {
        asset,
        base_units: i128::from(observed.amount_stroops),
        inputs: PayWitnessInputs {
            source,
            destination: DestinationObservation::from_view(
                &payment_account_address(observed.destination),
                observed.dest_view,
            ),
            memo: observed.memo,
            trustline,
        },
    })
}

/// Only full execution is available on a protected profile.
#[derive(Clone, Copy)]
pub enum Mode<'a> {
    /// Build, sign and submit.
    Full,
    /// Return the unsigned transaction.
    Build,
    /// Sign a supplied transaction.
    Sign(&'a str),
    /// Submit a signed transaction.
    Submit(&'a str),
}

/// The payment facts returned to the caller for display.
pub struct PaymentResult {
    /// The last envelope produced or sent.
    pub envelope_xdr: String,
    /// The bid selected during assembly.
    pub fee: Option<ClassicFeeSelection>,
    /// Independent observation, when applicable.
    pub cross_check: Option<CrossCheckOutcome>,
    /// Transport result for a submission.
    pub submitted: Option<SubmissionResult>,
}

/// Preserves surface diagnostics and signed transaction recovery data.
pub enum PaymentError {
    /// A refusal before submission.
    Wallet(WalletError),
    /// A refusal rendered by the caller's policy or presence adapter.
    Refusal(Envelope<()>),
    /// The transaction for which the caller must render recovery details.
    Submission(WalletError, String),
}

impl From<WalletError> for PaymentError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl From<Envelope<()>> for PaymentError {
    fn from(error: Envelope<()>) -> Self {
        Self::Refusal(error)
    }
}

/// Probes the primary before the first payment read.
///
/// # Errors
/// Returns endpoint identity, protocol and readiness refusals.
pub async fn checked_client(
    context: &NetworkContext,
    requirements: ProtectionRequirements,
) -> Result<StellarRpcClient, WalletError> {
    let client = context.primary_client()?;
    client
        .probe_endpoint(
            requirements,
            tokio::time::Instant::now() + crate::PRE_SEND_BUDGET,
        )
        .await?;
    operational_check(&client, readiness_deadline()).await?;
    Ok(client)
}

fn payment_time() -> Result<u64, Envelope<()>> {
    stellar_agent_core::timefmt::now_unix_ms()
        .map_err(|e| Envelope::err_raw("wallet.clock_error", e.to_string()))
}

impl BuiltPaymentEnvelope {
    fn observed<'a>(&'a self, destination: &'a str) -> PaymentObservations<'a> {
        PaymentObservations {
            source_view: &self.source_account_view,
            dest_view: self.dest_account_view.as_ref(),
            asset: &self.asset,
            amount_stroops: self.amount_stroops,
            memo: self.memo_observation,
            destination,
        }
    }

    fn facts(&self, payment: &Payment<'_>, fee: u32) -> serde_json::Value {
        let mut args = with_total_fee(
            pay_policy_args(self.amount_stroops, payment.asset, payment.destination),
            fee,
        );
        self.memo.insert_policy_fields(&mut args);
        args
    }
}

/// A payment uses one loaded profile, endpoint selection and store namespace.
pub struct PaymentSession<'a> {
    /// Loaded profile.
    pub profile: &'a Profile,
    /// Resolved store name.
    pub name: &'a str,
    /// Determines audit acquisition.
    pub origin: ProfileOrigin,
    /// Endpoint selection after flag validation.
    pub context: &'a NetworkContext,
    /// Send and poll budget.
    pub timeout: std::time::Duration,
}

/// The surface policy adapter handles ordinary approval and error wording.
pub type PayGate = fn(
    &dyn PolicyEngine,
    &Profile,
    &'static str,
    Result<serde_json::Value, EnvelopeDecodeError>,
    Option<&dyn AccountReservesView>,
    Option<(&dyn AccountIdentityView, Option<&CounterpartyCacheSnapshot>)>,
) -> Result<Option<ValueEffects>, Envelope<()>>;

impl PaymentSession<'_> {
    async fn evaluate(
        &self,
        loaded: &LoadedPolicyEngine,
        tool: &'static str,
        args: serde_json::Value,
        accounts: (&StellarRpcClient, &AccountView, Option<&AccountView>),
        gate: PayGate,
    ) -> Result<Option<ValueEffects>, PaymentError> {
        let (client, source, destination) = accounts;
        let floor = read_floor_source(
            loaded.v1.as_deref(),
            FloorRequest {
                client,
                profile: self.profile,
                profile_name: self.name,
                chain_id: self.profile.chain_id.caip2_str(),
                tool_name: tool,
                source: &source.account_id,
                trustline_assets: &[],
            },
        )
        .await?;
        let cache = if loaded.v1.is_some()
            && destination
                .and_then(|view| view.home_domain.as_ref())
                .is_some()
        {
            CounterpartyCacheSnapshot::from_resolver(&*resolver_for_profile(self.profile))
                .await
                .ok()
        } else {
            None
        };
        let identity = destination.map(AccountViewAdapter::new);
        Ok(gate(
            loaded.engine.as_ref(),
            self.profile,
            tool,
            Ok(args),
            Some(FloorSource::view_or(
                floor.as_ref(),
                &AccountViewAdapter::new(source),
            )),
            identity
                .as_ref()
                .map(|view| (view as &dyn AccountIdentityView, cache.as_ref())),
        )?)
    }

    /// Checks a supplied envelope. Opaque signing makes no endpoint request.
    ///
    /// # Errors
    /// Refuses unreadable accounts, stale window state, policy denials and failed witnesses.
    pub async fn supplied(
        &self,
        loaded: &LoadedPolicyEngine,
        sending: Option<&StellarRpcClient>,
        xdr: &str,
        gate: PayGate,
    ) -> Result<(Option<ValueEffects>, Option<CrossCheckOutcome>), PaymentError> {
        const TOOL: &str = "stellar_pay_commit";
        let decoded = decode_pay_envelope(xdr);
        let local;
        let accounts = match decoded {
            Ok(payment) => {
                let client = match sending {
                    Some(client) => client,
                    None => {
                        local =
                            checked_client(self.context, self.profile.protection_requirements())
                                .await?;
                        &local
                    }
                };
                let source = crate::fetch_account(client, &payment.source, &[]).await?;
                let destination = read_destination(client, &payment.destination).await?;
                Ok((payment, client, source, destination))
            }
            Err(e) => Err(e),
        };
        observe_and_refresh_intents(self.profile, self.name, loaded.engine.as_ref())
            .await
            .map_err(|error| {
                Envelope::err_raw(
                    if error.chain_validation_error().is_some() {
                        error.submission_code()
                    } else {
                        "policy.engine_unavailable"
                    },
                    error.to_string(),
                )
            })?;
        let (payment, client, source, destination) = match accounts {
            Ok(data) => data,
            Err(error) => {
                return Ok((
                    gate(
                        loaded.engine.as_ref(),
                        self.profile,
                        TOOL,
                        Err(error),
                        None,
                        None,
                    )?,
                    None,
                ));
            }
        };
        let effects = self
            .evaluate(
                loaded,
                TOOL,
                payment.args,
                (client, &source, destination.as_ref()),
                gate,
            )
            .await?;
        let asset = Asset::parse(&payment.asset)?;
        check_classic_fee_cap(
            payment.total_fee_stroops / CLASSIC_SINGLE_OPERATION_COUNT,
            stellar_agent_core::error::FeeSource::Envelope,
            self.profile,
        )?;
        let shape = payment_memo_shape(xdr, TOOL).map_err(|e| {
            WalletError::Protocol(stellar_agent_core::error::ProtocolError::XdrCodecFailed {
                detail: e.to_string(),
            })
        })?;
        let memo = if shape.memo == MemoKind::None && !shape.destination_muxed {
            crate::sep29::check_memo_required(client, &payment.destination, false).await?
        } else {
            MemoObservation::NotRead
        };
        let witness = witness_payment(
            client,
            self.context,
            self.profile,
            PaymentObservations {
                source_view: &source,
                dest_view: destination.as_ref(),
                destination: &payment.destination,
                asset: &asset,
                memo,
                amount_stroops: payment.amount_stroops,
            },
            TOOL,
        )
        .await?;
        Ok((effects, Some(witness)))
    }

    /// The caller must enforce the halt marker (except ordinary build-only),
    /// the protected testnet write latch, the mainnet refusal in builds without
    /// `mainnet-write` and endpoint flag validation before dispatch.
    ///
    /// Routes by the loaded protections. Only a full payment can request
    /// the stored checked context. Ordinary signing follows audit preflight.
    ///
    /// # Errors
    /// Refuses unsupported stages, invalid terms or envelopes, and failed gates or submissions.
    pub async fn run<E: std::fmt::Display + Into<Envelope<()>>>(
        &self,
        payment: &Payment<'_>,
        init: impl Fn() -> Result<(), WalletError>,
        load: impl Fn() -> Result<LoadedPolicyEngine, E>,
        gate: PayGate,
        signer: impl AsyncFnOnce() -> Result<
            (Box<dyn Signer + Send + Sync>, SubmissionSignerKind),
            WalletError,
        >,
        checked: impl AsyncFnOnce() -> Result<ControlFlow<OperationView, PaymentResult>, PaymentError>,
    ) -> Result<ControlFlow<OperationView, PaymentResult>, PaymentError> {
        let Self {
            profile,
            name,
            context,
            origin,
            timeout,
        } = *self;
        let requirements = profile.protection_requirements();
        let mode = payment.mode;
        if requirements.is_protected() {
            if !matches!(mode, Mode::Full) {
                stellar_agent_core::profile::protections::refuse_unsupported_write(
                    name,
                    requirements,
                )?;
            }
            return checked().await;
        }
        entry_business_id(profile, payment.business_id)?;
        let load_gate = || load().map_err(Into::into);
        let (mut result, loaded, tool, effects, send) = match mode {
            Mode::Full | Mode::Build => {
                payment.contract_destination_refusal()?;
                let full = matches!(mode, Mode::Full);
                if full && payment.source.is_none() {
                    return Err(WalletError::Validation(ValidationError::address_check(
                        "--source is required for signing",
                    ))
                    .into());
                }
                if !full && profile.policy.engine != PolicyEngineKind::Noop {
                    init()?;
                }
                let (asset, amount) = payment.parse_asset_and_amount()?;
                let (client, inputs, now) = if full {
                    init()?;
                    let now = payment_time()?;
                    let client = checked_client(context, requirements).await?;
                    context
                        .reconcile(profile, name, origin, &client, now, None)
                        .await;
                    (client, payment.build_inputs(asset, amount)?, Some(now))
                } else {
                    let inputs = payment.build_inputs(asset, amount)?;
                    (checked_client(context, requirements).await?, inputs, None)
                };
                let built = payment
                    .build_unsigned_envelope(&client, context, profile, inputs, None)
                    .await?;
                let fee = envelope_facts(&built.envelope_xdr)?.total_fee_stroops;
                if full {
                    observe_intents(profile, name).await;
                }
                let loaded = load_gate()?;
                let tool = "stellar_pay";
                let effects = self
                    .evaluate(
                        &loaded,
                        tool,
                        built.facts(payment, fee),
                        (
                            &client,
                            &built.source_account_view,
                            built.dest_account_view.as_ref(),
                        ),
                        gate,
                    )
                    .await?;
                check_built_fee_cap(
                    built.fee_selection.per_op_stroops,
                    built.fee_choice,
                    profile,
                )?;
                let cross_check = if full {
                    Some(
                        witness_payment(
                            &client,
                            context,
                            profile,
                            built.observed(payment.destination),
                            tool,
                        )
                        .await?,
                    )
                } else {
                    None
                };
                let result = PaymentResult {
                    envelope_xdr: built.envelope_xdr,
                    fee: Some(built.fee_selection),
                    cross_check,
                    submitted: None,
                };
                let Some(now) = now else {
                    return Ok(ControlFlow::Continue(result));
                };
                (result, loaded, tool, effects, Some((client, now)))
            }
            Mode::Sign(xdr) | Mode::Submit(xdr) => {
                check_envelope_address_forms(xdr)?;
                let sac = Asset::parse(payment.asset).ok().and_then(|asset| {
                    stellar_agent_core::sac_payment::SacPaymentContext::new(
                        context.chain_id,
                        intent_asset(&asset),
                    )
                    .ok()
                });
                stellar_agent_core::sac_payment::refuse_contract_transfer(xdr, sac.as_ref())
                    .map_err(WalletError::from)?;
                init()?;
                let send = if matches!(mode, Mode::Submit(_)) {
                    let client = checked_client(context, requirements).await?;
                    let now = payment_time()?;
                    context
                        .reconcile(profile, name, origin, &client, now, None)
                        .await;
                    Some((client, now))
                } else {
                    None
                };
                let loaded = load_gate()?;
                let (effects, witness) = self
                    .supplied(&loaded, send.as_ref().map(|(client, _)| client), xdr, gate)
                    .await?;
                let result = PaymentResult {
                    envelope_xdr: xdr.to_owned(),
                    fee: None,
                    cross_check: witness,
                    submitted: None,
                };
                (result, loaded, "stellar_pay_commit", effects, send)
            }
        };
        let audit = crate::audit_acquisition::for_origin(profile, name, origin)?;
        let kind = if matches!(mode, Mode::Submit(_)) {
            SubmissionSignerKind::Software
        } else {
            let (signer, kind) = signer().await?;
            result.envelope_xdr = attach_signature(
                &result.envelope_xdr,
                signer.as_ref(),
                context.network_passphrase(),
            )
            .await?;
            kind
        };
        if let Some((client, now_ms)) = send {
            let submit_error = |e| PaymentError::Submission(e, result.envelope_xdr.clone());
            let recorder = build_recorder(
                SubmitRecord {
                    profile,
                    profile_name: name.to_owned(),
                    verb: "pay",
                    tool,
                    policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
                    chain_id: context.chain_id.caip2_str(),
                    effects: effects.as_ref(),
                    unvalued: None,
                    audit,
                    now_ms,
                },
                |_| {
                    let fresh = load().map_err(|error| {
                        record_unavailable(format!("the policy engine cannot be rebuilt: {error}"))
                    })?;
                    if fresh.v1.as_deref().map(PolicyEngineV1::policy_digest)
                        != loaded.v1.as_deref().map(PolicyEngineV1::policy_digest)
                    {
                        return Err(record_unavailable(
                            "the signed policy changed after pay evaluated it; run pay again",
                        ));
                    }
                    Ok(fresh.engine)
                },
            )
            .map_err(submit_error)?
            .with_witness(
                result
                    .cross_check
                    .as_ref()
                    .and_then(CrossCheckOutcome::witness),
            );
            result.submitted = Some(
                crate::submit_transaction_and_wait(
                    &client,
                    &result.envelope_xdr,
                    timeout,
                    context.network_passphrase(),
                    Some(kind),
                    Some(&recorder),
                )
                .await
                .map_err(submit_error)?,
            );
        }
        Ok(ControlFlow::Continue(result))
    }
}

impl NetworkContext {
    async fn reconcile(
        &self,
        profile: &Profile,
        name: &str,
        origin: ProfileOrigin,
        client: &StellarRpcClient,
        now: u64,
        id: Option<&str>,
    ) {
        reconcile_open_reservations(
            profile,
            name,
            origin,
            client,
            settlement_oracle_in(profile, self).as_ref(),
            now,
            id,
        )
        .await;
    }
}

/// Checked facts borrowed for the CLI's consent and authorized submission.
pub struct CheckedPayment<'a> {
    /// The primary that supplied the observations.
    pub client: &'a StellarRpcClient,
    /// Expected signer account.
    pub source: &'a str,
    /// Policy after reconciliation.
    pub policy: &'a MainnetPolicy,
    /// Authority and sizing from that policy.
    pub evaluation: &'a MainnetEvaluation,
    /// Tighter of the two fee limits.
    pub effective_cap: u32,
    /// Observation bound to the selected envelope.
    pub cross_check: &'a CrossCheckOutcome,
    /// Readiness at construction.
    pub ledger: OperationalReport,
    /// The winning record and envelope.
    pub signing: &'a Signing,
    /// Fresh construction is required for lasting intent.
    pub rebuild: Option<RebuildInputs<'a>>,
    /// Candidate selection before a possible rebuild.
    pub fee: ClassicFeeSelection,
}

impl Payment<'_> {
    /// The caller must enforce the halt marker (except ordinary build-only),
    /// the protected testnet write latch, the mainnet refusal in builds without
    /// `mainnet-write` and endpoint flag validation before dispatch.
    ///
    /// Continues a protected payment from the stored context. A retained
    /// operation can answer before account reads or win the race at binding.
    ///
    /// # Errors
    /// Returns the first validation, authority, witness or execution refusal.
    pub async fn checked<C: CheckedChain>(
        &self,
        context: &CheckedWriteContext<C>,
        load: impl FnOnce() -> Result<MainnetPolicy, PaymentError>,
        reload: impl FnOnce(MainnetPolicy) -> Result<MainnetPolicy, Envelope<()>>,
        evaluate: impl FnOnce(
            &VerifiedPolicy,
            &serde_json::Value,
            &dyn AccountReservesView,
            Option<&dyn AccountIdentityView>,
        ) -> Result<MainnetEvaluation, Envelope<()>>,
        execute: impl AsyncFnOnce(CheckedPayment<'_>) -> Result<PaymentResult, Envelope<()>>,
    ) -> Result<ControlFlow<OperationView, PaymentResult>, PaymentError> {
        if !matches!(self.mode, Mode::Full) {
            stellar_agent_core::profile::protections::refuse_unsupported_write(
                context.profile_name(),
                context.profile().protection_requirements(),
            )?;
        }
        let profile = context.profile();
        let name = context.profile_name();
        let network = context.network_context();
        let (asset, amount) = self.parse_asset_and_amount()?;
        self.contract_destination_refusal()?;
        let enabled = load()?;
        let client = checked_client(&network, profile.protection_requirements()).await?;
        network
            .reconcile(
                profile,
                name,
                ProfileOrigin::Persisted,
                &client,
                payment_time()?,
                self.business_id,
            )
            .await;
        let inputs = self.build_inputs(asset, amount)?;
        let policy = reload(enabled)?;
        let (memo, _) = self.parse_memo()?;
        let business_id = mainnet_business_id(self.business_id)?;
        let payload = IntentPayload::Pay {
            destination: self.destination.to_owned(),
            asset: intent_asset(&inputs.asset),
            amount_stroops: inputs.amount.as_stroops(),
        };
        let operation = match classic_start(
            context,
            &policy.verified,
            business_id,
            inputs.source,
            inputs.fee_choice,
            &memo,
            IdentityFacts::Intent(payload.clone()),
        )? {
            ClassicStart::Proceed(operation) => operation,
            ClassicStart::Replay(view) => return Ok(ControlFlow::Break(view)),
        };
        let deadline = readiness_deadline();
        let ledger = operational_check(&client, deadline).await?;
        let source = inputs.source;
        let built = self
            .build_unsigned_envelope(&client, &network, profile, inputs, Some(deadline))
            .await?;
        let (total_fee, fee_source) = operation.selected_fee(&built.envelope_xdr, profile)?;
        let facts = built.facts(self, total_fee);
        let floor = read_floor_source(
            Some(&policy.verified.engine()),
            FloorRequest {
                client: &client,
                profile,
                profile_name: name,
                chain_id: context.chain().caip2_str(),
                tool_name: "stellar_pay",
                source: &built.source_account_view.account_id,
                trustline_assets: &[],
            },
        )
        .await?;
        let source_adapter = AccountViewAdapter::new(&built.source_account_view);
        let dest_adapter = built
            .dest_account_view
            .as_ref()
            .map(AccountViewAdapter::new);
        let evaluation = evaluate(
            &policy.verified,
            &facts,
            FloorSource::view_or(floor.as_ref(), &source_adapter),
            dest_adapter.as_ref().map(|a| a as &dyn AccountIdentityView),
        )?;
        let signing = match bind_signing(
            context,
            operation,
            Staging {
                policy: &policy.verified,
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                built: &built.envelope_xdr,
                payload,
                verdict: evaluation.verdict,
            },
        )? {
            Bound::Sign(signing) => signing,
            Bound::Replay(view) => return Ok(ControlFlow::Break(view)),
        };
        let body = &policy.body;
        check_classic_fee_cap_signed(
            total_fee,
            fee_source,
            profile,
            Some(body.classic_max_fee_per_op_stroops),
        )?;
        let effective_cap = effective_classic_fee_cap(profile, body.classic_max_fee_per_op_stroops);
        crate::audit_acquisition::for_origin(profile, name, ProfileOrigin::Persisted)?;
        let thresholds =
            ThresholdSet::from_profile_and_signed(profile, body.cross_check_thresholds.as_ref());
        let witness = payment_witness_inputs(&client, built.observed(self.destination)).await?;
        let cross_check = obtain_classic_witness_bound(
            profile,
            &network,
            CrossCheckValue::Amount {
                asset: &witness.asset,
                base_units: witness.base_units,
            },
            witness.inputs.clone(),
            signing.checked(),
            &thresholds,
            "stellar_pay",
        )
        .await?;
        let submitted = execute(CheckedPayment {
            client: &client,
            source,
            policy: &policy,
            evaluation: &evaluation,
            effective_cap,
            cross_check: &cross_check,
            ledger,
            signing: &signing,
            rebuild: signing.rebuild(
                built.fee_choice,
                default_classic_fee(profile),
                witness.inputs,
                &thresholds,
            ),
            fee: built.fee_selection,
        })
        .await?;
        Ok(ControlFlow::Continue(submitted))
    }
}
