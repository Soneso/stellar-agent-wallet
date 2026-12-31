//! Shared setup for `stellar-agent smart-account` write/read handlers.
//!
//! Every handler runs the same entry order. It resolves the profile name and
//! loads the profile once
//! ([`load_profile_or_synthesize_testnet`](crate::common::profile_access::load_profile_or_synthesize_testnet)).
//! Write verbs refuse protected profiles before building the network
//! context from the loaded profile and flags. The handler opens the audit writer
//! ([`open_audit_writer`]) and, on a signing verb, resolves the signer
//! ([`resolve_signer`]).
//!
//! [`CommonHandlerContext::new`] runs those last two steps, parses the smart
//! account, and builds manager configs from the context's endpoints.
//!
//! [`ReadHandlerContext::new`] serves the inspection verbs that record local
//! audit rows: `rules verify-pins`, `signers list`, and `signers refresh`. It
//! validates their optional `--source-account` with
//! [`validate_source_account`], then opens the same audit writer and parses
//! the smart account, and it resolves no signer.
//!
//! Also provides the `SaError` to `WalletError` conversions:
//! [`smart_account_error`], [`wrap_sa_error`], and [`emit_sa_error`], which
//! renders the converted error with home paths redacted.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use clap::{ArgGroup, Args};
use stellar_agent_core::audit_log::writer::AuditWriter;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{IoSource, ValidationError, WalletError};
use stellar_agent_core::observability::redact_path_in_message;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::wallet::MlockDegradation;
use stellar_agent_network::NetworkContext;
use stellar_agent_network::Signer;
use stellar_agent_smart_account::SaError;
use stellar_agent_smart_account::managers::rules::{
    ContextRuleManager, ContextRuleManagerConfig, SmartAccountAddress,
    parse_c_strkey_to_smart_account,
};
use stellar_agent_smart_account::managers::signers::{SignersManager, SignersManagerConfig};
use stellar_agent_smart_account::signing::ledger_witness::checked_secondary_rpc_url;
use stellar_agent_smart_account::timelock::TimelockScheduleError;
use stellar_agent_smart_account::verifiers::VerifierRegistry;
use uuid::Uuid;

use crate::common::ResolvedProfileName;
use crate::common::network::{EndpointFlags, TargetNetwork};
use crate::common::profile_access::{ProfileAccessError, ProfileOrigin};
use crate::common::render::render_json;
use crate::common::signer_ceremony::{
    SignerCeremonyOutcome, hardware_signer_after_preflight, record_mlock_degradation,
    require_enrolled_signer, runtime_env_signer_preflight, runtime_signer_preflight,
    software_signer_after_preflight,
};

/// Mutually-exclusive signer source flags shared by wallet write/read handlers.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("signer_source")
        .args(["signer_secret_env", "sign_with_ledger"])
        .required(false)
))]
pub(super) struct SignerSourceFlags {
    /// Signer S-strkey environment variable.
    #[arg(long, value_name = "VAR", group = "signer_source")]
    pub(super) signer_secret_env: Option<String>,

    /// Use a Ledger hardware-wallet signer.
    #[arg(long, group = "signer_source")]
    pub(super) sign_with_ledger: bool,

    /// BIP-44 account index for Ledger derivation (default 0).
    #[arg(long, default_value = "0", value_name = "INDEX")]
    pub(super) account_index: Option<u32>,
}

impl SignerSourceFlags {
    pub(super) fn account_index_or_default(&self) -> u32 {
        self.account_index.unwrap_or(0)
    }
}

/// View over the smart-account handler arguments every verb takes, signing
/// or not.
pub(super) trait ReadArgsView {
    /// Smart-account contract C-strkey.
    fn account(&self) -> &str;
    /// Optional profile override.
    fn profile(&self) -> Option<&str>;
    /// Target network.
    fn network(&self) -> Option<TargetNetwork>;
    /// Primary RPC URL.
    fn rpc_url(&self) -> Option<&str>;
    /// Secondary RPC URL, if supplied.
    fn secondary_rpc_url(&self) -> Option<&str>;
    /// Endpoint flags asserted against the loaded profile.
    fn endpoint_flags(&self) -> EndpointFlags<'_> {
        EndpointFlags {
            network: self.network(),
            rpc_url: self.rpc_url(),
            secondary_rpc_url: self.secondary_rpc_url(),
        }
    }
    /// Request timeout in seconds.
    fn timeout_seconds(&self) -> u64;
}

/// View over the arguments of a signing smart-account verb: the shared
/// arguments plus the signer-source flags.
pub(super) trait CommonArgsView: ReadArgsView {
    /// Shared signer-source flags.
    fn signer_source(&self) -> &SignerSourceFlags;
}

/// Implements [`ReadArgsView`] for an argument struct.
///
/// `impl_read_args_view!(Ty)` reads the struct's own fields;
/// `impl_read_args_view!(Ty, field)` reads them through `self.field`, for a
/// struct that flattens its shared arguments into one field.
macro_rules! impl_read_args_view {
    ($ty:ty $(, $field:ident)?) => {
        impl $crate::commands::smart_account::common::ReadArgsView for $ty {
            fn account(&self) -> &str {
                &self $(.$field)? .account
            }

            fn profile(&self) -> Option<&str> {
                self $(.$field)? .profile.as_deref()
            }

            fn network(&self) -> Option<$crate::common::network::TargetNetwork> {
                self $(.$field)? .network
            }

            fn rpc_url(&self) -> Option<&str> {
                self $(.$field)? .rpc_url.as_deref()
            }

            fn secondary_rpc_url(&self) -> Option<&str> {
                self $(.$field)? .secondary_rpc_url.as_deref()
            }

            fn timeout_seconds(&self) -> u64 {
                self $(.$field)? .timeout_seconds
            }
        }
    };
}

/// Implements [`ReadArgsView`] and [`CommonArgsView`] for the argument
/// struct of a signing verb, with the optional field path of
/// [`impl_read_args_view!`].
macro_rules! impl_common_args_view {
    ($ty:ty $(, $field:ident)?) => {
        $crate::commands::smart_account::common::impl_read_args_view!($ty $(, $field)?);

        impl $crate::commands::smart_account::common::CommonArgsView for $ty {
            fn signer_source(
                &self,
            ) -> &$crate::commands::smart_account::common::SignerSourceFlags {
                &self $(.$field)? .signer_source
            }
        }
    };
}

pub(crate) use impl_common_args_view;
pub(crate) use impl_read_args_view;

/// Validates the G-strkey an operator passes as `--source-account`.
///
/// # Errors
///
/// Returns `validation.address_invalid` naming the flag when `source` is not
/// an ed25519 account strkey.
pub(super) fn validate_source_account(source: &str) -> Result<(), WalletError> {
    stellar_strkey::ed25519::PublicKey::from_string(source)
        .map(|_| ())
        .map_err(|e| {
            WalletError::Validation(ValidationError::address_check(format!(
                "--source-account: invalid G-strkey ({e})"
            )))
        })
}

/// Context of an inspection verb that records local audit rows and loads no
/// signer: `rules verify-pins`, `signers list`, and `signers refresh`.
///
/// The verb signs nothing and writes nothing on chain, so it runs on any
/// network. Its baseline, divergence, override, pin, and drift rows still go
/// to the audit log, which [`open_audit_writer`] opens under the same rule as
/// a signing verb's.
pub(super) struct ReadHandlerContext {
    /// Parsed smart-account address.
    pub(super) smart_account: SmartAccountAddress,
    /// Network identity resolved by the command.
    pub(super) context: NetworkContext,
    /// Resolved profile name.
    profile_name: String,
    /// The loaded profile governing this command.
    profile: Profile,
    /// Shared audit writer handle.
    audit_writer: Arc<Mutex<AuditWriter>>,
    /// Audit log path backing `audit_writer`.
    audit_log_path: PathBuf,
    /// Request timeout.
    timeout: Duration,
}

impl ReadHandlerContext {
    /// Builds a context from the shared CLI args and the verb's optional
    /// `--source-account`.
    ///
    /// The source feeds only the read simulations (`get_context_rule`, and
    /// `get_threshold` on a rule with a simple-threshold policy). It is
    /// validated first, so a malformed one refuses before the audit writer
    /// opens and before any RPC.
    ///
    /// # Errors
    ///
    /// Returns `validation.address_invalid` for a malformed source, and a
    /// wallet error when the audit writer refuses to open or the smart
    /// account does not parse.
    pub(super) fn new(
        args: &impl ReadArgsView,
        source_account: Option<&str>,
        resolved: ResolvedProfileName,
        profile: Profile,
        origin: ProfileOrigin,
        context: &NetworkContext,
    ) -> Result<Self, WalletError> {
        if let Some(source) = source_account {
            validate_source_account(source)?;
        }
        let profile_name = resolved.name;
        let (audit_writer, audit_log_path) = open_audit_writer(&profile, origin, &profile_name)?;
        let smart_account = parse_contract_flag("--account", args.account())?;
        Ok(Self {
            smart_account,
            profile_name,
            profile,
            audit_writer,
            audit_log_path,
            context: context.clone(),
            timeout: Duration::from_secs(args.timeout_seconds()),
        })
    }

    /// Builds a `SignersManager` sharing this context's audit writer.
    ///
    /// # Errors
    ///
    /// Returns a wallet validation error if `SignersManager` construction fails.
    pub(super) fn signers_manager(&self) -> Result<SignersManager, WalletError> {
        construct_signers_manager_from_fields(
            &self.profile_name,
            &self.context,
            self.timeout,
            Arc::clone(&self.audit_writer),
            &self.audit_log_path,
            None,
        )
    }

    /// Builds a `ContextRuleManager` with this context's audit writer and a
    /// signers manager sharing it.
    ///
    /// # Errors
    ///
    /// Returns a wallet error if manager construction fails.
    pub(super) fn context_rule_manager(&self) -> Result<ContextRuleManager, WalletError> {
        construct_context_rule_manager_from_fields(
            &self.profile_name,
            &self.profile,
            &self.context,
            self.timeout,
            Arc::clone(&self.audit_writer),
            &self.audit_log_path,
            None,
        )
    }
}

/// The secondary endpoint a signing verb's ledger witness reads.
///
/// Read-only verbs take the context's secondary or the primary and never call
/// this. A signing verb calls it before signing key access, so an endpoint
/// set that cannot witness a ledger refuses without loading the signer.
///
/// # Errors
///
/// [`SaError::LedgerWitnessUnavailable`] when the secondary is absent,
/// malformed, or on the primary's host.
#[allow(
    clippy::result_large_err,
    reason = "SaError::SignerSetDiverged carries full diagnostic state by design \
              (see stellar-agent-smart-account's crate-level allow); this fn simply \
              propagates it"
)]
pub(super) fn signing_secondary_rpc_url(context: &NetworkContext) -> Result<&str, SaError> {
    checked_secondary_rpc_url(
        &context.rpc_url,
        context.secondary_rpc_url.as_deref(),
        context.network_passphrase(),
    )
}

/// Common wallet handler context shared by rules and signers handlers.
pub(super) struct CommonHandlerContext {
    /// Count admission passed to each signing manager.
    intent_admission: Arc<stellar_agent_network::NoValueAdmission>,
    /// Resolved signing implementation.
    pub(super) signer: Box<dyn Signer + Send + Sync>,
    /// Parsed smart-account address.
    pub(super) smart_account: SmartAccountAddress,
    /// Resolved profile name.
    profile_name: String,
    /// The loaded profile governing this command.
    profile: Profile,
    /// Shared audit writer handle.
    pub audit_writer: Arc<Mutex<AuditWriter>>,
    /// Audit log path backing `audit_writer`.
    audit_log_path: PathBuf,
    /// Network identity resolved by the command.
    pub(super) context: NetworkContext,
    /// Submission timeout.
    timeout: Duration,
}

impl CommonHandlerContext {
    /// Builds a context with count admission for the submitting tool.
    ///
    /// # Errors
    /// Refuses unavailable admission, audit state, endpoints, or signer setup.
    pub(super) async fn new_admitted(
        args: &impl CommonArgsView,
        resolved: ResolvedProfileName,
        profile: Profile,
        origin: ProfileOrigin,
        context: &NetworkContext,
        tool: &'static str,
    ) -> Result<Self, WalletError> {
        let admission = submission_admission(&profile, origin, &resolved.name, tool, context)?;
        Self::new(args, resolved, profile, origin, context, admission).await
    }

    /// Builds a context from common CLI args.
    ///
    /// # Errors
    ///
    /// Returns a wallet error when audit-log opening fails, the endpoints
    /// cannot witness a ledger, or signer resolution, smart-account parsing or
    /// path setup fails.
    async fn new(
        args: &impl CommonArgsView,
        resolved: ResolvedProfileName,
        profile: Profile,
        origin: ProfileOrigin,
        context: &NetworkContext,
        admission: Arc<stellar_agent_network::NoValueAdmission>,
    ) -> Result<Self, WalletError> {
        let profile_name = resolved.name.clone();
        let (audit_writer, audit_log_path) = open_audit_writer(&profile, origin, &profile_name)?;
        signing_secondary_rpc_url(context).map_err(|e| wrap_sa_error(&e))?;
        let (signer, mlock_degradation) = resolve_signer(
            args.signer_source(),
            &profile,
            &profile_name,
            "smart-account-write",
        )
        .await?;
        let smart_account = parse_contract_flag("--account", args.account())?;
        let timeout = Duration::from_secs(args.timeout_seconds());

        record_mlock_degradation(
            &audit_writer,
            mlock_degradation.as_ref(),
            &profile_name,
            &Uuid::new_v4().to_string(),
        );

        Ok(Self {
            intent_admission: admission,
            signer,
            smart_account,
            profile_name,
            profile,
            audit_writer,
            audit_log_path,
            context: context.clone(),
            timeout,
        })
    }

    /// Builds a `SignersManager` from the resolved context.
    ///
    /// Delegates to [`construct_signers_manager_from_fields`], sharing the
    /// same `audit_writer` and `audit_log_path` already opened by [`Self::new`].
    ///
    /// # Errors
    ///
    /// Returns a wallet validation error if `SignersManager` construction fails.
    pub(super) fn signers_manager(&self) -> Result<SignersManager, WalletError> {
        construct_signers_manager_from_fields(
            &self.profile_name,
            &self.context,
            self.timeout,
            Arc::clone(&self.audit_writer),
            &self.audit_log_path,
            Some(Arc::clone(&self.intent_admission)),
        )
    }

    /// Builds a `ContextRuleManager` with the same audit writer and signers
    /// manager used by this context.
    ///
    /// Delegates to [`construct_context_rule_manager_from_fields`].
    ///
    /// # Errors
    /// Returns a wallet error if manager construction fails.
    pub(super) fn context_rule_manager(&self) -> Result<ContextRuleManager, WalletError> {
        construct_context_rule_manager_from_fields(
            &self.profile_name,
            &self.profile,
            &self.context,
            self.timeout,
            Arc::clone(&self.audit_writer),
            &self.audit_log_path,
            Some(Arc::clone(&self.intent_admission)),
        )
    }
}

/// Resolves a signer using the loaded profile's wallet controls and identity.
pub(super) async fn resolve_signer(
    signer_source: &SignerSourceFlags,
    profile: &Profile,
    profile_name: &str,
    wallet_label: &str,
) -> Result<(Box<dyn Signer + Send + Sync>, Option<MlockDegradation>), WalletError> {
    resolve_signer_for_role(
        signer_source,
        profile,
        profile_name,
        wallet_label,
        stellar_agent_network::keyring::EnrolledRole::Agent,
    )
    .await
}

/// Resolves the enrolled agent for its authorization role, including fee payment.
pub(super) async fn resolve_signer_for_role(
    signer_source: &SignerSourceFlags,
    profile: &Profile,
    profile_name: &str,
    wallet_label: &str,
    role: stellar_agent_network::keyring::EnrolledRole,
) -> Result<(Box<dyn Signer + Send + Sync>, Option<MlockDegradation>), WalletError> {
    let (signer, degradation): (Box<dyn Signer + Send + Sync>, _) = if signer_source
        .sign_with_ledger
    {
        let identity = runtime_signer_preflight(profile_name, profile, role, None)?;
        let signer =
            hardware_signer_after_preflight(&identity, signer_source.account_index_or_default())?;
        (signer, None)
    } else {
        let var = signer_source.signer_secret_env.as_deref().ok_or_else(|| {
            WalletError::Validation(ValidationError::SignerSourceRequired {
                detail: "no signer-source flag specified; pass --signer-secret-env <VAR> or \
                             --sign-with-ledger (or --dry-run on subcommands that support \
                             read-only operation)"
                    .to_owned(),
            })
        })?;
        let identity = runtime_env_signer_preflight(profile)?;
        let SignerCeremonyOutcome {
            signer,
            mlock_degradation,
            ..
        } = software_signer_after_preflight(&identity, var, wallet_label).await?;
        (Box::new(signer), mlock_degradation)
    };
    require_enrolled_signer(profile_name, profile, signer.as_ref()).await?;
    Ok((signer, degradation))
}

/// Constructs a [`SignersManager`] from pre-resolved fields and an already-opened
/// audit-writer.
///
/// This is the single `SignersManager::new(SignersManagerConfig::new(...))` call
/// site in the CLI crate.  Callers obtain `audit_writer` and `audit_log_path`
/// from [`open_audit_writer`] and pass them here; no I/O is performed inside
/// this function.
///
/// The manager reads the context's primary endpoint, its secondary endpoint
/// (the primary when none is set), passphrase, and chain, and carries
/// `admission` when one is given.
///
/// # Errors
///
/// Returns [`WalletError::Validation`] wrapping
/// [`ValidationError::ConfigInvalid`] with `component = "SignersManager"`
/// when [`SignersManager::new`] fails (e.g. invalid RPC URL format).
pub(super) fn construct_signers_manager_from_fields(
    profile_name: &str,
    context: &NetworkContext,
    timeout: Duration,
    audit_writer: Arc<Mutex<AuditWriter>>,
    audit_log_path: &std::path::Path,
    admission: Option<Arc<stellar_agent_network::NoValueAdmission>>,
) -> Result<SignersManager, WalletError> {
    let mut config = SignersManagerConfig::new(
        context.rpc_url.clone(),
        context
            .secondary_rpc_url
            .as_deref()
            .unwrap_or(&context.rpc_url)
            .to_owned(),
        audit_writer,
        audit_log_path.to_path_buf(),
        context.network_passphrase().to_owned(),
        profile_name.to_owned(),
        timeout,
        context.chain_id.caip2_str().to_owned(),
    );
    if let Some(admission) = admission {
        config = config.with_intent_admission(admission);
    }
    SignersManager::new(config).map_err(|e| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "SignersManager",
            reason: e.to_string(),
        })
    })
}

/// Constructs a [`ContextRuleManager`] from pre-resolved fields and an
/// already-opened audit writer.
///
/// The manager carries a [`SignersManager`] built by
/// [`construct_signers_manager_from_fields`] over the same writer, the
/// context's primary and secondary endpoints, and the profile's session
/// horizon. No I/O is performed inside this function.
///
/// # Errors
///
/// Returns [`WalletError::Validation`] wrapping
/// [`ValidationError::ConfigInvalid`] with `component = "SignersManager"`
/// when the signers manager fails to build, and with
/// `component = "ContextRuleManager"` when [`ContextRuleManager::new`] fails.
fn construct_context_rule_manager_from_fields(
    profile_name: &str,
    profile: &Profile,
    context: &NetworkContext,
    timeout: Duration,
    audit_writer: Arc<Mutex<AuditWriter>>,
    audit_log_path: &std::path::Path,
    admission: Option<Arc<stellar_agent_network::NoValueAdmission>>,
) -> Result<ContextRuleManager, WalletError> {
    let signers_manager = construct_signers_manager_from_fields(
        profile_name,
        context,
        timeout,
        Arc::clone(&audit_writer),
        audit_log_path,
        admission.clone(),
    )
    .map_err(|e| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "SignersManager",
            reason: format!("construction for divergence check: {e}"),
        })
    })?;

    let mut config = ContextRuleManagerConfig::new(
        context.rpc_url.clone(),
        context.network_passphrase().to_owned(),
        timeout,
        context.chain_id.caip2_str().to_owned(),
    )
    .with_signers_manager(Arc::new(signers_manager))
    .with_audit_writer(audit_writer);

    if let Some(url) = context.secondary_rpc_url.clone() {
        config = config.with_secondary_rpc_url(url);
    }
    if let Some(ledgers) = profile.session_rule_max_horizon_ledgers {
        config = config.with_session_rule_max_horizon_ledgers(ledgers);
    }

    if let Some(admission) = admission {
        config = config.with_intent_admission(admission);
    }
    ContextRuleManager::new(config).map_err(|e| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "ContextRuleManager",
            reason: e.to_string(),
        })
    })
}

/// Opens the verifier registry a command resolves a contract address from.
///
/// # Errors
///
/// Returns the refusal of [`verifier_registry_refusal`] when the registry file
/// cannot be read or parsed.
pub(in crate::commands) fn open_verifier_registry() -> Result<VerifierRegistry, WalletError> {
    verifier_registry_refusal(VerifierRegistry::open())
}

/// Maps a registry open result onto the command's refusal.
///
/// The refusal names the file to check and never the registry error: a read
/// or parse failure of `networks.toml` describes text an operator wrote, and
/// that text can hold a credential.
fn verifier_registry_refusal(
    opened: Result<VerifierRegistry, SaError>,
) -> Result<VerifierRegistry, WalletError> {
    opened.map_err(|_| {
        WalletError::Validation(ValidationError::address_check(
            "the verifier registry cannot be read; check networks.toml in the wallet \
             configuration directory",
        ))
    })
}

/// Refusal of a verifier registry entry whose address fails the C-strkey
/// parse. The address stays out because the refusal is for it.
pub(in crate::commands) const VERIFIER_REGISTRY_ADDRESS_INVALID: &str = "verifier registry address must be a \
     valid Stellar C-strkey; repair the verifier entry in networks.toml";

/// Refusal of an Ed25519 verifier override or registry entry that fails the
/// C-strkey parse. The address stays out because the refusal is for it.
pub(in crate::commands) const ED25519_VERIFIER_ADDRESS_INVALID: &str = "--signer-ed25519 verifier must be a \
     valid Stellar C-strkey; supply --verifier or configure the verifier entry in networks.toml";

/// Builds the `WalletError::SmartAccount` envelope an `emit_sa_error` call
/// would render, with operator-facing filesystem paths under `$HOME` redacted
/// to `<HOME>/...`.
///
/// Several `SaError` variants embed `path: PathBuf` in their `Display` (e.g.
/// `AuditWriterIo`). Without
/// redaction the absolute prefix leaks the operator's home directory and
/// active profile name through the wire envelope (same class as the
/// `WalletError::Io.message` path leak handled in [`wallet_io_error`]).
fn build_sa_error_envelope(e: &SaError) -> WalletError {
    let mut error = wrap_sa_error(e);
    let inner = match &mut error {
        WalletError::AfterSignedRequest(inner, _) => inner.as_mut(),
        other => other,
    };
    if let WalletError::SmartAccount { message, .. } = inner {
        *message = redact_path_in_message(message);
    }
    error
}

/// Carries a policy refusal through as the typed denial it is, or `None` for
/// every other smart-account error.
///
/// The spending-window reservation write refuses a submission the operator's
/// window can no longer admit. Flattening that into the smart-account
/// envelope would report a refused cap under `sa.*`, and the operator's next
/// step for the two is not the same.
fn sa_policy_denial(e: &SaError) -> Option<WalletError> {
    match e {
        SaError::PolicyDenied { reason } => Some(WalletError::PolicyDenied {
            reason: reason.clone(),
        }),
        _ => None,
    }
}

/// Maps an [`SaError`] into the `WalletError::SmartAccount { wire_code, message }`
/// envelope shape, with the message unredacted and every variant, a policy
/// refusal included, under its `sa.*` wire code.
pub(in crate::commands) fn smart_account_error(err: &SaError) -> WalletError {
    if let SaError::AfterSignedRequest(inner, request) = err {
        return WalletError::AfterSignedRequest(
            Box::new(smart_account_error(inner)),
            request.clone(),
        );
    }
    WalletError::SmartAccount {
        wire_code: err.wire_code(),
        message: err.to_string(),
    }
}

/// Maps an [`SaError`] as [`smart_account_error`] does, except that a policy
/// refusal keeps its typed denial.
///
/// Distinct from [`build_sa_error_envelope`]: this is the plain mapping used
/// by `execute`, `signers`, and `migrate-verifier`'s `emit_error_sa` helpers,
/// none of whose `SaError` variants carry a `path: PathBuf` in their
/// `Display`. Call sites that do need path redaction use
/// [`emit_sa_error`]/[`build_sa_error_envelope`] instead.
pub(super) fn wrap_sa_error(err: &SaError) -> WalletError {
    if let SaError::AfterSignedRequest(inner, request) = err {
        return WalletError::AfterSignedRequest(Box::new(wrap_sa_error(inner)), request.clone());
    }
    sa_policy_denial(err).unwrap_or_else(|| smart_account_error(err))
}

/// The error envelope a [`SaError`] is reported in.
///
/// It keeps the typed `wire_code()` of the smart-account layer, and a
/// submission whose outcome is unknown keeps its own code. Path redaction in
/// the message field is performed via [`build_sa_error_envelope`].
fn sa_error_envelope(e: &SaError) -> Envelope<()> {
    // A submission whose outcome is unknown keeps its own code and carries the
    // transaction to reconcile, so the operator reads the same vocabulary a
    // classic verb gives them.
    if let Some(unresolved) = crate::commands::submission_record::unresolved_from_sa(e) {
        return unresolved.envelope(crate::commands::submission_record::RECONCILE_VERB);
    }
    Envelope::err(&build_sa_error_envelope(e))
}

/// Renders the envelope of [`sa_error_envelope`] to stdout.
///
/// Returns exit code `1`.
pub(super) fn emit_sa_error(e: &SaError) -> i32 {
    render_json(&sa_error_envelope(e));
    1
}

/// The error envelope of a failed `timelock schedule`.
///
/// It is the envelope of [`sa_error_envelope`]. When the error carries the
/// operation, `details` also holds its full ID and its salt under the names of
/// the success output, because `execute` needs both if the transaction lands.
pub(super) fn schedule_error_envelope(e: &TimelockScheduleError) -> Envelope<()> {
    let mut envelope = sa_error_envelope(&e.error);
    if let (Some(error), Some(operation)) = (&mut envelope.error, &e.operation) {
        let details = error.details.get_or_insert_default();
        details["operation_id_full_hex"] = operation.operation_id.to_hex().into();
        details["salt"] = stellar_agent_core::hex::encode(&operation.salt).into();
    }
    envelope
}

/// Builds a typed wallet I/O error for operator-facing filesystem failures.
fn wallet_io_error(source: IoSource, message: impl Into<Cow<'static, str>>) -> WalletError {
    let message = message.into();
    WalletError::Io {
        source_kind: source,
        message: Cow::Owned(redact_path_in_message(&message)),
    }
}

/// Renders a typed filesystem I/O error and returns CLI failure status.
fn emit_io_error(source: IoSource, message: impl Into<Cow<'static, str>>) -> i32 {
    let wallet_err = wallet_io_error(source, message);
    render_json(&Envelope::<()>::err(&wallet_err));
    1
}

/// Emits registry load/save I/O failures as `io.*` while preserving parse and
/// semantic registry errors as `sa.*`.
pub(super) fn emit_multicall_registry_error(e: &SaError, source: IoSource) -> i32 {
    match e {
        SaError::NetworksTomlIo { .. } => emit_io_error(source, e.to_string()),
        _ => emit_sa_error(e),
    }
}

/// Parses the contract C-strkey `value` that `flag` names.
///
/// # Errors
///
/// Returns `validation.address_invalid` naming `flag` when `value` is not a
/// contract strkey.
pub(super) fn parse_contract_flag(
    flag: &str,
    value: &str,
) -> Result<SmartAccountAddress, WalletError> {
    parse_c_strkey_to_smart_account(value).map_err(|e| {
        WalletError::Validation(ValidationError::address_check(format!("{flag}: {e}")))
    })
}

/// The loaded profile and network context of a smart-account write verb.
pub(super) struct WriteEntry {
    pub(super) resolved: ResolvedProfileName,
    pub(super) profile: Profile,
    pub(super) origin: ProfileOrigin,
    pub(super) context: NetworkContext,
}

/// Loads the profile and checks write admission and support before
/// applying endpoint flags, accessing keys or sending any request.
///
/// # Errors
///
/// Returns the refusal of the first step that refuses.
pub(super) fn write_entry(
    profile: Option<&str>,
    flags: EndpointFlags<'_>,
) -> Result<WriteEntry, WalletError> {
    let resolved = crate::common::resolve_profile_name(profile);
    let (profile, origin) =
        crate::common::profile_access::load_profile_or_synthesize_testnet(&resolved)
            .map_err(|error| map_access_error(&error))?;
    crate::common::profile_access::ensure_cli_write_supported(&profile, &resolved.name)?;
    let context =
        crate::common::network::network_context_for_command(&profile, &resolved.name, flags)?;
    Ok(WriteEntry {
        resolved,
        profile,
        origin,
        context,
    })
}

/// Registers a keyring store when no store is registered, so the keyed
/// acquisition reads the audit binding and the audit key.
///
/// A store already registered is kept.
pub(in crate::commands) fn ensure_keyring_store() -> Result<(), WalletError> {
    ensure_keyring_store_with(register_keyring_store)
}

/// [`ensure_keyring_store`] with the registrar injected: `register` runs only
/// when no store is registered.
pub(crate) fn ensure_keyring_store_with(
    register: impl FnOnce() -> Result<(), WalletError>,
) -> Result<(), WalletError> {
    if keyring_core::get_default_store().is_none() {
        register()?;
    }
    Ok(())
}

/// Registers the platform keyring store, or the headless store that
/// `STELLAR_AGENT_KEYRING_BACKEND` names.
#[cfg(not(test))]
fn register_keyring_store() -> Result<(), WalletError> {
    stellar_agent_network::keyring::init_platform_keyring_store()
}

/// Registers no store, so no unit test reaches the platform keychain. A test
/// that needs a keyring installs the mock store first.
#[cfg(test)]
fn register_keyring_store() -> Result<(), WalletError> {
    Ok(())
}

/// Opens the writer for a profile already loaded by the command.
/// Persisted profiles require their audit key; synthesized profiles use best-effort acquisition.
///
/// The writer's open creates the parent directory, so a binding refusal
/// creates nothing at the path the profile names.
pub(in crate::commands) fn open_audit_writer(
    profile: &Profile,
    origin: ProfileOrigin,
    profile_name: &str,
) -> Result<(Arc<Mutex<AuditWriter>>, PathBuf), WalletError> {
    let log_path = profile.audit_log_path.clone();

    match (ensure_keyring_store(), origin) {
        (Err(e), ProfileOrigin::Persisted) => return Err(e),
        (Err(e), ProfileOrigin::Synthesized) => tracing::warn!(
            profile = %profile_name,
            code = %e.code(),
            "keyring store unavailable; the audit writer opens best effort"
        ),
        (Ok(()), _) => {}
    }
    let writer = match origin {
        ProfileOrigin::Persisted => {
            crate::commands::value_audit::require_value_audit_writer(profile, profile_name)?
        }
        ProfileOrigin::Synthesized => {
            stellar_agent_network::audit_acquisition::best_effort(profile, profile_name, origin)?
        }
    };
    Ok((writer, log_path))
}

/// The registry commands handle a missing writer locally, so the refusal
/// never reaches their output envelope.
pub(super) fn warn_multicall_audit_refusal(error: &WalletError) {
    tracing::warn!(
        code = %error.code(),
        error = %error,
        "multicall registry: audit writer unavailable"
    );
}

/// Maps a profile-access failure onto the typed error the audit-writer helpers
/// return.
///
/// `profile.name_mismatch`, `profile.key_scope_conflict`,
/// `profile.non_overlayable_field` (also for an overlay that loosens a
/// field), `profile.protected_requires_explicit_profile`,
/// `validation.mainnet_rpc_url_required` (a mainnet profile without
/// `rpc_url`), and `validation.config_invalid` for an endpoint URL that
/// breaks the endpoint rule and for a `protections` setting or `version` that
/// does not fit the chain keep their own wire codes.
/// Invalid provider attestations keep `validation.provider_attestation_invalid`.
/// A pending deletion keeps `profile.deletion_pending`.
/// Other load failures map to an audit-writer I/O error.
pub(super) fn map_access_error(
    err: &crate::common::profile_access::ProfileAccessError,
) -> WalletError {
    use stellar_agent_core::profile::loader::ProfileLoadError;

    match err {
        ProfileAccessError::NameMismatch(_)
        | ProfileAccessError::KeyScopeConflict(_)
        | ProfileAccessError::Load(
            ProfileLoadError::DeletionPending { .. }
            | ProfileLoadError::NonOverlayableField { .. }
            | ProfileLoadError::OverlayMayOnlyTighten { .. }
            | ProfileLoadError::ProtectedRequiresExplicitProfile { .. }
            | ProfileLoadError::MainnetRpcUrlRequired { .. }
            | ProfileLoadError::InvalidEndpointUrl { .. }
            | ProfileLoadError::MainnetRequiresProtections { .. }
            | ProfileLoadError::ProtectionsVersionMismatch { .. }
            | ProfileLoadError::InvalidProviderAttestation { .. },
        ) => err.to_wallet_error(),
        ProfileAccessError::Load(_) => wallet_io_error(
            IoSource::AuditWriterSetup,
            format!("profile resolution failed: {}", err.message()),
        ),
    }
}

/// Best-effort sibling of [`open_audit_writer`] for READ-ONLY
/// commands (list/inspect surfaces and dry-run simulation): they neither
/// sign nor submit, so the fail-closed pre-flight does not apply to them,
/// but manager construction still requires a writer object.
///
/// The acquisition is keyed-first through the same discipline
/// ([`stellar_agent_network::audit_acquisition::best_effort`]); a
/// profile whose chain key is unminted degrades to an unkeyed writer with a
/// warning instead of refusing, so an operator can always inspect their own
/// state. A changed audit binding refuses with `audit.log_binding_changed`,
/// and the writer's open creates the parent directory, so the refusal creates
/// nothing at the path the profile names.
///
/// # Errors
///
/// Returns [`WalletError`] for a binding refusal, or when even the unkeyed
/// open fails (I/O).
pub(super) fn open_audit_writer_read_only(
    profile: &Profile,
    origin: ProfileOrigin,
    profile_name: &str,
) -> Result<(Arc<Mutex<AuditWriter>>, PathBuf), WalletError> {
    let log_path = profile.audit_log_path.clone();

    if let Err(e) = ensure_keyring_store() {
        tracing::warn!(
            profile = %profile_name,
            code = %e.code(),
            "keyring store unavailable; the audit writer opens best effort"
        );
    }
    let writer =
        stellar_agent_network::audit_acquisition::best_effort(profile, profile_name, origin)?;
    Ok((writer, log_path))
}

/// Checks the audit binding and witness configuration before sizing a signing command.
pub(super) fn submission_admission(
    profile: &Profile,
    origin: ProfileOrigin,
    profile_name: &str,
    tool: &'static str,
    context: &NetworkContext,
) -> Result<Arc<stellar_agent_network::NoValueAdmission>, WalletError> {
    open_audit_writer(profile, origin, profile_name)?;
    signing_secondary_rpc_url(context).map_err(|error| wrap_sa_error(&error))?;
    let now_ms = stellar_agent_core::timefmt::now_unix_ms().map_err(|_| {
        WalletError::Submission(
            stellar_agent_core::SubmissionError::IntentRecordUnavailable {
                class: "policy_unavailable",
            },
        )
    })?;
    crate::commands::submission_record::no_value_admission(
        profile,
        profile_name,
        tool,
        context.chain_id.caip2_str(),
        now_ms,
    )
}

#[cfg(test)]
#[allow(clippy::expect_used, reason = "test fixture and assertions")]
pub(super) async fn assert_multicall_writer_warning(command: impl Future<Output = i32>) {
    use crate::common::test_support::{hold_writer, save_profile};
    use stellar_agent_core::audit_log::{WriterError, audit_writer_refusal};

    let fixture = crate::common::refusal_fixture::RefusalFixture::new();
    let _store = stellar_agent_test_support::keyring_mock::DefaultStoreGuard::install(
        keyring_core::mock::Store::new().expect("mock keyring"),
    );
    let name = crate::common::resolve_profile_name(None).name;
    let profile = save_profile(fixture.sandbox.path(), &name, false, false);
    crate::test_rpc::mint_audit_key(&profile);
    let _holder = hold_writer(&profile, &name);
    let (warnings, _guard) =
        stellar_agent_test_support::WarningCapture::capture(Some(module_path!()));
    assert_eq!(command.await, 1);
    let refusal = audit_writer_refusal(&name, &WriterError::FileLocked);
    let seen = warnings.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0]["code"], refusal.code());
    assert_eq!(seen[0]["error"], refusal.message());
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::panic, reason = "test-only assertions")]

    use stellar_agent_core::profile::name::ProfileNameSource;

    use super::*;
    use crate::common::profile_access::load_profile_or_synthesize_testnet;

    #[tokio::test]
    #[serial_test::serial]
    async fn intent_total_recorder_codes_reach_cli_adapters() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new()
            .expect("the adapter fixture creates a marked sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (case, code) in [
            ("unavailable", "policy.total_epoch_unavailable"),
            ("stale", "policy.total_epoch_stale"),
            ("retired", "policy.total_epoch_retired"),
            ("exhausted", "policy.deny.total_budget_exhausted"),
            ("binding", "submission.intent_binding_mismatch"),
            ("invalid", "submission.intent_record_unavailable"),
        ] {
            let error = stellar_agent_network::policy_state::store::total_intent_test_helpers::recorder_refusal(case).await;
            for mapped in
                stellar_agent_smart_account::signing::intent_test_helpers::total_intent_error_routes(
                    &error,
                )
            {
                assert_eq!(wrap_sa_error(&mapped).code(), code, "plain/{case}");
                assert_eq!(
                    build_sa_error_envelope(&mapped).code(),
                    code,
                    "redacted/{case}"
                );
            }
        }
    }
    use crate::common::signer_ceremony::test_fixtures::{
        EnrolledPin, assert_enrolled_outcome, enrolled_mainnet_profile,
    };

    /// A registry file whose malformed line holds a credential is refused by
    /// the file to check; the line reaches neither the error, its source
    /// chain, nor the envelope.
    #[test]
    fn a_malformed_registry_line_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker, assert_no_marker_in_text,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("networks.toml");
        std::fs::write(
            &path,
            format!(
                "[networks.testnet]\nrpc_url = \"https://user:{CREDENTIAL_MARKER}@rpc.example\n"
            ),
        )
        .expect("write");

        let err = verifier_registry_refusal(VerifierRegistry::open_at(path))
            .expect_err("a malformed registry is refused");
        assert_no_marker(&err, CREDENTIAL_MARKER);
        assert_eq!(
            err.to_string(),
            "the verifier registry cannot be read; check networks.toml in the wallet \
             configuration directory"
        );
        let envelope = Envelope::<()>::err(&err);
        let json = serde_json::to_string(&envelope).expect("serialize");
        assert_no_marker_in_text(&json, CREDENTIAL_MARKER);
    }

    #[test]
    fn audit_writer_mapping_preserves_protected_refusals() {
        for error in crate::common::profile_access::protected_load_errors_for_test() {
            let expected = error.code();
            let result = Err::<(), _>(map_access_error(&error));
            let error = match result {
                Err(error) => error,
                Ok(_) => panic!("protected refusal was swallowed"),
            };
            assert_eq!(error.code(), expected);
        }
    }

    /// A value that is not a contract strkey refuses under the flag that
    /// names it; a contract strkey parses.
    #[test]
    fn parse_contract_flag_names_the_flag_of_a_refused_value() {
        let err = parse_contract_flag("--contract", "NOT_A_CONTRACT").expect_err("refused");
        assert_eq!(err.code(), "validation.address_invalid");
        assert!(err.to_string().starts_with("--contract: "), "{err}");
        let contract = format!("{}", stellar_strkey::Contract([7; 32]));
        assert!(parse_contract_flag("--contract", &contract).is_ok());
    }

    /// A refusal the spending window decided keeps the criterion's own code
    /// through the smart-account bridge, rather than reading as an `sa.*`
    /// failure an agent would answer by rebuilding and re-submitting.
    #[test]
    fn a_policy_refusal_keeps_its_code_through_the_smart_account_bridge() {
        let err = SaError::PolicyDenied {
            reason: Box::new(
                stellar_agent_core::policy::DenyReason::PerPeriodCapExceeded {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                    attempted_stroops: 600,
                    period_used_stroops: 600,
                },
            ),
        };

        let sent = err.after_signed_request(Some(456));
        for wrapped in [wrap_sa_error(&sent), build_sa_error_envelope(&sent)] {
            let reply = Envelope::err(&wrapped).error.expect("policy refusal");
            assert!(reply.message.contains("(ledger 456)"));
            assert!(
                reply.message.starts_with(
                    "this operation was denied by operator policy: 0.00006 XLM is used and \
                     0.00006 XLM more would pass the limit of 0.0001 XLM per 1d"
                ),
                "{}",
                reply.message
            );
            assert_eq!(
                reply.details.expect("signed request")["signature_expiration_ledger"],
                456
            );
            assert_eq!(
                wrapped.code(),
                "policy.deny.per_period_cap_exceeded",
                "expected the criterion's own code, got {wrapped:?}"
            );
            assert!(
                matches!(wrapped.inner(), WalletError::PolicyDenied { .. }),
                "expected a typed policy denial, got {wrapped:?}"
            );
        }
    }

    /// Every other smart-account failure still reports under `sa.*`.
    #[test]
    fn a_deployment_failure_still_reports_its_own_code() {
        let err = SaError::DeploymentFailed {
            phase: "submit",
            redacted_reason: "endpoint refused the bytes".to_owned(),
        };
        assert_eq!(wrap_sa_error(&err).code(), "sa.deployment_failed");
    }

    /// A resolved name with an explicit source, as `--profile <name>` produces.
    fn named(name: &str) -> ResolvedProfileName {
        ResolvedProfileName {
            name: name.to_owned(),
            source: ProfileNameSource::Flag,
        }
    }

    /// The origin-aware writer gate every smart-account, approve, and
    /// timelock command shares: a PERSISTED profile without a minted audit
    /// chain key refuses (`audit.chain_key_unavailable`), and with the key
    /// minted it opens the writer at the profile's configured path.
    #[test]
    #[serial_test::serial]
    fn open_audit_writer_is_origin_aware() {
        use stellar_agent_core::profile::loader as profile_loader;
        use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = StellarAgentHomeGuard::new(dir.path());
        keyring_mock::install().expect("mock store");

        let profile = Profile::builder_testnet_named("gate-test", "svc", "acct", "n-svc", "n-acct")
            .audit_log_path(dir.path().join("audit").join("gate-test.jsonl"))
            .build();
        profile_loader::save_to_dir("gate-test", &profile, &dir.path().join("profiles"))
            .expect("persist profile");

        let (loaded, origin) =
            load_profile_or_synthesize_testnet(&named("gate-test")).expect("load");
        let err = open_audit_writer(&loaded, origin, "gate-test")
            .expect_err("a persisted profile without a minted audit key must refuse");
        assert_eq!(err.code(), "audit.chain_key_unavailable");

        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &profile.audit_log_hash_chain_key_id.service,
            &profile.audit_log_hash_chain_key_id.account,
        )
        .expect("mint audit key");
        let (_writer, path) = open_audit_writer(&loaded, origin, "gate-test")
            .expect("minted key must open the writer");
        assert_eq!(path, loaded.audit_log_path);
    }

    /// A profile NAMED through `--profile` but never authored refuses: the
    /// smart-account surface must not open a writer under the synthesized
    /// permissive fallback for a name the operator chose.
    #[test]
    #[serial_test::serial]
    fn open_audit_writer_refuses_a_named_absent_profile() {
        use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = StellarAgentHomeGuard::new(dir.path());
        keyring_mock::install().expect("mock store");

        let err = load_profile_or_synthesize_testnet(&named("gate-absent"))
            .expect_err("a named profile with no file must refuse, not synthesize");
        assert!(
            matches!(
                err,
                ProfileAccessError::Load(
                    stellar_agent_core::profile::loader::ProfileLoadError::NotFound
                )
            ),
            "a named profile with no file must refuse as absent: {err}"
        );
        assert!(
            !err.message().contains("gate-absent") && !err.to_string().contains("gate-absent"),
            "the refusal must not repeat the requested name: {err}"
        );
    }

    /// With NO profile named and no `default.toml`, the zero-config path
    /// still yields a writer (the sibling of the refusal above), which keeps
    /// the smart-account quickstart working.
    #[test]
    #[serial_test::serial]
    fn open_audit_writer_synthesizes_when_no_profile_was_named() {
        use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = StellarAgentHomeGuard::new(dir.path());
        keyring_mock::install().expect("mock store");

        // The audit writer registry of the process keeps one path per name, and
        // other tests open a writer for `default`.
        let unnamed = ResolvedProfileName {
            name: "synthesized-writer".to_owned(),
            source: ProfileNameSource::Default,
        };
        let (synth, origin) = load_profile_or_synthesize_testnet(&unnamed).expect("synthesis");
        let (_writer, _path) = open_audit_writer(&synth, origin, &unnamed.name)
            .expect("the synthesized zero-config path must still yield a writer");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_resolvers_preflight_before_env_or_device() {
        for role in [
            stellar_agent_network::keyring::EnrolledRole::Agent,
            stellar_agent_network::keyring::EnrolledRole::FeePayer,
        ] {
            crate::common::signer_ceremony::test_fixtures::assert_runtime_preflight(
                |profile, hardware, variable, _| {
                    Box::pin(async move {
                        let flags = SignerSourceFlags {
                            signer_secret_env: variable.map(str::to_owned),
                            sign_with_ledger: hardware,
                            account_index: Some(0),
                        };
                        resolve_signer_for_role(&flags, profile, "enrolled", "boundary", role)
                            .await
                            .map(|_| ())
                    })
                },
                true,
                None,
                true,
            )
            .await;
        }
    }

    /// The secret-env arm derives the same public key ed25519-dalek derives
    /// from the seed, end to end through the mlock ceremony (unlock, derive,
    /// dispose).
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; the variable name is unique to this test"
    )]
    async fn resolve_signer_secret_env_derives_the_expected_public_key() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let seed = [0x42u8; 32];
        let s_strkey = stellar_strkey::ed25519::PrivateKey(seed)
            .as_unredacted()
            .to_string()
            .to_string();
        let expected_g = {
            let vk = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
            stellar_strkey::ed25519::PublicKey(vk.to_bytes())
                .to_string()
                .to_string()
        };
        // Unique variable name: env mutation is process-global under the
        // parallel harness.
        let var = "COMMON_RESOLVE_SIGNER_CEREMONY_TEST_SK";
        unsafe {
            std::env::set_var(var, &s_strkey);
        }
        let flags = SignerSourceFlags {
            signer_secret_env: Some(var.to_owned()),
            sign_with_ledger: false,
            account_index: None,
        };
        let (signer, mlock_degradation) = resolve_signer(
            &flags,
            &Profile::builder_testnet_named("test", "s", "a", "n", "a").build(),
            "test",
            "smart-account-write",
        )
        .await
        .expect("resolve must succeed");
        assert!(
            mlock_degradation.is_none(),
            "a real mlock success/opt-out must not report degradation"
        );
        let derived = signer.public_key().await.expect("public key must derive");
        assert_eq!(derived.to_string().to_string(), expected_g);
        unsafe {
            std::env::remove_var(var);
        }
    }

    /// An unset env var refuses with `validation.secret_env_not_set` without
    /// retaining the variable name.
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    async fn resolve_signer_unset_env_var_is_refused() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let flags = SignerSourceFlags {
            signer_secret_env: Some("COMMON_RESOLVE_SIGNER_UNSET_CREDMARKER7".to_owned()),
            sign_with_ledger: false,
            account_index: None,
        };
        let err = match resolve_signer(
            &flags,
            &Profile::builder_testnet_named("test", "s", "a", "n", "a").build(),
            "test",
            "smart-account-write",
        )
        .await
        {
            Ok(_) => panic!("unset env var must refuse"),
            Err(e) => e,
        };
        assert_eq!(err.code(), "validation.secret_env_not_set");
        assert_eq!(
            err.to_string(),
            "the secret environment variable named by the argument is not set"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, "CREDMARKER7");
    }

    /// A malformed S-strkey refuses before any unlock with
    /// `validation.secret_env_invalid`, without echoing the variable name or value.
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    #[allow(
        unsafe_code,
        reason = "test-only process environment mutation; the variable name is unique to this test"
    )]
    async fn resolve_signer_invalid_s_strkey_is_refused() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let var = "COMMON_RESOLVE_SIGNER_MALFORMED_CREDMARKER7";
        unsafe {
            std::env::set_var(var, "invalid-CREDMARKER7");
        }
        let flags = SignerSourceFlags {
            signer_secret_env: Some(var.to_owned()),
            sign_with_ledger: false,
            account_index: None,
        };
        let err = match resolve_signer(
            &flags,
            &Profile::builder_testnet_named("test", "s", "a", "n", "a").build(),
            "test",
            "smart-account-write",
        )
        .await
        {
            Ok(_) => panic!("malformed S-strkey must refuse"),
            Err(e) => e,
        };
        assert_eq!(err.code(), "validation.secret_env_invalid");
        assert_eq!(
            err.to_string(),
            "the secret environment variable named by the argument must contain a valid S-strkey"
        );
        stellar_agent_test_support::rejected_value::assert_no_marker(&err, "CREDMARKER7");
        unsafe {
            std::env::remove_var(var);
        }
    }

    /// The Ledger signer path resolves through the hardware layer.
    /// With no device attached, it reports a `wallet_state.*` error; a live
    /// device can return a signer. The test rejects every `auth.keyring_*`
    /// code, including missing entries and platform failures.
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    async fn resolve_signer_ledger_source_never_reports_keyring_error() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let flags = SignerSourceFlags {
            signer_secret_env: None,
            sign_with_ledger: true,
            account_index: Some(0),
        };
        let err = match resolve_signer(
            &flags,
            &Profile::builder_testnet_named("test", "s", "a", "n", "a").build(),
            "test",
            "smart-account-write",
        )
        .await
        {
            // A live device resolved a signer; the no-keyring-lookup invariant
            // still holds.
            Ok(_) => return,
            Err(e) => e,
        };
        let code = err.code();
        assert_ne!(
            code, "auth.keyring_not_found",
            "the Ledger path must not surface a keyring-not-found error; got {code}"
        );
        assert!(
            !code.starts_with("auth.keyring_"),
            "the Ledger path must not surface a keyring error; got {code}"
        );
    }

    /// With neither signer-source flag, `resolve_signer` refuses before any key
    /// access or network call with `validation.signer_source_required`, a
    /// missing-input failure, not a keyring condition.
    #[tokio::test(flavor = "multi_thread")]
    #[serial_test::serial]
    async fn resolve_signer_missing_source_reports_signer_source_required() {
        let storage_sandbox =
            stellar_agent_test_support::sandbox::StateSandbox::new().expect("fixture sandbox");
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let flags = SignerSourceFlags {
            signer_secret_env: None,
            sign_with_ledger: false,
            account_index: None,
        };
        let err = match resolve_signer(
            &flags,
            &Profile::builder_testnet_named("test", "s", "a", "n", "a").build(),
            "test",
            "smart-account-write",
        )
        .await
        {
            Ok(_) => panic!("a missing signer-source flag must be refused"),
            Err(e) => e,
        };
        assert_eq!(err.code(), "validation.signer_source_required");
    }

    #[test]
    #[serial_test::parallel]
    fn wallet_io_error_redacts_home_prefixed_path() {
        let home = std::env::var("HOME").expect("HOME is set in test environment");
        let suffix = stellar_agent_test_support::sandbox::LINUX_WALLET_SUFFIX.trim();
        let message =
            format!("networks.toml I/O error at {home}/{suffix}/networks.toml: Permission denied");

        let err = wallet_io_error(IoSource::MulticallRegistryLoad, message);

        match err {
            WalletError::Io { message, .. } => {
                assert!(message.contains(&format!("<HOME>/{suffix}/networks.toml")));
                assert!(!message.contains(&format!("{home}/.local/share/")));
            }
            other => panic!("expected WalletError::Io, got {other:?}"),
        }
    }

    /// `SaError::AuditWriterIo` embeds its path in its Display.
    /// `emit_sa_error` (and therefore `build_sa_error_envelope`) must redact
    /// the message before it reaches the wire envelope, the same way
    /// `wallet_io_error` redacts `WalletError::Io` paths.
    #[test]
    #[serial_test::parallel]
    fn build_sa_error_envelope_redacts_home_prefixed_paths_from_smart_account_message() {
        use std::path::PathBuf;

        let home = std::env::var("HOME").expect("HOME is set in test environment");
        let suffix = stellar_agent_test_support::sandbox::LINUX_WALLET_SUFFIX.trim();
        let path = PathBuf::from(format!("{home}/{suffix}/networks.toml"));
        let sa_err = SaError::AuditWriterIo {
            detail: "permission denied".to_owned(),
            path,
        };

        let wallet_err = build_sa_error_envelope(&sa_err);

        match wallet_err {
            WalletError::SmartAccount { wire_code, message } => {
                assert_eq!(wire_code, "sa.audit_writer_io");
                assert!(
                    message.contains(&format!("<HOME>/{suffix}/networks.toml")),
                    "expected <HOME>-redacted path in message: {message}"
                );
                assert!(
                    !message.contains(&format!("{home}/.local/share/")),
                    "raw home-prefixed path must not leak: {message}"
                );
            }
            other => panic!("expected WalletError::SmartAccount, got {other:?}"),
        }
    }

    /// Resolves the test seed's signer against `profile` through
    /// [`resolve_signer`].
    #[allow(unsafe_code, reason = "serialized test seed variable")]
    async fn resolve_test_seed_signer(profile: &Profile) -> Result<(), WalletError> {
        use crate::common::signer_ceremony::test_fixtures::enrolled_test_secret;

        let var = "ENROLLED_COMMON_TEST_SEED";
        unsafe {
            std::env::set_var(var, enrolled_test_secret());
        }
        let flags = SignerSourceFlags {
            signer_secret_env: Some(var.into()),
            sign_with_ledger: false,
            account_index: None,
        };
        let result = resolve_signer(&flags, profile, "enrolled", "identity-test")
            .await
            .map(|_| ());
        unsafe {
            std::env::remove_var(var);
        }
        result
    }

    async fn enrolled_resolver_case(pin: EnrolledPin) {
        use crate::common::signer_ceremony::{
            set_ledger_signer_factory, test_fixtures::enrolled_test_ledger_factory,
        };

        let profile = enrolled_mainnet_profile(pin);
        let calls = std::rc::Rc::new(std::cell::Cell::new(0usize));
        let observed = calls.clone();
        let base = enrolled_test_ledger_factory();
        let _ledger = set_ledger_signer_factory(std::rc::Rc::new(move |idx, src| {
            observed.set(observed.get() + 1);
            base(idx, src)
        }));
        let flags = SignerSourceFlags {
            signer_secret_env: None,
            sign_with_ledger: true,
            account_index: None,
        };
        let result = resolve_signer(&flags, &profile, "enrolled", "identity-test")
            .await
            .map(|_| ());
        assert_eq!(
            calls.get(),
            usize::from(!matches!(pin, EnrolledPin::Placeholder))
        );
        assert_enrolled_outcome(pin, result);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_resolver_equal() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        enrolled_resolver_case(EnrolledPin::Derived).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_resolver_placeholder() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        enrolled_resolver_case(EnrolledPin::Placeholder).await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_resolver_mismatch() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        enrolled_resolver_case(EnrolledPin::Other).await;
    }

    /// A standard testnet profile admits a signer that is not its pinned account.
    #[tokio::test]
    #[serial_test::serial]
    async fn enrolled_resolver_testnet() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = enrolled_mainnet_profile(EnrolledPin::Other);
        profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
        resolve_test_seed_signer(&profile)
            .await
            .expect("a testnet profile admits an unrelated signer");
    }

    /// A profile whose recorded binding names `dir/audit/a.jsonl` and whose
    /// log path moved to `dir/repointed/a.jsonl`.
    fn repointed_profile(name: &str, dir: &std::path::Path) -> Profile {
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.audit_log_path = dir.join("audit").join("a.jsonl");
        let coord = profile.audit_log_hash_chain_key_id.clone();
        stellar_agent_network::keyring::rotate_keyring_secret_32(&coord.service, &coord.account)
            .expect("seed audit key");
        stellar_agent_network::keyring::KeyringAuditBindingStore::for_profile(name)
            .store(&stellar_agent_core::audit_log::AuditBinding::for_profile(
                &profile,
            ))
            .expect("record binding");
        profile.audit_log_path = dir.join("repointed").join("a.jsonl");
        profile
    }

    /// The read-only open refuses a changed binding with its own code and
    /// creates nothing at the repointed path, the parent directory included.
    #[test]
    #[serial_test::serial]
    fn read_only_open_refuses_a_changed_binding_and_creates_nothing() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = repointed_profile("read-only-binding", dir.path());
        for origin in [ProfileOrigin::Persisted, ProfileOrigin::Synthesized] {
            let err = open_audit_writer_read_only(&profile, origin, "read-only-binding")
                .expect_err("a changed binding refuses");
            assert_eq!(err.code(), "audit.log_binding_changed", "{err}");
        }
        assert!(
            !dir.path().join("repointed").exists(),
            "nothing is created at the repointed path"
        );
    }

    /// The signing open refuses the same way and creates nothing either.
    #[test]
    #[serial_test::serial]
    fn signing_open_refuses_a_changed_binding_and_creates_nothing() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let dir = tempfile::tempdir().expect("tmp dir");
        let profile = repointed_profile("signing-binding", dir.path());
        for origin in [ProfileOrigin::Persisted, ProfileOrigin::Synthesized] {
            let err = open_audit_writer(&profile, origin, "signing-binding")
                .expect_err("a changed binding refuses");
            assert_eq!(err.code(), "audit.log_binding_changed", "{err}");
        }
        assert!(!dir.path().join("repointed").exists());
    }

    /// A test build registers no keyring store, so no unit test reaches the
    /// platform keychain.
    #[test]
    #[serial_test::serial]
    fn a_test_build_registers_no_store() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let mock = keyring_core::get_default_store().expect("the mock store is registered");
        register_keyring_store().expect("a test build registers nothing");
        let after = keyring_core::get_default_store().expect("a store is registered");
        assert!(
            Arc::ptr_eq(&mock, &after),
            "a test build leaves the registered store in place"
        );
    }

    /// A store already registered is kept: the registrar does not run, so
    /// `approve` and the tests keep the store they registered.
    #[test]
    #[serial_test::serial]
    fn a_registered_store_is_kept_and_the_registrar_does_not_run() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let mock = keyring_core::get_default_store().expect("the mock store is registered");
        let calls = std::cell::Cell::new(0_u32);
        ensure_keyring_store_with(|| {
            calls.set(calls.get() + 1);
            Ok(())
        })
        .expect("a registered store needs no registrar");
        assert_eq!(calls.get(), 0, "the registrar runs only without a store");
        let after = keyring_core::get_default_store().expect("a store is registered");
        assert!(Arc::ptr_eq(&mock, &after), "the registered store is kept");
    }
}
