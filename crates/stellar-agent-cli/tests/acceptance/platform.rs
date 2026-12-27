//! Protected installation composition. Adapters supply storage initialization and children.

pub(crate) use super::ephemeral::{OWNER_SEED, SIGNER_SEED};
use super::providers::{self, Authentication, ClientFactory, Environment, Manifest, Refusal};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Command,
};
use stellar_agent_core::{
    approval::presence::{PRESENCE_RP_ID, PresenceApprovalCredential},
    audit_log::{log_path_sha256, tip_anchor::AuditKeyringEntries},
    policy::v1::{presets, verified::OwnerKeySource},
    profile::{
        caip2::Caip2,
        loader,
        name::{ProfileNameSource, validate_path_component_ascii_safe},
        schema::{
            KeyringEntryRef, Profile, ProviderRole, RpcCredentialPlacement, generation_account,
            policy_pin_entry_ref, protections_enablement_entry_ref, signer_identity_entry_ref,
        },
    },
};
use stellar_agent_network::{
    StellarRpcClient,
    policy_engine::{ProfileSelection, build_policy_engine},
};
use zeroize::{Zeroize, Zeroizing};

pub(crate) const PLATFORM: &str = "STELLAR_AGENT_ACCEPTANCE_PLATFORM";
pub(crate) const SETUP: &str = "linux-secret-service-session-v1";
/// The platform record schema: no owner, signer or pin field, since the
/// attempt generates its identities and its approval origin's pin.
pub(crate) const SCHEMA: u32 = 2;
pub(crate) const PLATFORM_HARNESS: &str = "platform-provisioning";
pub(crate) const BROWSER_HARNESS: &str = "browser-origin";
const ROLES: [ProviderRole; 3] = [
    ProviderRole::Primary,
    ProviderRole::Secondary,
    ProviderRole::Oracle,
];

pub(crate) fn refused(field: &'static str, category: &'static str) -> Refusal {
    Refusal::new("platform", field, category)
}

impl Refusal {
    pub(crate) fn teardown(mut self) -> Self {
        self.cleanup_failed = true;
        self
    }
}

/// Keeps the primary failure and carries a failed teardown through the caller.
pub(crate) fn finish_cleanup<T, U>(
    primary: Result<T, Refusal>,
    cleanup: Result<U, Refusal>,
) -> Result<T, Refusal> {
    match (primary, cleanup) {
        (result, Ok(_)) => result,
        (Err(error), Err(_)) | (Ok(_), Err(error)) => Err(error.teardown()),
    }
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct AttemptFailure {
    #[serde(flatten)]
    refusal: Refusal,
    pub(crate) cleanup_failed: bool,
}
impl From<Refusal> for AttemptFailure {
    fn from(refusal: Refusal) -> Self {
        Self {
            cleanup_failed: refusal.cleanup_failed,
            refusal,
        }
    }
}
impl std::ops::Deref for AttemptFailure {
    type Target = Refusal;
    fn deref(&self) -> &Refusal {
        &self.refusal
    }
}
fn required(
    env: &impl Environment,
    slot: &str,
    field: &'static str,
) -> Result<Zeroizing<String>, Refusal> {
    let value = Zeroizing::new(
        env.get(slot)
            .map_err(|_| refused(field, "missing_or_non_unicode"))?,
    );
    if value.trim().is_empty() {
        return Err(refused(field, "empty"));
    }
    Ok(value)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Configuration {
    schema: u32,
    environment: String,
    configuration: String,
    setup: String,
    no_unlock_secret: bool,
    prefix: String,
    approval_export: Option<String>,
    rp_id: String,
    origin_mode: String,
    approval_origin: Option<String>,
    preset: String,
    asset: String,
    tolerated_loss: Option<String>,
    typical_payment: Option<String>,
    unlisted_budget: bool,
    total_budget: bool,
    classic_max_fee_per_op_stroops: u32,
    contract_transfer_max_fee_stroops: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    credential_id_b64url: String,
    public_key_sec1_b64url: String,
    #[serde(rename = "profile")]
    _profile: Option<String>,
    #[serde(rename = "rp_id")]
    _rp_id: Option<String>,
    #[serde(rename = "credential_fingerprint")]
    _fingerprint: Option<String>,
    #[serde(rename = "policy_entry_toml")]
    _entry: Option<String>,
    #[serde(rename = "policy_path")]
    _policy_path: Option<PathBuf>,
    #[serde(rename = "credential_count")]
    _credential_count: Option<usize>,
    #[serde(rename = "classic_max_fee_per_op_stroops")]
    _classic_max_fee_per_op_stroops: Option<u32>,
    #[serde(rename = "signature_voided")]
    _signature_voided: Option<bool>,
    #[serde(rename = "next_steps")]
    _next_steps: Option<Vec<String>>,
}

pub(crate) struct Inputs {
    pub(crate) providers: Manifest,
    config: Configuration,
    credential: Option<PresenceApprovalCredential>,
    preexisting_export_id: Option<String>,
    pin: Option<[u8; 32]>,
    pub(crate) binary: PathBuf,
    /// The provider manifest's profile, against which the policy body validates.
    profile: Profile,
}

fn parse_approval_export(raw: &str) -> Result<PresenceApprovalCredential, Refusal> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| refused("approval_credential", "invalid"))?;
    let data = if let Some(data) = value.get("data") {
        if value.get("ok") != Some(&serde_json::Value::Bool(true))
            || value.as_object().is_none_or(|v| {
                v.keys()
                    .any(|k| !["ok", "data", "request_id"].contains(&k.as_str()))
            })
        {
            return Err(refused("approval_credential", "invalid"));
        }
        data.clone()
    } else {
        value
    };
    let export: Export =
        serde_json::from_value(data).map_err(|_| refused("approval_credential", "invalid"))?;
    PresenceApprovalCredential::from_encoded(
        &export.credential_id_b64url,
        &export.public_key_sec1_b64url,
    )
    .map_err(|_| refused("approval_credential", "invalid"))
}

impl Inputs {
    /// Reads the public records and binds `pin`, the generated pin of a signed origin.
    pub(crate) fn read(
        env: &impl Environment,
        binary: PathBuf,
        live_feature: bool,
        pin: Option<[u8; 32]>,
    ) -> Result<Self, Refusal> {
        let mut inputs = Self::read_public(env, binary, live_feature)?;
        inputs.bind_pin(pin)?;
        Ok(inputs)
    }

    /// Validates shared platform inputs without requiring or adopting a preexisting
    /// export, and binds `pin`.
    pub(crate) fn read_for_browser(
        env: &impl Environment,
        binary: PathBuf,
        live_feature: bool,
        pin: Option<[u8; 32]>,
    ) -> Result<Self, Refusal> {
        let mut inputs = Self::read_public_for_browser(env, binary, live_feature)?;
        inputs.bind_pin(pin)?;
        Ok(inputs)
    }

    /// Validates the public records alone: no pin, no seed and no secret value.
    pub(crate) fn read_public(
        env: &impl Environment,
        binary: PathBuf,
        live_feature: bool,
    ) -> Result<Self, Refusal> {
        Self::read_with_credential_mode(env, binary, live_feature, true)
    }

    /// [`Self::read_public`] without requiring or adopting a preexisting export.
    pub(crate) fn read_public_for_browser(
        env: &impl Environment,
        binary: PathBuf,
        live_feature: bool,
    ) -> Result<Self, Refusal> {
        Self::read_with_credential_mode(env, binary, live_feature, false)
    }

    fn read_with_credential_mode(
        env: &impl Environment,
        binary: PathBuf,
        live_feature: bool,
        require_export: bool,
    ) -> Result<Self, Refusal> {
        super::ephemeral::refuse_retired_slots(env)?;
        let (providers, mut profile) = providers::configuration(env)?;
        profile.oracle_provider_url = Some(
            providers
                .oracle
                .url
                .parse()
                .map_err(|_| refused("providers", "oracle_url_invalid"))?,
        );
        let config: Configuration = toml::from_str(&required(env, PLATFORM, "configuration")?)
            .map_err(|_| refused("configuration", "invalid_schema"))?;
        if config.schema != SCHEMA {
            return Err(refused("schema", "unsupported"));
        }
        if config.environment != providers.environment
            || config.configuration != providers.configuration
        {
            return Err(refused("configuration", "identity_mismatch"));
        }
        if config.setup != SETUP
            || providers.platform.reference != config.setup
            || !config.no_unlock_secret
            || !providers.platform.no_secret
            || !providers.platform.secret_refs.is_empty()
        {
            return Err(refused("setup", "incomplete_or_conflicting"));
        }
        if !config.prefix.starts_with("acceptance-")
            || config.prefix.len() > 48
            || validate_path_component_ascii_safe(&config.prefix).is_err()
        {
            return Err(refused("prefix", "dedicated_namespace_required"));
        }
        let (credential, preexisting_export_id) = match (&config.approval_export, require_export) {
            (Some(raw), true) => (Some(parse_approval_export(raw)?), None),
            (None, true) => return Err(refused("configuration", "invalid_schema")),
            (Some(raw), false) if !raw.trim().is_empty() => {
                let parsed = parse_approval_export(raw)?;
                (None, Some(parsed.credential_id_b64url().to_owned()))
            }
            (_, false) => (None, None),
        };
        match (config.origin_mode.as_str(), &config.approval_origin) {
            ("local", None) if config.rp_id == PRESENCE_RP_ID => {}
            ("signed", Some(_)) => {}
            ("signed", None) => return Err(refused("approval_origin", "missing")),
            _ => return Err(refused("rp_id", "mode_mismatch")),
        }
        config.spending()?;
        if config.classic_max_fee_per_op_stroops == 0
            || config.contract_transfer_max_fee_stroops == 0
        {
            return Err(refused("policy", "fee_cap_required"));
        }
        validate_selection(env, live_feature)?;
        validate_binary(&binary)?;
        Ok(Self {
            providers,
            config,
            credential,
            preexisting_export_id,
            pin: None,
            binary,
            profile,
        })
    }

    /// Binds the generated pin of a signed origin, then validates the origin and pin
    /// pair and the policy body that carries them. A local origin takes no pin.
    pub(crate) fn bind_pin(&mut self, pin: Option<[u8; 32]>) -> Result<(), Refusal> {
        match (self.config.origin_mode.as_str(), pin) {
            ("signed", None) => return Err(refused("approval_pin", "missing")),
            ("local", Some(_)) => return Err(refused("approval_pin", "unexpected")),
            _ => {}
        }
        self.pin = pin;
        let mut origin = toml_edit::Table::new();
        if let Some(value) = &self.config.approval_origin {
            origin["approval_origin"] = toml_edit::value(value);
        }
        if let Some(pin) = &self.pin {
            origin["approval_cert_spki_sha256"] = toml_edit::value(hex::encode(pin));
        }
        let (parsed, _) =
            stellar_agent_core::policy::v1::approval_origin::validate_bootstrap(&origin)
                .map_err(|_| refused("approval_origin", "invalid"))?;
        match (self.config.origin_mode.as_str(), parsed) {
            ("local", None) => {}
            ("signed", Some(origin)) if self.config.rp_id == origin.rp_id() => {}
            _ => return Err(refused("rp_id", "mode_mismatch")),
        }
        let inputs = &*self;
        let profile = &inputs.profile;
        let validation_credential = match &inputs.credential {
            Some(credential) => credential.clone(),
            None => {
                let sample = stellar_agent_test_support::webauthn::fixture_authenticator();
                PresenceApprovalCredential::from_encoded(
                    &sample.credential_id_b64url(),
                    &sample.public_key_sec1_b64url(),
                )
                .map_err(|_| refused("approval_credential", "invalid"))?
            }
        };
        let body = inputs.policy_body_with("acceptance", &validation_credential)?;
        stellar_agent_core::policy::v1::validate_unsigned_policy(
            &body.to_string(),
            "acceptance",
            &profile.network_passphrase,
        )
        .map_err(|_| refused("policy", "body_invalid"))?;
        stellar_agent_core::policy::v1::verified::validate_provisioning_body(&body, profile)
            .map_err(|_| refused("policy", "provisioning_invalid"))?;
        stellar_agent_core::policy::v1::protected_minimum::validate(&body, profile, "acceptance")
            .map_err(|_| refused("policy", "minimum_unmet"))?;
        Ok(())
    }

    pub(crate) fn origin_mode(&self) -> &str {
        &self.config.origin_mode
    }

    pub(crate) fn rp_id(&self) -> &str {
        &self.config.rp_id
    }

    pub(crate) fn approval_origin(&self) -> Option<&str> {
        self.config.approval_origin.as_deref()
    }

    /// The bound pin of a signed origin, the SHA-256 of the generated leaf's
    /// SubjectPublicKeyInfo.
    pub(crate) fn approval_pin(&self) -> Option<[u8; 32]> {
        self.pin
    }

    pub(crate) fn prefix(&self) -> &str {
        &self.config.prefix
    }

    pub(crate) fn preexisting_export_id(&self) -> Option<&str> {
        self.preexisting_export_id.as_deref()
    }

    pub(crate) fn supplied_credential(&self) -> Option<&PresenceApprovalCredential> {
        self.credential.as_ref()
    }

    pub(crate) fn supply_credential(
        &mut self,
        credential: PresenceApprovalCredential,
    ) -> Result<(), Refusal> {
        if self
            .preexisting_export_id
            .as_deref()
            .is_some_and(|existing| existing == credential.credential_id_b64url())
        {
            return Err(refused("approval_credential", "preexisting_reused"));
        }
        self.credential = Some(credential);
        Ok(())
    }

    /// Derives a separate local-control configuration with no signed remote origin.
    pub(crate) fn local_control_copy(
        &self,
        credential: PresenceApprovalCredential,
    ) -> Result<Self, Refusal> {
        let config = Configuration {
            schema: self.config.schema,
            environment: self.config.environment.clone(),
            configuration: self.config.configuration.clone(),
            setup: self.config.setup.clone(),
            no_unlock_secret: self.config.no_unlock_secret,
            prefix: self.config.prefix.clone(),
            approval_export: None,
            rp_id: PRESENCE_RP_ID.to_owned(),
            origin_mode: "local".to_owned(),
            approval_origin: None,
            preset: self.config.preset.clone(),
            asset: self.config.asset.clone(),
            tolerated_loss: self.config.tolerated_loss.clone(),
            typical_payment: self.config.typical_payment.clone(),
            unlisted_budget: self.config.unlisted_budget,
            total_budget: self.config.total_budget,
            classic_max_fee_per_op_stroops: self.config.classic_max_fee_per_op_stroops,
            contract_transfer_max_fee_stroops: self.config.contract_transfer_max_fee_stroops,
        };
        if self
            .preexisting_export_id
            .as_deref()
            .is_some_and(|existing| existing == credential.credential_id_b64url())
        {
            return Err(refused("approval_credential", "preexisting_reused"));
        }
        Ok(Self {
            providers: self.providers.clone(),
            config,
            credential: Some(credential),
            preexisting_export_id: self.preexisting_export_id.clone(),
            pin: None,
            binary: self.binary.clone(),
            profile: self.profile.clone(),
        })
    }

    pub(crate) fn init_args(&self, name: &str) -> Vec<String> {
        let mut init: Vec<String> = [
            "profile",
            "init",
            "--profile",
            name,
            "--network",
            "testnet",
            "--protections",
            "mainnet-equivalent",
            "--engine",
            "v1",
            "--rpc-url",
            &self.providers.primary.url,
            "--preset",
            &self.config.preset,
            "--asset",
            &self.config.asset,
            "--unlisted-budget",
            if self.config.unlisted_budget {
                "yes"
            } else {
                "no"
            },
            "--total-budget",
            if self.config.total_budget {
                "yes"
            } else {
                "no"
            },
        ]
        .map(str::to_owned)
        .into();
        for (flag, value) in [
            ("--tolerated-loss", &self.config.tolerated_loss),
            ("--typical-payment", &self.config.typical_payment),
        ] {
            if let Some(value) = value {
                init.extend([flag.into(), value.clone()]);
            }
        }
        init
    }

    pub(crate) fn oracle_fragment(&self) -> String {
        let mut fragment = toml_edit::DocumentMut::new();
        fragment["oracle_provider_url"] = toml_edit::value(&self.providers.oracle.url);
        let mut providers = toml_edit::Table::new();
        providers.set_implicit(true);
        for (role, record) in [
            ("primary", &self.providers.primary),
            ("oracle", &self.providers.oracle),
        ] {
            let mut table = toml_edit::Table::new();
            table["host"] = toml_edit::value(&record.host);
            table["operator"] = toml_edit::value(&record.operator);
            if role == "oracle" {
                table["independent_of_primary"] = toml_edit::value(true);
            }
            providers.insert(role, toml_edit::Item::Table(table));
        }
        fragment.insert("providers", toml_edit::Item::Table(providers));
        fragment.to_string()
    }

    fn roles(&self) -> [&providers::Role; 3] {
        [
            &self.providers.primary,
            &self.providers.secondary,
            &self.providers.oracle,
        ]
    }

    pub(crate) fn matches(&self, profile: &Profile, enrolled: bool) -> Result<(), Refusal> {
        if profile.chain_id != Caip2::Testnet || !profile.protection_requirements().is_protected() {
            return Err(refused("profile", "protected_testnet_required"));
        }
        for (index, role) in ROLES.iter().enumerate() {
            let expected = self.roles()[index];
            let records = profile
                .providers
                .as_ref()
                .ok_or_else(|| refused("providers", "incomplete"))?;
            let actual = records
                .record_for(*role)
                .ok_or_else(|| refused("providers", "incomplete"))?;
            let same_record = match role {
                ProviderRole::Primary => records
                    .primary
                    .as_ref()
                    .is_some_and(|r| r.host == expected.host && r.operator == expected.operator),
                ProviderRole::Secondary => records.secondary.as_ref().is_some_and(|r| {
                    r.host == expected.host
                        && r.operator == expected.operator
                        && r.independent_of_primary
                }),
                ProviderRole::Oracle => records.oracle.as_ref().is_some_and(|r| {
                    r.host == expected.host
                        && r.operator == expected.operator
                        && r.independent_of_primary
                }),
                _ => false,
            };
            if profile.role_url(*role) != Some(expected.url.as_str()) || !same_record {
                return Err(refused("providers", "configuration_mismatch"));
            }
            if enrolled {
                match &expected.authentication {
                    Authentication::Public {}
                        if actual.credential.is_none() && actual.placement.is_none() => {}
                    Authentication::Credential { placement, .. }
                        if actual.placement == Some(placement)
                            && actual.credential
                                == Some(&KeyringEntryRef::default_rpc_credential(
                                    &profile_name(profile)?,
                                    *role,
                                )) => {}
                    _ => return Err(refused("providers", "credential_binding_mismatch")),
                }
            }
        }
        Ok(())
    }

    fn policy_body_with(
        &self,
        name: &str,
        credential: &PresenceApprovalCredential,
    ) -> Result<toml_edit::DocumentMut, Refusal> {
        let mut body: toml_edit::DocumentMut =
            presets::policy_body(name, Caip2::Testnet, &self.config.spending()?)
                .parse()
                .map_err(|_| refused("policy", "preset_invalid"))?;
        self.configure_policy_with(&mut body, credential)?;
        Ok(body)
    }

    pub(crate) fn configure_policy(
        &self,
        body: &mut toml_edit::DocumentMut,
    ) -> Result<(), Refusal> {
        let credential = self
            .credential
            .as_ref()
            .ok_or_else(|| refused("approval_credential", "missing"))?;
        self.configure_policy_with(body, credential)
    }

    /// The least amount the installed policy asks approval for, and whether
    /// the preset itself writes its threshold. A preset writes none at its cap.
    fn payment_limits(&self) -> Result<(i64, bool), Refusal> {
        let spending = self.config.spending()?;
        if spending.asset != presets::PresetAsset::Native {
            return Err(refused("payment", "native_asset_required"));
        }
        let cap = spending.per_tx_cap_stroops;
        let own = spending.approval_above_stroops.filter(|own| *own < cap);
        let amount = i64::try_from(own.map_or(cap, |own| own + 1))
            .map_err(|_| refused("payment", "amount_out_of_range"))?;
        Ok((amount, own.is_some()))
    }

    /// The amount of the acceptance payment, in native stroops.
    pub(crate) fn payment_stroops(&self) -> Result<i64, Refusal> {
        self.payment_limits().map(|(amount, _)| amount)
    }

    /// Lists `recipient` on the payment rules and makes the policy ask for
    /// approval of [`Self::payment_stroops`].
    pub(crate) fn configure_payment(
        &self,
        body: &toml_edit::DocumentMut,
        recipient: &str,
    ) -> Result<toml_edit::DocumentMut, Refusal> {
        let invalid = || refused("payment", "policy_invalid");
        let mut body: toml_edit::DocumentMut = presets::add_recipient(&body.to_string(), recipient)
            .map_err(|_| invalid())?
            .parse()
            .map_err(|_| invalid())?;
        if let (amount, false) = self.payment_limits()? {
            let mut threshold = toml_edit::InlineTable::new();
            threshold.insert("kind", "approval_above".into());
            threshold.insert("asset", "native".into());
            threshold.insert("max_stroops", (amount - 1).to_string().into());
            body["rules"]
                .as_array_of_tables_mut()
                .and_then(|rules| {
                    rules
                        .iter_mut()
                        .find(|rule| rule["match"]["tool"].as_str() == Some("stellar_pay"))
                })
                .and_then(|rule| rule["criteria"].as_array_mut())
                .ok_or_else(invalid)?
                .push(threshold);
        }
        Ok(body)
    }

    fn configure_policy_with(
        &self,
        body: &mut toml_edit::DocumentMut,
        credential: &PresenceApprovalCredential,
    ) -> Result<(), Refusal> {
        body["protections"]["chain"] = toml_edit::value(Caip2::Testnet.caip2_str());
        let mut entries = toml_edit::Array::new();
        let mut entry = toml_edit::InlineTable::new();
        entry.insert(
            "credential_id_b64url",
            credential.credential_id_b64url().into(),
        );
        entry.insert(
            "public_key_sec1_b64url",
            credential.public_key_sec1_b64url().into(),
        );
        entries.push(entry);
        body["protections"]["approval_credentials"] = toml_edit::value(entries);
        body["protections"]["classic_max_fee_per_op_stroops"] =
            toml_edit::value(i64::from(self.config.classic_max_fee_per_op_stroops));
        body["contract_transfer_max_fee_stroops"] =
            toml_edit::value(i64::from(self.config.contract_transfer_max_fee_stroops));
        if let Some(origin) = &self.config.approval_origin {
            body["protections"]["approval_origin"] = toml_edit::value(origin);
        }
        if let Some(pin) = &self.pin {
            body["protections"]["approval_cert_spki_sha256"] = toml_edit::value(hex::encode(pin));
        }
        stellar_agent_core::policy::v1::approval_credentials::parse_approval_credentials(
            body.get("protections")
                .and_then(|p| p.get("approval_credentials")),
        )
        .map_err(|_| refused("policy", "credential_invalid"))?;
        Ok(())
    }
}

fn profile_name(profile: &Profile) -> Result<String, Refusal> {
    stellar_agent_core::profile::name::derive_profile_name_from_owner_key(profile)
        .map(str::to_owned)
        .ok_or_else(|| refused("profile", "identity_invalid"))
}

impl Configuration {
    fn spending(&self) -> Result<presets::DerivedSpending, Refusal> {
        let invalid = |_| refused("policy", "preset_invalid");
        let asset = match self.asset.as_str() {
            "XLM" => presets::PresetAsset::Native,
            "USDC" => presets::PresetAsset::Usdc {
                issuer: stellar_agent_stablecoin::pins::USDC_TESTNET_ISSUER.into(),
            },
            _ => return Err(refused("policy", "asset_invalid")),
        };
        presets::derive(&presets::PresetInput {
            preset: presets::find_preset(&self.preset).map_err(invalid)?,
            asset,
            tolerated_loss_stroops: self
                .tolerated_loss
                .as_deref()
                .map(presets::parse_amount)
                .transpose()
                .map_err(invalid)?,
            typical_payment_stroops: self
                .typical_payment
                .as_deref()
                .map(presets::parse_amount)
                .transpose()
                .map_err(invalid)?,
            unlisted_budget: self.unlisted_budget,
            total_budget: self.total_budget,
        })
        .map_err(invalid)
    }
}

pub(crate) fn validate_selection(
    env: &impl Environment,
    live_feature: bool,
) -> Result<(), Refusal> {
    if !live_feature
        || required(env, "STELLAR_AGENT_TEST_KEYRING", "selection")?.as_str() != "platform"
        || required(env, "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING", "permit")?.as_str()
            != "real-platform-keyring"
    {
        return Err(refused("storage", "explicit_platform_required"));
    }
    if env.present("STELLAR_AGENT_KEYRING_BACKEND")
        || env.present("STELLAR_AGENT_HEADLESS_KEYRING_KEY")
    {
        return Err(refused("storage", "conflicting_selection"));
    }
    Ok(())
}

pub(crate) fn validate_binary(path: &Path) -> Result<(), Refusal> {
    if !path.is_absolute() || !path.is_file() {
        return Err(refused("binary", "missing"));
    }
    stellar_agent_test_support::sandbox::require_isolated_executable(path)
        .map_err(|_| refused("binary", "isolation_required"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArtifactFile {
    path: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bundle {
    schema: u32,
    revision: String,
    mainnet_write: bool,
    target: String,
    test_features: Vec<String>,
    share: String,
    filter: String,
    selected: bool,
    cli: ArtifactFile,
    harness: ArtifactFile,
}

/// A prebuilt invocation resolves only the verified sibling artifact.
pub(crate) fn selected_binary(
    env: &impl Environment,
    cargo_binary: &Path,
) -> Result<PathBuf, Refusal> {
    selected_binary_for(env, cargo_binary, PLATFORM_HARNESS)
}

pub(crate) fn selected_binary_for(
    env: &impl Environment,
    cargo_binary: &Path,
    expected_harness: &str,
) -> Result<PathBuf, Refusal> {
    if !env.present("STELLAR_AGENT_ACCEPTANCE_BUNDLE") {
        if env.present("STELLAR_AGENT_ACCEPTANCE_CLI") {
            return Err(refused("artifact", "bundle_required"));
        }
        validate_binary(cargo_binary)?;
        let revision = required(env, "EXPECTED_REVISION", "revision")?;
        let output = Command::new("git")
            .env_clear()
            .args(["-C", env!("CARGO_MANIFEST_DIR"), "rev-parse", "HEAD"])
            .output()
            .map_err(|_| refused("revision", "checkout_unavailable"))?;
        if !output.status.success()
            || String::from_utf8_lossy(&output.stdout).trim() != revision.as_str()
        {
            return Err(refused("revision", "checkout_mismatch"));
        }
        return Ok(cargo_binary.to_path_buf());
    }
    let root =
        PathBuf::from(required(env, "STELLAR_AGENT_ACCEPTANCE_BUNDLE", "artifact")?.as_str());
    let bytes = std::fs::read(root.join("manifest.json"))
        .map_err(|_| refused("artifact", "manifest_missing"))?;
    let bundle: Bundle =
        serde_json::from_slice(&bytes).map_err(|_| refused("artifact", "manifest_invalid"))?;
    let revision = required(env, "EXPECTED_REVISION", "revision")?;
    let share = env
        .get("SHARE")
        .map_err(|_| refused("artifact", "selection_missing"))?;
    let filter = env
        .get("FILTER")
        .map_err(|_| refused("artifact", "selection_missing"))?;
    let (binary, harness) =
        verify_bundle_for(&root, &bundle, &revision, &share, &filter, expected_harness)?;
    if PathBuf::from(required(env, "STELLAR_AGENT_ACCEPTANCE_CLI", "binary")?.as_str())
        .canonicalize()
        .ok()
        .as_ref()
        != Some(&binary)
        || std::env::current_exe()
            .ok()
            .and_then(|p| p.canonicalize().ok())
            .as_ref()
            != Some(&harness)
    {
        return Err(refused("artifact", "executable_mismatch"));
    }
    Ok(binary)
}

pub(crate) fn verify_bundle(
    root: &Path,
    bundle: &Bundle,
    revision: &str,
    share: &str,
    filter: &str,
) -> Result<(PathBuf, PathBuf), Refusal> {
    verify_bundle_for(root, bundle, revision, share, filter, PLATFORM_HARNESS)
}

pub(crate) fn verify_bundle_for(
    root: &Path,
    bundle: &Bundle,
    revision: &str,
    share: &str,
    filter: &str,
    expected_harness: &str,
) -> Result<(PathBuf, PathBuf), Refusal> {
    if bundle.schema != 1
        || bundle.revision != revision
        || bundle.mainnet_write != stellar_agent_core::build_info::MAINNET_WRITE
        || bundle.target != format!("{}-unknown-linux-gnu", std::env::consts::ARCH)
        || bundle.share != share
        || bundle.filter != filter
        || !bundle.selected
        || bundle.test_features
            != [
                "live-platform-keyring",
                "test-helpers",
                "testnet-acceptance",
            ]
    {
        return Err(refused("artifact", "metadata_mismatch"));
    }
    let root = root
        .canonicalize()
        .map_err(|_| refused("artifact", "directory_missing"))?;
    let file = |entry: &ArtifactFile, expected: &str| {
        if entry.path != expected {
            return Err(refused("artifact", "path_invalid"));
        }
        let path = root
            .join(&entry.path)
            .canonicalize()
            .map_err(|_| refused("artifact", "executable_missing"))?;
        if path.parent() != Some(root.as_path()) {
            return Err(refused("artifact", "path_invalid"));
        }
        let bytes = std::fs::read(&path).map_err(|_| refused("artifact", "read_failed"))?;
        if stellar_agent_core::hex::encode(&Sha256::digest(&bytes)) != entry.sha256 {
            return Err(refused("artifact", "digest_mismatch"));
        }
        validate_binary(&path)?;
        Ok(path)
    };
    Ok((
        file(&bundle.cli, "stellar-agent")?,
        file(&bundle.harness, expected_harness)?,
    ))
}

pub(crate) struct Secrets {
    owner: Zeroizing<String>,
    signer: Zeroizing<String>,
    signer_public: String,
    owner_public: String,
    providers: Vec<Option<Zeroizing<String>>>,
}
impl Secrets {
    pub(crate) fn owner_public(&self) -> &str {
        &self.owner_public
    }

    pub(crate) fn signer_public(&self) -> &str {
        &self.signer_public
    }

    pub(crate) fn owner(&self) -> &str {
        &self.owner
    }

    /// Joins the attempt's generated identities with the provider credentials.
    pub(crate) fn new(
        identities: super::ephemeral::Identities,
        credentials: ProviderCredentials,
    ) -> Result<Self, Refusal> {
        let super::ephemeral::Identities { owner, signer } = identities;
        let public = |value: &str| {
            let mut secret = stellar_strkey::ed25519::PrivateKey::from_string(value)
                .map_err(|_| refused("seed", "invalid"))?;
            let key = ed25519_dalek::SigningKey::from_bytes(&secret.0)
                .verifying_key()
                .to_bytes();
            secret.0.zeroize();
            Ok::<_, Refusal>(
                stellar_strkey::ed25519::PublicKey(key)
                    .to_string()
                    .to_string(),
            )
        };
        let signer_public = public(&signer)?;
        let owner_public = public(&owner)?;
        if owner_public == signer_public {
            return Err(refused("seed", "distinct_identities_required"));
        }
        Ok(Self {
            owner,
            signer,
            signer_public,
            owner_public,
            providers: credentials.0,
        })
    }
}

/// The selected provider credentials, one optional value per role.
pub(crate) struct ProviderCredentials(Vec<Option<Zeroizing<String>>>);

impl ProviderCredentials {
    pub(crate) fn read(inputs: &Inputs, env: &impl Environment) -> Result<Self, Refusal> {
        let mut providers = Vec::new();
        for (index, role) in inputs.roles().iter().enumerate() {
            providers.push(match role.authentication {
                Authentication::Public {} => None,
                Authentication::Credential { .. } => {
                    let value = required(env, providers::SLOTS[index].1, "provider_credential")?;
                    stellar_agent_core::profile::schema::check_rpc_credential_value(&value)
                        .map_err(|_| refused("provider_credential", "invalid"))?;
                    Some(value)
                }
            });
        }
        Ok(Self(providers))
    }
}

/// Replaces only scalar value spans or inserts fields/tables into the original bytes.
pub(crate) fn merge_providers(raw: &str, inputs: &Inputs) -> Result<String, Refusal> {
    let parsed = toml_edit::Document::parse(raw).map_err(|_| refused("merge", "invalid_toml"))?;
    let newline = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let mut edits: Vec<(std::ops::Range<usize>, String)> = Vec::new();
    let root_end = raw
        .lines()
        .scan(0, |offset, line| {
            let current = *offset;
            *offset += line.len()
                + if raw.as_bytes().get(current + line.len()) == Some(&b'\r') {
                    2
                } else {
                    1
                };
            Some((current, line))
        })
        .find(|(_, line)| line.trim_start().starts_with('['))
        .map_or(raw.len(), |(offset, _)| offset);
    let encode = |value: &str| toml_edit::Value::from(value).to_string();
    let root = parsed.as_table();
    if let Some(item) = root.get("secondary_rpc_url") {
        if item.as_str() != Some(&inputs.providers.secondary.url) {
            edits.push((
                item.span().ok_or_else(|| refused("merge", "ambiguous"))?,
                encode(&inputs.providers.secondary.url),
            ));
        }
    } else {
        let prefix = if root_end > 0 && !raw[..root_end].ends_with('\n') {
            newline
        } else {
            ""
        };
        edits.push((
            root_end..root_end,
            format!(
                "{prefix}secondary_rpc_url = {}{newline}",
                encode(&inputs.providers.secondary.url)
            ),
        ));
    }
    let mut append = String::new();
    for (index, role) in inputs.roles().into_iter().enumerate() {
        let name = ROLES[index].as_str();
        let fields = [
            ("operator", toml_edit::Value::from(role.operator.as_str())),
            ("host", toml_edit::Value::from(role.host.as_str())),
        ];
        let table = root.get("providers").and_then(|v| v.get(name));
        if let Some(table) = table {
            let table = table
                .as_table()
                .ok_or_else(|| refused("merge", "ambiguous"))?;
            let mut insert = String::new();
            for (key, value) in fields.into_iter().chain(
                (index != 0).then_some(("independent_of_primary", toml_edit::Value::from(true))),
            ) {
                if let Some(item) = table.get(key) {
                    let span = item.span().ok_or_else(|| refused("merge", "ambiguous"))?;
                    if item.as_str() != value.as_str() || item.as_bool() != value.as_bool() {
                        edits.push((span, value.to_string()));
                    }
                } else {
                    insert.push_str(&format!("{key} = {value}{newline}"));
                }
            }
            if !insert.is_empty() {
                let end = table
                    .span()
                    .ok_or_else(|| refused("merge", "ambiguous"))?
                    .end;
                let offset = raw[end..].find('\n').map_or(raw.len(), |n| end + n + 1);
                if offset > 0 && !raw[..offset].ends_with('\n') {
                    insert.insert_str(0, newline);
                }
                edits.push((offset..offset, insert));
            }
        } else {
            append.push_str(&format!("{newline}[providers.{name}]{newline}"));
            for (key, value) in fields {
                append.push_str(&format!("{key} = {value}{newline}"));
            }
            if index != 0 {
                append.push_str(&format!("independent_of_primary = true{newline}"));
            }
        }
    }
    if !append.is_empty() {
        edits.push((raw.len()..raw.len(), append));
    }
    edits.sort_by_key(|(span, _)| (span.start, span.end));
    let mut result = String::new();
    let mut preserved = Vec::new();
    let mut offset = 0;
    for (span, value) in edits {
        if span.start < offset || span.end > raw.len() {
            return Err(refused("merge", "ambiguous"));
        }
        preserved.push((result.len(), offset..span.start));
        result.push_str(&raw[offset..span.start]);
        result.push_str(&value);
        offset = span.end;
    }
    preserved.push((result.len(), offset..raw.len()));
    result.push_str(&raw[offset..]);
    if preserved.iter().any(|(output, original)| {
        result.as_bytes().get(*output..*output + original.len())
            != Some(&raw.as_bytes()[original.clone()])
    }) {
        return Err(refused("merge", "preservation_failed"));
    }
    toml_edit::Document::parse(&result).map_err(|_| refused("merge", "invalid_result"))?;
    Ok(result)
}

pub(crate) fn merge_and_load(path: &Path, name: &str, inputs: &Inputs) -> Result<Profile, Refusal> {
    let original = std::fs::read_to_string(path).map_err(|_| refused("merge", "read_failed"))?;
    let result = merge_providers(&original, inputs)?;
    if std::fs::read_to_string(path).map_err(|_| refused("merge", "read_failed"))? != original {
        return Err(refused("merge", "file_changed"));
    }
    std::fs::write(path, result).map_err(|_| refused("merge", "write_failed"))?;
    load_configured(name, inputs, false)
}

pub(crate) fn load_configured(
    name: &str,
    inputs: &Inputs,
    enrolled: bool,
) -> Result<Profile, Refusal> {
    let profile = loader::load(name, None).map_err(|_| refused("profile", "loader_refused"))?;
    inputs.matches(&profile, enrolled)?;
    Ok(profile)
}

/// The environment that gives an offline CLI child a working keyring: the
/// encrypted file store in its own home, under a fixed test key.
const OFFLINE_CHILD_STORE: [(&str, &str); 2] = [
    ("STELLAR_AGENT_KEYRING_BACKEND", "headless-env"),
    (
        "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ),
];

pub(crate) struct OwnedEntries {
    entries: Vec<KeyringEntryRef>,
    clean: bool,
}
impl OwnedEntries {
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            clean: false,
        }
    }
    pub(crate) fn register(&mut self, coordinate: KeyringEntryRef) -> Result<(), Refusal> {
        if self.entries.contains(&coordinate) {
            return Ok(());
        }
        let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .map_err(|_| refused("ownership", "entry_failed"))?;
        match entry.get_secret() {
            Err(keyring_core::Error::NoEntry) => {}
            Ok(mut value) => {
                value.zeroize();
                return Err(refused("ownership", "preexisting"));
            }
            Err(_) => return Err(refused("ownership", "read_failed")),
        }
        self.entries.push(coordinate);
        Ok(())
    }
    /// Registers every entry the setup of `profile` writes, while none of them exists.
    pub(crate) fn register_profile(
        &mut self,
        profile: &Profile,
        name: &str,
        signer_public: &str,
    ) -> Result<(), Refusal> {
        coordinates(profile, name, signer_public)
            .into_iter()
            .try_for_each(|coordinate| self.register(coordinate))
    }
    /// Registers the entries of the standard testnet profile `name` before `profile init`,
    /// which writes keys to some of them. A profile that names another entry afterwards
    /// fails [`Self::register_profile`] when that entry holds a value.
    pub(crate) fn register_before_init(
        &mut self,
        name: &str,
        signer_public: &str,
    ) -> Result<(), Refusal> {
        let signer = KeyringEntryRef::default_signer(name);
        let nonce = KeyringEntryRef::default_nonce(name);
        let profile = Profile::builder_testnet_named(
            name,
            &signer.service,
            &signer.account,
            &nonce.service,
            &nonce.account,
        )
        .build();
        self.register_profile(&profile, name, signer_public)
    }
    pub(crate) fn cleanup(&mut self) -> Result<(), Refusal> {
        // Explicit cleanup owns this attempt; Drop must never retry after a failure.
        self.clean = true;
        for coordinate in &self.entries {
            let result = (|| {
                let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                    .map_err(|_| ())?;
                match entry.delete_credential() {
                    Ok(()) | Err(keyring_core::Error::NoEntry) => {}
                    Err(_) => return Err(()),
                }
                match entry.get_secret() {
                    Err(keyring_core::Error::NoEntry) => Ok(()),
                    Ok(mut value) => {
                        value.zeroize();
                        Err(())
                    }
                    Err(_) => Err(()),
                }
            })();
            if result.is_err() {
                return Err(refused("cleanup", "entries_remain_or_unverified").teardown());
            }
        }
        Ok(())
    }

    /// Disarms drop-time deletion after any termination or cleanup failure.
    pub(crate) fn retain_on_failed_termination(&mut self) {
        self.clean = true;
    }
}
impl Drop for OwnedEntries {
    fn drop(&mut self) {
        if !self.clean {
            let _ = self.cleanup();
        }
    }
}

pub(crate) fn coordinates(
    profile: &Profile,
    name: &str,
    signer_public: &str,
) -> Vec<KeyringEntryRef> {
    let mut signer = KeyringEntryRef::default_signer(name);
    signer.account = signer_public.into();
    let window = &profile.policy_window_state_key_id;
    let AuditKeyringEntries {
        tip_anchor,
        reanchor_counter,
        outbox_state,
        carrier_record,
    } = AuditKeyringEntries::for_path_digest(
        &profile.audit_log_hash_chain_key_id,
        &log_path_sha256(&profile.audit_log_path),
    );
    let mut entries = vec![
        signer.clone(),
        signer_identity_entry_ref(&signer),
        KeyringEntryRef::default_owner_key(name),
        profile.audit_log_hash_chain_key_id.clone(),
        KeyringEntryRef::default_audit_binding(name),
        tip_anchor,
        reanchor_counter,
        outbox_state,
        carrier_record,
        profile.mcp_nonce_key_alias.clone(),
        profile.attestation_key_id.clone(),
        window.clone(),
        KeyringEntryRef::new(&window.service, generation_account(&window.account)),
        policy_pin_entry_ref(window),
        protections_enablement_entry_ref(window),
    ];
    entries.extend(ROLES.map(|role| KeyringEntryRef::default_rpc_credential(name, role)));
    entries
}

pub(crate) fn roundtrip(owned: &mut OwnedEntries, name: &str) -> Result<(), Refusal> {
    let store =
        keyring_core::get_default_store().ok_or_else(|| refused("native", "store_missing"))?;
    if !store.vendor().starts_with("Secret Service store")
        || stellar_agent_network::keyring::active_keyring_backend()
            != stellar_agent_network::keyring::KeyringBackend::Platform
    {
        return Err(refused("native", "wrong_backend"));
    }
    let coordinate = KeyringEntryRef::default_nonce(&format!("{name}-roundtrip"));
    owned.register(coordinate.clone())?;
    let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account)
        .map_err(|_| refused("native", "entry_failed"))?;
    let value = Zeroizing::new(uuid::Uuid::new_v4().to_string());
    entry
        .set_password(&value)
        .map_err(|_| refused("native", "write_failed"))?;
    let read = Zeroizing::new(
        entry
            .get_password()
            .map_err(|_| refused("native", "read_failed"))?,
    );
    if *read != *value {
        return Err(refused("native", "read_mismatch"));
    }
    entry
        .delete_credential()
        .map_err(|_| refused("native", "delete_failed"))?;
    match entry.get_password() {
        Err(keyring_core::Error::NoEntry) => Ok(()),
        Ok(value) => {
            drop(Zeroizing::new(value));
            Err(refused("native", "absence_unproven"))
        }
        Err(_) => Err(refused("native", "absence_unproven")),
    }
}

/// The live implementation supplies only production client and child construction.
pub(crate) trait Adapter {
    fn initialize(&self) -> Result<(), Refusal>;
    fn command(&self, binary: &Path, home: &Path) -> Result<Command, Refusal>;
    fn primary(&self, profile: &Profile) -> Result<StellarRpcClient, Refusal>;
    fn grant(&self) -> &str;
    fn cancelled(&self) -> bool {
        false
    }
    /// Generates the owner and signer identities; called once per attempt worker.
    fn generate_identities(&self) -> Result<super::ephemeral::Identities, Refusal> {
        super::ephemeral::Identities::generate()
    }
    fn invoke(
        &self,
        context: &ChildContext<'_>,
        stage: &'static str,
        args: &[String],
        seed: Option<(&str, &str)>,
        input: Option<&str>,
    ) -> Result<serde_json::Value, Refusal> {
        let output = child_output(
            self,
            context,
            stage,
            args,
            seed,
            input,
            std::time::Duration::from_secs(90),
        )?;
        if stage == "child_build" {
            if !String::from_utf8_lossy(&output)
                .lines()
                .any(|line| line == stellar_agent_core::build_info::MAINNET_WRITE_MARKER)
            {
                return Err(refused(stage, "build_mismatch"));
            }
            return Ok(serde_json::Value::Null);
        }
        response_data(stage, &output)
    }
}

/// The `data` of a successful command's envelope.
pub(crate) fn response_data(
    stage: &'static str,
    output: &[u8],
) -> Result<serde_json::Value, Refusal> {
    let envelope: serde_json::Value =
        serde_json::from_slice(output).map_err(|_| refused(stage, "invalid_response"))?;
    if envelope["ok"] != true {
        return Err(refused(stage, "ceremony_refused"));
    }
    envelope
        .get("data")
        .cloned()
        .ok_or_else(|| refused(stage, "invalid_response"))
}

pub(crate) struct ChildContext<'a> {
    pub(crate) binary: &'a Path,
    pub(crate) home: &'a Path,
    pub(crate) session: &'a str,
}

/// Checks the constructed command before adding the selected ceremony's secrets.
pub(crate) fn validate_child(
    command: &Command,
    context: &ChildContext<'_>,
    grant: &str,
) -> Result<(), Refusal> {
    let value = |name| {
        command
            .get_envs()
            .find(|(key, _)| *key == name)
            .and_then(|(_, value)| value)
    };
    if command.get_program() != context.binary.as_os_str()
        || command.get_args().next() != Some(std::ffi::OsStr::new(grant))
        || command.get_args().count() != 1
        || value("STELLAR_AGENT_HOME") != Some(context.home.as_os_str())
        || value("DBUS_SESSION_BUS_ADDRESS") != Some(std::ffi::OsStr::new(context.session))
        || value("STELLAR_AGENT_TEST_KEYRING") != Some(std::ffi::OsStr::new("platform"))
        || value("STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING")
            != Some(std::ffi::OsStr::new("real-platform-keyring"))
        || command.get_envs().any(|(key, value)| {
            value.is_some()
                && key.to_string_lossy().starts_with("STELLAR_AGENT_")
                && ![
                    "STELLAR_AGENT_HOME",
                    "STELLAR_AGENT_TEST_KEYRING",
                    "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                ]
                .iter()
                .any(|allowed| key == *allowed)
        })
    {
        return Err(refused("child", "grant_or_isolation_missing"));
    }
    Ok(())
}

pub(crate) fn child_output(
    adapter: &(impl Adapter + ?Sized),
    context: &ChildContext<'_>,
    stage: &'static str,
    args: &[String],
    seed: Option<(&str, &str)>,
    input: Option<&str>,
    timeout: std::time::Duration,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    if adapter.cancelled() {
        return Err(refused(stage, "cancelled"));
    }
    let mut command = adapter.command(context.binary, context.home)?;
    validate_child(&command, context, adapter.grant())?;
    command.args(args);
    if let Some((slot, value)) = seed {
        command.env(slot, value);
    }
    execute_owned(&mut command, stage, || adapter.cancelled(), timeout, input)
}

/// Stops and reaps a child, returning every unconfirmed termination as cleanup failure.
pub(crate) fn stop_child(child: &mut std::process::Child) -> Result<(), Refusal> {
    match child.try_wait() {
        Ok(Some(_)) => Ok(()),
        state => {
            let primary = state
                .map(|_| ())
                .map_err(|_| refused("child", "wait_failed"));
            let kill = child.kill().map_err(|_| refused("child", "kill_failed"));
            let wait = if kill.is_ok() {
                child
                    .wait()
                    .map(|_| ())
                    .map_err(|_| refused("child", "wait_failed"))
            } else {
                child
                    .try_wait()
                    .map_err(|_| refused("child", "wait_failed"))
                    .and_then(|status| {
                        status
                            .map(|_| ())
                            .ok_or_else(|| refused("child", "termination_unconfirmed"))
                    })
            };
            finish_cleanup(finish_cleanup(primary, kill), wait).map_err(Refusal::teardown)
        }
    }
}

pub(crate) struct ChildOwner(pub(crate) std::process::Child, pub(crate) bool);
impl Drop for ChildOwner {
    fn drop(&mut self) {
        if !self.1 {
            // Unwinding fails finalization; explicit exits report teardown below.
            let _ = stop_child(&mut self.0);
        }
    }
}

/// Runs a configuration stage of an offline attempt through the real CLI.
///
/// The child keeps its keys in its own encrypted store, and the offline parent
/// reads a mock store. The audit log that `profile init` starts is therefore
/// removed: the parent has no key for it.
pub(crate) fn execute_offline_stage(
    context: &ChildContext<'_>,
    stage: &'static str,
    args: &[String],
    input: Option<&str>,
) -> Result<(), Refusal> {
    let mut command =
        stellar_agent_test_support::cli_child::cli_command(context.binary, context.home)
            .map_err(|_| refused(stage, "child_refused"))?;
    command.args(args).envs(OFFLINE_CHILD_STORE);
    execute_owned(
        &mut command,
        stage,
        || false,
        std::time::Duration::from_secs(30),
        input,
    )?;
    if args.get(1).is_some_and(|verb| verb == "init") {
        let name = args
            .iter()
            .skip_while(|arg| *arg != "--profile")
            .nth(1)
            .ok_or_else(|| refused(stage, "profile_unnamed"))?;
        remove_child_audit_log(context.home, name)
            .map_err(|_| refused(stage, "child_log_retained"))?;
    }
    Ok(())
}

/// Removes the audit log of `name` and its companion files from `home`.
fn remove_child_audit_log(home: &Path, name: &str) -> std::io::Result<()> {
    let log_name = format!("{name}.jsonl");
    for entry in std::fs::read_dir(home.join("audit"))? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().contains(&log_name) {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Captures untrusted child output without publishing it, and always stops the child.
pub(crate) fn execute_owned(
    command: &mut Command,
    stage: &'static str,
    cancelled: impl Fn() -> bool,
    timeout: std::time::Duration,
    input: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    execute_owned_with_cancellation(
        command,
        stage,
        |_| cancelled(),
        timeout,
        input,
        true,
        |_| None,
    )
}

/// Waits for a child that nothing may kill. A child that outlives `limit` keeps
/// running, and the refusal reports its termination as unconfirmed.
/// `failure_category` names the refusal of a failed child from its output.
pub(crate) fn execute_to_end(
    command: &mut Command,
    stage: &'static str,
    limit: std::time::Duration,
    failure_category: impl FnOnce(&[u8]) -> Option<&'static str>,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    execute_owned_with_cancellation(
        command,
        stage,
        |_| false,
        limit,
        None,
        false,
        failure_category,
    )
}

fn execute_owned_with_cancellation(
    command: &mut Command,
    stage: &'static str,
    mut cancelled: impl FnMut(&mut std::process::Child) -> bool,
    timeout: std::time::Duration,
    input: Option<&str>,
    kills: bool,
    failure_category: impl FnOnce(&[u8]) -> Option<&'static str>,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    use std::io::{Read, Write};
    use std::process::Stdio;
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let data = Zeroizing::new(input.unwrap_or_default().as_bytes().to_vec());
    {
        let mut owner = ChildOwner(
            command
                .spawn()
                .map_err(|_| refused(stage, "spawn_failed"))?,
            !kills,
        );
        let stop = |child: &mut std::process::Child| {
            if kills {
                stop_child(child)
            } else {
                Err(refused(stage, "still_running"))
            }
        };
        let child = &mut owner.0;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let write = std::thread::spawn(move || {
            stdin
                .ok_or(())
                .and_then(|mut pipe| pipe.write_all(&data).map_err(|_| ()))
        });
        let read = |pipe: Option<std::process::ChildStdout>| {
            let mut bytes = Zeroizing::new(Vec::new());
            pipe.ok_or(())?
                .take(4 * 1024 * 1024)
                .read_to_end(&mut bytes)
                .map_err(|_| ())?;
            Ok::<_, ()>(bytes)
        };
        let out = std::thread::spawn(move || read(stdout));
        let err = std::thread::spawn(move || {
            let mut bytes = Zeroizing::new(Vec::new());
            stderr
                .ok_or(())?
                .take(4 * 1024 * 1024)
                .read_to_end(&mut bytes)
                .map_err(|_| ())?;
            Ok::<_, ()>(())
        });
        let deadline = std::time::Instant::now() + timeout;
        let status = loop {
            if cancelled(child) || std::time::Instant::now() >= deadline {
                break finish_cleanup(Err(refused(stage, "cancelled_or_timed_out")), stop(child));
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    break if status.success() {
                        Ok(())
                    } else {
                        let error = refused(
                            stage,
                            if !kills && status.code() != Some(1) {
                                "unexpected_exit"
                            } else {
                                "ceremony_failed"
                            },
                        );
                        Err(if stage == "worker" && status.code() == Some(3) {
                            error.teardown()
                        } else {
                            error
                        })
                    };
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
                Err(_) => {
                    break finish_cleanup(
                        Err(refused(stage, "wait_failed").teardown()),
                        stop(child),
                    );
                }
            }
        };
        let unconfirmed = status.as_ref().is_err_and(|error| error.cleanup_failed);
        owner.1 = !kills || !unconfirmed;
        if unconfirmed && !matches!(owner.0.try_wait(), Ok(Some(_))) {
            // Pipes may still be held by the surviving process. Retain all state
            // and report the primary failure without blocking on its readers.
            return finish_cleanup(
                status,
                Err::<(), _>(refused(stage, "termination_unconfirmed").teardown()),
            )
            .map(|()| Zeroizing::new(Vec::new()));
        }
        let write = write
            .join()
            .map_err(|_| refused(stage, "input_failed"))
            .and_then(|result| result.map_err(|_| refused(stage, "input_failed")));
        let err = err
            .join()
            .map_err(|_| refused(stage, "output_failed"))
            .and_then(|result| result.map_err(|_| refused(stage, "output_failed")));
        let out = out
            .join()
            .map_err(|_| refused(stage, "output_failed"))
            .and_then(|result| result.map_err(|_| refused(stage, "output_failed")));
        let status = status.map_err(|error| match &out {
            Ok(bytes) if error.category == "ceremony_failed" => Refusal {
                category: failure_category(bytes).unwrap_or(error.category),
                ..error
            },
            _ => error,
        });
        let result = finish_cleanup(finish_cleanup(status, write), err);
        finish_cleanup(
            result,
            out.as_ref()
                .map(|_| ())
                .map_err(|_| refused(stage, "output_failed")),
        )?;
        out
    }
}

pub(crate) fn read_revision(env: &impl Environment) -> Result<Zeroizing<String>, Refusal> {
    let revision = required(env, "EXPECTED_REVISION", "revision")?;
    if revision.len() != 40
        || !revision
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(refused("revision", "invalid"));
    }
    Ok(revision)
}

/// Reads the revision and the provider credentials of pin-bound inputs and runs
/// the provider preflight.
pub(crate) async fn preflight_bound(
    env: &impl Environment,
    factory: &impl ClientFactory,
    inputs: &Inputs,
) -> Result<(ProviderCredentials, Zeroizing<String>), Refusal> {
    let revision = read_revision(env)?;
    let credentials = ProviderCredentials::read(inputs, env)?;
    let preflight = providers::preflight(env, factory).await?;
    if preflight["configuration"] != inputs.providers.configuration {
        return Err(refused("preflight", "configuration_changed"));
    }
    Ok((credentials, revision))
}

async fn prepare(
    env: &impl Environment,
    factory: &impl ClientFactory,
    binary: PathBuf,
    live_feature: bool,
    pin: Option<[u8; 32]>,
) -> Result<(Inputs, ProviderCredentials, Zeroizing<String>), Refusal> {
    let inputs = Inputs::read(env, binary, live_feature, pin)?;
    let (credentials, revision) = preflight_bound(env, factory, &inputs).await?;
    Ok((inputs, credentials, revision))
}

pub(crate) async fn prepare_for_browser(
    env: &impl Environment,
    factory: &impl ClientFactory,
    binary: PathBuf,
    live_feature: bool,
    pin: Option<[u8; 32]>,
) -> Result<(Inputs, ProviderCredentials, Zeroizing<String>), Refusal> {
    let inputs = Inputs::read_for_browser(env, binary, live_feature, pin)?;
    let (credentials, revision) = preflight_bound(env, factory, &inputs).await?;
    Ok((inputs, credentials, revision))
}

/// The parent's order: public parse, one pin generation for a signed origin,
/// pin-bound validation with the provider preflight, then the attempt root.
/// The generated key and CA are dropped before the root exists; only the pin
/// is kept for the session.
pub(crate) async fn stage_attempt(
    env: &impl Environment,
    factory: &impl ClientFactory,
    binary: PathBuf,
    live_feature: bool,
) -> Result<(super::browser::OwnedAttemptRoot, Option<[u8; 32]>), Refusal> {
    let mut inputs = Inputs::read_public(env, binary, live_feature)?;
    super::ephemeral::refuse_handed_pin(env)?;
    let pin = match inputs.approval_origin() {
        Some(origin) if inputs.origin_mode() == "signed" => {
            let host = super::ephemeral::origin_host(origin)?;
            let pin = super::ephemeral::GeneratedTls::generate(&host)?.pin();
            Some(pin)
        }
        _ => None,
    };
    inputs.bind_pin(pin)?;
    preflight_bound(env, factory, &inputs).await?;
    let attempt_root = super::browser::OwnedAttemptRoot::temporary()?;
    Ok((attempt_root, pin))
}

/// A worker validates and probes with the pin its parent handed over.
pub(crate) async fn prerequisites(
    env: &impl Environment,
    factory: &impl ClientFactory,
    binary: PathBuf,
    live_feature: bool,
) -> Result<(), Refusal> {
    let pin = super::ephemeral::handed_pin(env)?;
    prepare(env, factory, binary, live_feature, pin)
        .await
        .map(|_| ())
}

/// Each call revalidates configuration and preflight before native initialization.
/// The caller owns a fresh marked home and supplies it to a process with no overlays.
pub(crate) async fn run(
    env: &impl Environment,
    factory: &impl ClientFactory,
    adapter: &impl Adapter,
    binary: PathBuf,
    live_feature: bool,
    home: &Path,
) -> Result<serde_json::Value, AttemptFailure> {
    let pin = super::ephemeral::handed_pin(env)?;
    let (inputs, credentials, revision) = prepare(env, factory, binary, live_feature, pin).await?;
    let session = required(env, "DBUS_SESSION_BUS_ADDRESS", "session")?;
    if std::env::var_os("STELLAR_AGENT_HOME").as_deref() != Some(home.as_os_str())
        || std::env::vars_os().any(|(key, _)| {
            let key = key.to_string_lossy().trim().to_ascii_uppercase();
            key.starts_with("STELLAR_AGENT_")
                && !key.starts_with("STELLAR_AGENT_ACCEPTANCE_")
                && ![
                    "STELLAR_AGENT_HOME",
                    "STELLAR_AGENT_TEST_KEYRING",
                    "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
                ]
                .contains(&key.as_str())
        })
    {
        return Err(refused("home", "isolated_environment_required").into());
    }
    let fresh = std::fs::read_dir(home)
        .map_err(|_| refused("home", "unavailable"))?
        .try_fold(true, |fresh, item| {
            item.map(|item| {
                fresh && item.file_name() == stellar_agent_test_support::sandbox::MARKER
            })
        })
        .map_err(|_| refused("home", "unavailable"))?;
    if !fresh
        || !home
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file()
    {
        return Err(refused("home", "fresh_required").into());
    }
    if adapter.cancelled() {
        return Err(refused("attempt", "cancelled").into());
    }
    let secrets = Secrets::new(adapter.generate_identities()?, credentials)?;
    adapter.initialize()?;
    let name = format!("{}-{}", inputs.config.prefix, uuid::Uuid::new_v4().simple());
    let mut owned = OwnedEntries::new();
    let work = async {
        roundtrip(&mut owned, &name)?;
        let context = ChildContext {
            binary: &inputs.binary,
            home,
            session: &session,
        };
        let call = |stage, args: Vec<String>, seed, input| {
            adapter.invoke(&context, stage, &args, seed, input)
        };
        call("child_build", vec!["--version".into()], None, None)?;
        owned.register_before_init(&name, &secrets.signer_public)?;
        call("init", inputs.init_args(&name), None, None)?;
        let fragment = inputs.oracle_fragment();
        call(
            "oracle_configuration",
            ["profile", "apply-fragment", "--profile", &name]
                .map(str::to_owned)
                .into(),
            None,
            Some(&fragment),
        )?;
        let dir = loader::default_profile_dir().map_err(|_| refused("profile", "directory"))?;
        let path = dir.join(format!("{name}.toml"));
        let profile = merge_and_load(&path, &name, &inputs)?;
        owned.register_profile(&profile, &name, &secrets.signer_public)?;
        let policy_path = loader::default_policy_dir()
            .map_err(|_| refused("policy", "directory"))?
            .join(format!("{name}.toml"));
        let mut body: toml_edit::DocumentMut = std::fs::read_to_string(&policy_path)
            .map_err(|_| refused("policy", "read_failed"))?
            .parse()
            .map_err(|_| refused("policy", "parse_failed"))?;
        inputs.configure_policy(&mut body)?;
        stellar_agent_core::policy::v1::verified::validate_provisioning_body(&body, &profile)
            .map_err(|_| refused("policy", "provisioning_invalid"))?;
        std::fs::write(&policy_path, body.to_string())
            .map_err(|_| refused("policy", "write_failed"))?;
        provision(&inputs, &secrets, &name, &context, adapter)?;
        let profile = load_configured(&name, &inputs, true)?;
        if adapter.cancelled() {
            return Err(refused("attempt", "cancelled"));
        }
        let mut report = readiness(&profile, &name, &adapter.primary(&profile)?).await?;
        if adapter.cancelled() {
            return Err(refused("attempt", "cancelled"));
        }
        report["evidence"] = "platform-provisioning-offline".into();
        report["revision"] = revision.as_str().into();
        report["mainnet_write"] = stellar_agent_core::build_info::MAINNET_WRITE.into();
        report["configuration"] = inputs.providers.configuration.clone().into();
        report["environment"] = inputs.providers.environment.clone().into();
        report["setup"] = SETUP.into();
        report["chain"] = "stellar:testnet".into();
        report["backend"] = "platform".into();
        report["signed_installation"] = "passed".into();
        Ok(report)
    };
    let mut work = Box::pin(work);
    let result = std::future::poll_fn(|context| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::future::Future::poll(work.as_mut(), context)
        })) {
            Ok(result) => result,
            // A stage panic is a primary failure; only a cleanup failure retains state.
            Err(_) => std::task::Poll::Ready(Err(refused("attempt", "unwind"))),
        }
    })
    .await;
    drop(work);
    let cleanup = if result.as_ref().is_err_and(|error| error.cleanup_failed) {
        owned.retain_on_failed_termination();
        Ok(())
    } else {
        owned.cleanup()
    };
    match (result, cleanup) {
        (Ok(mut report), Ok(())) => {
            report["cleanup"] = "passed".into();
            Ok(report)
        }
        (Err(error), Ok(())) => Err(error.into()),
        (Ok(_), Err(error)) | (Err(error), Err(_)) => Err(AttemptFailure {
            refusal: error,
            cleanup_failed: true,
        }),
    }
}

/// Executes the public key/signing ceremonies, verified load, and two compare-only checks.
pub(crate) fn provision(
    inputs: &Inputs,
    secrets: &Secrets,
    name: &str,
    context: &ChildContext<'_>,
    adapter: &impl Adapter,
) -> Result<(), Refusal> {
    let call =
        |stage, args: Vec<String>, seed, input| adapter.invoke(context, stage, &args, seed, input);
    call(
        "audit_key",
        ["profile", "rotate-audit-key", name]
            .map(str::to_owned)
            .into(),
        None,
        None,
    )?;
    for (stage, command, slot, value) in [
        (
            "owner",
            "enroll-owner-key",
            OWNER_SEED,
            secrets.owner.as_str(),
        ),
        (
            "signer",
            "enroll-signer",
            SIGNER_SEED,
            secrets.signer.as_str(),
        ),
    ] {
        call(
            stage,
            ["profile", command, "--profile", name, "--secret-env", slot]
                .map(str::to_owned)
                .into(),
            Some((slot, value)),
            None,
        )?;
    }
    call(
        "binding",
        [
            "profile",
            "bind-signer",
            "--profile",
            name,
            "--owner-secret-env",
            OWNER_SEED,
        ]
        .map(str::to_owned)
        .into(),
        Some((OWNER_SEED, &secrets.owner)),
        None,
    )?;
    for (stage, command) in [
        ("nonce_key", "rotate-nonce-key"),
        ("attestation_key", "rotate-attestation-key"),
        ("window_key", "rotate-policy-state-key"),
    ] {
        call(
            stage,
            ["profile", command, name].map(str::to_owned).into(),
            None,
            None,
        )?;
    }
    for (index, record) in inputs.roles().into_iter().enumerate() {
        if let Authentication::Credential { placement, .. } = &record.authentication {
            let mut args: Vec<String> = [
                "profile",
                "enroll-rpc-credential",
                "--profile",
                name,
                "--role",
                ROLES[index].as_str(),
                "--stdin",
            ]
            .map(str::to_owned)
            .into();
            match placement {
                RpcCredentialPlacement::Header { name } => {
                    args.extend(["--header".into(), name.clone()])
                }
                RpcCredentialPlacement::Query { name } => {
                    args.extend(["--query".into(), name.clone()])
                }
                RpcCredentialPlacement::Path {} => args.push("--path".into()),
                _ => return Err(refused("credential", "placement_unsupported")),
            }
            call(
                "provider_enrollment",
                args,
                None,
                secrets.providers[index].as_deref().map(String::as_str),
            )?;
        }
    }
    for (stage, command) in [
        ("initial_sign", "sign-policy"),
        ("enable", "enable-protections"),
        ("bound_sign", "sign-policy"),
    ] {
        let mut args: Vec<String> = ["profile", command, "--profile", name]
            .map(str::to_owned)
            .into();
        let seed = if command == "sign-policy" {
            args.extend(["--yes".into(), "--secret-env".into(), OWNER_SEED.into()]);
            Some((OWNER_SEED, secrets.owner.as_str()))
        } else {
            None
        };
        call(stage, args, seed, None)?;
    }
    let profile = load_configured(name, inputs, true)?;
    verified_installation(&profile, name)?;
    for _ in 0..2 {
        let before = installation_state(context.home, &profile, name, &secrets.signer_public)?;
        let report = call(
            "check",
            [
                "profile",
                "enable-protections",
                "--profile",
                name,
                "--check",
            ]
            .map(str::to_owned)
            .into(),
            None,
            None,
        );
        if installation_state(context.home, &profile, name, &secrets.signer_public)? != before {
            return Err(refused("check", "state_changed"));
        }
        check_report(&report?)?;
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
pub(crate) struct InstallationState {
    files: std::collections::BTreeMap<PathBuf, [u8; 32]>,
    entries: Vec<Option<[u8; 32]>>,
}

/// Compares owned file contents and every provisioned coordinate without retaining secrets.
pub(crate) fn installation_state(
    home: &Path,
    profile: &Profile,
    name: &str,
    signer: &str,
) -> Result<InstallationState, Refusal> {
    let failed = || refused("check", "state_unavailable");
    let mut files = std::collections::BTreeMap::new();
    let mut directories = vec![home.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for item in std::fs::read_dir(directory).map_err(|_| failed())? {
            let item = item.map_err(|_| failed())?;
            let kind = item.file_type().map_err(|_| failed())?;
            if kind.is_dir() {
                directories.push(item.path());
            } else if kind.is_file() {
                let bytes = Zeroizing::new(std::fs::read(item.path()).map_err(|_| failed())?);
                files.insert(item.path(), Sha256::digest(&*bytes).into());
            } else {
                return Err(failed());
            }
        }
    }
    let entries = coordinates(profile, name, signer)
        .into_iter()
        .map(|coordinate| {
            let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .map_err(|_| failed())?;
            match entry.get_secret() {
                Ok(bytes) => Ok(Some(Sha256::digest(&*Zeroizing::new(bytes)).into())),
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(_) => Err(failed()),
            }
        })
        .collect::<Result<_, _>>()?;
    Ok(InstallationState { files, entries })
}

pub(crate) const WORKER: &str = "ACCEPTANCE_PLATFORM_WORKER";

/// Requests graceful worker teardown once, retaining ownership until it exits.
pub(crate) fn execute_worker(
    command: &mut Command,
    home: &Path,
    cancelled: impl Fn() -> bool,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let mut signalled = false;
    let result = execute_owned_with_cancellation(
        command,
        "worker",
        |child| {
            if cancelled() && !signalled {
                signalled = true;
                std::fs::write(home.join("cancel-request"), b"").ok();
                let mut kill = Command::new("kill");
                kill.env_clear();
                if let Some(path) = std::env::var_os("PATH") {
                    kill.env("PATH", path);
                }
                let delivered = kill
                    .args(["-TERM", &child.id().to_string()])
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
                return !delivered.is_ok_and(|status| status.success());
            }
            false
        },
        std::time::Duration::from_secs(3300),
        None,
        true,
        |_| None,
    );
    if signalled || cancelled() {
        let mut failure = refused("attempt", "cancelled");
        failure.cleanup_failed = result.as_ref().is_err_and(|error| error.cleanup_failed);
        return Err(failure);
    }
    result
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EntryFailure {
    pub(crate) role: String,
    pub(crate) field: String,
    pub(crate) category: String,
    pub(crate) cleanup_failed: bool,
}
impl From<Refusal> for EntryFailure {
    fn from(error: Refusal) -> Self {
        Self {
            role: error.role.into(),
            field: error.field.into(),
            category: error.category.into(),
            cleanup_failed: error.cleanup_failed,
        }
    }
}
impl From<AttemptFailure> for EntryFailure {
    fn from(error: AttemptFailure) -> Self {
        Self {
            role: error.role.into(),
            field: error.field.into(),
            category: error.category.into(),
            cleanup_failed: error.cleanup_failed,
        }
    }
}
impl EntryFailure {
    /// Whether `role` and `field` are fixed names, and `category` a fixed name
    /// or a wire code.
    pub(crate) fn valid(&self) -> bool {
        let fits = |value: &str, code: bool| {
            !value.is_empty()
                && value.len() <= super::browser::MAX_DIAGNOSTIC_CODE_BYTES
                && value.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte == b'_'
                        || (code && (byte.is_ascii_digit() || byte == b'.'))
                })
        };
        fits(&self.role, false) && fits(&self.field, false) && fits(&self.category, true)
    }
}

/// The parent-to-session launcher: the public acceptance slots, the owned home and
/// the generated pin of a signed origin. It forwards no stored-material slot.
pub(crate) fn platform_session_command(
    script: &Path,
    executable: &Path,
    home: &Path,
    pin: Option<[u8; 32]>,
) -> Command {
    let mut command = Command::new("bash");
    command
        .arg(script)
        .arg("--platform-session")
        .arg(executable);
    stellar_agent_test_support::cli_child::filter_wallet_environment(&mut command);
    command
        .envs(std::env::vars_os().filter(|(key, _)| {
            let key = key.to_string_lossy();
            key.starts_with("STELLAR_AGENT_ACCEPTANCE_")
                && !super::ephemeral::RETIRED_SLOTS.contains(&key.as_ref())
        }))
        .env("STELLAR_AGENT_HOME", home)
        .env("STELLAR_AGENT_TEST_KEYRING", "platform")
        .env(
            "STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING",
            "real-platform-keyring",
        )
        .env(WORKER, "fresh-owned-home")
        .env("RUST_LOG", "off")
        .env("RUST_BACKTRACE", "0");
    if let Some(pin) = pin {
        command.env(super::ephemeral::PIN_SLOT, hex::encode(pin));
    }
    command
}

pub(crate) async fn entry(
    env: &impl Environment,
    factory: &impl ClientFactory,
    adapter: &impl Adapter,
    cargo_binary: &Path,
    live_feature: bool,
) -> Result<serde_json::Value, EntryFailure> {
    let binary = selected_binary(env, cargo_binary)?;
    if std::env::var_os(WORKER).is_some() {
        if std::env::var(WORKER).as_deref() == Ok("validate-only") {
            prerequisites(env, factory, binary, live_feature).await?;
            return Ok(serde_json::json!({"evidence":"platform-prerequisites-validated"}));
        }
        if std::env::var(WORKER).as_deref() != Ok("fresh-owned-home") {
            return Err(refused("worker", "invalid").into());
        }
        let home = std::env::var_os("STELLAR_AGENT_HOME")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| refused("home", "missing"))?;
        return run(env, factory, adapter, binary, live_feature, &home)
            .await
            .map_err(Into::into);
    }
    let (mut attempt_root, pin) = stage_attempt(env, factory, binary, live_feature).await?;
    let home = attempt_root.paths().home().to_path_buf();
    let executable =
        std::env::current_exe().map_err(|_| refused("worker", "executable_missing"))?;
    let current_dir = std::env::current_dir().ok();
    let script = attempt_runner(
        Path::new(env!("CARGO_MANIFEST_DIR")),
        current_dir.as_deref(),
    )?;
    let mut command = platform_session_command(&script, &executable, &home, pin);
    let captured = execute_worker(&mut command, &home, || adapter.cancelled());
    let result: Result<serde_json::Value, EntryFailure> = (|| {
        let output = captured.map_err(|error| {
            let cleanup_failed = error.cleanup_failed;
            let mut failure = std::fs::read(home.join("failure.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<EntryFailure>(&bytes).ok())
                .filter(EntryFailure::valid)
                .unwrap_or_else(|| error.into());
            failure.cleanup_failed |= cleanup_failed;
            failure
        })?;
        let mut observations = String::from_utf8_lossy(&output)
            .lines()
            .filter_map(|line| {
                line.strip_prefix("PLATFORM_OBSERVATION ")
                    .and_then(|value| serde_json::from_str::<serde_json::Value>(value).ok())
            })
            .collect::<Vec<_>>();
        if observations.len() != 1 {
            return Err(refused("worker", "observation_missing").into());
        }
        let mut result = observations
            .pop()
            .ok_or_else(|| refused("worker", "observation_missing"))?;
        if result["cleanup"] != "passed"
            || result["readiness"] != "passed"
            || result["signed_installation"] != "passed"
        {
            return Err(refused("worker", "incomplete").into());
        }
        result["evidence"] = "platform-provisioning-offline".into();
        Ok(result)
    })();
    let session_cleanup_failed = attempt_root
        .paths()
        .root()
        .join("session-cleanup-failed")
        .exists();
    if session_cleanup_failed || result.as_ref().is_err_and(|failure| failure.cleanup_failed) {
        attempt_root.retain_on_failed_termination();
        let mut failure = result
            .err()
            .unwrap_or_else(|| refused("session", "cleanup_failed").into());
        failure.cleanup_failed = true;
        return Err(failure);
    }
    // The parent retains the root through worker shutdown and verified key removal.
    if attempt_root.remove_now().is_err() {
        let mut failure = result
            .err()
            .unwrap_or_else(|| refused("cleanup", "home_remains").into());
        failure.cleanup_failed = true;
        return Err(failure);
    }
    check_worker_result(result, adapter.cancelled())
}

pub(crate) fn attempt_runner(
    manifest_dir: &Path,
    current_dir: Option<&Path>,
) -> Result<PathBuf, Refusal> {
    let from = |base: &Path| {
        base.ancestors()
            .map(|root| root.join(".github/scripts/run-testnet-attempt.sh"))
            .find(|path| path.is_file())
    };
    from(manifest_dir)
        .or_else(|| current_dir.and_then(from))
        .ok_or_else(|| refused("setup", "runner_missing"))
}

pub(crate) fn check_worker_result(
    result: Result<serde_json::Value, EntryFailure>,
    cancelled: bool,
) -> Result<serde_json::Value, EntryFailure> {
    if result.is_ok() && cancelled {
        return Err(refused("attempt", "cancelled").into());
    }
    result
}

pub(crate) fn verified_installation(profile: &Profile, name: &str) -> Result<(), Refusal> {
    verified_installation_policy(profile, name).map(|_| ())
}

pub(crate) fn verified_installation_policy(
    profile: &Profile,
    name: &str,
) -> Result<stellar_agent_core::protected::verified_policy::VerifiedPolicy, Refusal> {
    let dir = loader::default_profile_dir().map_err(|_| refused("verification", "directory"))?;
    let owner = stellar_agent_core::profile::owner_key::read_enrolled_owner(profile)
        .map_err(|_| refused("verification", "owner_unreadable"))?
        .ok_or_else(|| refused("verification", "owner_missing"))?;
    let built = build_policy_engine(
        profile,
        Some(ProfileSelection {
            name,
            source: ProfileNameSource::Flag,
            profile_dir: &dir,
        }),
        name,
        None,
        owner,
        OwnerKeySource::Keyring,
    )
    .map_err(|_| refused("verification", "policy_or_enablement_invalid"))?;
    let (Some(verified), Some(_enablement)) = (built.verified, built.enablement) else {
        return Err(refused("verification", "incomplete"));
    };
    Ok(verified)
}

pub(crate) fn check_report(value: &serde_json::Value) -> Result<(), Refusal> {
    if value["valid"] != true {
        return Err(refused("check", "invalid"));
    }
    let checks = value["checks"]
        .as_array()
        .ok_or_else(|| refused("check", "incomplete"))?;
    for required in [
        "chain_id",
        "rpc_url",
        "engine",
        "owner_key",
        "enrolled_signer",
        "key_scope",
        "verified_policy",
        "pin",
        "enablement",
        "approval_credentials",
        "oracle_provider_url",
        "total_budget_usage",
    ] {
        if checks
            .iter()
            .filter(|row| row["item"] == required && row["status"] == "passed")
            .count()
            != 1
        {
            return Err(refused("check", "incomplete"));
        }
    }
    if checks.iter().any(|row| {
        row["status"] != "passed"
            && !(row["status"] == "not_evaluated"
                && row["detail"] == "no rule this requirement applies to"
                && stellar_agent_core::policy::v1::protected_minimum::REQUIREMENTS
                    .iter()
                    .any(|name| row["item"] == *name))
    }) {
        return Err(refused("check", "incomplete"));
    }
    Ok(())
}

pub(crate) async fn readiness(
    profile: &Profile,
    name: &str,
    client: &StellarRpcClient,
) -> Result<serde_json::Value, Refusal> {
    let deadline = stellar_agent_network::operational::readiness_deadline();
    if client.url() != profile.rpc_url {
        return Err(refused("readiness", "endpoint_mismatch"));
    }
    let audit = stellar_agent_network::checked::audit_readiness::audit_readiness(profile, name)
        .map_err(|_| refused("readiness", "audit_unavailable"))?;
    let facts = audit
        .fresh_facts()
        .map_err(|_| refused("readiness", "audit_not_current"))?;
    let identity = client
        .probe_endpoint(profile.protection_requirements(), deadline)
        .await
        .map_err(|_| refused("readiness", "identity_failed"))?;
    if identity.chain_id() != Some(Caip2::Testnet) {
        return Err(refused("readiness", "wrong_chain"));
    }
    let operational = stellar_agent_network::operational::operational_check(client, deadline)
        .await
        .map_err(|_| refused("readiness", "operational_failed"))?;
    if tokio::time::Instant::now() >= deadline {
        return Err(refused("readiness", "deadline"));
    }
    Ok(
        serde_json::json!({"audit_anchored_count": facts.anchored_count, "audit_path_digest": stellar_agent_core::hex::encode(&facts.log_path_digest),
        "audit_verified_at_ms": audit.verified_at_ms(), "ledger_close_time": operational.close_time_unix,
        "readiness": "passed", "observed_at_ms": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|_| refused("readiness", "clock"))?.as_millis()}),
    )
}
