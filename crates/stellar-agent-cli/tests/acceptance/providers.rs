//! Configuration validation precedes credentials, clients and Testnet observations.

use serde::Deserialize;
use stellar_agent_core::{
    error::WalletError,
    profile::{
        ProtectionSetting,
        caip2::Caip2,
        check_rpc_credential_endpoint, check_rpc_credential_placement,
        schema::{
            PrimaryProviderRecord, Profile, ProviderRecord, ProviderRole, RpcCredentialPlacement,
            check_profile_role_provider, check_rpc_credential_value, same_provider_host,
            same_provider_operator,
        },
    },
};
use stellar_agent_network::{StellarRpcClient, operational::readiness_deadline};
use zeroize::Zeroizing;

pub(crate) const MANIFEST: &str = "STELLAR_AGENT_ACCEPTANCE_PROVIDERS";
pub(crate) const ENVIRONMENT: &str = "STELLAR_AGENT_ACCEPTANCE_ENVIRONMENT";
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const MAX_IDENTIFIER_BYTES: usize = 128;
pub(crate) const SLOTS: [(&str, &str); 3] = [
    (
        "STELLAR_AGENT_ACCEPTANCE_PRIMARY_SECRET_REF",
        "STELLAR_AGENT_ACCEPTANCE_PRIMARY_CREDENTIAL",
    ),
    (
        "STELLAR_AGENT_ACCEPTANCE_SECONDARY_SECRET_REF",
        "STELLAR_AGENT_ACCEPTANCE_SECONDARY_CREDENTIAL",
    ),
    (
        "STELLAR_AGENT_ACCEPTANCE_ORACLE_SECRET_REF",
        "STELLAR_AGENT_ACCEPTANCE_ORACLE_CREDENTIAL",
    ),
];
const ROLES: [ProviderRole; 3] = [
    ProviderRole::Primary,
    ProviderRole::Secondary,
    ProviderRole::Oracle,
];

/// Only fixed fields and categories cross the diagnostic boundary.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Refusal {
    pub(crate) role: &'static str,
    pub(crate) field: &'static str,
    pub(crate) category: &'static str,
    #[serde(skip)]
    pub(crate) cleanup_failed: bool,
}

impl Refusal {
    pub(crate) fn new(role: &'static str, field: &'static str, category: &'static str) -> Self {
        Self {
            role,
            field,
            category,
            cleanup_failed: false,
        }
    }
}

fn refusal(role: &'static str, field: &'static str, category: &'static str) -> Refusal {
    Refusal::new(role, field, category)
}

pub(crate) trait Environment {
    fn get(&self, name: &str) -> Result<String, std::env::VarError>;
    fn present(&self, name: &str) -> bool;
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Setup {
    pub(crate) reference: String,
    pub(crate) no_secret: bool,
    pub(crate) secret_refs: Vec<String>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Remote {
    pub(crate) origin: String,
    pub(crate) rp: String,
    pub(crate) reference: String,
    pub(crate) tls: Setup,
}
#[derive(Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Authentication {
    Public {},
    Credential {
        secret_ref: String,
        placement: RpcCredentialPlacement,
    },
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Role {
    pub(crate) url: String,
    pub(crate) host: String,
    pub(crate) operator: String,
    pub(crate) independent_of_primary: Option<bool>,
    pub(crate) authentication: Authentication,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    schema: u32,
    pub(crate) environment: String,
    pub(crate) configuration: String,
    chain: String,
    pairwise_independent: bool,
    pub(crate) primary: Role,
    pub(crate) secondary: Role,
    pub(crate) oracle: Role,
    pub(crate) platform: Setup,
    pub(crate) remote: Remote,
}
fn nonempty(value: &str) -> bool {
    !value.trim().is_empty()
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn setup_valid(setup: &Setup) -> bool {
    nonempty(&setup.reference)
        && setup.no_secret == setup.secret_refs.is_empty()
        && setup.secret_refs.iter().all(|s| nonempty(s))
}
fn required(
    env: &impl Environment,
    slot: &str,
    role: &'static str,
    field: &'static str,
) -> Result<Zeroizing<String>, Refusal> {
    let value = Zeroizing::new(
        env.get(slot)
            .map_err(|_| refusal(role, field, "missing_or_non_unicode"))?,
    );
    if !nonempty(&value) {
        return Err(refusal(role, field, "empty"));
    }
    Ok(value)
}

/// The factory receives only locally validated roles and resolved credentials.
pub(crate) trait ClientFactory {
    fn create(
        &self,
        role: ProviderRole,
        url: &str,
        credential: Option<(&RpcCredentialPlacement, Zeroizing<String>)>,
    ) -> Result<StellarRpcClient, WalletError>;
}

fn validate(manifest: &Manifest, env: &impl Environment) -> Result<Profile, Refusal> {
    let reject = |field, category| refusal("configuration", field, category);
    if manifest.schema != MANIFEST_SCHEMA_VERSION {
        return Err(reject("schema", "unsupported"));
    }
    if manifest.chain != "stellar:testnet" {
        return Err(reject("chain", "actual_testnet_required"));
    }
    if !identifier(&manifest.environment) {
        return Err(reject("environment", "invalid"));
    }
    let selected = required(env, ENVIRONMENT, "configuration", "environment")?;
    if *selected != manifest.environment {
        return Err(reject("environment", "mismatch"));
    }
    if !identifier(&manifest.configuration) {
        return Err(reject("configuration", "invalid"));
    }
    if !manifest.pairwise_independent {
        return Err(reject("pairwise_independent", "attestation_required"));
    }
    if !setup_valid(&manifest.platform) {
        return Err(reject("platform", "incomplete_or_conflicting"));
    }
    if !setup_valid(&manifest.remote.tls)
        || ![
            &manifest.remote.origin,
            &manifest.remote.rp,
            &manifest.remote.reference,
        ]
        .into_iter()
        .all(|s| nonempty(s))
    {
        return Err(reject("remote", "incomplete_or_conflicting"));
    }
    let roles = [&manifest.primary, &manifest.secondary, &manifest.oracle];
    for (index, record) in roles.iter().enumerate() {
        let role = ROLES[index];
        if index != 0 && record.independent_of_primary != Some(true) {
            return Err(refusal(
                role.as_str(),
                "independent_of_primary",
                "attestation_required",
            ));
        }
        if index == 0 && record.independent_of_primary.is_some() {
            return Err(refusal(
                role.as_str(),
                "independent_of_primary",
                "unexpected",
            ));
        }
        match &record.authentication {
            Authentication::Public {} => {
                if env.present(SLOTS[index].0) || env.present(SLOTS[index].1) {
                    return Err(refusal(
                        role.as_str(),
                        "authentication",
                        "public_slot_present",
                    ));
                }
            }
            Authentication::Credential {
                secret_ref,
                placement,
            } => {
                if !nonempty(secret_ref) {
                    return Err(refusal(role.as_str(), "secret_ref", "empty"));
                }
                check_rpc_credential_placement(placement)
                    .map_err(|_| refusal(role.as_str(), "placement", "invalid"))?;
                check_rpc_credential_endpoint(role, &record.url, placement)
                    .map_err(|e| refusal(role.as_str(), e.field, "endpoint_placement_invalid"))?;
                let selected = required(env, SLOTS[index].0, role.as_str(), "secret_ref")?;
                if *selected != *secret_ref {
                    return Err(refusal(role.as_str(), "secret_ref", "mismatch"));
                }
            }
        }
    }
    // The builder is in-memory only; no profile is loaded, stored or enrolled.
    let profile = Profile::builder_testnet("acceptance", "unused", "acceptance-nonce", "unused")
        .audit_log_path(std::path::PathBuf::new())
        .protections(ProtectionSetting::MainnetEquivalent)
        .rpc_url(manifest.primary.url.clone())
        .secondary_rpc_url(Some(manifest.secondary.url.clone()))
        .primary_provider(PrimaryProviderRecord::new(
            &manifest.primary.operator,
            &manifest.primary.host,
        ))
        .secondary_provider(ProviderRecord::new(
            &manifest.secondary.operator,
            &manifest.secondary.host,
            true,
        ))
        .oracle_provider(ProviderRecord::new(
            &manifest.oracle.operator,
            &manifest.oracle.host,
            true,
        ))
        .build();
    for (role, record) in ROLES.iter().zip(roles) {
        check_profile_role_provider(&profile, *role, &record.url)
            .map_err(|_| refusal(role.as_str(), "provider", "invalid"))?;
    }
    for (left, right) in [(0, 1), (0, 2), (1, 2)] {
        if same_provider_host(&roles[left].url, &roles[right].url) {
            return Err(refusal(ROLES[right].as_str(), "host", "shared"));
        }
        if same_provider_operator(&roles[left].operator, &roles[right].operator) {
            return Err(refusal(ROLES[right].as_str(), "operator", "shared"));
        }
    }
    Ok(profile)
}

/// Validates the complete public configuration without resolving credential values.
pub(crate) fn configuration(env: &impl Environment) -> Result<(Manifest, Profile), Refusal> {
    let text = required(env, MANIFEST, "configuration", "manifest")?;
    let manifest: Manifest = toml::from_str(&text)
        .map_err(|_| refusal("configuration", "manifest", "invalid_schema"))?;
    let profile = validate(&manifest, env)?;
    Ok((manifest, profile))
}

/// Revalidates and re-probes every role, labeling injected adapters as offline evidence.
pub(crate) async fn preflight(
    env: &impl Environment,
    factory: &impl ClientFactory,
) -> Result<serde_json::Value, Refusal> {
    let deadline = readiness_deadline();
    let (manifest, profile) = configuration(env)?;
    let roles = [&manifest.primary, &manifest.secondary, &manifest.oracle];
    let mut credentials = Vec::new();
    for (index, record) in roles.iter().enumerate() {
        credentials.push(match &record.authentication {
            Authentication::Public {} => None,
            Authentication::Credential { placement, .. } => {
                let value = required(env, SLOTS[index].1, ROLES[index].as_str(), "credential")?;
                check_rpc_credential_value(&value)
                    .map_err(|_| refusal(ROLES[index].as_str(), "credential", "unusable"))?;
                Some((placement, value))
            }
        });
    }
    let mut clients = Vec::new();
    for (index, credential) in credentials.into_iter().enumerate() {
        let client = factory
            .create(ROLES[index], &roles[index].url, credential)
            .map_err(|e| refusal(ROLES[index].as_str(), "client", e.code()))?;
        if client.url() != roles[index].url {
            return Err(refusal(
                ROLES[index].as_str(),
                "client",
                "endpoint_mismatch",
            ));
        }
        clients.push(client);
    }
    let mut observations = Vec::new();
    for (index, client) in clients.iter().enumerate() {
        let role = ROLES[index].as_str();
        if tokio::time::Instant::now() >= deadline {
            return Err(refusal(role, "identity", "deadline"));
        }
        let identity = client
            .probe_endpoint(profile.protection_requirements(), deadline)
            .await
            .map_err(|e| refusal(role, "identity", e.code()))?;
        if identity.client_id() != client.id() || identity.chain_id() != Some(Caip2::Testnet) {
            return Err(refusal(role, "identity", "binding_mismatch"));
        }
        observations.push(
            serde_json::json!({"role": role, "authority": identity.authority(),
            "protocol": identity.protocol_version()}),
        );
    }
    Ok(serde_json::json!({"evidence": "provider-preflight-offline",
        "chain": "stellar:testnet", "configuration": manifest.configuration,
        "mainnet_write": stellar_agent_core::build_info::MAINNET_WRITE,
        "independent_administration": "operator-attested", "observations": observations}))
}

/// Only the process environment and real clients produce the live completion label.
#[allow(
    dead_code,
    reason = "the offline target injects environment and transport adapters"
)]
pub(crate) async fn live() -> Result<serde_json::Value, Refusal> {
    struct Process;
    impl Environment for Process {
        fn get(&self, name: &str) -> Result<String, std::env::VarError> {
            std::env::var(name)
        }
        fn present(&self, name: &str) -> bool {
            std::env::var_os(name).is_some()
        }
    }
    let mut result = preflight(&Process, &RealFactory).await?;
    result["evidence"] = "provider-preflight-complete".into();
    Ok(result)
}

pub(crate) struct RealFactory;
impl ClientFactory for RealFactory {
    fn create(
        &self,
        _: ProviderRole,
        url: &str,
        credential: Option<(&RpcCredentialPlacement, Zeroizing<String>)>,
    ) -> Result<StellarRpcClient, WalletError> {
        match credential {
            Some((placement, value)) => StellarRpcClient::with_credential(url, placement, value),
            None => StellarRpcClient::new(url),
        }
    }
}
