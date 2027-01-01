//! Read the current signed rules and their counters without advancing the pin.

use clap::Args;
use serde_json::Value;
use stellar_agent_core::{
    envelope::{Envelope, OutputFormat},
    policy::{
        pin::PinState,
        v1::{
            PolicyStateStore,
            verified::{OwnerKeySource, PolicyLoad, load_verified_policy_against},
        },
    },
    profile::schema::{PolicyEngineKind, Profile},
    protected::verified_policy::VerifiedPolicy,
};
use stellar_agent_network::{
    policy_engine::{PolicyEngineBuildError, noop_owner},
    policy_state::{
        PersistedWindowStore, TotalUsageError, WindowStoreError,
        usage::{UsagePolicy, UsageSnapshot},
    },
};

use crate::{
    commands::{
        policy_engine::{EngineLoadError, resolve_owner_key},
        smart_account::common::ensure_keyring_store,
    },
    common::{
        help,
        profile_access::{load_profile_reconciled, profile_access_envelope},
        render::{escape_for_terminal, print_error, print_success},
        resolve_profile_name,
    },
};

#[derive(Debug, Args)]
pub(super) struct UsageArgs {
    #[arg(long, value_name = "NAME", help = help::PROFILE_REQUIRED)]
    pub(super) profile: String,
    #[arg(long, default_value_t = OutputFormat::DEFAULT, value_name = "FORMAT", help = help::OUTPUT)]
    output: OutputFormat,
}

pub(super) fn run(args: &UsageArgs) -> i32 {
    let result = load_profile_reconciled(&resolve_profile_name(Some(&args.profile)))
        .map_err(|error| profile_access_envelope(&error))
        .and_then(|profile| read(&args.profile, &profile));
    match result {
        Ok(data) => print_success(&mut std::io::stdout().lock(), data, args.output, table),
        Err(error) => {
            print_error(&error, args.output);
            1
        }
    }
}

fn read(name: &str, profile: &Profile) -> Result<Value, Envelope<()>> {
    ensure_keyring_store().map_err(|error| Envelope::err(&error))?;
    let store = PersistedWindowStore::for_profile(name);
    let mut snapshot = UsageSnapshot::read_now(&store, profile, name).map_err(usage_error)?;
    let policy = inspect(
        name,
        profile,
        store.path(),
        snapshot
            .pin()
            .map_err(|error| usage_error(TotalUsageError::Policy(error)))?,
    )?;
    let selection = match policy.as_ref() {
        Some(verified) if profile.policy.engine == PolicyEngineKind::V1 => {
            UsagePolicy::Signed(verified)
        }
        other => UsagePolicy::Noop(other.map(VerifiedPolicy::digest)),
    };
    snapshot.report(selection).map_err(usage_error)
}

fn usage_error(error: TotalUsageError) -> Envelope<()> {
    let code = error.code();
    let message = match error {
        TotalUsageError::Unavailable(WindowStoreError::TotalEpochStale) => {
            "The signed rules are newer than the rules that the wallet used last. \
             Start or restart the MCP server, or make the next payment with `stellar-agent`; then run this command again."
                .to_owned()
        }
        other => other.to_string(),
    };
    Envelope::err_raw(code, message)
}

fn inspect(
    name: &str,
    profile: &Profile,
    window_path: &std::path::Path,
    pin: &PinState,
) -> Result<Option<VerifiedPolicy>, Envelope<()>> {
    let (path, owner, source) = match profile.policy.engine {
        PolicyEngineKind::V1 => {
            let owner = resolve_owner_key("profile policy usage", profile)
                .map_err(EngineLoadError::from)?;
            (owner.policy_path, owner.public_key, owner.source)
        }
        PolicyEngineKind::Noop => {
            let owner = noop_owner(profile, name, || Ok(matches!(pin, PinState::Present(_))))
                .map_err(|error| match error {
                    PolicyEngineBuildError::Policy(error) => {
                        usage_error(TotalUsageError::Policy(error))
                    }
                    PolicyEngineBuildError::OwnerKeyring(error) => Envelope::err(&error),
                    other => EngineLoadError::from(other.to_string()).into(),
                })?;
            let Some(owner) = owner else {
                return Ok(None);
            };
            (
                super::policy_authoring::installed_path(name)?,
                owner,
                OwnerKeySource::Keyring,
            )
        }
        kind => {
            return Err(
                EngineLoadError::from(format!("unsupported policy engine kind {kind:?}")).into(),
            );
        }
    };
    let policy = load_verified_policy_against(
        &PolicyLoad {
            path: &path,
            profile,
            profile_name: name,
            owner_pubkey: &owner,
            owner_source: source,
            window_path,
        },
        PolicyStateStore::new(),
        pin,
    )
    .map_err(|error| usage_error(TotalUsageError::Policy(error)))?;
    Ok(Some(policy))
}

fn table(data: &Value) -> std::io::Result<String> {
    let cell = |v: &Value| match v {
        Value::String(s) => escape_for_terminal(s),
        Value::Null => "-".into(),
        other => other.to_string(),
    };
    let mut lines = vec![
        format!(
            "Profile {}   Policy {}   As of {}",
            cell(&data["profile"]),
            cell(&data["policy"]),
            cell(&data["as_of"])
        ),
        "Kind  Asset  Window  Limit  Used  Left  Rules  Also written".into(),
    ];
    for row in data["limits"].as_array().into_iter().flatten() {
        lines.push(
            [
                "kind",
                "asset",
                "window",
                "limit",
                "used",
                "left",
                "rules",
                "also_written",
            ]
            .map(|field| cell(&row[field]))
            .join("  "),
        );
    }
    lines.push(cell(&data["note"]));
    Ok(lines.join("\n"))
}

#[cfg(test)]
#[path = "usage_tests.rs"]
mod tests;
