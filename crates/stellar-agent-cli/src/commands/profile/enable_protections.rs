//! `stellar-agent profile enable-protections` binds a protected profile to this
//! installation.
//!
//! The command stores a random nonce in the keyring and writes its hash, the
//! profile name and the two hosts into the policy file. The owner signs that
//! file afterwards. A copied policy file therefore authorizes no protected
//! write on an installation with another nonce.
//!
//! # Order of the writes
//!
//! 1. The spending preview goes to stderr. It shows the bounds that the owner
//!    signs next. If it cannot be written, nothing else is written. It has no
//!    bounds when neither a policy with a valid signature nor a pin exists.
//!    Step 2 then refuses.
//! 2. The installed policy is pinned if no pin exists. It must be a signed
//!    version 2 policy. An installation with a nonce but no pin is refused,
//!    with and without `--rotate`: a missing pin could hide a rollback, so no
//!    wallet command creates it.
//! 3. The audit row is written. A nonce is thus never stored without a record.
//! 4. The nonce is stored, and the policy file is rewritten.
//!
//! Spending history that does not verify is refused before the preview. This
//! command is no way out of that state.
//!
//! A refusal after the preview carries the preview at `error.details.preview`.
//!
//! # Read-only modes
//!
//! `--check` and `--state` write no nonce, pin, policy, audit row or preview.
//! `--state` reports only whether a nonce exists. Its output holds neither the
//! nonce nor the text of a keyring error.
//!
//! In every mode, a keyring backend other than the platform keyring is refused
//! before the keyring is opened. A headless store file can be replaced by an
//! older copy together with the audit log, and nothing would detect it.

use super::policy_authoring::{
    acquire, missing_pin_lock_detail, pin_read_failure, read_pin_checked,
};
use super::sign_policy::{
    SequenceRefusal, assign_signing_sequence, atomic_write_string, refuse_unmeetable_policy,
};
use crate::common::{
    profile_access::load_profile_reconciled,
    render,
    spending_preview::{SpendingPreview, with_shown_preview},
};
use clap::Args;
use serde::Serialize;
use sha2::Digest as _;
use std::path::Path;
use stellar_agent_core::{
    asset_id::CanonicalAsset,
    audit_log::{
        AuditEntry, BindingCheck,
        entry::NewToolInvocation,
        schema::{EventKind, PolicyDecision},
    },
    cross_check::SMALLEST_TOKEN_THRESHOLD,
    envelope::{Envelope, OutputFormat},
    policy::{
        PolicyError,
        pin::PinState,
        v1::{
            PolicyStateStore,
            presets::{
                AuthorityStatus, PRESET_FEE_PER_OPERATION_STROOPS, SpendingSummary, TotalBound,
                summarize_for_profile, total_bounds,
            },
            protected_minimum::{self, RequirementStatus},
            schema::{
                DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS, LEGACY_PROTECTIONS_TABLE,
                contract_transfer_max_fee_stroops, protections_item, protections_table_key,
            },
            verified::{OwnerKeySource, PolicyInspection, PolicyLoad, inspect_verified_policy},
        },
    },
    profile::{
        loader,
        name::{ProfileNameSource, shell_word, sign_policy_command},
        schema::{
            KeyringEntryRef, PolicyEngineKind, Profile, default_policy_dir, default_profile_dir,
            protections_enablement_entry_ref,
        },
        signer_identity::enrolled_signer_pin,
    },
    protected::{
        enablement::{
            has_enablement_nonce, normalize_endpoint_host, read_enablement_nonce, verify_enablement,
        },
        oracle::{require_protected_oracle, verify_enablement_oracle},
    },
};
use stellar_agent_network::audit_acquisition;
use stellar_agent_network::{
    keyring::{EnrolledRole, enrolled_signer},
    policy_state::{PersistedWindowStore, TotalUsage, TotalUsageError, WindowStoreError},
};

type Failure = (&'static str, String);

/// `window_state` when neither the window state file nor its generation counter
/// exists.
const WINDOW_STATE_NO_HISTORY: &str = "no_history";

/// `window_state` when the window state file exists and verifies.
const WINDOW_STATE_RECORDED: &str = "recorded";

/// The nonce length. 32 random bytes keep the nonce from being guessed from the
/// hash in the policy file.
const INSTALLATION_NONCE_BYTES: usize = 32;

#[derive(Debug, Args)]
pub(crate) struct EnableProtectionsArgs {
    /// Profile to protect; required, and not `default`. `STELLAR_AGENT_PROFILE` is not read.
    #[arg(long)]
    pub(super) profile: Option<String>,
    /// Only check whether everything is ready; changes nothing.
    #[arg(long, conflicts_with = "rotate")]
    check: bool,
    /// Only report whether the protections are on; changes nothing.
    #[arg(long, conflicts_with_all = ["check", "rotate"])]
    state: bool,
    /// Switch them on again with a new installation key. Complete rules keep their endpoints;
    /// incomplete ones get those of the profile.
    #[arg(long)]
    rotate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Passed,
    Failed,
    NotEvaluated,
}

/// Checks the oracle that every protected write requires.
///
/// The profile file and the merged profile must agree on it, so an environment
/// overlay cannot supply the oracle that the installation is bound to.
fn oracle_check(name: &str, profile: &Profile, dir: &Path) -> Check {
    let result = verify_enablement_oracle(name, profile, dir);
    Check {
        item: "oracle_provider_url".into(),
        status: if result.is_ok() {
            Status::Passed
        } else {
            Status::Failed
        },
        detail: result.err().map(|error| error.to_string()),
        code: None,
    }
}

/// The host that the policy binds as `oracle_host`.
///
/// It is normalized like the endpoint host, because a protected write compares
/// both in that form.
///
/// # Errors
///
/// `profile.protections_enablement_invalid` when the profile has no oracle URL
/// or the URL has no host.
fn staged_oracle_host(profile: &Profile) -> Result<String, Failure> {
    profile
        .oracle_provider_url
        .as_ref()
        .and_then(|url| normalize_endpoint_host(url.as_str()).ok())
        .ok_or_else(|| {
            let error = stellar_agent_core::error::ValidationError::ProtectionsEnablementInvalid {
                binding: "oracle_host",
            };
            (error.code(), error.to_string())
        })
}

#[derive(Serialize)]
struct Check {
    item: String,
    status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    /// The code of the policy error behind the row, or of the reason why
    /// `total_budget_usage` could not report the use. An ordinary failed
    /// requirement has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
}

fn precondition(detail: impl Into<String>) -> Failure {
    ("profile.enable_protections_precondition", detail.into())
}

/// Parses the policy body.
///
/// A syntax error is reported by its position only. The line itself is not
/// repeated in the output.
fn parse_policy_body(raw: &str) -> Result<toml_edit::DocumentMut, Failure> {
    raw.parse::<toml_edit::DocumentMut>().map_err(|e| {
        precondition(format!(
            "policy_file: {}",
            stellar_agent_core::policy::toml_syntax_detail(raw, &e)
        ))
    })
}

/// The text of a policy error with its wire code in front. Some texts already
/// start with the code, and it is then not repeated.
fn policy_failure(error: &PolicyError) -> String {
    let text = error.to_string();
    if text.starts_with(error.wire_code()) {
        text
    } else {
        format!("{}: {text}", error.wire_code())
    }
}

/// [`policy_failure`] for a row of `--check` other than `pin`. The text of an
/// absent pin names this very command, so such a row refers to the row `pin`.
fn policy_failure_beside_pin(error: &PolicyError) -> String {
    match error {
        PolicyError::PinAbsent => format!("{}: see the row \"pin\"", error.wire_code()),
        _ => policy_failure(error),
    }
}

/// Reads the owner public key and tells an absent entry from an unusable one.
fn read_owner_key(coordinate: &KeyringEntryRef) -> Result<[u8; 32], String> {
    super::key_ops::read_enrolled_owner_pubkey(coordinate).map_err(|error| match error {
        super::key_ops::OwnerKeyReadError::NotEnrolled => "owner key not enrolled".into(),
        super::key_ops::OwnerKeyReadError::Construct(classified)
        | super::key_ops::OwnerKeyReadError::Read(classified) => {
            format!("owner key unreadable ({classified})")
        }
        super::key_ops::OwnerKeyReadError::OlderForm => {
            "owner key is in the older base64 form; enroll the owner public key again".into()
        }
        super::key_ops::OwnerKeyReadError::InvalidFormat => "owner key is not a G-strkey".into(),
    })
}

const PROFILE_FLAG_REQUIRED: (&str, &str) = (
    "profile.enable_protections_profile_flag_required",
    "profile selection requires an explicit --profile <name> flag",
);
const DEFAULT_PROFILE_REFUSED: (&str, &str) = (
    "profile.enable_protections_default_refused",
    "profile 'default' cannot be enabled for protections; pass a dedicated named profile with \
     --profile <name>",
);
const NOT_PROTECTED: (&str, &str) = (
    "profile.enable_protections_not_protected",
    "enablement requires a protected profile",
);

/// Refuses an unprotected profile and a keyring backend that is not the
/// platform keyring.
///
/// Call this before the keyring is initialized, so that a refused backend is
/// never opened.
fn check_protected_and_keyring_backend(profile: &Profile) -> Result<(), Failure> {
    if !profile.protection_requirements().is_protected() {
        return Err((NOT_PROTECTED.0, NOT_PROTECTED.1.into()));
    }
    stellar_agent_network::checked::audit_readiness::require_platform_keyring(
        profile.protection_requirements(),
    )
    .map_err(|e| (e.code(), e.to_string()))
}

/// Refuses when the profile file belongs to another profile or asks for other
/// protections than the loaded profile.
///
/// The loaded profile includes environment overlays. The nonce coordinate and
/// the owner key must come from the profile that is stored under `name`.
fn admit_stored_scope(name: &str, profile: &Profile, dir: &Path) -> Result<(), Failure> {
    if let Some(error) =
        stellar_agent_core::profile::name::profile_name_mismatch_refusal(profile, name)
    {
        return Err(("profile.name_mismatch", error.to_string()));
    }
    let raw =
        std::fs::read_to_string(dir.join(format!("{name}.{}", loader::PROFILE_FILE_EXTENSION)))
            .map_err(|_| precondition("stored profile identity cannot be read"))?;
    let stored =
        loader::stored_requirements(name, &raw).map_err(|e| precondition(e.to_string()))?;
    let doc = raw
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| precondition("stored profile identity cannot be parsed"))?;
    let mut identity = profile.clone();
    identity.policy_owner_key_id = if let Some(owner) = doc.get("policy_owner_key_id") {
        let field = |key| {
            owner
                .get(key)
                .and_then(toml_edit::Item::as_str)
                .map(str::to_owned)
                .ok_or_else(|| precondition("stored owner identity is malformed"))
        };
        KeyringEntryRef::new(field("service")?, field("account")?)
    } else {
        KeyringEntryRef::default_owner_key(name)
    };
    if let Some(error) =
        stellar_agent_core::profile::name::profile_name_mismatch_refusal(&identity, name)
    {
        return Err(("profile.name_mismatch", error.to_string()));
    }
    if stored != profile.protection_requirements() {
        return Err(precondition(
            "stored and supplied protection requirements differ",
        ));
    }
    Ok(())
}

/// Refuses when the stored chain, RPC URL or oracle differs from the loaded
/// profile. It makes no network request.
///
/// A full binding takes its hosts from the loaded profile. An overlay must not
/// put a host into the signed policy that the profile file does not name.
fn check_stored_configuration(name: &str, profile: &Profile, dir: &Path) -> Result<(), Failure> {
    let stored =
        loader::read_enablement_view_on_disk(name, dir).map_err(|e| precondition(e.to_string()))?;
    if stored.chain_id != profile.chain_id || stored.rpc_url != profile.rpc_url {
        return Err(precondition(
            "stored and supplied chain_id or rpc_url differs",
        ));
    }
    verify_enablement_oracle(name, profile, dir).map_err(|e| (e.code(), e.to_string()))
}

pub(crate) fn run(args: &EnableProtectionsArgs) -> i32 {
    run_with_keyring(
        args,
        stellar_agent_network::keyring::init_platform_keyring_store,
    )
}

fn run_with_keyring(
    args: &EnableProtectionsArgs,
    init_keyring: impl FnOnce() -> Result<(), stellar_agent_core::error::WalletError>,
) -> i32 {
    let mut stderr = std::io::stderr();
    let mut preview = SpendingPreview::new(&mut stderr);
    let result = (|| {
        let name = args
            .profile
            .as_deref()
            .ok_or_else(|| (PROFILE_FLAG_REQUIRED.0, PROFILE_FLAG_REQUIRED.1.into()))?;
        if name == "default" {
            return Err((DEFAULT_PROFILE_REFUSED.0, DEFAULT_PROFILE_REFUSED.1.into()));
        }
        let profile = load_profile_reconciled(
            &stellar_agent_core::profile::ResolvedProfileName::from_flag(name),
        )
        .map_err(|e| precondition(e.to_string()))?;
        let profile_dir = default_profile_dir().map_err(|e| precondition(e.to_string()))?;
        let policy_path = default_policy_dir()
            .map_err(|e| precondition(e.to_string()))?
            .join(format!("{name}.toml"));
        stellar_agent_core::profile::owner_key::refuse_installation_key_coordinate(
            &profile.policy_window_state_key_id,
            "policy_window_state_key_id",
        )
        .map_err(|e| (e.code(), e.to_string()))?;
        check_protected_and_keyring_backend(&profile)?;
        #[cfg(test)]
        tests::BEFORE_ADMISSION.with(|slot| {
            if let Some(action) = slot.borrow_mut().take() {
                action();
            }
        });
        admit_stored_scope(name, &profile, &profile_dir)?;
        init_keyring().map_err(|e| precondition(e.to_string()))?;
        execute(
            args,
            name,
            &profile,
            &profile_dir,
            &policy_path,
            &PersistedWindowStore::for_profile(name),
            |entry| {
                audit_acquisition::write_strict(&profile, name, BindingCheck::Enforce, entry)
                    .map_err(|e| (e.code(), e.to_string()))
            },
            atomic_write_string,
            &mut preview,
        )
    })();
    let status = exit_code(&result);
    match result {
        Ok(data) => render::render_json(&Envelope::ok(data)),
        Err((code, detail)) => {
            render::render_json(&failure_envelope(code, detail, preview.shown()));
        }
    }
    status
}

fn failure_envelope(
    code: &str,
    detail: String,
    preview: Option<&serde_json::Value>,
) -> Envelope<()> {
    with_shown_preview(Envelope::<()>::err_raw(code, detail), preview)
}

/// The exit status. `3` means that `--state` found no nonce. A failed check and
/// an unreadable nonce exit `1`, like a refusal.
fn exit_code(result: &Result<serde_json::Value, Failure>) -> i32 {
    match result {
        Ok(data) if data.get("state").is_some() => match data["state"].as_str() {
            Some("enabled") => 0,
            Some("absent") => 3,
            _ => 1,
        },
        Ok(data) => i32::from(
            !data
                .get("valid")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true),
        ),
        Err(_) => 1,
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "the command binds disk paths, an injectable strict audit emitter, an \
              injectable policy writer, and the spending preview it shows before its first \
              write"
)]
pub(super) fn execute(
    args: &EnableProtectionsArgs,
    name: &str,
    profile: &Profile,
    profile_dir: &Path,
    policy_path: &Path,
    window: &PersistedWindowStore,
    emit: impl FnOnce(AuditEntry) -> Result<(), Failure>,
    write_policy: impl FnOnce(&Path, &str) -> std::io::Result<()>,
    preview: &mut SpendingPreview<'_>,
) -> Result<serde_json::Value, Failure> {
    check_protected_and_keyring_backend(profile)?;
    admit_stored_scope(name, profile, profile_dir)?;
    if args.state {
        let coordinate = protections_enablement_entry_ref(&profile.policy_window_state_key_id);
        let (state, code) = match has_enablement_nonce(profile) {
            Ok(true) => ("enabled", None),
            Ok(false) => ("absent", None),
            Err(_) => ("unreadable", Some("profile.protections_enablement_invalid")),
        };
        let mut data = serde_json::json!({
            "profile": name,
            "state": state,
            "nonce_entry": {"service": coordinate.service, "account": coordinate.account},
        });
        if let Some(code) = code {
            data["code"] = code.into();
        }
        return Ok(data);
    }
    if !args.check {
        require_protected_oracle(profile).map_err(|e| (e.code(), e.to_string()))?;
    }
    let mut checks = Vec::new();
    let mut record = |item: &str, result: Result<(), String>| {
        checks.push(Check {
            item: item.into(),
            status: if result.is_ok() {
                Status::Passed
            } else {
                Status::Failed
            },
            detail: result.err(),
            code: None,
        });
    };
    let disk = loader::read_enablement_view_on_disk(name, profile_dir);
    record(
        "chain_id",
        disk.as_ref().map_err(ToString::to_string).and_then(|disk| {
            if disk.chain_id == profile.chain_id {
                Ok(())
            } else {
                Err("on-disk and merged chain_id differ".into())
            }
        }),
    );
    record(
        "rpc_url",
        disk.as_ref().map_err(ToString::to_string).and_then(|disk| {
            if disk.rpc_url == profile.rpc_url {
                Ok(())
            } else {
                Err("on-disk and merged rpc_url differ".into())
            }
        }),
    );
    record(
        "engine",
        if profile.policy.engine == PolicyEngineKind::V1 {
            Ok(())
        } else {
            Err("engine v1 required".into())
        },
    );
    let owner = read_owner_key(&KeyringEntryRef::default_owner_key(name));
    record(
        "owner_key",
        owner.as_ref().map(|_| ()).map_err(Clone::clone),
    );
    let signer = enrolled_signer_pin(name, profile)
        .map_err(|e| e.to_string())
        .and_then(|pin| {
            let pin = pin.ok_or_else(|| "signer pin absent".to_owned())?;
            let key = stellar_strkey::ed25519::PublicKey::from_string(&pin)
                .map_err(|e| e.to_string())?
                .0;
            let owner = owner.as_ref().map_err(Clone::clone)?;
            enrolled_signer(name, profile_dir, profile, EnrolledRole::Agent, &key, owner)
                .map(|_| ())
                .map_err(|e| e.to_string())
        });
    record("enrolled_signer", signer);
    let findings = stellar_agent_core::profile::key_scope::key_scope_findings_in_dir(
        profile,
        name,
        profile_dir,
    );
    let key_scope_passed = findings.is_empty();
    record(
        "key_scope",
        if key_scope_passed {
            Ok(())
        } else {
            Err(findings
                .iter()
                .map(|f| f.message(name))
                .collect::<Vec<_>>()
                .join("; "))
        },
    );
    // The inspection runs on an empty store and writes nothing. The window state
    // is read on its own below. Unusable state thus fails only one check of
    // `--check`, while an enablement refuses it.
    let inspection = owner.map(|owner| {
        inspect_verified_policy(
            &PolicyLoad {
                path: policy_path,
                profile,
                profile_name: name,
                owner_pubkey: &owner,
                owner_source: OwnerKeySource::Keyring,
                window_path: window.path(),
            },
            PolicyStateStore::new(),
        )
    });
    if args.check {
        let spending_summary = inspected_summary(&inspection, profile);
        checks.extend(inspection_checks(
            &inspection,
            name,
            profile,
            profile_dir,
            key_scope_passed,
        ));
        checks.push(oracle_check(name, profile, profile_dir));
        let (total_budget_usage, usage_check) = total_budget_usage(window, profile, &inspection);
        checks.push(usage_check);
        let valid = checks.iter().all(|c| c.status != Status::Failed);
        return Ok(serde_json::json!({
            "profile": name,
            "valid": valid,
            "checks": checks,
            "spending_summary": spending_summary,
            "total_budget_usage": total_budget_usage,
        }));
    }
    if let Some(failed) = checks.iter().find(|check| check.status == Status::Failed) {
        return Err(precondition(format!(
            "{}: {}",
            failed.item,
            failed.detail.as_deref().unwrap_or("failed")
        )));
    }
    let oracle_host = staged_oracle_host(profile)?;
    check_stored_configuration(name, profile, profile_dir)?;
    let window_state = if window.has_history(profile).map_err(|error| {
        let error = TotalUsageError::State(error);
        (error.code(), error.to_string())
    })? {
        WINDOW_STATE_RECORDED
    } else {
        WINDOW_STATE_NO_HISTORY
    };
    let raw = std::fs::read_to_string(policy_path)
        .map_err(|e| precondition(format!("policy_file: {e}")))?;
    let mut body = parse_policy_body(&raw)?;
    validate_protection_table(&mut body, profile.protection_requirements())?;
    let coordinate = protections_enablement_entry_ref(&profile.policy_window_state_key_id);
    let entry =
        keyring_core::Entry::new(&coordinate.service, &coordinate.account).map_err(|_| {
            precondition("nonce: the installation nonce keyring entry cannot be opened")
        })?;
    let exists = has_enablement_nonce(profile).map_err(|_| precondition("nonce unreadable"))?;
    if exists {
        refuse_absent_pin(name, profile, window.path(), &coordinate)?;
    }
    if exists && !args.rotate {
        return Err((
            "profile.enable_protections_nonce_exists",
            "an installation nonce is already stored; rerun with --rotate to replace it and \
             bind the policy to the new nonce"
                .into(),
        ));
    }
    // The owner signs the rewritten body next, so a body that signing refuses
    // stops here, before anything is written. The advice depends on the nonce.
    // Without a nonce or pin, this command pins the policy and needs it signed
    // first. With a nonce, signing refuses a table without its bindings, so this
    // command must run before the owner signs.
    let rerun = if args.rotate {
        "run this command again with --rotate"
    } else {
        "run this command again"
    };
    let next_step = if exists {
        format!("{rerun} and sign the policy")
    } else {
        format!("sign the policy, {rerun}, and sign the policy once more")
    };
    refuse_unmeetable_policy(&body, policy_path, &next_step)?;
    let host = normalize_endpoint_host(&profile.rpc_url).map_err(|e| (e.code(), e.to_string()))?;
    use rand_core::{OsRng, RngCore as _};
    let mut random = zeroize::Zeroizing::new([0_u8; INSTALLATION_NONCE_BYTES]);
    OsRng
        .try_fill_bytes(random.as_mut())
        .map_err(|_| precondition("nonce randomness"))?;
    let nonce = zeroize::Zeroizing::new(stellar_agent_core::hex::encode(random.as_ref()));
    let digest = stellar_agent_core::hex::encode(&sha2::Sha256::digest(nonce.as_bytes()));
    let (rewritten, thresholds_added) = rewrite_policy(
        &body,
        name,
        &host,
        &oracle_host,
        &digest,
        args.rotate,
        profile.protection_requirements(),
    )?;
    // A rotation keeps the hosts of a bound table, so the result names the
    // written hosts and not those of the profile. The audit row records the
    // endpoint host alone. A missing or non-string host is `null` in the result.
    // The audit row uses an empty string for a missing or non-string endpoint
    // host.
    let written_table = protections_item(&rewritten)
        .ok()
        .flatten()
        .and_then(toml_edit::Item::as_table_like);
    let written_host = |key: &str| {
        written_table
            .and_then(|table| table.get(key))
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned)
    };
    let (written_endpoint_host, written_oracle_host) =
        (written_host("endpoint_host"), written_host("oracle_host"));
    let signed_body = inspection
        .is_ok_and(|inspection| inspection.document.is_some())
        .then_some(&body);
    let preview_pin = signing_pin(name, profile, window.path(), signed_body)?;
    let spending_summary = signing_summary(&rewritten, preview_pin, profile)?;
    preview.show_with(
        spending_summary.as_ref(),
        None,
        &[("window_state", window_state.into())],
        OutputFormat::Json,
    )?;
    // The lock comes after the preview, because taking it creates a file and a
    // preview that cannot be written must leave nothing behind. The policy text,
    // the nonce presence, the signing sequence and the stored configuration may
    // have changed since their first read, so they are checked again under the
    // lock.
    let _authoring = acquire(policy_path)?;
    let current = std::fs::read_to_string(policy_path)
        .map_err(|e| precondition(format!("policy_file: {e}")))?;
    if current != raw {
        return Err(precondition("policy_file: changed during enablement"));
    }
    let state_changed = || precondition("policy_state: changed during enablement");
    if has_enablement_nonce(profile).map_err(|_| precondition("nonce unreadable"))? != exists {
        return Err(state_changed());
    }
    if exists && read_pin_checked(name, profile, window.path())? == PinState::Absent {
        return Err(state_changed());
    }
    if signing_pin(name, profile, window.path(), signed_body)? != preview_pin {
        return Err(state_changed());
    }
    #[cfg(test)]
    tests::observe_authoring("pin", policy_path);
    admit_stored_scope(name, profile, profile_dir)?;
    check_stored_configuration(name, profile, profile_dir)?;
    ensure_policy_pin(name, profile, policy_path, window.path(), &body)?;
    let mut audit = AuditEntry::new_tool_invocation(NewToolInvocation::new(
        "mainnet_enablement_minted",
        profile.chain_id.caip2_str(),
        vec![],
        PolicyDecision::Allow,
        uuid::Uuid::new_v4().to_string(),
    ));
    audit.event_kind = EventKind::MainnetEnablementMinted {
        profile: name.into(),
        endpoint_host: written_endpoint_host.clone().unwrap_or_default(),
        installation_nonce_sha256: digest.clone(),
        rotated: exists,
    };
    // The order matters. A failure after the audit row leaves a row without a
    // nonce. A failure after the nonce leaves a nonce that the policy does not
    // name. Protected writes then stay refused, and `--rotate` binds the policy
    // again with its own audit row.
    emit(audit)?;
    #[cfg(test)]
    tests::observe_authoring("nonce", policy_path);
    entry
        .set_password(&nonce)
        .map_err(|_| precondition("nonce write failed"))?;
    #[cfg(test)]
    tests::observe_authoring("replace", policy_path);
    write_policy(policy_path, &rewritten.to_string())
        .map_err(|e| precondition(format!("policy rewrite: {e}")))?;
    let next = next_steps(name, profile, &body, &thresholds_added);
    Ok(serde_json::json!({
        "profile": name,
        "endpoint_host": written_endpoint_host,
        "oracle_host": written_oracle_host,
        "installation_nonce_sha256": digest,
        "policy_path": policy_path,
        "policy_needs_signature": true,
        "rotated": exists,
        "cross_check_thresholds_added": thresholds_added,
        "next": next,
        "spending_summary": spending_summary,
        "window_state": window_state,
    }))
}

/// The steps the operator takes after enablement.
///
/// `body` is the policy before the rewrite. A default that the rewrite set for
/// `classic_max_fee_per_op_stroops` is thus still listed for review. The step for
/// the thresholds is left out when the rewrite added an entry, because the result
/// lists those entries in `cross_check_thresholds_added`.
fn next_steps(
    name: &str,
    profile: &Profile,
    body: &toml_edit::DocumentMut,
    thresholds_added: &[CanonicalAsset],
) -> Vec<String> {
    let outcomes = protected_minimum::evaluate(body, profile, name);
    let passed = |requirement: &str| {
        outcomes.iter().any(|outcome| {
            outcome.requirement == requirement && outcome.status == RequirementStatus::Passed
        })
    };
    let mainnet = protections_item(body)
        .ok()
        .flatten()
        .and_then(toml_edit::Item::as_table_like);
    let has_fee_cap = passed("fee_cap");
    let has_ttl = mainnet
        .and_then(|table| table.get("authorization_ttl_seconds"))
        .is_some()
        && passed("ttl");
    let has_thresholds = mainnet
        .and_then(|table| table.get("cross_check_thresholds"))
        .and_then(toml_edit::Item::as_table_like)
        .is_some_and(|table| !table.is_empty())
        && passed("thresholds");
    let has_credentials = passed("approval_credentials");

    let mut next = Vec::new();
    let table = protections_table_key(body)
        .ok()
        .flatten()
        .unwrap_or(LEGACY_PROTECTIONS_TABLE);
    if !has_fee_cap {
        next.push(format!(
            "Review [{table}].classic_max_fee_per_op_stroops ({PRESET_FEE_PER_OPERATION_STROOPS} when absent)."
        ));
    }
    if !has_ttl {
        next.push(format!("Set optional [{table}].authorization_ttl_seconds."));
    }
    if !has_thresholds && thresholds_added.is_empty() {
        next.push(format!("Set optional [{table}].cross_check_thresholds."));
    }
    if !has_credentials {
        next.push(format!(
            "Enroll an approval credential with stellar-agent approve credential enroll \
             --profile {} and add its entry to [{table}].approval_credentials.",
            shell_word(name)
        ));
    }
    next.push(sign_policy_command(name));
    if profile.chain_id.is_mainnet() && !stellar_agent_core::build_info::MAINNET_WRITE {
        next.push("Mainnet writes require a build with mainnet-write enabled.".into());
    }
    next
}

/// Refuses an installation that holds an enablement nonce but no policy pin.
///
/// The pin protects against an older signed policy. If it is gone, any signed
/// policy could take its place, so the operator must first remove the nonce at
/// `nonce` and enable again. When only the lock file of the window state is
/// missing, the refusal names that file instead. This check writes nothing.
///
/// # Errors
///
/// `policy.pin_absent`, or the code of a failed pin or lock read.
fn refuse_absent_pin(
    name: &str,
    profile: &Profile,
    window_path: &Path,
    nonce: &KeyringEntryRef,
) -> Result<(), Failure> {
    let state = read_pin_checked(name, profile, window_path)?;
    if let PinState::Present(_) = state {
        return Ok(());
    }
    Err((
        PolicyError::PinAbsent.wire_code(),
        absent_pin_detail(name, nonce),
    ))
}

/// Explains how to recover an enabled installation without a policy pin.
///
/// The text tells the operator to remove the entry `nonce`. The caller must
/// know that this entry belongs to the profile `name`.
fn absent_pin_detail(name: &str, nonce: &KeyringEntryRef) -> String {
    format!(
        "the installation holds an enablement nonce but no policy pin, and no wallet \
         command establishes the pin of an enabled installation; remove the keyring entry \
         with service '{}' and account '{}' with the platform keyring tool, rerun \
         `stellar-agent profile enable-protections --profile {}` (alias enable-mainnet), and \
         sign the rebound policy; nothing was written",
        nonce.service,
        nonce.account,
        shell_word(name)
    )
}

/// The sequence that `sign-policy` will find pinned after this ceremony.
///
/// This is the sequence of the existing pin, or of `signed_body`, the installed
/// policy with a valid signature, which [`ensure_policy_pin`] is about to pin.
/// The preview needs it to show the sequence that the owner signs. The outer
/// `None` means that neither exists, so that [`ensure_policy_pin`] will refuse.
///
/// # Errors
///
/// The refusals of [`read_pin_checked`].
fn signing_pin(
    name: &str,
    profile: &Profile,
    window_path: &Path,
    signed_body: Option<&toml_edit::DocumentMut>,
) -> Result<Option<Option<i64>>, Failure> {
    match read_pin_checked(name, profile, window_path)? {
        PinState::Present(pin) => Ok(Some(Some(pin.sequence()))),
        PinState::Absent => {
            Ok(signed_body.map(|body| body.get("sequence").and_then(toml_edit::Item::as_integer)))
        }
    }
}

/// `rewritten` with the sequence that `sign-policy` will assign for `pin`.
fn signing_body(
    rewritten: &toml_edit::DocumentMut,
    pin: Option<i64>,
) -> Result<toml_edit::DocumentMut, Failure> {
    let mut body = rewritten.clone();
    match assign_signing_sequence(&mut body, pin) {
        Ok(_) => Ok(body),
        Err(SequenceRefusal::Invalid) => Err(precondition(
            "policy_file: the sequence must be in 1..=i64::MAX",
        )),
        Err(SequenceRefusal::Exhausted) => Err(precondition(
            "policy_file: the sequence cannot advance past i64::MAX",
        )),
    }
}

fn inspected_summary(
    inspection: &Result<PolicyInspection, String>,
    profile: &Profile,
) -> Option<SpendingSummary> {
    inspection.as_ref().ok().and_then(|inspection| {
        inspection.document.as_ref().map(|document| {
            let status = if inspection.verified.is_ok() {
                AuthorityStatus::Verified
            } else {
                AuthorityStatus::Unavailable
            };
            summarize_for_profile(document, profile, status)
        })
    })
}

/// The bounds that the owner signs next, or `None` when [`signing_pin`] found
/// neither a pin nor a signed body.
fn signing_summary(
    rewritten: &toml_edit::DocumentMut,
    preview_pin: Option<Option<i64>>,
    profile: &Profile,
) -> Result<Option<SpendingSummary>, Failure> {
    match preview_pin {
        Some(pin) => Ok(Some(summarize_for_profile(
            &signing_body(rewritten, pin)?,
            profile,
            AuthorityStatus::RequiresSignature,
        ))),
        None => Ok(None),
    }
}

/// Keeps an existing pin, or pins the installed signed version 2 policy.
///
/// The pin must exist before the nonce is stored, because an installation with
/// a nonce and no pin is refused from then on. The caller has already refused
/// that state, and [`pin_provisioning_policy`] refuses it again under the lock.
///
/// [`pin_provisioning_policy`]:
/// stellar_agent_core::policy::v1::verified::pin_provisioning_policy
fn ensure_policy_pin(
    name: &str,
    profile: &Profile,
    policy_path: &Path,
    window_path: &Path,
    body: &toml_edit::DocumentMut,
) -> Result<(), Failure> {
    use stellar_agent_core::policy::v1::verified::{
        pin_provisioning_policy, read_pin_without_creating,
    };
    let error = |e: PolicyError| (e.wire_code(), e.to_string());
    if let PinState::Present(_) =
        read_pin_without_creating(window_path, profile).map_err(|e| pin_read_failure(name, e))?
    {
        return Ok(());
    }
    if let Some(parent) = window_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| precondition(format!("policy state directory: {e}")))?;
    }
    let owner = read_owner_key(&KeyringEntryRef::default_owner_key(name)).map_err(precondition)?;
    if body.get("version").and_then(toml_edit::Item::as_integer) != Some(2) {
        stellar_agent_core::policy::v1::loader::load_signed_policy_text(
            &body.to_string(),
            name,
            &owner,
            &profile.network_passphrase,
        )
        .map_err(error)?;
        return Err(precondition(
            "sign a v2 policy before enabling the protections",
        ));
    }
    pin_provisioning_policy(
        &PolicyLoad {
            path: policy_path,
            profile,
            profile_name: name,
            owner_pubkey: &owner,
            owner_source: OwnerKeySource::Keyring,
            window_path,
        },
        body,
    )
    .map_err(error)
}

/// The advice for an absent pin while the window key can be that of another
/// installation.
const PIN_AFTER_KEY_SCOPE: &str = "the wallet finds no policy pin under the configured window \
     key; correct the failed row \"key_scope\" first, then run this check again";

/// The checks that follow from the inspection of the installed policy.
///
/// The minimum requirements are evaluated even when the policy does not verify,
/// so the operator sees every problem in one run. `inspection` is `Err` when
/// the owner key is unusable.
///
/// Without `key_scope_passed` the window key can be that of another
/// installation. No row then tells the operator to remove its nonce.
fn inspection_checks(
    inspection: &Result<PolicyInspection, String>,
    name: &str,
    profile: &Profile,
    profile_dir: &Path,
    key_scope_passed: bool,
) -> Vec<Check> {
    let check = |item: &str, status, detail: Option<String>| Check {
        item: item.into(),
        status,
        detail,
        code: None,
    };
    let policy_check = |item: &str, error: &PolicyError, detail: String| Check {
        code: Some(error.wire_code()),
        ..check(item, Status::Failed, Some(detail))
    };
    let not_loaded = || Some("the verified policy did not load".to_owned());
    let mut checks = Vec::new();
    let (verified, pin, document) = match inspection {
        Ok(inspection) => (
            inspection.verified.as_ref().ok(),
            inspection.pin.as_ref(),
            inspection.document.as_ref(),
        ),
        Err(_) => (None, None, None),
    };
    checks.push(match inspection.as_ref().map(|found| &found.verified) {
        Ok(Ok(_)) => check("verified_policy", Status::Passed, None),
        Ok(Err(error)) => policy_check("verified_policy", error, policy_failure_beside_pin(error)),
        Err(detail) => check("verified_policy", Status::Failed, Some(detail.clone())),
    });
    let pin_failure = match inspection {
        Ok(PolicyInspection {
            verified:
                Err(
                    error @ (PolicyError::StateLockBusy
                    | PolicyError::StateLockIo { .. }
                    | PolicyError::PinUnusable { .. }
                    | PolicyError::PinAbsent
                    | PolicyError::OwnerRotationRequired
                    | PolicyError::OwnerRotationInvalid
                    | PolicyError::SequenceRollback
                    | PolicyError::SequenceFork),
                ),
            ..
        }) => Some(error),
        _ => None,
    };
    checks.push(match (pin, pin_failure) {
        (Some(PinState::Present(pin)), Some(error)) => policy_check(
            "pin",
            error,
            format!(
                "{}; pinned sequence {}",
                policy_failure(error),
                pin.sequence()
            ),
        ),
        (Some(PinState::Absent), failure) => {
            match stellar_agent_core::policy::pin::entry_present(
                &profile.policy_window_state_key_id,
            ) {
                Ok(true) => policy_check(
                    "pin",
                    &PolicyError::PinAbsent,
                    format!(
                        "{}: {}",
                        PolicyError::PinAbsent.wire_code(),
                        missing_pin_lock_detail(name)
                    ),
                ),
                Ok(false) => match failure {
                    Some(error @ PolicyError::PinAbsent) => {
                        let detail = if key_scope_passed {
                            absent_pin_detail(
                                name,
                                &protections_enablement_entry_ref(
                                    &profile.policy_window_state_key_id,
                                ),
                            )
                        } else {
                            PIN_AFTER_KEY_SCOPE.to_owned()
                        };
                        policy_check("pin", error, format!("{}: {detail}", error.wire_code()))
                    }
                    Some(error) => policy_check("pin", error, policy_failure(error)),
                    None => check("pin", Status::Passed, Some("absent (first use)".into())),
                },
                Err(error) => {
                    let error = PolicyError::from(error);
                    policy_check("pin", &error, policy_failure(&error))
                }
            }
        }
        (None, Some(error)) => policy_check("pin", error, policy_failure(error)),
        (Some(PinState::Present(pin)), None) => check(
            "pin",
            Status::Passed,
            Some(format!("sequence {}", pin.sequence())),
        ),
        (None, None) => check(
            "pin",
            Status::NotEvaluated,
            Some("the verified load stopped before the pin comparison".into()),
        ),
    });
    checks.push(match verified {
        Some(verified) => match verify_enablement(
            verified,
            name,
            ProfileNameSource::Flag,
            profile,
            profile_dir,
            &read_enablement_nonce,
        ) {
            Ok(_) => check("enablement", Status::Passed, None),
            Err(error) => check("enablement", Status::Failed, Some(error.to_string())),
        },
        None => check("enablement", Status::NotEvaluated, not_loaded()),
    });
    match document {
        Some(document) => {
            for outcome in protected_minimum::evaluate(document, profile, name) {
                checks.push(match outcome.status {
                    RequirementStatus::Passed => check(outcome.requirement, Status::Passed, None),
                    RequirementStatus::Failed { detail, .. } => {
                        check(outcome.requirement, Status::Failed, Some(detail))
                    }
                    RequirementStatus::NotEvaluated { detail } => check(
                        outcome.requirement,
                        Status::NotEvaluated,
                        Some(detail.into()),
                    ),
                });
            }
        }
        None => {
            for &requirement in protected_minimum::REQUIREMENTS {
                checks.push(check(requirement, Status::NotEvaluated, not_loaded()));
            }
        }
    }
    // An empty credential list has no canonical form, so the inspection returns
    // no document for it. The row then takes its reason from the load error.
    if let Ok(PolicyInspection {
        verified:
            Err(
                error @ PolicyError::ProtectedMinimumUnmet {
                    requirement: "approval_credentials",
                    ..
                },
            ),
        ..
    }) = inspection
        && let Some(row) = checks
            .iter_mut()
            .find(|row| row.item == "approval_credentials")
    {
        *row = policy_check("approval_credentials", error, policy_failure(error));
    }
    checks
}

/// The committed use of each signed total budget, and the check that goes with
/// it.
///
/// The use is reported only for the verified policy that the pin names. Any
/// other body would show the use of a budget that is not in force. When the use
/// is unknown, the value is `null`, never an empty list: `[]` means that the
/// policy has no total budget.
///
/// Only window state that cannot be authenticated fails the check. Every other
/// reason makes it `not_evaluated`.
fn total_budget_usage(
    window: &PersistedWindowStore,
    profile: &Profile,
    inspection: &Result<PolicyInspection, String>,
) -> (serde_json::Value, Check) {
    let unavailable = |code: Option<&'static str>, text: String, failed: bool| {
        let detail = match code {
            Some(code) if !text.starts_with(code) => format!("{code}: {text}"),
            _ => text,
        };
        let status = if failed {
            Status::Failed
        } else {
            Status::NotEvaluated
        };
        let check = Check {
            item: "total_budget_usage".into(),
            status,
            detail: Some(detail),
            code,
        };
        (serde_json::Value::Null, check)
    };
    let refused = |error: TotalUsageError| {
        let failed = matches!(error, TotalUsageError::State(_));
        unavailable(Some(error.code()), error.to_string(), failed)
    };
    if let Err(error) = window.chain_scope(profile) {
        return refused(TotalUsageError::State(error));
    }
    let (verified, document, pin) = match inspection {
        Ok(PolicyInspection {
            verified: Ok(verified),
            document: Some(document),
            pin,
        }) => (verified, document, pin),
        Ok(PolicyInspection {
            verified: Err(error),
            ..
        }) => {
            return unavailable(
                Some(error.wire_code()),
                policy_failure_beside_pin(error),
                false,
            );
        }
        _ => return unavailable(None, "the verified policy did not load".into(), false),
    };
    let digest = verified.digest();
    #[cfg(test)]
    tests::before_usage_read();
    match pin {
        Some(PinState::Present(pin)) if pin.digest() == digest => {}
        Some(PinState::Present(_)) => {
            return refused(TotalUsageError::Unavailable(
                WindowStoreError::TotalEpochStale,
            ));
        }
        // Before the first use of signed rules nothing is lost.
        _ => {
            let error = PolicyError::PinAbsent;
            return unavailable(
                Some(error.wire_code()),
                policy_failure_beside_pin(&error),
                false,
            );
        }
    }
    let Some(bounds) = total_bounds(document, &profile.network_passphrase) else {
        return refused(TotalUsageError::Policy(
            PolicyError::PolicyFileParseFailed {
                detail: "a total_budget criterion has no readable asset or amount".into(),
            },
        ));
    };
    match window.total_usage(profile, digest) {
        Ok(usage) => (
            usage_rows(&bounds, &usage),
            Check {
                item: "total_budget_usage".into(),
                status: Status::Passed,
                detail: None,
                code: None,
            },
        ),
        Err(error) => refused(error),
    }
}

/// One row for each signed bound, with amounts in decimal stroops.
///
/// The remaining amount is 0 when the use exceeds the bound. This is for
/// display only and admits no payment.
fn usage_rows(bounds: &[TotalBound], usage: &[TotalUsage]) -> serde_json::Value {
    bounds
        .iter()
        .map(|bound| {
            let bucket = format!("total:{}", bound.asset);
            let used = usage
                .iter()
                .find(|u| u.scope_specificity == bound.scope_specificity && u.bucket == bucket)
                .map_or(0, |u| u.used_stroops);
            let remaining = if used > bound.max_stroops {
                0
            } else {
                bound.max_stroops.saturating_sub(used)
            };
            serde_json::json!({
                "asset": bound.asset,
                "scope_specificity": bound.scope_specificity,
                "rule_indexes": bound.rule_indexes,
                "max_stroops": bound.max_stroops.to_string(),
                "used_stroops": used.to_string(),
                "remaining_stroops": remaining.to_string(),
            })
        })
        .collect::<Vec<_>>()
        .into()
}

/// Whether `table` names a complete installation binding.
///
/// Only the presence of the keys counts. A rotation then keeps a malformed
/// host, and the later policy check refuses it. Overwriting it would hide the
/// damage.
fn is_bound_protections_table(table: &dyn toml_edit::TableLike) -> bool {
    ["profile", "endpoint_host", "oracle_host"]
        .iter()
        .all(|key| table.contains_key(key))
}

fn policy_table_error(error: PolicyError) -> Failure {
    match error {
        PolicyError::PolicyFileParseFailed { detail } => precondition(detail),
        other => (other.wire_code(), other.to_string()),
    }
}

/// Returns the protections table after a check of its signed chain.
///
/// An existing pin skips the check of the body in [`ensure_policy_pin`], so the
/// chain is checked here on every run. Only a mainnet policy may lack the
/// table.
fn validate_protection_table(
    body: &mut toml_edit::DocumentMut,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
) -> Result<Option<&mut dyn toml_edit::TableLike>, Failure> {
    let Some(key) = protections_table_key(body).map_err(policy_table_error)? else {
        return if requirements.chain().is_mainnet() {
            Ok(None)
        } else {
            Err(policy_table_error(PolicyError::ProtectionsChainMismatch {
                expected: requirements.chain().caip2_str(),
            }))
        };
    };
    let table = body
        .get_mut(key)
        .and_then(toml_edit::Item::as_table_like_mut)
        .ok_or_else(|| {
            policy_table_error(PolicyError::PolicyFileParseFailed {
                detail: format!("mainnet_table: the policy [{key}] entry must be a TOML table"),
            })
        })?;
    stellar_agent_core::policy::v1::verified::check_signed_chain(table, requirements)
        .map_err(policy_table_error)?;
    Ok(Some(table))
}

/// Writes the installation binding into a copy of `body`.
///
/// A first enablement and an incomplete table get the full binding. A rotation
/// of a complete table replaces the nonce hash and keeps the hosts in the table.
/// A fee cap in the body is kept, also when it is 0. A missing cap for contract
/// transfers always gets its default, a missing classic cap only with a full
/// binding.
///
/// Each asset of [`protected_minimum::assets_without_threshold`] gets a
/// [`SMALLEST_TOKEN_THRESHOLD`] entry and is returned. Existing entries are kept,
/// and an invalid threshold table stays as written.
fn rewrite_policy(
    body: &toml_edit::DocumentMut,
    name: &str,
    host: &str,
    oracle_host: &str,
    digest: &str,
    rotate: bool,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
) -> Result<(toml_edit::DocumentMut, Vec<CanonicalAsset>), Failure> {
    // Signing and `--check` report an invalid threshold table; it is no reason
    // to refuse the rotation of a pinned draft here.
    let thresholds_added =
        protected_minimum::assets_without_threshold(body, requirements).unwrap_or_default();
    let mut body = body.clone();
    let valid_version = matches!(
        body.get("version").and_then(toml_edit::Item::as_integer),
        Some(1 | 2)
    );
    let contract_fee = contract_transfer_max_fee_stroops(&body).map_err(|_| {
        precondition(format!(
            "contract_transfer_max_fee_stroops: must be an integer in 0..={}",
            u32::MAX
        ))
    });
    let mut new_table = None;
    let table: &mut dyn toml_edit::TableLike =
        match validate_protection_table(&mut body, requirements)? {
            Some(table) => table,
            None => new_table.insert(toml_edit::Table::new()),
        };
    if !valid_version {
        return Err(precondition("body_version: policy version must be 1 or 2"));
    }
    let needs_contract_fee = contract_fee?.is_none();
    let full_binding = !rotate || !is_bound_protections_table(table);
    if full_binding {
        table.insert("profile", toml_edit::value(name));
        table.insert("endpoint_host", toml_edit::value(host));
        table.insert("oracle_host", toml_edit::value(oracle_host));
        if !table.contains_key("classic_max_fee_per_op_stroops") {
            table.insert(
                "classic_max_fee_per_op_stroops",
                toml_edit::value(i64::from(super::PROVISIONING_CLASSIC_FEE_CAP_STROOPS)),
            );
        }
    }
    table.insert("installation_nonce_sha256", toml_edit::value(digest));
    if !thresholds_added.is_empty()
        && let Some(thresholds) = table
            .entry("cross_check_thresholds")
            // Inline, because an entry pasted below a subtable header would
            // land in the subtable.
            .or_insert(toml_edit::value(toml_edit::InlineTable::new()))
            .as_table_like_mut()
    {
        for asset in &thresholds_added {
            thresholds.insert(
                &asset.to_string(),
                toml_edit::value(SMALLEST_TOKEN_THRESHOLD),
            );
        }
    }
    if needs_contract_fee {
        body["contract_transfer_max_fee_stroops"] =
            toml_edit::value(i64::from(DEFAULT_CONTRACT_TRANSFER_MAX_FEE_STROOPS));
    }
    if full_binding
        && let Some(version) = body
            .get_mut("version")
            .and_then(toml_edit::Item::as_value_mut)
        && version.as_integer() != Some(2)
    {
        let decor = version.decor().clone();
        *version = toml_edit::Value::from(2);
        *version.decor_mut() = decor;
    }
    if let Some(table) = new_table {
        body[LEGACY_PROTECTIONS_TABLE] = toml_edit::Item::Table(table);
    }
    Ok((body, thresholds_added))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test fixtures fail loudly"
    )]
    use super::*;
    use ed25519_dalek::SigningKey;
    use serial_test::serial;
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};
    use stellar_agent_core::error::ProtectedOracleGap;
    use stellar_agent_core::policy::v1::presets::summarize;
    use stellar_agent_core::{
        policy::{
            pin::{self, Pin, PinScope},
            state_lock::WindowStoreLock,
            v1::verified::{PinMode, load_verified_policy, read_pin_without_creating},
        },
        profile::{
            schema::{PrimaryProviderRecord, ProviderRecord, signer_identity_entry_ref},
            signer_identity::SignerIdentityRecord,
        },
        protected::verified_policy::VerifiedPolicy,
    };
    use stellar_agent_test_support::keyring_mock;
    const FULL: &str = include_str!("../../../../stellar-agent-core/tests/fixtures/policy-v2.toml");

    fn mainnet_requirements() -> stellar_agent_core::profile::ProtectionRequirements {
        stellar_agent_core::profile::ProtectionRequirements::derive(
            stellar_agent_core::profile::caip2::Caip2::Mainnet,
            None,
        )
        .unwrap()
    }

    fn rewrite_policy(
        body: &toml_edit::DocumentMut,
        name: &str,
        host: &str,
        oracle: &str,
        digest: &str,
        rotate: bool,
    ) -> Result<String, Failure> {
        super::rewrite_policy(
            body,
            name,
            host,
            oracle,
            digest,
            rotate,
            mainnet_requirements(),
        )
        .map(|(doc, _)| doc.to_string())
    }
    /// The oracle host of the fixture profile's oracle URL.
    const ORACLE: &str = "oracle.example.invalid";

    #[test]
    #[serial]
    fn protected_enablement_summary_uses_profile_requirements() {
        use stellar_agent_core::policy::v1::{PolicyDocument, PolicyEngineV1, ScopeId};
        use stellar_agent_core::profile::protections::ProtectionSetting;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("operator", "s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build();
        let raw = "version = 2\nscope = \"profile:operator\"\nsequence = 1\n[[rules]]\nmatch = { tool = \"stellar_pay\", chain = \"stellar:testnet\" }\ncriteria = [{ kind = \"asset_allowlist\", assets = [\"native\"] }, { kind = \"counterparty_allowlist\", kinds = [\"G_ACCOUNT\"], allowlist = [], unlisted = { mode = \"budget\", per_tx_stroops = 10, per_period_stroops = 20, window = \"1d\" } }]\ndecision = \"allow\"\n";
        let verified = || {
            VerifiedPolicy::for_test(
                [5; 32],
                Arc::new(PolicyEngineV1::new(
                    PolicyDocument {
                        version: 2,
                        scope: ScopeId::AllProfiles,
                        rules: vec![],
                        signature: None,
                    },
                    "operator".to_owned(),
                )),
            )
        };
        for valid in [false, true] {
            let inspection = Ok(PolicyInspection {
                document: Some(parse_policy_body(raw).unwrap()),
                pin: None,
                verified: if valid {
                    Ok(verified())
                } else {
                    Err(PolicyError::AccountingInvalid)
                },
            });
            let summary = inspected_summary(&inspection, &profile).unwrap();
            assert_eq!(
                summary.authority_status,
                if valid {
                    AuthorityStatus::Verified
                } else {
                    AuthorityStatus::Unavailable
                }
            );
            assert_eq!(
                serde_json::to_value(summary).unwrap()["unlisted_exhaustion"]["uniform"],
                "approval"
            );
        }
        assert!(inspected_summary(&Err("owner unavailable".to_owned()), &profile).is_none());
        assert!(
            inspected_summary(
                &Ok(PolicyInspection {
                    document: None,
                    pin: None,
                    verified: Err(PolicyError::AccountingInvalid)
                }),
                &profile
            )
            .is_none()
        );
        let doc: toml_edit::DocumentMut = raw.parse().unwrap();
        for pin in [Some(None), Some(Some(3))] {
            let summary = signing_summary(&doc, pin, &profile).unwrap().unwrap();
            assert_eq!(summary.authority_status, AuthorityStatus::RequiresSignature);
            let summary = serde_json::to_value(summary).unwrap();
            assert_eq!(summary["unlisted_exhaustion"]["uniform"], "approval");
            assert_eq!(summary["sequence"], if pin == Some(None) { 2 } else { 4 });
        }
        assert!(signing_summary(&doc, None, &profile).unwrap().is_none());
        let bad_seq: toml_edit::DocumentMut = "version = 2\nsequence = 0\n".parse().unwrap();
        assert!(signing_summary(&bad_seq, Some(None), &profile).is_err());
    }

    #[test]
    #[serial]
    fn protected_testnet_enablement_refuses_before_keyring() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_core::profile::protections::ProtectionSetting;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("protected-op", "s", "a", "n", "a")
            .protections(ProtectionSetting::MainnetEquivalent)
            .build();
        loader::save_to_dir("protected-op", &profile, &sandbox.path().join("profiles")).unwrap();
        let _backend = keyring_backend_env(Some("headless"), Some("fixture"));
        for (check, state, rotate) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let seen = calls.clone();
            render::take_rendered_for_test();
            let result = run_with_keyring(
                &EnableProtectionsArgs {
                    profile: Some("protected-op".to_owned()),
                    check,
                    state,
                    rotate,
                },
                move || {
                    seen.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
            );
            let output = render::take_rendered_for_test();
            assert_eq!(result, 1);
            assert_eq!(
                output[0]["error"]["code"],
                "network.protected_keyring_backend_unsupported"
            );
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                loader::load_from_dir("protected-op", &sandbox.path().join("profiles"), None)
                    .unwrap()
                    .stored_protections(),
                profile.stored_protections()
            );
        }
    }

    /// A policy body whose malformed line holds a credential is refused by the
    /// position of the failure; the line is not repeated.
    #[test]
    fn a_malformed_policy_line_is_reported_by_position_only() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };
        let body =
            format!("version = 2\nscope = \"profile:x\"\nsecret = {CREDENTIAL_MARKER} here\n");
        let (code, detail) = parse_policy_body(&body).unwrap_err();
        assert_eq!(code, "profile.enable_protections_precondition");
        assert!(
            detail.starts_with("policy_file: not valid TOML: line 3, column "),
            "{detail}"
        );
        assert_no_marker_in_text(&detail, CREDENTIAL_MARKER);
        assert!(parse_policy_body(FULL).is_ok());
    }

    struct Fixture {
        dir: stellar_agent_test_support::sandbox::StateSandbox,
        profile: Profile,
        args: EnableProtectionsArgs,
        owner: SigningKey,
        window: std::path::PathBuf,
        /// What the ceremony wrote as its spending preview.
        preview: RefCell<Vec<u8>>,
    }
    impl Fixture {
        fn new() -> Self {
            keyring_mock::install().unwrap();
            Self::seeded(Self::profile())
        }
        /// A fixture whose keyring store records in `reads` the coordinate of
        /// every secret read at a keyring entry the ceremony can reach: each
        /// coordinate the profile names and each one derived from them.
        fn recording(reads: &Arc<Mutex<Vec<String>>>) -> Self {
            let profile = Self::profile();
            let window = &profile.policy_window_state_key_id;
            let mut coordinates = vec![
                profile.mcp_signer_default.clone(),
                profile.mcp_nonce_key_alias.clone(),
                profile.audit_log_hash_chain_key_id.clone(),
                profile.policy_owner_key_id.clone(),
                profile.attestation_key_id.clone(),
                profile.counterparty_cache_key_id.clone(),
                window.clone(),
                stellar_agent_core::profile::schema::policy_pin_entry_ref(window),
                protections_enablement_entry_ref(window),
                signer_identity_entry_ref(&profile.mcp_signer_default),
                KeyringEntryRef::default_owner_key("operator"),
                KeyringEntryRef::default_audit_binding("operator"),
                KeyringEntryRef::default_mpp_state_key("operator"),
            ];
            coordinates.extend(profile.pool_master_key_id.clone());
            let hooks = coordinates
                .into_iter()
                .map(|coordinate| {
                    let reads = Arc::clone(reads);
                    let label = format!("{}/{}", coordinate.service, coordinate.account);
                    keyring_mock::ReadHook::new(
                        &coordinate.service,
                        &coordinate.account,
                        Arc::new(move || reads.lock().unwrap().push(label.clone())),
                    )
                })
                .collect();
            keyring_mock::install_with_read_hooks(hooks).unwrap();
            Self::seeded(profile)
        }
        fn profile() -> Profile {
            let signer = stellar_strkey::ed25519::PublicKey([2; 32])
                .to_string()
                .to_string();
            Profile::builder_mainnet_named(
                "operator",
                "https://rpc.example.invalid",
                "stellar-agent-signer-operator",
                &signer,
                "stellar-agent-nonce-operator",
                "default",
            )
            .primary_provider(PrimaryProviderRecord::new(
                "Primary operator",
                "rpc.example.invalid",
            ))
            .oracle_provider_url(url::Url::parse("https://oracle.example.invalid").unwrap())
            .oracle_provider(ProviderRecord::new(
                "Oracle operator",
                "oracle.example.invalid",
                true,
            ))
            .build()
        }
        /// Saves `profile` and seeds the keyring and the policy of an
        /// installation ready for its first enablement.
        fn seeded(profile: Profile) -> Self {
            let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                dir.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            loader::save_to_dir("operator", &profile, &dir.path().join("profiles")).unwrap();
            let owner = SigningKey::from_bytes(&[11; 32]);
            put(
                &KeyringEntryRef::default_owner_key("operator"),
                &stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()).to_string(),
            );
            put(
                &signer_identity_entry_ref(&profile.mcp_signer_default),
                &SignerIdentityRecord::signed_for_test([2; 32], "operator", &profile, &owner)
                    .render()
                    .unwrap(),
            );
            let mut body = FULL.parse::<toml_edit::DocumentMut>().unwrap();
            body.remove("mainnet");
            body["sequence"] = toml_edit::value(1);
            std::fs::write(dir.path().join("policy.toml"), body.to_string()).unwrap();
            let window = dir.path().join("state.window");
            let fixture = Self {
                dir,
                profile,
                args: EnableProtectionsArgs {
                    profile: Some("operator".into()),
                    check: false,
                    state: false,
                    rotate: false,
                },
                owner,
                window,
                preview: RefCell::new(Vec::new()),
            };
            fixture.sign(&body.to_string());
            fixture
        }
        fn path(&self) -> std::path::PathBuf {
            self.dir.path().join("policy.toml")
        }
        fn nonce_ref(&self) -> KeyringEntryRef {
            protections_enablement_entry_ref(&self.profile.policy_window_state_key_id)
        }
        fn append_audit(&self, entry: &AuditEntry) {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.dir.path().join("audit.jsonl"))
                .unwrap();
            writeln!(file, "{}", serde_json::to_string(entry).unwrap()).unwrap();
        }
        fn last_audit_row(&self) -> serde_json::Value {
            let log = std::fs::read_to_string(self.dir.path().join("audit.jsonl")).unwrap();
            serde_json::from_str(log.lines().last().unwrap()).unwrap()
        }
        fn run_with(
            &self,
            emit: impl FnOnce(AuditEntry) -> Result<(), Failure>,
            write_policy: impl FnOnce(&Path, &str) -> std::io::Result<()>,
        ) -> Result<serde_json::Value, Failure> {
            let mut buffer = self.preview.borrow_mut();
            self.execute_into(&mut *buffer, emit, write_policy)
        }
        /// Runs the ceremony with its preview written to `out`.
        fn run_into(&self, out: &mut dyn std::io::Write) -> Result<serde_json::Value, Failure> {
            self.execute_into(
                out,
                |entry| {
                    self.append_audit(&entry);
                    Ok(())
                },
                atomic_write_string,
            )
        }
        fn execute_into(
            &self,
            out: &mut dyn std::io::Write,
            emit: impl FnOnce(AuditEntry) -> Result<(), Failure>,
            write_policy: impl FnOnce(&Path, &str) -> std::io::Result<()>,
        ) -> Result<serde_json::Value, Failure> {
            execute(
                &self.args,
                "operator",
                &self.profile,
                &self.dir.path().join("profiles"),
                &self.path(),
                &PersistedWindowStore::at_path(self.window.clone()),
                emit,
                write_policy,
                &mut SpendingPreview::new(out),
            )
        }
        fn run(&self) -> Result<serde_json::Value, Failure> {
            self.run_with(
                |entry| {
                    self.append_audit(&entry);
                    Ok(())
                },
                atomic_write_string,
            )
        }
        fn sign(&self, raw: &str) {
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            doc.remove("signature");
            let raw = doc.to_string();
            let canonical =
                stellar_agent_core::policy::v1::canonical::canonical_bytes(&raw).unwrap();
            let digest = stellar_agent_core::policy::v1::signature::digest(&canonical);
            let signature = stellar_agent_core::policy::v1::signature::sign(&digest, &self.owner);
            std::fs::write(
                self.path(),
                format!(
                    "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                    stellar_strkey::ed25519::PublicKey(self.owner.verifying_key().to_bytes()),
                    stellar_agent_core::hex::encode(&signature)
                ),
            )
            .unwrap();
        }
        /// Signs `FULL` bound to the stored nonce at `sequence`.
        fn signed_body(&self, sequence: i64) {
            let nonce = get(&self.nonce_ref()).unwrap();
            let digest = stellar_agent_core::hex::encode(&sha2::Sha256::digest(nonce.as_bytes()));
            self.sign(
                &FULL
                    .replace(&"0".repeat(64), &digest)
                    .replace("sequence = 7", &format!("sequence = {sequence}")),
            );
        }
        /// The rewritten policy completed with a fee cap, `sequence` and
        /// `credentials` approval credential entries, unsigned.
        fn rewritten_body(&self, sequence: i64, credentials: usize) -> String {
            let raw = std::fs::read_to_string(self.path()).unwrap();
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            doc.remove("signature");
            let table_key = protections_table_key(&doc)
                .unwrap()
                .unwrap_or(LEGACY_PROTECTIONS_TABLE);
            doc[table_key]["classic_max_fee_per_op_stroops"] = toml_edit::value(500);
            doc["sequence"] = toml_edit::value(sequence);
            let authenticator = stellar_agent_test_support::webauthn::fixture_authenticator();
            let mut list = toml_edit::Array::new();
            for _ in 0..credentials {
                let mut credential = toml_edit::InlineTable::new();
                credential.insert(
                    "credential_id_b64url",
                    authenticator.credential_id_b64url().into(),
                );
                credential.insert(
                    "public_key_sec1_b64url",
                    authenticator.public_key_sec1_b64url().into(),
                );
                list.push(credential);
            }
            doc[table_key]["approval_credentials"] = toml_edit::value(list);
            doc.to_string()
        }
        /// Completes the rewritten policy with a fee cap, `sequence` and the
        /// fixture approval credential, signs it, and loads it with
        /// installation verification.
        fn sign_rewritten_and_verify(&self, sequence: i64) -> VerifiedPolicy {
            let body = self.rewritten_body(sequence, 1);
            stellar_agent_core::policy::v1::validate_unsigned_policy(
                &body,
                "operator",
                &self.profile.network_passphrase,
            )
            .unwrap();
            self.sign(&body);
            self.verify_signed(sequence)
        }
        /// Loads the signed policy with installation verification.
        fn verify_signed(&self, sequence: i64) -> VerifiedPolicy {
            let owner = self.owner.verifying_key().to_bytes();
            let verified = load_verified_policy(
                &PolicyLoad {
                    path: &self.path(),
                    profile: &self.profile,
                    profile_name: "operator",
                    owner_pubkey: &owner,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &self.window,
                },
                PolicyStateStore::new(),
                PinMode::Advance,
            )
            .unwrap();
            assert_eq!(verified.sequence(), sequence);
            verify_enablement(
                &verified,
                "operator",
                ProfileNameSource::Flag,
                &self.profile,
                &self.dir.path().join("profiles"),
                &read_enablement_nonce,
            )
            .unwrap();
            verified
        }
        /// The pin, read without creating the lock file.
        fn pin(&self) -> PinState {
            read_pin_without_creating(&self.window, &self.profile).unwrap()
        }
        fn put_pin(&self, sequence: i64) {
            let lock = WindowStoreLock::acquire_for(
                &self.window,
                &self.profile.policy_window_state_key_id,
            )
            .unwrap();
            pin::write_for_test(
                &lock,
                &PinScope::for_profile(&self.window, &self.profile),
                &Pin::new(sequence, [1; 32], self.owner.verifying_key().to_bytes()).unwrap(),
            )
            .unwrap();
        }
        /// Every path under the fixture directory, relative and sorted.
        fn listing(&self) -> Vec<std::path::PathBuf> {
            fn walk(root: &Path, dir: &Path, out: &mut Vec<std::path::PathBuf>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    out.push(path.strip_prefix(root).unwrap().to_path_buf());
                    if path.is_dir() {
                        walk(root, &path, out);
                    }
                }
            }
            let mut out = Vec::new();
            walk(self.dir.path(), self.dir.path(), &mut out);
            out.sort();
            out
        }
    }
    fn put(coordinate: &KeyringEntryRef, raw: &str) {
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(raw)
            .unwrap();
    }
    fn get(coordinate: &KeyringEntryRef) -> Option<String> {
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .get_password()
            .ok()
    }
    fn check_row<'a>(output: &'a serde_json::Value, item: &str) -> &'a serde_json::Value {
        output["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["item"] == item)
            .unwrap_or_else(|| panic!("no check {item}: {output}"))
    }

    /// The `(status, detail)` of one reported check.
    fn check_of(output: &serde_json::Value, item: &str) -> (String, Option<String>) {
        let check = check_row(output, item);
        (
            check["status"].as_str().unwrap().to_owned(),
            check["detail"].as_str().map(str::to_owned),
        )
    }

    /// What [`check_of`] gives for a row that an absent pin leaves with `status`.
    /// The row `pin` has the advice.
    fn see_pin_row(status: &str) -> (String, Option<String>) {
        (
            status.to_owned(),
            Some("policy.pin_absent: see the row \"pin\"".to_owned()),
        )
    }

    /// The `code` of one reported check, or `None` when the row leaves it out.
    fn check_code<'a>(output: &'a serde_json::Value, item: &str) -> Option<&'a str> {
        check_row(output, item)
            .get("code")
            .map(|code| code.as_str().unwrap())
    }

    #[test]
    #[serial]
    fn enablement_check_reports_minimum_before_pin_in_both_builds() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let mut fixture = Fixture::new();
        fixture.sign(&FULL.replace("ttl_secs = 3600", "ttl_secs = 86401"));
        fixture.args.check = true;
        let output = fixture.run().unwrap();
        assert_eq!(output["valid"], false);
        let verified = check_of(&output, "verified_policy");
        assert_eq!(verified.0, "failed");
        assert!(
            verified
                .1
                .unwrap()
                .contains("requirement=rule_ttl, rule=Some(0)")
        );
        assert_eq!(check_of(&output, "rule_ttl").0, "failed");
        assert_eq!(check_code(&output, "rule_ttl"), None);
        assert_eq!(check_of(&output, "pin").0, "not_evaluated");
        assert_eq!(check_of(&output, "enablement").0, "not_evaluated");
        assert_eq!(fixture.pin(), PinState::Absent);
    }

    #[test]
    #[serial]
    fn ceremony_pins_the_verified_policy_before_enablement() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let initial = load_verified_policy(
            &PolicyLoad {
                path: &fixture.path(),
                profile: &fixture.profile,
                profile_name: "operator",
                owner_pubkey: &fixture.owner.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &fixture.window,
            },
            PolicyStateStore::new(),
            PinMode::CompareOnly,
        )
        .unwrap();
        let output = fixture
            .run_with(
                |entry| {
                    assert_eq!(
                        fixture.pin(),
                        PinState::Present(
                            Pin::new(initial.sequence(), initial.digest(), initial.owner())
                                .unwrap()
                        )
                    );
                    assert!(get(&fixture.nonce_ref()).is_none());
                    fixture.append_audit(&entry);
                    Ok(())
                },
                atomic_write_string,
            )
            .unwrap();
        let raw = std::fs::read_to_string(fixture.path()).unwrap();
        let doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
        assert_eq!(doc["version"].as_integer(), Some(2));
        assert_eq!(doc["sequence"].as_integer(), Some(1));
        assert_eq!(doc["mainnet"]["profile"].as_str(), Some("operator"));
        assert_eq!(output["policy_needs_signature"], true);
        assert_eq!(output["rotated"], false);
        assert!(
            output["next"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap().contains("sign-policy"))
        );
        let next = output["next"].to_string();
        for field in [
            "classic_max_fee_per_op_stroops",
            "authorization_ttl_seconds",
            "cross_check_thresholds",
            "approval_credentials",
            "stellar-agent approve credential enroll --profile operator",
        ] {
            assert!(next.contains(field));
        }
        assert_eq!(
            next.contains("build with mainnet-write enabled"),
            !cfg!(feature = "mainnet-write")
        );
        fixture.sign_rewritten_and_verify(2);
    }
    #[test]
    #[serial]
    fn check_preserves_every_persisted_value_for_absent_and_advancing_pins() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        fixture.args.check = true;
        for present in [false, true] {
            if present {
                fixture.put_pin(1);
            } else {
                let coord = stellar_agent_core::profile::schema::policy_pin_entry_ref(
                    &fixture.profile.policy_window_state_key_id,
                );
                keyring_core::Entry::new(&coord.service, &coord.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
            }
            let file = std::fs::read(fixture.path()).unwrap();
            let nonce = get(&fixture.nonce_ref());
            let pin = fixture.pin();
            let audit = std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap();
            let listing = fixture.listing();
            let output = fixture.run().unwrap();
            assert_eq!(output["valid"], present, "{output}");
            let (expected_pin, expected_policy) = if present {
                ("sequence 1".to_owned(), ("passed".to_owned(), None))
            } else {
                let nonce = fixture.nonce_ref();
                let remedy = format!(
                    "policy.pin_absent: the installation holds an enablement nonce but no policy \
                     pin, and no wallet command establishes the pin of an enabled installation; \
                     remove the keyring entry with service '{}' and account '{}' with the \
                     platform keyring tool, rerun `stellar-agent profile enable-protections \
                     --profile operator` (alias enable-mainnet), and sign the rebound policy; \
                     nothing was written",
                    nonce.service, nonce.account
                );
                (remedy, see_pin_row("failed"))
            };
            assert_eq!(check_of(&output, "verified_policy"), expected_policy);
            assert_eq!(
                check_code(&output, "verified_policy"),
                (!present).then_some("policy.pin_absent")
            );
            assert_eq!(
                check_of(&output, "pin"),
                (
                    if present { "passed" } else { "failed" }.to_owned(),
                    Some(expected_pin)
                )
            );
            assert_eq!(
                check_code(&output, "pin"),
                (!present).then_some("policy.pin_absent")
            );
            assert_eq!(std::fs::read(fixture.path()).unwrap(), file);
            assert_eq!(get(&fixture.nonce_ref()), nonce);
            assert_eq!(fixture.pin(), pin);
            assert_eq!(
                std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap(),
                audit
            );
            assert_eq!(fixture.listing(), listing);
        }
    }
    #[test]
    #[serial]
    fn enablement_refuses_a_transplanted_signer() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut f = Fixture::new();
        let original = f.profile.clone();
        f.profile.mcp_signer_default.service = KeyringEntryRef::default_signer("v").service;
        let profiles = f.dir.path().join("profiles");
        loader::save_to_dir("v", &original, &profiles).unwrap();
        std::fs::rename(
            profiles.join("v.toml"),
            f.dir.path().join("removed-profile"),
        )
        .unwrap();
        loader::save_to_dir("operator", &f.profile, &profiles).unwrap();
        put(
            &signer_identity_entry_ref(&f.profile.mcp_signer_default),
            &SignerIdentityRecord::signed_for_test([2; 32], "v", &f.profile, &f.owner)
                .render()
                .unwrap(),
        );
        assert!(
            stellar_agent_core::profile::key_scope::key_scope_findings_in_dir(
                &f.profile, "operator", &profiles
            )
            .is_empty()
        );
        f.args.check = true;
        let result = f.run().unwrap();
        let (status, detail) = check_of(&result, "enrolled_signer");
        assert_eq!(status, "failed");
        assert!(detail.unwrap().contains("bound_elsewhere"));
        assert_eq!(check_of(&result, "key_scope").0, "passed");
    }

    #[test]
    #[serial]
    fn an_unbound_signer_names_the_bind_signer_remedy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut f = Fixture::new();
        put(
            &signer_identity_entry_ref(&f.profile.mcp_signer_default),
            &SignerIdentityRecord::agent([2; 32], "operator", f.profile.chain_id)
                .render()
                .unwrap(),
        );
        f.args.check = true;
        let result = f.run().unwrap();
        let (status, detail) = check_of(&result, "enrolled_signer");
        assert_eq!(status, "failed");
        let detail = detail.unwrap();
        assert!(detail.contains("(unbound)"), "{detail}");
        assert!(
            detail.contains(
                "stellar-agent profile bind-signer --profile operator --owner-secret-env OWNER_SEED"
            ),
            "{detail}"
        );
    }

    #[test]
    #[serial]
    fn check_before_enablement_reports_a_first_use_pin_and_creates_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for window in ["absent/state.window", "state.window"] {
            let mut fixture = Fixture::new();
            fixture.window = fixture.dir.path().join(window);
            fixture.sign(FULL);
            fixture.args.check = true;
            let listing = fixture.listing();
            let output = fixture.run().unwrap();
            assert_eq!(output["valid"], false, "{window}: {output}");
            assert_eq!(
                check_of(&output, "verified_policy"),
                ("passed".to_owned(), None),
                "{window}"
            );
            assert_eq!(
                check_of(&output, "pin"),
                ("passed".to_owned(), Some("absent (first use)".to_owned())),
                "{window}"
            );
            // No nonce is stored yet, so the installation binding is the one
            // failed check.
            let failed: Vec<_> = output["checks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|check| check["status"] == "failed")
                .map(|check| check["item"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(failed, ["enablement"], "{window}: {output}");
            assert_eq!(
                check_of(&output, "enablement").1.as_deref(),
                Some("profile.protections_enablement_invalid: nonce"),
                "{window}"
            );
            assert_eq!(fixture.listing(), listing, "{window}");
        }
    }

    /// The ceremony stages the oracle URL's host, normalized as the endpoint
    /// host is: lowercase, with a nondefault port and without the path.
    #[test]
    #[serial]
    fn the_ceremony_stages_the_normalized_oracle_host() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let mut profile = Fixture::profile();
        profile.oracle_provider_url =
            Some(url::Url::parse("https://Oracle.Example.Invalid:8443/rpc?x=1").unwrap());
        let fixture = Fixture::seeded(profile);
        let output = fixture.run().unwrap();
        assert_eq!(output["oracle_host"], "oracle.example.invalid:8443");
        let doc = std::fs::read_to_string(fixture.path())
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        assert_eq!(
            doc["mainnet"]["oracle_host"].as_str(),
            Some("oracle.example.invalid:8443")
        );
        fixture.sign_rewritten_and_verify(2);
    }

    /// A profile without an oracle URL, or with a hostless one, has no
    /// oracle host to stage.
    #[test]
    #[serial]
    fn an_oracle_url_without_a_host_stages_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = Fixture::profile();
        assert_eq!(staged_oracle_host(&profile).unwrap(), ORACLE);
        for url in [None, Some("data:oracle.example.invalid")] {
            profile.oracle_provider_url = url.map(|raw| url::Url::parse(raw).unwrap());
            assert_eq!(
                staged_oracle_host(&profile).unwrap_err(),
                (
                    "profile.protections_enablement_invalid",
                    "profile.protections_enablement_invalid: oracle_host".to_owned()
                ),
                "{url:?}"
            );
        }
    }

    /// The public entry refuses a stored oracle URL without a host at the
    /// profile load, with `profile.enable_protections_precondition` and the
    /// loader's message, and writes nothing.
    #[test]
    #[serial]
    fn the_public_entry_refuses_a_stored_oracle_url_without_a_host() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
        let path = fixture.dir.path().join("profiles").join("operator.toml");
        let mut stored = std::fs::read_to_string(&path)
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        stored["oracle_provider_url"] = toml_edit::value("https://");
        std::fs::write(&path, stored.to_string()).unwrap();
        let before = persisted(&fixture);
        render::take_rendered_for_test();
        assert_eq!(run_with_keyring(&fixture.args, || Ok(())), 1);
        let output = render::take_rendered_for_test();
        assert_eq!(output.len(), 1);
        assert_eq!(
            output[0]["error"]["code"], "profile.enable_protections_precondition",
            "{}",
            output[0]
        );
        assert!(
            output[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("oracle_provider_url"),
            "{}",
            output[0]
        );
        assert_eq!(persisted(&fixture), before);
        assert!(get(&fixture.nonce_ref()).is_none());
    }

    /// `execute` refuses a merged profile whose oracle URL has no host with
    /// `profile.protections_enablement_invalid: oracle_host`, before the audit
    /// row, the nonce, or the policy rewrite.
    #[test]
    #[serial]
    fn execute_refuses_a_merged_oracle_url_without_a_host() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.profile.oracle_provider_url =
            Some(url::Url::parse("data:oracle.example.invalid").unwrap());
        let before = persisted(&fixture);
        assert_eq!(
            fixture.run().unwrap_err(),
            (
                "profile.protections_enablement_invalid",
                "profile.protections_enablement_invalid: oracle_host".to_owned()
            )
        );
        assert_eq!(persisted(&fixture), before);
        assert!(get(&fixture.nonce_ref()).is_none());
    }

    /// After a matching profile enables and signs, `--check` passes the
    /// installation binding, and fails it naming the binding once the stored
    /// or the merged oracle URL names another host than the signed one.
    #[test]
    #[serial]
    fn check_fails_the_enablement_for_an_oracle_host_other_than_the_signed_one() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.sign_rewritten_and_verify(2);
        fixture.args.check = true;
        assert_eq!(
            check_of(&fixture.run().unwrap(), "enablement"),
            ("passed".to_owned(), None)
        );
        let signed = fixture.profile.clone();
        let mut lying = signed.clone();
        lying.oracle_provider_url =
            Some(url::Url::parse("https://lying-oracle.example.invalid").unwrap());
        if let Some(providers) = lying.providers.as_mut() {
            providers.oracle = Some(ProviderRecord::new(
                "Oracle operator",
                "lying-oracle.example.invalid",
                true,
            ));
        }
        let profiles = fixture.dir.path().join("profiles");
        for (stored, merged, binding) in [
            (&lying, &signed, "on_disk_oracle_host"),
            (&signed, &lying, "merged_oracle_host"),
        ] {
            loader::save_to_dir("operator", stored, &profiles).unwrap();
            fixture.profile = merged.clone();
            let output = fixture.run().unwrap();
            assert_eq!(output["valid"], false, "{binding}: {output}");
            assert_eq!(
                check_of(&output, "enablement"),
                (
                    "failed".to_owned(),
                    Some(format!("profile.protections_enablement_invalid: {binding}"))
                ),
                "{output}"
            );
        }
    }

    /// An overridden window key can name the nonce of another installation, so
    /// `--check` asks for the right key first and says nothing about deletion.
    #[test]
    #[serial]
    fn check_with_an_overridden_window_key_never_advises_to_remove_a_nonce() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.sign_rewritten_and_verify(2);
        fixture.profile.policy_window_state_key_id =
            KeyringEntryRef::default_policy_window_state_key("other");
        put(&fixture.nonce_ref(), "nonce of another installation");
        fixture.args.check = true;
        let output = fixture.run().unwrap();
        assert_eq!(check_of(&output, "key_scope").0, "failed", "{output}");
        assert_eq!(
            check_of(&output, "pin"),
            (
                "failed".to_owned(),
                Some(
                    "policy.pin_absent: the wallet finds no policy pin under the configured \
                     window key; correct the failed row \"key_scope\" first, then run this check \
                     again"
                        .to_owned()
                )
            )
        );
        assert_eq!(check_code(&output, "pin"), Some("policy.pin_absent"));
        assert_eq!(check_of(&output, "verified_policy"), see_pin_row("failed"));
        assert_eq!(
            check_code(&output, "verified_policy"),
            Some("policy.pin_absent")
        );
        let text = output.to_string();
        for word in ["remove", "delete", &fixture.nonce_ref().account] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    }

    #[test]
    #[serial]
    fn check_reports_a_missing_lock_for_a_present_pin_with_or_without_a_nonce() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::state_lock::window_lock_path;
        for nonce_present in [true, false] {
            let mut fixture = Fixture::new();
            fixture.run().unwrap();
            fixture.sign_rewritten_and_verify(2);
            let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
                &fixture.profile.policy_window_state_key_id,
            );
            let stored_pin = get(&pin).unwrap();
            std::fs::remove_file(window_lock_path(
                &fixture.window,
                &fixture.profile.policy_window_state_key_id,
            ))
            .unwrap();
            let (code, remedy) = refuse_absent_pin(
                "operator",
                &fixture.profile,
                &fixture.window,
                &fixture.nonce_ref(),
            )
            .unwrap_err();
            if !nonce_present {
                let nonce = fixture.nonce_ref();
                keyring_core::Entry::new(&nonce.service, &nonce.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
            }
            let nonce = get(&fixture.nonce_ref());
            let policy = std::fs::read(fixture.path()).unwrap();
            let audit = std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap();
            let listing = fixture.listing();
            fixture.args.check = true;
            let output = fixture.run().unwrap();
            assert_eq!(output["valid"], false);
            let (status, detail) = check_of(&output, "pin");
            assert_eq!(status, "failed", "nonce present: {nonce_present}");
            assert_eq!(check_code(&output, "pin"), Some("policy.pin_absent"));
            assert_eq!(check_of(&output, "verified_policy"), see_pin_row("failed"));
            assert_eq!(
                check_code(&output, "verified_policy"),
                Some("policy.pin_absent")
            );
            let detail = detail.unwrap();
            assert_eq!(detail, format!("{code}: {remedy}"));
            assert!(detail.contains("policy-state lock file of profile 'operator' is missing"));
            assert!(!detail.contains("remove"));
            assert!(!detail.contains("nonce"));
            assert_ne!(detail, "absent (first use)");
            assert_eq!(get(&fixture.nonce_ref()), nonce);
            assert_eq!(get(&pin), Some(stored_pin));
            assert_eq!(std::fs::read(fixture.path()).unwrap(), policy);
            assert_eq!(
                std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap(),
                audit
            );
            assert_eq!(fixture.listing(), listing);
        }
    }

    /// A state lock that is held or cannot be opened stops the load before the
    /// pin is read. Both rows then carry the code of the lock.
    #[test]
    #[serial]
    fn check_reports_the_code_of_a_busy_or_unusable_state_lock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::state_lock::window_lock_path;
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.sign_rewritten_and_verify(2);
        fixture.args.check = true;
        let window_key = &fixture.profile.policy_window_state_key_id;
        let assert_code = |code: &str| {
            let output = fixture.run().unwrap();
            for item in ["verified_policy", "pin"] {
                assert_eq!(check_of(&output, item).0, "failed", "{item}: {output}");
                assert_eq!(check_code(&output, item), Some(code), "{item}: {output}");
            }
        };

        let held = WindowStoreLock::acquire_for(&fixture.window, window_key).unwrap();
        assert_code("policy.state_lock_busy");
        drop(held);

        // A directory in its place cannot be opened as the lock file.
        let lock = window_lock_path(&fixture.window, window_key);
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        assert_code("policy.state_lock_io");
    }

    #[test]
    #[serial]
    fn check_reports_an_unreadable_pin_when_its_lock_is_missing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::state_lock::window_lock_path;
        for nonce_present in [true, false] {
            let mut fixture = Fixture::new();
            fixture.run().unwrap();
            fixture.sign_rewritten_and_verify(2);
            std::fs::remove_file(window_lock_path(
                &fixture.window,
                &fixture.profile.policy_window_state_key_id,
            ))
            .unwrap();
            if !nonce_present {
                let nonce = fixture.nonce_ref();
                keyring_core::Entry::new(&nonce.service, &nonce.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
            }
            let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
                &fixture.profile.policy_window_state_key_id,
            );
            keyring_mock::inject_error(
                &pin.service,
                &pin.account,
                keyring_core::Error::BadStoreFormat("injected read failure".into()),
            )
            .unwrap();
            fixture.args.check = true;
            let output = fixture.run().unwrap();
            assert_eq!(output["valid"], false);
            let (status, detail) = check_of(&output, "pin");
            assert_eq!(status, "failed", "nonce present: {nonce_present}");
            assert_eq!(check_code(&output, "pin"), Some("policy.pin_unusable"));
            let detail = detail.unwrap();
            assert!(detail.starts_with("policy.pin_unusable:"), "{detail}");
            assert!(!detail.contains("absent (first use)"));
        }
    }

    #[test]
    #[serial]
    fn first_enablement_refuses_a_v1_or_unsigned_policy_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (body, code) in [
            ("v1", "profile.enable_protections_precondition"),
            ("unsigned", "policy.policy_file_parse_failed"),
        ] {
            let fixture = Fixture::new();
            let mut doc = std::fs::read_to_string(fixture.path())
                .unwrap()
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            if body == "v1" {
                doc.remove("sequence");
                doc["version"] = toml_edit::value(1);
                fixture.sign(&doc.to_string());
            } else {
                doc.remove("signature");
                std::fs::write(fixture.path(), doc.to_string()).unwrap();
            }
            let file = std::fs::read(fixture.path()).unwrap();
            let (refused, detail) = fixture.run().unwrap_err();
            assert_eq!(refused, code, "{body}: {detail}");
            if body == "v1" {
                assert_eq!(detail, "sign a v2 policy before enabling the protections");
            }
            assert_eq!(get(&fixture.nonce_ref()), None, "{body}");
            assert!(!fixture.dir.path().join("audit.jsonl").exists(), "{body}");
            assert_eq!(fixture.pin(), PinState::Absent, "{body}");
            assert_eq!(std::fs::read(fixture.path()).unwrap(), file, "{body}");
        }
    }
    /// A policy with a criterion that no call can meet refuses the first
    /// enablement, with and without `--rotate`, and the rotation of an enabled
    /// installation. Nonce, pin, policy, and audit log stay as they are. The
    /// steps the message names then work.
    #[test]
    #[serial]
    fn a_session_criterion_refuses_both_forms_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (enabled, rotate, next_step) in [
            (
                false,
                false,
                "sign the policy, run this command again, and sign the policy once more",
            ),
            (
                false,
                true,
                "sign the policy, run this command again with --rotate, and sign the policy once \
                 more",
            ),
            (
                true,
                true,
                "run this command again with --rotate and sign the policy",
            ),
        ] {
            let mut fixture = Fixture::new();
            if enabled {
                fixture.run().unwrap();
            }
            fixture.args.rotate = rotate;
            let body = std::fs::read_to_string(fixture.path()).unwrap();
            fixture.sign(&body.replacen(
                "criteria = [",
                "criteria = [{ kind = \"sep10_session_active\" },",
                1,
            ));
            let (nonce, pin, files) = (
                get(&fixture.nonce_ref()),
                fixture.pin(),
                persisted(&fixture),
            );
            assert_eq!(nonce.is_some(), enabled);
            let (code, message) = fixture.run().unwrap_err();
            assert_eq!(code, "sign_policy.policy_body_invalid", "{message}");
            assert_eq!(
                message,
                format!(
                    "policy file {} cannot be signed: rule[0].criteria[0]: sep10_session_active \
                     can never be met, because this wallet keeps no login session; remove the \
                     criterion, then {next_step}. No file was written.",
                    fixture.path().display()
                )
            );
            assert_eq!(get(&fixture.nonce_ref()), nonce, "{next_step}");
            assert_eq!(fixture.pin(), pin, "{next_step}");
            assert_eq!(persisted(&fixture), files, "{next_step}");

            // `body` is the policy without the criterion.
            std::fs::write(fixture.path(), &body).unwrap();
            if !enabled {
                fixture.sign(&body);
            }
            fixture.run().unwrap();
            fixture.sign_rewritten_and_verify(2);
        }
    }
    #[test]
    #[serial]
    fn rotate_leaves_an_existing_pin_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        let pinned = fixture.pin();
        assert!(matches!(&pinned, PinState::Present(pin) if pin.sequence() == 1));
        // The rewritten policy is not signed yet; the rotation keeps the pin
        // and loads nothing.
        fixture.args.rotate = true;
        fixture.run().unwrap();
        assert_eq!(fixture.pin(), pinned);
        fixture.sign_rewritten_and_verify(2);
        let advanced = fixture.pin();
        fixture.run().unwrap();
        assert_eq!(fixture.pin(), advanced);
        fixture.sign_rewritten_and_verify(3);
    }
    /// An installation that holds a nonce but no pin refuses both forms of
    /// the ceremony with `policy.pin_absent`, whether the pin entry alone or
    /// also the lock file is missing, and writes no nonce, pin, audit row,
    /// policy, or file.
    #[test]
    #[serial]
    fn an_enabled_installation_without_a_pin_refuses_both_forms_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::state_lock::window_lock_path;
        for missing in ["pin", "pin_and_lock"] {
            let mut fixture = Fixture::new();
            fixture.run().unwrap();
            fixture.sign_rewritten_and_verify(2);
            let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
                &fixture.profile.policy_window_state_key_id,
            );
            keyring_core::Entry::new(&pin.service, &pin.account)
                .unwrap()
                .delete_credential()
                .unwrap();
            if missing == "pin_and_lock" {
                std::fs::remove_file(window_lock_path(
                    &fixture.window,
                    &fixture.profile.policy_window_state_key_id,
                ))
                .unwrap();
            }
            let nonce = get(&fixture.nonce_ref()).unwrap();
            let policy = std::fs::read(fixture.path()).unwrap();
            let audit = std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap();
            let listing = fixture.listing();
            for rotate in [false, true] {
                fixture.args.rotate = rotate;
                let (code, detail) = fixture.run().unwrap_err();
                assert_eq!(code, "policy.pin_absent", "{missing}, {rotate}: {detail}");
                if missing == "pin" {
                    assert!(detail.contains("profile enable-protections --profile operator"));
                    assert!(detail.contains("alias enable-mainnet"));
                }
                assert!(
                    detail.contains(&fixture.nonce_ref().account),
                    "{missing}, {rotate}: {detail}"
                );
                assert_eq!(get(&fixture.nonce_ref()), Some(nonce.clone()));
                assert_eq!(fixture.pin(), PinState::Absent);
                assert_eq!(std::fs::read(fixture.path()).unwrap(), policy);
                assert_eq!(
                    std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap(),
                    audit
                );
                assert_eq!(fixture.listing(), listing, "{missing}, {rotate}");
            }
        }
    }
    /// A malformed pin refuses both forms of the ceremony, with and without
    /// a nonce, with `policy.pin_unusable`. The message names the profile,
    /// that nothing was written, and the recovery. The ceremony writes no
    /// nonce, pin, audit row, policy, or file.
    #[test]
    #[serial]
    fn an_unusable_pin_refuses_with_its_recovery_and_writes_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for nonce_present in [true, false] {
            let mut fixture = Fixture::new();
            fixture.run().unwrap();
            fixture.sign_rewritten_and_verify(2);
            let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
                &fixture.profile.policy_window_state_key_id,
            );
            put(&pin, "not a pin");
            if !nonce_present {
                let nonce = fixture.nonce_ref();
                keyring_core::Entry::new(&nonce.service, &nonce.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
            }
            let nonce = get(&fixture.nonce_ref());
            let policy = std::fs::read(fixture.path()).unwrap();
            let audit = std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap();
            let listing = fixture.listing();
            for rotate in [false, true] {
                fixture.args.rotate = rotate;
                let case = format!("nonce {nonce_present}, rotate {rotate}");
                let (code, detail) = fixture.run().unwrap_err();
                assert_eq!(code, "policy.pin_unusable", "{case}: {detail}");
                assert!(
                    detail.starts_with("the policy pin of profile 'operator' cannot be used ("),
                    "{case}: {detail}"
                );
                assert!(
                    detail.contains("); nothing was written. "),
                    "{case}: {detail}"
                );
                assert!(
                    detail.ends_with(
                        "No command repairs a malformed pin in this release, since a \
                         replacement could lower its recorded sequence; create a profile \
                         under a new name."
                    ),
                    "{case}: {detail}"
                );
                assert_eq!(get(&pin).as_deref(), Some("not a pin"), "{case}");
                assert_eq!(get(&fixture.nonce_ref()), nonce, "{case}");
                assert_eq!(std::fs::read(fixture.path()).unwrap(), policy, "{case}");
                assert_eq!(
                    std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap(),
                    audit,
                    "{case}"
                );
                assert_eq!(fixture.listing(), listing, "{case}");
            }
        }
    }
    /// A missing lock file beside a present pin entry refuses both forms with
    /// `policy.pin_absent` and a message that names the lock file and does
    /// not prescribe removing the nonce, and writes nothing. A verified load
    /// in `PinMode::Advance` then recreates the lock and keeps the pin and the
    /// nonce.
    #[test]
    #[serial]
    fn a_missing_lock_file_refuses_both_forms_without_prescribing_nonce_removal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::state_lock::window_lock_path;
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.sign_rewritten_and_verify(2);
        let pinned = fixture.pin();
        let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
            &fixture.profile.policy_window_state_key_id,
        );
        let stored_pin = get(&pin).unwrap();
        std::fs::remove_file(window_lock_path(
            &fixture.window,
            &fixture.profile.policy_window_state_key_id,
        ))
        .unwrap();
        let nonce = get(&fixture.nonce_ref()).unwrap();
        let policy = std::fs::read(fixture.path()).unwrap();
        let audit = std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap();
        let listing = fixture.listing();
        for rotate in [false, true] {
            fixture.args.rotate = rotate;
            let (code, detail) = fixture.run().unwrap_err();
            assert_eq!(code, "policy.pin_absent", "{rotate}: {detail}");
            assert!(
                detail.contains("policy-state lock file of profile 'operator' is missing"),
                "{rotate}: {detail}"
            );
            assert!(
                !detail.contains(&fixture.nonce_ref().account),
                "{rotate}: {detail}"
            );
            assert_eq!(get(&fixture.nonce_ref()), Some(nonce.clone()));
            assert_eq!(get(&pin), Some(stored_pin.clone()));
            assert_eq!(std::fs::read(fixture.path()).unwrap(), policy);
            assert_eq!(
                std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap(),
                audit
            );
            assert_eq!(fixture.listing(), listing, "{rotate}");
        }
        load_verified_policy(
            &PolicyLoad {
                path: &fixture.path(),
                profile: &fixture.profile,
                profile_name: "operator",
                owner_pubkey: &fixture.owner.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &fixture.window,
            },
            PolicyStateStore::new(),
            PinMode::Advance,
        )
        .unwrap();
        assert!(
            window_lock_path(&fixture.window, &fixture.profile.policy_window_state_key_id,)
                .exists()
        );
        assert_eq!(fixture.pin(), pinned);
        assert_eq!(get(&fixture.nonce_ref()), Some(nonce));
    }
    /// The documented recovery: with the nonce entry removed, the first
    /// enablement pins the installed signed policy and stores a new nonce.
    /// Neither the policy bound to the replaced nonce nor the unsigned
    /// rewrite authorizes a mainnet write until the owner signs the rebound
    /// policy at a higher sequence.
    #[test]
    #[serial]
    fn removing_the_nonce_entry_lets_the_first_enablement_pin_the_installed_policy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.sign_rewritten_and_verify(2);
        let pinned = fixture.pin();
        let bound_to_old_nonce = std::fs::read_to_string(fixture.path()).unwrap();
        let old_nonce = get(&fixture.nonce_ref()).unwrap();
        for coordinate in [
            stellar_agent_core::profile::schema::policy_pin_entry_ref(
                &fixture.profile.policy_window_state_key_id,
            ),
            fixture.nonce_ref(),
        ] {
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .delete_credential()
                .unwrap();
        }
        let load = |fixture: &Fixture| {
            load_verified_policy(
                &PolicyLoad {
                    path: &fixture.path(),
                    profile: &fixture.profile,
                    profile_name: "operator",
                    owner_pubkey: &fixture.owner.verifying_key().to_bytes(),
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &fixture.window,
                },
                PolicyStateStore::new(),
                PinMode::CompareOnly,
            )
        };
        let output = fixture.run().unwrap();
        assert_eq!(output["rotated"], false);
        assert_eq!(fixture.pin(), pinned);
        assert_ne!(get(&fixture.nonce_ref()).unwrap(), old_nonce);
        let rebound = std::fs::read_to_string(fixture.path()).unwrap();
        assert_eq!(
            load(&fixture).err().unwrap().wire_code(),
            "policy.owner_signature_invalid"
        );
        std::fs::write(fixture.path(), &bound_to_old_nonce).unwrap();
        let verified = load(&fixture).unwrap();
        assert_eq!(
            verify_enablement(
                &verified,
                "operator",
                ProfileNameSource::Flag,
                &fixture.profile,
                &fixture.dir.path().join("profiles"),
                &read_enablement_nonce,
            )
            .unwrap_err()
            .code(),
            "profile.protections_enablement_invalid"
        );
        std::fs::write(fixture.path(), rebound).unwrap();
        fixture.sign_rewritten_and_verify(3);
    }
    #[test]
    #[serial]
    fn check_reports_an_older_form_owner_entry_as_failed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        let mut fixture = Fixture::new();
        fixture.args.check = true;
        let owner = KeyringEntryRef::default_owner_key("operator");
        let older = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(fixture.owner.verifying_key().to_bytes());
        put(&owner, &older);
        let output = fixture.run().unwrap();
        let items: Vec<_> = output["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|check| check["item"].as_str().unwrap().to_owned())
            .collect();
        let mut expected_items: Vec<String> = [
            "chain_id",
            "rpc_url",
            "engine",
            "owner_key",
            "enrolled_signer",
            "key_scope",
            "verified_policy",
            "pin",
            "enablement",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        expected_items.extend(
            protected_minimum::REQUIREMENTS
                .iter()
                .map(|r| (*r).to_owned()),
        );
        expected_items.push("oracle_provider_url".to_owned());
        expected_items.push("total_budget_usage".to_owned());
        assert_eq!(items, expected_items);
        assert_eq!(output["valid"], false);
        for item in &expected_items {
            let (status, detail) = check_of(&output, item);
            let expected = match item.as_str() {
                "total_budget_usage" => (
                    "not_evaluated",
                    Some("the verified policy did not load".to_owned()),
                ),
                "owner_key" | "verified_policy" | "enrolled_signer" => (
                    "failed",
                    Some(
                        "owner key is in the older base64 form; enroll the owner public key again"
                            .to_owned(),
                    ),
                ),
                "pin" => (
                    "not_evaluated",
                    Some("the verified load stopped before the pin comparison".to_owned()),
                ),
                "enablement" => (
                    "not_evaluated",
                    Some("the verified policy did not load".to_owned()),
                ),
                item if protected_minimum::REQUIREMENTS.contains(&item) => (
                    "not_evaluated",
                    Some("the verified policy did not load".to_owned()),
                ),
                _ => ("passed", None),
            };
            assert_eq!(
                (status.as_str(), detail),
                (expected.0, expected.1),
                "{item}"
            );
        }
        assert_eq!(get(&owner), Some(older));
        assert_eq!(get(&fixture.nonce_ref()), None);
        assert!(!fixture.dir.path().join("audit.jsonl").exists());
    }
    /// A first enablement from a v2 policy without `[mainnet]` still pins
    /// and enables. The check then names `approval_credentials` when the
    /// owner signed the bound body without one or with an empty list, and
    /// passes it once the body lists a credential.
    #[test]
    #[serial]
    fn enablement_check_reports_approval_credentials() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        assert!(get(&fixture.nonce_ref()).is_some());
        assert!(matches!(fixture.pin(), PinState::Present(_)));
        let bound = std::fs::read_to_string(fixture.path()).unwrap();
        fixture.args.check = true;
        // The owner signs the body without the array; the empty array has
        // no canonical form, so it is added to the signed file afterwards.
        for empty in [false, true] {
            std::fs::write(fixture.path(), &bound).unwrap();
            let mut doc = fixture
                .rewritten_body(2, 0)
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            doc["mainnet"]
                .as_table_like_mut()
                .unwrap()
                .remove("approval_credentials");
            fixture.sign(&doc.to_string());
            if empty {
                let signed = std::fs::read_to_string(fixture.path()).unwrap();
                let mut signed = signed.parse::<toml_edit::DocumentMut>().unwrap();
                signed["mainnet"]["approval_credentials"] =
                    toml_edit::value(toml_edit::Array::new());
                std::fs::write(fixture.path(), signed.to_string()).unwrap();
            }
            let output = fixture.run().unwrap();
            assert_eq!(output["valid"], false, "{empty}");
            assert_eq!(
                check_of(&output, "approval_credentials"),
                (
                    "failed".to_owned(),
                    Some(
                        "policy.protected_minimum_unmet: requirement=approval_credentials, rule=None"
                            .to_owned()
                    )
                ),
                "{empty}"
            );
            assert_eq!(
                check_code(&output, "approval_credentials"),
                Some("policy.protected_minimum_unmet"),
                "{empty}"
            );
            let (status, detail) = check_of(&output, "verified_policy");
            assert_eq!(status, "failed", "{empty}");
            assert!(
                detail
                    .as_deref()
                    .unwrap()
                    .contains("requirement=approval_credentials"),
                "{empty}: {detail:?}"
            );
        }
        std::fs::write(fixture.path(), &bound).unwrap();
        fixture.sign(&fixture.rewritten_body(2, 1));
        let output = fixture.run().unwrap();
        assert_eq!(
            check_of(&output, "approval_credentials"),
            ("passed".to_owned(), None)
        );
        assert_eq!(
            check_of(&output, "verified_policy"),
            ("passed".to_owned(), None)
        );
    }
    #[test]
    #[serial]
    fn check_without_a_verified_policy_evaluates_no_requirement() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        let mut doc = std::fs::read_to_string(fixture.path())
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        doc.remove("signature");
        std::fs::write(fixture.path(), doc.to_string()).unwrap();
        fixture.args.check = true;
        let output = fixture.run().unwrap();
        assert_eq!(output["valid"], false);
        assert_eq!(
            check_of(&output, "verified_policy"),
            (
                "failed".to_owned(),
                Some(
                    "policy.policy_file_parse_failed: policy file parse failed: policy file has \
                     no `[signature]` table; the owner signs it with `stellar-agent profile \
                     sign-policy --profile operator --secret-env OWNER_SEED`"
                        .to_owned()
                )
            )
        );
        assert_eq!(
            check_of(&output, "pin"),
            (
                "not_evaluated".to_owned(),
                Some("the verified load stopped before the pin comparison".to_owned())
            )
        );
        for &item in ["enablement"].iter().chain(protected_minimum::REQUIREMENTS) {
            assert_eq!(
                check_of(&output, item),
                (
                    "not_evaluated".to_owned(),
                    Some("the verified policy did not load".to_owned())
                ),
                "{item}"
            );
        }
    }
    #[test]
    #[serial]
    fn check_exits_one_exactly_when_a_check_failed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        let ceremony = fixture.run();
        assert!(ceremony.as_ref().unwrap().get("valid").is_none());
        assert_eq!(exit_code(&ceremony), 0);
        fixture.signed_body(7);
        fixture.args.check = true;
        let passed = fixture.run();
        assert_eq!(passed.as_ref().unwrap()["valid"], true);
        assert_eq!(exit_code(&passed), 0);
        fixture.put_pin(9);
        let failed = fixture.run();
        assert_eq!(failed.as_ref().unwrap()["valid"], false);
        assert_eq!(exit_code(&failed), 1);
        fixture.args.check = false;
        let refused = fixture.run();
        assert_eq!(
            refused.as_ref().unwrap_err().0,
            "profile.enable_protections_nonce_exists"
        );
        assert_eq!(exit_code(&refused), 1);
    }
    /// The two ways a profile lacks a usable oracle: no URL, and a URL
    /// without its `providers.oracle` record.
    fn without_oracle(profile: &Profile, gap: ProtectedOracleGap) -> Profile {
        let mut profile = profile.clone();
        match gap {
            ProtectedOracleGap::UrlMissing => profile.oracle_provider_url = None,
            ProtectedOracleGap::RecordMissing => {
                profile.providers.as_mut().unwrap().oracle = None;
            }
            _ => unreachable!(),
        }
        profile
    }
    const GAPS: [ProtectedOracleGap; 2] = [
        ProtectedOracleGap::UrlMissing,
        ProtectedOracleGap::RecordMissing,
    ];

    /// On an enabled installation, `--check` passes the oracle check of a
    /// complete oracle, and reports a missing URL or a missing record as a
    /// failed check with its detail, exits 1, and writes nothing.
    #[test]
    #[serial]
    fn protected_oracle_required_check_fails_without_an_oracle() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        fixture.args.check = true;

        let output = fixture.run().unwrap();
        assert_eq!(output["valid"], true, "{output}");
        assert_eq!(
            check_of(&output, "oracle_provider_url"),
            ("passed".to_owned(), None)
        );

        let complete = fixture.profile.clone();
        for gap in GAPS {
            fixture.profile = without_oracle(&complete, gap);
            let file = std::fs::read(fixture.path()).unwrap();
            let nonce = get(&fixture.nonce_ref());
            let pin = fixture.pin();
            let audit = std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap();
            let listing = fixture.listing();
            let output = fixture.run();
            assert_eq!(exit_code(&output), 1, "{gap:?}");
            let output = output.unwrap();
            assert_eq!(output["valid"], false, "{gap:?}: {output}");
            assert_eq!(
                check_of(&output, "oracle_provider_url"),
                ("failed".to_owned(), Some(gap.text().to_owned())),
                "{gap:?}"
            );
            let failed: Vec<_> = output["checks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|check| check["status"] == "failed")
                .map(|check| check["item"].as_str().unwrap().to_owned())
                .collect();
            // Without a URL the merged profile also names no signed oracle
            // host, so the installation binding fails with it.
            if gap == ProtectedOracleGap::UrlMissing {
                assert_eq!(
                    failed,
                    ["enablement", "oracle_provider_url"],
                    "{gap:?}: {output}"
                );
                assert_eq!(
                    check_of(&output, "enablement").1.as_deref(),
                    Some("profile.protections_enablement_invalid: merged_oracle_host")
                );
            } else {
                assert_eq!(
                    failed,
                    ["enablement", "oracle_provider_url"],
                    "{gap:?}: {output}"
                );
                assert_eq!(
                    check_of(&output, "enablement").1.as_deref(),
                    Some(gap.text())
                );
            }
            assert_eq!(std::fs::read(fixture.path()).unwrap(), file, "{gap:?}");
            assert_eq!(get(&fixture.nonce_ref()), nonce, "{gap:?}");
            assert_eq!(fixture.pin(), pin, "{gap:?}");
            assert_eq!(
                std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap(),
                audit,
                "{gap:?}"
            );
            assert_eq!(fixture.listing(), listing, "{gap:?}");
        }
    }

    /// The ceremony refuses a profile without a usable oracle with
    /// `profile.protected_oracle_required`, for the first enablement and for a
    /// rotation, before it reads any keyring entry, and writes no pin, nonce,
    /// policy, audit row, or file. The recording store observes the reads of
    /// the successful rotation that follows once the oracle is restored.
    #[test]
    #[serial]
    fn protected_oracle_required_enablement_refuses_without_an_oracle() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let reads = Arc::new(Mutex::new(Vec::new()));
        let take = || std::mem::take(&mut *reads.lock().unwrap());
        for gap in GAPS {
            let mut fixture = Fixture::recording(&reads);
            fixture.profile = without_oracle(&fixture.profile, gap);
            let file = std::fs::read(fixture.path()).unwrap();
            let listing = fixture.listing();
            let mut audited = false;
            take();
            let refused = fixture
                .run_with(
                    |_| {
                        audited = true;
                        Ok(())
                    },
                    atomic_write_string,
                )
                .unwrap_err();
            assert_eq!(take(), Vec::<String>::new(), "{gap:?}: keyring reads");
            assert_eq!(
                refused,
                ("profile.protected_oracle_required", gap.text().to_owned()),
                "{gap:?}"
            );
            assert!(!audited, "{gap:?}");
            assert_eq!(get(&fixture.nonce_ref()), None, "{gap:?}");
            assert_eq!(fixture.pin(), PinState::Absent, "{gap:?}");
            assert_eq!(std::fs::read(fixture.path()).unwrap(), file, "{gap:?}");
            assert_eq!(fixture.listing(), listing, "{gap:?}");
        }

        // A rotation of an enabled installation whose oracle was removed
        // keeps its nonce, pin, and policy.
        for gap in GAPS {
            let mut fixture = Fixture::recording(&reads);
            fixture.run().unwrap();
            let complete = fixture.profile.clone();
            fixture.profile = without_oracle(&complete, gap);
            fixture.args.rotate = true;
            let file = std::fs::read(fixture.path()).unwrap();
            let nonce = get(&fixture.nonce_ref());
            let pin = fixture.pin();
            let audit = std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap();
            let listing = fixture.listing();
            take();
            let refused = fixture.run().unwrap_err();
            assert_eq!(take(), Vec::<String>::new(), "{gap:?}: keyring reads");
            assert_eq!(refused.0, "profile.protected_oracle_required", "{gap:?}");
            assert_eq!(std::fs::read(fixture.path()).unwrap(), file, "{gap:?}");
            assert_eq!(get(&fixture.nonce_ref()), nonce, "{gap:?}");
            assert_eq!(fixture.pin(), pin, "{gap:?}");
            assert_eq!(
                std::fs::read(fixture.dir.path().join("audit.jsonl")).unwrap(),
                audit,
                "{gap:?}"
            );
            assert_eq!(fixture.listing(), listing, "{gap:?}");
            fixture.profile = complete;
            take();
            fixture.run().unwrap();
            let owner = KeyringEntryRef::default_owner_key("operator");
            assert!(
                take().contains(&format!("{}/{}", owner.service, owner.account)),
                "{gap:?}: the rotation reads the owner key"
            );
            assert_ne!(get(&fixture.nonce_ref()), nonce, "{gap:?}");
        }
    }
    #[test]
    #[serial]
    fn check_reports_a_failed_pin_comparison_on_the_pin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        fixture.put_pin(9);
        fixture.args.check = true;
        let output = fixture.run().unwrap();
        assert_eq!(output["valid"], false);
        assert_eq!(
            check_of(&output, "verified_policy"),
            (
                "failed".to_owned(),
                Some(PolicyError::SequenceRollback.to_string())
            )
        );
        assert_eq!(
            check_of(&output, "pin"),
            (
                "failed".to_owned(),
                Some(format!(
                    "{}; pinned sequence 9",
                    PolicyError::SequenceRollback
                ))
            )
        );
        for item in ["verified_policy", "pin"] {
            assert_eq!(
                check_code(&output, item),
                Some("policy.sequence_rollback"),
                "{item}"
            );
        }
        assert_eq!(check_of(&output, "fee_cap"), ("passed".to_owned(), None));
    }
    #[test]
    #[serial]
    fn rotate_adds_absent_contract_cap_and_invalidates_old_nonce() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        let old_nonce = get(&fixture.nonce_ref()).unwrap();
        assert_eq!(
            fixture.run().unwrap_err(),
            (
                "profile.enable_protections_nonce_exists",
                "an installation nonce is already stored; rerun with --rotate to replace it and \
                 bind the policy to the new nonce"
                    .to_owned()
            )
        );
        let before = std::fs::read_to_string(fixture.path()).unwrap();
        fixture.args.rotate = true;
        let output = fixture.run().unwrap();
        assert_eq!(output["rotated"], true);
        assert_ne!(get(&fixture.nonce_ref()).unwrap(), old_nonce);
        let mut old = before.parse::<toml_edit::DocumentMut>().unwrap();
        old["contract_transfer_max_fee_stroops"] = toml_edit::value(1_000_000);
        old["mainnet"]["installation_nonce_sha256"] =
            toml_edit::value(output["installation_nonce_sha256"].as_str().unwrap());
        assert_eq!(
            std::fs::read_to_string(fixture.path()).unwrap(),
            old.to_string()
        );
    }
    /// A rotation of a bound table keeps its signed hosts, and the result and
    /// the audit row name those hosts, not the ones the profile names after
    /// its URLs moved.
    #[test]
    #[serial]
    fn rotate_reports_the_bound_hosts_after_the_urls_moved() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        fixture.profile.oracle_provider_url =
            Some(url::Url::parse("https://moved-oracle.example.invalid").unwrap());
        fixture.profile.rpc_url = "https://moved-rpc.example.invalid".to_owned();
        if let Some(providers) = fixture.profile.providers.as_mut() {
            providers.primary = Some(PrimaryProviderRecord::new(
                "Primary operator",
                "moved-rpc.example.invalid",
            ));
            providers.oracle = Some(ProviderRecord::new(
                "Oracle operator",
                "moved-oracle.example.invalid",
                true,
            ));
        }
        loader::save_to_dir(
            "operator",
            &fixture.profile,
            &fixture.dir.path().join("profiles"),
        )
        .unwrap();
        fixture.args.rotate = true;
        let output = fixture.run().unwrap();
        assert_eq!(output["oracle_host"], ORACLE, "{output}");
        assert_eq!(output["endpoint_host"], "rpc.example.invalid", "{output}");
        assert_eq!(
            fixture.last_audit_row()["endpoint_host"],
            "rpc.example.invalid"
        );
        let doc = std::fs::read_to_string(fixture.path())
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        assert_eq!(doc["mainnet"]["oracle_host"].as_str(), Some(ORACLE));
    }
    /// A rotation of a table without `oracle_host` binds in full, while a
    /// bound table with non-string hosts keeps them and reports none; the
    /// audit row then names an empty host.
    #[test]
    #[serial]
    fn rotate_binds_absent_oracle_host_in_full_and_keeps_non_string_hosts() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for absent in [true, false] {
            let mut fixture = Fixture::new();
            fixture.run().unwrap();
            fixture.signed_body(7);
            let mut doc = std::fs::read_to_string(fixture.path())
                .unwrap()
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            let table = doc["mainnet"].as_table_like_mut().unwrap();
            if absent {
                table.remove("oracle_host").unwrap();
            } else {
                table.insert("oracle_host", toml_edit::value(1));
                table.insert("endpoint_host", toml_edit::value(1));
            }
            std::fs::write(fixture.path(), doc.to_string()).unwrap();
            fixture.args.rotate = true;
            let output = fixture.run().unwrap();
            let row_host = fixture.last_audit_row()["endpoint_host"].clone();
            if absent {
                assert_eq!(output["oracle_host"], ORACLE, "{output}");
                assert_eq!(output["endpoint_host"], "rpc.example.invalid", "{output}");
                assert_eq!(row_host, "rpc.example.invalid");
            } else {
                assert_eq!(output["oracle_host"], serde_json::Value::Null, "{output}");
                assert_eq!(output["endpoint_host"], serde_json::Value::Null, "{output}");
                assert_eq!(row_host, "");
            }
            let doc = std::fs::read_to_string(fixture.path())
                .unwrap()
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            if absent {
                assert_eq!(
                    doc["mainnet"]["oracle_host"].as_str(),
                    Some(ORACLE),
                    "absent={absent}"
                );
            } else {
                assert_eq!(
                    doc["mainnet"].get("oracle_host").is_none(),
                    absent,
                    "absent={absent}"
                );
            }
        }
    }
    #[test]
    #[serial]
    fn rotate_binds_in_full_after_a_failed_policy_rewrite() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        let before = std::fs::read(fixture.path()).unwrap();
        let nonce_at_audit = RefCell::new(Vec::new());
        let failed = fixture.run_with(
            |entry| {
                nonce_at_audit.borrow_mut().push(get(&fixture.nonce_ref()));
                fixture.append_audit(&entry);
                Ok(())
            },
            |_, _| Err(std::io::Error::other("injected")),
        );
        assert_eq!(
            failed.unwrap_err(),
            (
                "profile.enable_protections_precondition",
                "policy rewrite: injected".to_owned()
            )
        );
        let stored = get(&fixture.nonce_ref()).unwrap();
        assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
        assert_eq!(
            fixture.run().unwrap_err().0,
            "profile.enable_protections_nonce_exists"
        );
        fixture.args.rotate = true;
        let output = fixture
            .run_with(
                |entry| {
                    nonce_at_audit.borrow_mut().push(get(&fixture.nonce_ref()));
                    fixture.append_audit(&entry);
                    Ok(())
                },
                atomic_write_string,
            )
            .unwrap();
        assert_eq!(output["rotated"], true);
        assert_eq!(
            *nonce_at_audit.borrow(),
            vec![None, Some(stored.clone())],
            "each audit row precedes its nonce write"
        );
        assert_ne!(get(&fixture.nonce_ref()).unwrap(), stored);
        let doc = std::fs::read_to_string(fixture.path())
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        assert_eq!(doc["version"].as_integer(), Some(2));
        assert_eq!(doc["mainnet"]["profile"].as_str(), Some("operator"));
        assert_eq!(
            doc["mainnet"]["endpoint_host"].as_str(),
            Some("rpc.example.invalid")
        );
        assert_eq!(doc["mainnet"]["oracle_host"].as_str(), Some(ORACLE));
        assert_eq!(output["oracle_host"], ORACLE);
        assert_eq!(
            doc["mainnet"]["installation_nonce_sha256"].as_str(),
            output["installation_nonce_sha256"].as_str()
        );
        let audit = std::fs::read_to_string(fixture.dir.path().join("audit.jsonl")).unwrap();
        let rows: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 2);
        let rotated: Vec<_> = rows.iter().map(|row| row["rotated"].as_bool()).collect();
        assert_eq!(rotated, vec![Some(false), Some(true)], "{audit}");
        fixture.sign_rewritten_and_verify(2);
    }
    #[test]
    #[serial]
    fn rotate_without_a_stored_nonce_reports_no_rotation() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.args.rotate = true;
        assert!(get(&fixture.nonce_ref()).is_none());
        let output = fixture.run().unwrap();
        assert_eq!(output["rotated"], false, "{output}");
        let audit = std::fs::read_to_string(fixture.dir.path().join("audit.jsonl")).unwrap();
        let rows: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 1, "{audit}");
        assert_eq!(rows[0]["kind"], "mainnet_enablement_minted");
        assert_eq!(rows[0]["rotated"], false);
    }
    #[test]
    #[serial]
    fn audit_failure_leaves_nonce_and_policy_untouched() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let before = std::fs::read(fixture.path()).unwrap();
        let result = fixture.run_with(
            |_| Err(("audit.injected", "failed".into())),
            atomic_write_string,
        );
        assert_eq!(result.unwrap_err().0, "audit.injected");
        assert!(get(&fixture.nonce_ref()).is_none());
        assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
    }
    #[test]
    #[serial]
    fn nonce_failure_leaves_audit_row_and_unchanged_policy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let coordinate = fixture.nonce_ref();
        keyring_mock::install_with_write_error(
            &coordinate.service,
            &coordinate.account,
            None,
            keyring_core::Error::NoEntry,
        )
        .unwrap();
        put(
            &KeyringEntryRef::default_owner_key("operator"),
            &stellar_strkey::ed25519::PublicKey(fixture.owner.verifying_key().to_bytes())
                .to_string(),
        );
        put(
            &signer_identity_entry_ref(&fixture.profile.mcp_signer_default),
            &SignerIdentityRecord::signed_for_test(
                [2; 32],
                "operator",
                &fixture.profile,
                &fixture.owner,
            )
            .render()
            .unwrap(),
        );
        let before = std::fs::read(fixture.path()).unwrap();
        assert_eq!(
            fixture.run().unwrap_err(),
            (
                "profile.enable_protections_precondition",
                "nonce write failed".to_owned()
            )
        );
        let audit = std::fs::read_to_string(fixture.dir.path().join("audit.jsonl")).unwrap();
        assert!(audit.contains("mainnet_enablement_minted"));
        assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
        assert!(get(&coordinate).is_none());
    }
    /// A process on the headless keyring store is refused with the backend
    /// named, in ceremony and check modes, and nothing is written.
    #[test]
    #[serial]
    fn a_headless_keyring_backend_refuses_enable_protections() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for check in [false, true] {
            let mut fixture = Fixture::new();
            fixture.args.check = check;
            let listing = fixture.listing();
            keyring_core::set_default_store(std::sync::Arc::new(
                stellar_agent_headless_keyring::store::HeadlessStore::new(
                    fixture.dir.path().join("headless").join("store.keyring"),
                    stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(
                        std::sync::Arc::new(zeroize::Zeroizing::new([0x42; 32])),
                    ),
                ),
            ));
            let result = fixture.run();
            keyring_mock::install().unwrap();
            let (code, detail) = result.expect_err("a headless backend must refuse");
            assert_eq!(
                code, "network.protected_keyring_backend_unsupported",
                "{detail}"
            );
            assert!(detail.contains("headless-env"), "{detail}");
            assert_eq!(fixture.listing(), listing, "the refusal writes nothing");
        }
    }

    #[test]
    #[serial]
    fn ceremony_preconditions_refuse_before_effects() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for defect in [
            "chain_id",
            "disk_chain",
            "rpc_url",
            "engine",
            "owner",
            "owner_absent",
            "signer",
            "signer_absent",
            "key_scope",
        ] {
            let mut fixture = Fixture::new();
            match defect {
                "chain_id" => {
                    fixture.profile.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet
                }
                "disk_chain" => {
                    let mut disk = fixture.profile.clone();
                    disk.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
                    loader::save_to_dir("operator", &disk, &fixture.dir.path().join("profiles"))
                        .unwrap();
                }
                "signer_absent" => {
                    let coord = signer_identity_entry_ref(&fixture.profile.mcp_signer_default);
                    keyring_core::Entry::new(&coord.service, &coord.account)
                        .unwrap()
                        .delete_credential()
                        .unwrap();
                }
                "rpc_url" => fixture.profile.rpc_url = "https://other.example.invalid".into(),
                "engine" => fixture.profile.policy.engine = PolicyEngineKind::Noop,
                "owner" => put(&KeyringEntryRef::default_owner_key("operator"), "malformed"),
                "owner_absent" => {
                    let coord = KeyringEntryRef::default_owner_key("operator");
                    keyring_core::Entry::new(&coord.service, &coord.account)
                        .unwrap()
                        .delete_credential()
                        .unwrap();
                }
                "signer" => put(
                    &signer_identity_entry_ref(&fixture.profile.mcp_signer_default),
                    &SignerIdentityRecord::signed_for_test(
                        [3; 32],
                        "operator",
                        &fixture.profile,
                        &fixture.owner,
                    )
                    .render()
                    .unwrap(),
                ),
                _ => {
                    fixture.profile.policy_window_state_key_id =
                        KeyringEntryRef::default_policy_window_state_key("other")
                }
            }
            let (code, detail) = fixture.run().unwrap_err();
            let (expected_code, expected_detail) = match defect {
                "chain_id" => NOT_PROTECTED,
                "disk_chain" => (
                    "profile.enable_protections_precondition",
                    "stored and supplied protection requirements differ",
                ),
                "rpc_url" => (
                    "profile.enable_protections_precondition",
                    "rpc_url: on-disk and merged rpc_url differ",
                ),
                "engine" => (
                    "profile.enable_protections_precondition",
                    "engine: engine v1 required",
                ),
                "owner" => (
                    "profile.enable_protections_precondition",
                    "owner_key: owner key is not a G-strkey",
                ),
                "owner_absent" => (
                    "profile.enable_protections_precondition",
                    "owner_key: owner key not enrolled",
                ),
                "signer" | "signer_absent" => (
                    "profile.enable_protections_precondition",
                    "enrolled_signer: ",
                ),
                _ => ("profile.enable_protections_precondition", "key_scope: "),
            };
            assert_eq!(code, expected_code, "{defect}");
            if expected_detail.ends_with(": ") {
                assert!(
                    detail.starts_with(expected_detail) && detail.len() > expected_detail.len(),
                    "{defect}: {detail}"
                );
            } else {
                assert_eq!(detail, expected_detail, "{defect}");
            }
            assert!(!fixture.dir.path().join("audit.jsonl").exists(), "{defect}");
            assert!(get(&fixture.nonce_ref()).is_none(), "{defect}");
        }
        let fixture = Fixture::new();
        for (profile, (expected_code, expected_detail)) in [
            (None, PROFILE_FLAG_REQUIRED),
            (Some("default".to_owned()), DEFAULT_PROFILE_REFUSED),
        ] {
            let args = EnableProtectionsArgs {
                profile,
                check: false,
                state: false,
                rotate: false,
            };
            render::take_rendered_for_test();
            let exit = run_with_keyring(&args, || {
                panic!("keyring initialization must not run on missing or default profile");
            });
            let rendered = render::take_rendered_for_test();
            assert_eq!(exit, 1, "{expected_code}: {rendered:?}");
            assert_eq!(rendered.len(), 1, "{expected_code}");
            assert_eq!(rendered[0]["error"]["code"], expected_code);
            assert_eq!(rendered[0]["error"]["message"], expected_detail);
            assert!(!fixture.dir.path().join("audit.jsonl").exists());
            assert!(get(&fixture.nonce_ref()).is_none());
        }
    }

    /// A wrapper store that fails `Entry::new` for one keyring coordinate and
    /// delegates every other entry to the inner store.
    struct FailingEntryBuildStore {
        inner: Arc<keyring_core::CredentialStore>,
        service: String,
        account: String,
    }

    impl std::fmt::Debug for FailingEntryBuildStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("FailingEntryBuildStore")
                .finish_non_exhaustive()
        }
    }

    impl keyring_core::api::CredentialStoreApi for FailingEntryBuildStore {
        fn vendor(&self) -> String {
            "test failing-build store".to_owned()
        }

        fn id(&self) -> String {
            self.inner.id()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            modifiers: Option<&std::collections::HashMap<&str, &str>>,
        ) -> keyring_core::Result<keyring_core::Entry> {
            if service == self.service && user == self.account {
                return Err(keyring_core::Error::NoStorageAccess(Box::new(
                    std::io::Error::other("injected entry build failure"),
                )));
            }
            self.inner.build(service, user, modifiers)
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// Each `enable-mainnet` precondition message names the check and accepted
    /// form through `run_with_keyring`, `execute`, and `rewrite_policy`.
    #[test]
    #[serial]
    fn enable_protections_precondition_messages_name_check_and_accepted_form() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let profiles_dir = storage_sandbox.path().join("profiles");
        let testnet = Profile::builder_testnet_named(
            "testnet-msg",
            "stellar-agent-signer-testnet-msg",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "stellar-agent-nonce-testnet-msg",
            "default",
        )
        .build();
        loader::save_to_dir("testnet-msg", &testnet, &profiles_dir).unwrap();

        let cases = [
            (
                None,
                "profile.enable_protections_profile_flag_required",
                "profile selection requires an explicit --profile <name> flag",
            ),
            (
                Some("default".to_owned()),
                "profile.enable_protections_default_refused",
                "profile 'default' cannot be enabled for protections; pass a dedicated named profile \
                 with --profile <name>",
            ),
            (
                Some("testnet-msg".to_owned()),
                "profile.enable_protections_not_protected",
                "enablement requires a protected profile",
            ),
        ];
        for (profile, expected_code, expected_message) in cases {
            let args = EnableProtectionsArgs {
                profile,
                check: false,
                state: false,
                rotate: false,
            };
            render::take_rendered_for_test();
            let exit = run_with_keyring(&args, || Ok(()));
            let rendered = render::take_rendered_for_test();
            assert_eq!(exit, 1, "{expected_code}: {rendered:?}");
            assert_eq!(rendered.len(), 1, "{expected_code}");
            assert_eq!(rendered[0]["error"]["code"], expected_code);
            assert_eq!(rendered[0]["error"]["message"], expected_message);
        }

        // Direct `execute` path shares the same descriptive message.
        let mut fixture = Fixture::new();
        fixture.args.profile = Some("operator".into());
        fixture.profile.chain_id = testnet.chain_id;
        assert_eq!(
            fixture.run().unwrap_err(),
            (
                "profile.enable_protections_not_protected",
                "enablement requires a protected profile".to_owned()
            )
        );

        // `rewrite_policy` precondition messages also name the check and accepted form.
        let digest = "0".repeat(64);
        let rewrite_cases = [
            (
                "version = 3\nscope = \"profile:operator\"\n",
                "body_version: policy version must be 1 or 2",
            ),
            (
                "version = 2\nscope = \"profile:operator\"\ncontract_transfer_max_fee_stroops = -1\n",
                "contract_transfer_max_fee_stroops: must be an integer in 0..=4294967295",
            ),
            (
                "version = 2\nscope = \"profile:operator\"\nmainnet = \"not-a-table\"\n",
                "mainnet_table: the policy [mainnet] entry must be a TOML table",
            ),
        ];
        for (raw, expected) in rewrite_cases {
            let doc = raw.parse().unwrap();
            let err = rewrite_policy(
                &doc,
                "operator",
                "rpc.example.invalid",
                ORACLE,
                &digest,
                false,
            )
            .unwrap_err();
            assert_eq!(err.0, "profile.enable_protections_precondition");
            assert_eq!(err.1, expected);
        }

        // A keyring backend that cannot build the installation nonce entry
        // refuses with the `nonce` check and its cause.
        let nonce_fixture = Fixture::new();
        let nonce_coord = nonce_fixture.nonce_ref();
        let inner = keyring_core::get_default_store().unwrap();
        let _store_guard =
            keyring_mock::DefaultStoreGuard::install(Arc::new(FailingEntryBuildStore {
                inner,
                service: nonce_coord.service,
                account: nonce_coord.account,
            }));
        assert_eq!(
            nonce_fixture.run().unwrap_err(),
            (
                "profile.enable_protections_precondition",
                "nonce: the installation nonce keyring entry cannot be opened".to_owned(),
            )
        );
    }
    /// An unreadable owner entry is reported as unreadable, never as an
    /// absent enrollment.
    #[test]
    #[serial]
    fn unreadable_owner_key_is_not_reported_as_not_enrolled() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        let coordinate = KeyringEntryRef::default_owner_key("operator");
        keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account).unwrap();
        let (code, detail) = fixture.run().unwrap_err();
        assert_eq!(code, "profile.enable_protections_precondition");
        assert!(
            detail.starts_with("owner_key: owner key unreadable ("),
            "{detail}"
        );

        keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account).unwrap();
        fixture.args.check = true;
        let output = fixture.run().unwrap();
        let (status, detail) = check_of(&output, "verified_policy");
        assert_eq!(status, "failed");
        assert!(
            detail
                .as_deref()
                .unwrap()
                .starts_with("owner key unreadable ("),
            "{detail:?}"
        );
        assert_eq!(check_code(&output, "verified_policy"), None);
    }
    fn version_policy(
        header_and_version: &str,
        table: &str,
        bound: &str,
    ) -> toml_edit::DocumentMut {
        format!(
            "{header_and_version}scope = 'profile:operator' # scope\n\n[{table}]\n{bound}\n[[rules]] # rule\n\
             match = {{ tool = 'stellar_balances', chain = 'stellar:mainnet' }}\n\
             criteria = [] # criteria\ndecision = 'allow' # decision\n"
        )
        .parse()
        .unwrap()
    }

    const INCOMPLETE_BINDING: &str = "profile = 'operator'\n";
    const COMPLETE_BINDING: &str = "profile = 'operator'\nendpoint_host = 'rpc.example.invalid'\n\
        oracle_host = 'oracle.example.invalid'\n";

    #[test]
    fn policy_rewrite_preserves_version_2_comments() {
        let head = "# Operator policy\n# reviewed 2026-01\n\nversion  =  2  # reviewed\n";
        for table in [
            LEGACY_PROTECTIONS_TABLE,
            stellar_agent_core::policy::v1::schema::PROTECTIONS_TABLE,
        ] {
            for (case, bound, rotate) in [
                ("first binding", "", false),
                ("incomplete rotation", INCOMPLETE_BINDING, true),
                ("complete rotation", COMPLETE_BINDING, true),
            ] {
                let rewritten = rewrite_policy(
                    &version_policy(head, table, bound),
                    "operator",
                    "rpc.example.invalid",
                    ORACLE,
                    &"0".repeat(64),
                    rotate,
                )
                .unwrap();
                assert!(rewritten.starts_with(head), "{table} {case}: {rewritten}");
                let parsed = rewritten.parse::<toml_edit::DocumentMut>().unwrap();
                assert_eq!(
                    parsed.get("version").and_then(toml_edit::Item::as_integer),
                    Some(2),
                    "{table} {case}"
                );
            }
        }
    }

    #[test]
    fn policy_rewrite_preserves_other_keys_byte_for_byte() {
        let raw = "# header\nversion = 1 # version\nscope = 'profile:operator' # scope\n\n\
            [[rules]] # rule\nmatch = { tool = 'stellar_balances', chain = 'stellar:mainnet' }\n\
            criteria = [] # criteria\ndecision = 'allow' # decision\n";
        let body = raw.parse::<toml_edit::DocumentMut>().unwrap();
        let rewritten = rewrite_policy(
            &body,
            "operator",
            "rpc.example.invalid",
            ORACLE,
            &"0".repeat(64),
            false,
        )
        .unwrap();
        let mut parsed = rewritten.parse::<toml_edit::DocumentMut>().unwrap();
        assert_eq!(
            parsed.get("version").and_then(toml_edit::Item::as_integer),
            Some(2)
        );
        assert_eq!(
            parsed
                .get("contract_transfer_max_fee_stroops")
                .and_then(toml_edit::Item::as_integer),
            Some(1_000_000)
        );
        parsed.remove("contract_transfer_max_fee_stroops");
        let unchanged = raw.split_once("scope").unwrap().1;
        assert!(parsed.to_string().contains(&format!("scope{unchanged}")));
        assert!(
            rewritten.starts_with("# header\nversion = 2 # version\nscope"),
            "{rewritten}"
        );

        let spaced = "# header\nversion  =   1   # spaced\n";
        let promoted = "# header\nversion  =   2   # spaced\n";
        for table in [
            LEGACY_PROTECTIONS_TABLE,
            stellar_agent_core::policy::v1::schema::PROTECTIONS_TABLE,
        ] {
            for (case, bound, rotate, expected) in [
                ("first binding", "", false, promoted),
                ("incomplete rotation", INCOMPLETE_BINDING, true, promoted),
                ("complete rotation", COMPLETE_BINDING, true, spaced),
            ] {
                let rewritten = rewrite_policy(
                    &version_policy(spaced, table, bound),
                    "operator",
                    "rpc.example.invalid",
                    ORACLE,
                    &"0".repeat(64),
                    rotate,
                )
                .unwrap();
                assert!(
                    rewritten
                        .starts_with(&format!("{expected}scope = 'profile:operator' # scope\n")),
                    "{table} {case}: {rewritten}"
                );
            }
        }
    }

    /// Enablement refuses a reserved window-key service before opening keys.
    #[test]
    #[serial_test::serial]
    fn installation_coordinate_refuses_without_writing() {
        use crate::common::installation_key_fixture::InstallationKeyFixture;
        let fixture = InstallationKeyFixture::new("stellar-agent-toolsets");
        let name = "pin-coordinate-refusal";
        let mut profile = Profile::builder_testnet_named(name, "s", "a", "n", "a").build();
        profile.policy_window_state_key_id = fixture.coordinate.clone();
        loader::save_to_dir(name, &profile, &fixture.home().join("profiles")).unwrap();
        let args = EnableProtectionsArgs {
            profile: Some(name.to_owned()),
            check: false,
            state: false,
            rotate: true,
        };
        fixture.assert_rendered_refusal(run_with_keyring(&args, || fixture.init()));
    }

    /// Guards `STELLAR_AGENT_KEYRING_BACKEND` and
    /// `STELLAR_AGENT_HEADLESS_KEYRING_KEY` using the crate's `EnvGuard`.
    fn keyring_backend_env(
        backend: Option<&str>,
        key: Option<&str>,
    ) -> (
        crate::common::test_support::EnvGuard,
        crate::common::test_support::EnvGuard,
    ) {
        let backend_guard = match backend {
            Some(v) => crate::common::test_support::EnvGuard::set(
                stellar_agent_headless_keyring::BACKEND_ENV_VAR.to_owned(),
                v,
            ),
            None => crate::common::test_support::EnvGuard::cleared(
                stellar_agent_headless_keyring::BACKEND_ENV_VAR.to_owned(),
            ),
        };
        let key_guard = match key {
            Some(v) => crate::common::test_support::EnvGuard::set(
                stellar_agent_headless_keyring::ENV_KEY_VAR.to_owned(),
                v,
            ),
            None => crate::common::test_support::EnvGuard::cleared(
                stellar_agent_headless_keyring::ENV_KEY_VAR.to_owned(),
            ),
        };
        (backend_guard, key_guard)
    }

    /// `profile enable-mainnet` refuses any non-platform
    /// `STELLAR_AGENT_KEYRING_BACKEND` with
    /// `network.protected_keyring_backend_unsupported` before initializing the
    /// keyring, in every mode and whether or not the headless key is valid.
    #[test]
    #[serial]
    fn enable_protections_refuses_non_platform_backend_before_keyring_init() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let profile = Fixture::profile();
        loader::save_to_dir(
            "operator",
            &profile,
            &storage_sandbox.path().join("profiles"),
        )
        .unwrap();

        let valid_key = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            [0x42_u8; 32],
        );
        let backend_cases: [(&str, &str, Option<&str>, &str); 7] = [
            (
                "headless-env with valid key",
                "headless-env",
                Some(valid_key.as_str()),
                "headless-env",
            ),
            (
                "headless-env with missing key",
                "headless-env",
                None,
                "headless-env",
            ),
            (
                "headless-env with malformed key",
                "headless-env",
                Some("not-valid-base64!!!"),
                "headless-env",
            ),
            ("headless-dpapi", "headless-dpapi", None, "headless-dpapi"),
            ("unknown backend", "unknown-backend", None, "unrecognized"),
            ("empty backend", "", None, "unrecognized"),
            ("literal platform value", "platform", None, "unrecognized"),
        ];

        for (label, backend, key, expected_backend_label) in backend_cases {
            let _env = keyring_backend_env(Some(backend), key);
            for (mode_label, check, state, rotate) in [
                ("ceremony", false, false, false),
                ("check", true, false, false),
                ("state", false, true, false),
                ("rotate", false, false, true),
            ] {
                let args = EnableProtectionsArgs {
                    profile: Some("operator".to_owned()),
                    check,
                    state,
                    rotate,
                };
                let calls = Arc::new(AtomicUsize::new(0));
                let calls_spy = Arc::clone(&calls);
                render::take_rendered_for_test();
                let exit = run_with_keyring(&args, move || {
                    calls_spy.fetch_add(1, Ordering::SeqCst);
                    Err(stellar_agent_core::error::WalletError::Auth(
                        stellar_agent_core::error::AuthError::KeyringConfigInvalid {
                            detail: "keyring init must not run".to_owned(),
                        },
                    ))
                });
                let rendered = render::take_rendered_for_test();
                assert_eq!(exit, 1, "{label}, {mode_label}: {rendered:?}");
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    0,
                    "{label}, {mode_label}: keyring must not be initialized"
                );
                assert_eq!(rendered.len(), 1, "{label}, {mode_label}");
                assert_eq!(
                    rendered[0]["error"]["code"], "network.protected_keyring_backend_unsupported",
                    "{label}, {mode_label}: {}",
                    rendered[0]
                );
                assert!(
                    rendered[0]["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains(expected_backend_label),
                    "{label}, {mode_label}: {}",
                    rendered[0]
                );

                // The real `run()` entrypoint (using `init_platform_keyring_store`)
                // refuses with `network.protected_keyring_backend_unsupported`.
                render::take_rendered_for_test();
                let real_exit = run(&args);
                let real_rendered = render::take_rendered_for_test();
                assert_eq!(real_exit, 1, "real run {label}, {mode_label}");
                assert_eq!(
                    real_rendered[0]["error"]["code"],
                    "network.protected_keyring_backend_unsupported",
                    "real run {label}, {mode_label}: {}",
                    real_rendered[0]
                );
            }
        }
    }

    /// Preserves the documented refusal order: `--state` on a standard testnet
    /// profile refuses `profile.enable_protections_not_protected` before checking the
    /// keyring backend or initializing the keyring, while an unset
    /// `STELLAR_AGENT_KEYRING_BACKEND` (platform keyring) keeps working.
    #[test]
    #[serial]
    fn enable_protections_preserves_refusal_order_and_platform_backend() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        keyring_mock::install().unwrap();
        let profiles_dir = storage_sandbox.path().join("profiles");
        let testnet = Profile::builder_testnet_named(
            "testnet-op",
            "stellar-agent-signer-testnet-op",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "stellar-agent-nonce-testnet-op",
            "default",
        )
        .build();
        loader::save_to_dir("testnet-op", &testnet, &profiles_dir).unwrap();

        for (label, backend) in [
            ("platform unset", None),
            ("headless-env", Some("headless-env")),
            ("unknown", Some("unknown")),
        ] {
            let _env = keyring_backend_env(backend, None);
            for (mode_label, state, check) in [
                ("state", true, false),
                ("ceremony", false, false),
                ("check", false, true),
            ] {
                let args = EnableProtectionsArgs {
                    profile: Some("testnet-op".to_owned()),
                    check,
                    state,
                    rotate: false,
                };
                let calls = Arc::new(AtomicUsize::new(0));
                let calls_spy = Arc::clone(&calls);
                render::take_rendered_for_test();
                let exit = run_with_keyring(&args, move || {
                    calls_spy.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                });
                let rendered = render::take_rendered_for_test();
                assert_eq!(exit, 1, "{label}, {mode_label}: {rendered:?}");
                assert_eq!(
                    calls.load(Ordering::SeqCst),
                    0,
                    "{label}, {mode_label}: keyring must not be initialized for testnet profile"
                );
                assert_eq!(
                    rendered[0]["error"]["code"], "profile.enable_protections_not_protected",
                    "{label}, {mode_label}: {}",
                    rendered[0]
                );
            }
        }

        // Unset backend (platform keyring) proceeds to keyring initialization
        // and `--state` succeeds on a mainnet profile.
        let mainnet = Fixture::profile();
        loader::save_to_dir("operator", &mainnet, &profiles_dir).unwrap();
        let _env = keyring_backend_env(None, None);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_spy = Arc::clone(&calls);
        let args = EnableProtectionsArgs {
            profile: Some("operator".to_owned()),
            check: false,
            state: true,
            rotate: false,
        };
        render::take_rendered_for_test();
        let exit = run_with_keyring(&args, move || {
            calls_spy.fetch_add(1, Ordering::SeqCst);
            Ok(())
        });
        let rendered = render::take_rendered_for_test();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "platform keyring init runs"
        );
        assert_eq!(exit, 3, "absent nonce exits 3: {rendered:?}");
        assert_eq!(rendered[0]["ok"], true, "{}", rendered[0]);
        assert_eq!(rendered[0]["data"]["state"], "absent", "{}", rendered[0]);
    }

    #[test]
    #[serial]
    fn check_output_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        fixture.args.check = true;
        let expected = [
            r#"{"ok":true,"data":{"checks":[{"item":"chain_id","status":"passed"},{"item":"rpc_url","status":"passed"},{"item":"engine","status":"passed"},{"item":"owner_key","status":"passed"},{"item":"enrolled_signer","status":"passed"},{"item":"key_scope","status":"passed"},{"item":"verified_policy","status":"passed"},{"detail":"sequence 1","item":"pin","status":"passed"},{"item":"enablement","status":"passed"},{"item":"body_version","status":"passed"},{"item":"mainnet_table","status":"passed"},{"item":"rules_empty","status":"passed"},{"item":"scope","status":"passed"},{"item":"chain","status":"passed"},{"item":"tool","status":"passed"},{"item":"opaque","status":"passed"},{"item":"rule_ttl","status":"passed"},{"item":"asset_allowlist","status":"passed"},{"item":"destination","status":"passed"},{"item":"home_domain","status":"passed"},{"item":"per_tx_cap","status":"passed"},{"item":"per_period_cap","status":"passed"},{"item":"rate_limit","status":"passed"},{"item":"fee_cap","status":"passed"},{"item":"thresholds","status":"passed"},{"item":"ttl","status":"passed"},{"item":"approval_credentials","status":"passed"},{"item":"approval.cert_pin_without_origin","status":"passed"},{"item":"approval.origin_without_cert_pin","status":"passed"},{"item":"oracle_provider_url","status":"passed"}],"profile":"operator","valid":true},"request_id":"fixed-id"}"#,
            r#"{"ok":true,"data":{"checks":[{"item":"chain_id","status":"passed"},{"item":"rpc_url","status":"passed"},{"item":"engine","status":"passed"},{"item":"owner_key","status":"passed"},{"item":"enrolled_signer","status":"passed"},{"item":"key_scope","status":"passed"},{"code":"policy.sequence_rollback","detail":"policy.sequence_rollback: this rules file is older than the last one that this wallet accepted, or it is a version 1 file without a sequence number. Put the newest signed file back. If it is lost, check every limit and recipient in this file, then sign it as version 2","item":"verified_policy","status":"failed"},{"code":"policy.sequence_rollback","detail":"policy.sequence_rollback: this rules file is older than the last one that this wallet accepted, or it is a version 1 file without a sequence number. Put the newest signed file back. If it is lost, check every limit and recipient in this file, then sign it as version 2; pinned sequence 9","item":"pin","status":"failed"},{"detail":"the verified policy did not load","item":"enablement","status":"not_evaluated"},{"item":"body_version","status":"passed"},{"item":"mainnet_table","status":"passed"},{"item":"rules_empty","status":"passed"},{"item":"scope","status":"passed"},{"item":"chain","status":"passed"},{"item":"tool","status":"passed"},{"item":"opaque","status":"passed"},{"item":"rule_ttl","status":"passed"},{"item":"asset_allowlist","status":"passed"},{"item":"destination","status":"passed"},{"item":"home_domain","status":"passed"},{"item":"per_tx_cap","status":"passed"},{"item":"per_period_cap","status":"passed"},{"item":"rate_limit","status":"passed"},{"item":"fee_cap","status":"passed"},{"item":"thresholds","status":"passed"},{"item":"ttl","status":"passed"},{"item":"approval_credentials","status":"passed"},{"item":"approval.cert_pin_without_origin","status":"passed"},{"item":"approval.origin_without_cert_pin","status":"passed"},{"item":"oracle_provider_url","status":"passed"}],"profile":"operator","valid":false},"request_id":"fixed-id"}"#,
        ];
        for (failed, expected) in [false, true].into_iter().zip(expected) {
            if failed {
                fixture.put_pin(9);
            }
            let before = persisted(&fixture);
            let pin = fixture.pin();
            let nonce = get(&fixture.nonce_ref());
            let result = fixture.run();
            assert_eq!(exit_code(&result), i32::from(failed));
            let mut data = result.unwrap();
            let summary = data
                .as_object_mut()
                .unwrap()
                .remove("spending_summary")
                .unwrap();
            assert_eq!(
                summary["authority_status"],
                if failed { "unavailable" } else { "verified" }
            );
            // The body at sequence 7 is not the pinned authority at sequence
            // 1, so its use is unknown; the other fields stay byte-identical.
            let usage = data
                .as_object_mut()
                .unwrap()
                .remove("total_budget_usage")
                .unwrap();
            assert!(usage.is_null(), "{usage}");
            let usage_check = data["checks"].as_array_mut().unwrap().pop().unwrap();
            assert_eq!(
                usage_check,
                serde_json::json!({
                    "item": "total_budget_usage",
                    "status": "not_evaluated",
                    "code": if failed { "policy.sequence_rollback" } else { "policy.total_epoch_stale" },
                    "detail": if failed {
                        PolicyError::SequenceRollback.to_string()
                    } else {
                        "policy.total_epoch_stale: the total-budget debit was sized under a policy \
                         other than the pinned one"
                            .to_owned()
                    },
                })
            );
            let envelope = Envelope::ok_with_request_id(data, "fixed-id".into());
            let mut bytes = Vec::new();
            render::render_json_to(&mut bytes, &envelope).unwrap();
            assert_eq!(bytes, format!("{expected}\n").as_bytes());
            assert_eq!(persisted(&fixture), before);
            assert_eq!(fixture.pin(), pin);
            assert_eq!(get(&fixture.nonce_ref()), nonce);
        }
    }
    /// `--check` summarizes the installed signed body and writes nothing:
    /// no preview, nonce, pin, policy change, or audit row; `--state`
    /// writes no preview either.
    #[test]
    #[serial]
    fn enable_check_summarizes_without_writes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        fixture.preview.borrow_mut().clear();
        fixture.args.check = true;
        let before = persisted(&fixture);
        let pin = fixture.pin();
        let nonce = get(&fixture.nonce_ref());
        let output = fixture.run().unwrap();
        let summary = &output["spending_summary"];
        assert_eq!(summary["authority_status"], "verified");
        assert_eq!(summary["sequence"], 7);
        assert_eq!(summary["fee_cap_status"], "signed");
        assert_eq!(
            summary["contract_transfer_fee_cap"],
            serde_json::json!({
                "configured_stroops": null, "effective_stroops": null, "status": "required"
            })
        );
        assert_eq!(check_of(&output, "fee_cap").0, "passed");
        assert!(fixture.preview.borrow().is_empty());
        assert_eq!(persisted(&fixture), before);
        assert_eq!(fixture.pin(), pin);
        assert_eq!(get(&fixture.nonce_ref()), nonce);

        assert!(output["total_budget_usage"].is_null(), "{output}");

        // An earlier build's history and committed total rows are read
        // without a retirement, a sweep, or any other write.
        let store = PersistedWindowStore::at_path(fixture.window.clone());
        use stellar_agent_network::policy_state::store::total_intent_test_helpers::{
            EARLIER_BUILD_VERSION, TOTAL_INTENTS_VERSION, seal_total_rows,
        };
        for (version, epoch) in [
            (EARLIER_BUILD_VERSION, None),
            (TOTAL_INTENTS_VERSION, Some([7; 32])),
        ] {
            seal_total_rows(
                &store,
                &fixture.profile,
                version,
                None,
                &[(1, "total:native", 6, epoch)],
            );
            let before = persisted(&fixture);
            let output = fixture.run().unwrap();
            assert_eq!(output["spending_summary"]["authority_status"], "verified");
            assert!(output["total_budget_usage"].is_null(), "{output}");
            assert!(fixture.preview.borrow().is_empty());
            assert_eq!(persisted(&fixture), before, "version {version}");
            assert_eq!(fixture.pin(), pin);
            assert_eq!(get(&fixture.nonce_ref()), nonce);
        }
        let before = persisted(&fixture);

        fixture.args.check = false;
        fixture.args.state = true;
        assert_eq!(fixture.run().unwrap()["state"], "enabled");
        assert!(fixture.preview.borrow().is_empty());
        assert_eq!(persisted(&fixture), before);
    }

    /// A body whose verified load fails is summarized as `unavailable`, and
    /// a file that yields no signed body as `null`.
    #[test]
    #[serial]
    fn enable_unverified_never_labeled_verified() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.signed_body(7);
        fixture.args.check = true;
        fixture.put_pin(9);
        let output = fixture.run().unwrap();
        assert_eq!(check_of(&output, "verified_policy").0, "failed");
        assert_eq!(
            output["spending_summary"]["authority_status"],
            "unavailable"
        );
        assert_eq!(output["spending_summary"]["sequence"], 7);
        assert_eq!(
            output["spending_summary"]["contract_transfer_fee_cap"]["status"],
            "unavailable"
        );

        let raw = std::fs::read_to_string(fixture.path()).unwrap();
        let unsigned = raw.split("\n[signature]").next().unwrap().to_owned();
        std::fs::write(fixture.path(), unsigned).unwrap();
        let output = fixture.run().unwrap();
        assert_eq!(check_of(&output, "verified_policy").0, "failed");
        assert!(output["spending_summary"].is_null(), "{output}");
    }

    /// The ceremony previews the rebound body: the signature it requires,
    /// the fee cap the rewrite signs, and no plan; the result repeats it.
    #[test]
    #[serial]
    fn enable_preview_shows_bound_body() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let result = fixture.run().unwrap();
        let text = String::from_utf8(fixture.preview.borrow().clone()).unwrap();
        assert_eq!(text.lines().count(), 1, "{text}");
        let preview: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(preview["phase"], "before_write");
        assert!(preview.get("plan").is_none(), "{preview}");
        let summary = &preview["spending_summary"];
        assert_eq!(summary["authority_status"], "requires_signature");
        assert_eq!(summary["fee_cap_status"], "planned");
        let rewritten = std::fs::read_to_string(fixture.path())
            .unwrap()
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        let fee = rewritten["mainnet"]["classic_max_fee_per_op_stroops"]
            .as_integer()
            .unwrap();
        assert_eq!(
            fee,
            i64::from(super::super::PROVISIONING_CLASSIC_FEE_CAP_STROOPS)
        );
        assert_eq!(summary["classic_max_fee_per_op_stroops"], fee);
        assert_eq!(result["spending_summary"], *summary);
        assert_eq!(preview["window_state"], "no_history");
        assert_eq!(result["window_state"], "no_history");
    }

    /// A pin names the sequence signing builds on, so a body nobody signed yet
    /// is summarized too, and one whose sequence signing refuses stops here.
    #[test]
    #[serial]
    fn a_pinned_installation_previews_an_unsigned_body() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.args.rotate = true;
        let output = fixture.run().unwrap();
        assert_eq!(output["spending_summary"]["sequence"], 2, "{output}");

        let raw = std::fs::read_to_string(fixture.path()).unwrap();
        let mut body = raw.parse::<toml_edit::DocumentMut>().unwrap();
        body.remove("signature");
        body["sequence"] = toml_edit::value(0);
        std::fs::write(fixture.path(), body.to_string()).unwrap();
        fixture.preview.borrow_mut().clear();
        let before = wallet_state(&fixture);
        let (code, detail) = fixture.run().unwrap_err();
        assert_eq!(code, "profile.enable_protections_precondition");
        assert_eq!(detail, "policy_file: the sequence must be in 1..=i64::MAX");
        assert!(fixture.preview.borrow().is_empty());
        assert_eq!(wallet_state(&fixture), before);
    }

    /// A pin whose lock file is missing cannot be read, so a first enablement
    /// refuses before a preview that would name another sequence, and writes
    /// nothing.
    #[test]
    #[serial]
    fn a_first_enablement_refuses_a_pin_without_its_lock_file_before_the_preview() {
        use stellar_agent_core::policy::state_lock::window_lock_path;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        fixture.put_pin(5);
        std::fs::remove_file(window_lock_path(
            &fixture.window,
            &fixture.profile.policy_window_state_key_id,
        ))
        .unwrap();
        let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
            &fixture.profile.policy_window_state_key_id,
        );
        let stored_pin = get(&pin);
        assert!(stored_pin.is_some());
        let before = wallet_state(&fixture);
        assert_eq!(
            fixture.run().unwrap_err(),
            ("policy.pin_absent", missing_pin_lock_detail("operator"))
        );
        assert!(fixture.preview.borrow().is_empty());
        assert_eq!(wallet_state(&fixture), before);
        assert_eq!(get(&pin), stored_pin);
    }

    /// The preview summarizes the bytes `sign-policy` signs from the rebound
    /// body. With the pin the ceremony leaves, signing prepares exactly the
    /// previewed body, and the previewed summary equals the summary of the
    /// signed bytes field by field. A rotation of a bound body is signed
    /// without an edit, so its written body is signed as it stands.
    #[test]
    #[serial]
    fn enable_preview_is_the_signed_body() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        let first: serde_json::Value = serde_json::from_slice(&fixture.preview.borrow()).unwrap();
        // The installed body holds sequence 1; signing assigns 2.
        assert_eq!(first["spending_summary"]["sequence"], 2);

        fixture.sign_rewritten_and_verify(2);
        fixture.args.rotate = true;
        fixture.preview.borrow_mut().clear();
        fixture.run().unwrap();
        let shown: serde_json::Value = serde_json::from_slice(&fixture.preview.borrow()).unwrap();
        let written = std::fs::read_to_string(fixture.path()).unwrap();
        let PinState::Present(pin) = fixture.pin() else {
            panic!("the ceremony leaves a pin");
        };
        let signed = super::super::sign_policy::prepare_policy(
            &written,
            &fixture.profile,
            "operator",
            &fixture.path(),
            &fixture.window,
            None,
        )
        .unwrap();
        assert_eq!(
            signing_body(&parse_policy_body(&written).unwrap(), Some(pin.sequence()))
                .unwrap()
                .to_string(),
            signed.raw
        );
        let summary = serde_json::to_value(summarize(
            &parse_policy_body(&signed.raw).unwrap(),
            &fixture.profile.network_passphrase,
            AuthorityStatus::RequiresSignature,
        ))
        .unwrap();
        let shown = shown["spending_summary"].as_object().unwrap();
        let summary = summary.as_object().unwrap();
        assert_eq!(
            shown.keys().collect::<Vec<_>>(),
            summary.keys().collect::<Vec<_>>()
        );
        for (field, value) in summary {
            assert_eq!(&shown[field], value, "{field}");
        }
        assert_eq!(shown["sequence"], 3);
    }

    /// A stderr writer that records, at each write and flush, whether the
    /// pin, the nonce, or the audit row exists yet.
    struct WriteWatch<'f> {
        fixture: &'f Fixture,
        seen: Vec<(bool, bool, bool)>,
    }

    impl WriteWatch<'_> {
        fn record(&mut self) {
            self.seen.push((
                matches!(self.fixture.pin(), PinState::Present(_)),
                get(&self.fixture.nonce_ref()).is_some(),
                self.fixture.dir.path().join("audit.jsonl").exists(),
            ));
        }
    }

    impl std::io::Write for WriteWatch<'_> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.record();
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.record();
            Ok(())
        }
    }

    /// The preview reaches stderr before the pin, the audit row, and the
    /// nonce exist.
    #[test]
    #[serial]
    fn enable_preview_precedes_pin_write() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        assert!(matches!(fixture.pin(), PinState::Absent));
        let mut watch = WriteWatch {
            fixture: &fixture,
            seen: Vec::new(),
        };
        fixture.run_into(&mut watch).unwrap();
        let seen = watch.seen;
        assert!(seen.len() >= 2, "{seen:?}");
        assert!(seen.iter().all(|s| *s == (false, false, false)), "{seen:?}");
        assert!(matches!(fixture.pin(), PinState::Present(_)));
        assert!(get(&fixture.nonce_ref()).is_some());
    }

    /// A preview that cannot be written refuses with its code before any
    /// write.
    #[test]
    #[serial]
    fn enable_preview_failure_prevents_writes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for writer in [render::FailingWriter::Write, render::FailingWriter::Flush] {
            let fixture = Fixture::new();
            let before = persisted(&fixture);
            let mut out = writer;
            let (code, detail) = fixture.run_into(&mut out).unwrap_err();
            assert_eq!(code, "profile.spending_preview_unwritable", "{writer:?}");
            assert!(detail.ends_with("; nothing was written"), "{detail}");
            assert_eq!(persisted(&fixture), before, "{writer:?}");
            assert!(matches!(fixture.pin(), PinState::Absent), "{writer:?}");
            assert!(get(&fixture.nonce_ref()).is_none(), "{writer:?}");
        }
    }

    /// A refusal after the preview carries it at `error.details.preview`;
    /// one before it carries none.
    #[test]
    #[serial]
    fn failure_envelope_carries_preview() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let (code, detail) = fixture
            .run_with(
                |_| Err(("audit.write_failed", "the audit row failed".into())),
                atomic_write_string,
            )
            .unwrap_err();
        let shown: serde_json::Value = serde_json::from_slice(&fixture.preview.borrow()).unwrap();
        let envelope = serde_json::to_value(failure_envelope(code, detail, Some(&shown))).unwrap();
        assert_eq!(envelope["error"]["code"], "audit.write_failed");
        assert_eq!(envelope["error"]["message"], "the audit row failed");
        assert_eq!(envelope["error"]["details"]["preview"], shown);
        assert_eq!(
            envelope["error"]["details"]["preview"]["spending_summary"]["authority_status"],
            "requires_signature"
        );
        let envelope = serde_json::to_value(failure_envelope(
            "profile.enable_protections_precondition",
            "nonce".into(),
            None,
        ))
        .unwrap();
        assert!(envelope["error"]["details"].is_null(), "{envelope}");
    }

    /// A full binding fills the preset fee cap when the body states none and
    /// keeps an authored one; a rotation of a bound body leaves the fee alone.
    #[test]
    #[serial]
    fn enablement_fills_absent_fee_keeps_authored() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fee = |rewritten: &str| {
            rewritten.parse::<toml_edit::DocumentMut>().unwrap()["mainnet"]
                .get("classic_max_fee_per_op_stroops")
                .and_then(toml_edit::Item::as_integer)
        };
        let digest = "0".repeat(64);
        let unbound = "version = 2\nscope = \"profile:operator\"\nsequence = 1\n";
        let authored = format!("{unbound}\n[mainnet]\nclassic_max_fee_per_op_stroops = 500\n");
        let bound = format!(
            "{unbound}\n[mainnet]\nprofile = \"operator\"\nendpoint_host = \"rpc.example.invalid\"\n\
             oracle_host = \"oracle.example.invalid\"\ninstallation_nonce_sha256 = \"{}\"\n",
            "1".repeat(64)
        );
        let rewrite = |raw: &str, rotate: bool| {
            rewrite_policy(
                &raw.parse().unwrap(),
                "operator",
                "rpc.example.invalid",
                ORACLE,
                &digest,
                rotate,
            )
            .unwrap()
        };
        for rotate in [false, true] {
            assert_eq!(fee(&rewrite(unbound, rotate)), Some(10_000), "{rotate}");
        }
        assert_eq!(fee(&rewrite(&authored, false)), Some(500));
        let rotated = rewrite(&bound, true);
        assert_eq!(fee(&rotated), None);
        assert!(rotated.contains(&digest));
        assert_eq!(fee(&rewrite(&bound, false)), Some(10_000));

        let fixture = Fixture::new();
        fixture.run().unwrap();
        assert_eq!(
            fee(&std::fs::read_to_string(fixture.path()).unwrap()),
            Some(10_000)
        );
    }

    #[test]
    #[serial]
    fn contract_fee_rewrite_preserves_values_on_every_path() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fixture = Fixture::new();
        fixture.run().unwrap();
        let installed = std::fs::read_to_string(fixture.path()).unwrap();
        let installed = installed.parse::<toml_edit::DocumentMut>().unwrap();
        let host = installed["mainnet"]["endpoint_host"].as_str().unwrap();
        for bound in [false, true] {
            for rotate in [false, true] {
                for cap in [None, Some(0), Some(17), Some(i64::from(u32::MAX))] {
                    let mut body = installed.clone();
                    if !bound {
                        body.remove("mainnet");
                    }
                    body.remove("contract_transfer_max_fee_stroops");
                    if let Some(value) = cap {
                        body["contract_transfer_max_fee_stroops"] = toml_edit::value(value);
                    }
                    let rewritten =
                        rewrite_policy(&body, "operator", host, ORACLE, &"2".repeat(64), rotate)
                            .unwrap();
                    let parsed = rewritten.parse::<toml_edit::DocumentMut>().unwrap();
                    assert_eq!(
                        parsed
                            .get("contract_transfer_max_fee_stroops")
                            .and_then(toml_edit::Item::as_integer),
                        cap.or(Some(1_000_000)),
                        "bound={bound}, rotate={rotate}"
                    );
                    assert_eq!(
                        rewrite_policy(&parsed, "operator", host, ORACLE, &"2".repeat(64), rotate)
                            .unwrap(),
                        rewritten
                    );
                }
                for invalid in ["-1", "4294967296", "\"100\"", "1.5"] {
                    let mut body = installed.clone();
                    if !bound {
                        body.remove("mainnet");
                    }
                    body.remove("contract_transfer_max_fee_stroops");
                    let body = format!("contract_transfer_max_fee_stroops = {invalid}\n{body}");
                    assert_eq!(
                        rewrite_policy(
                            &body.parse().unwrap(),
                            "operator",
                            host,
                            ORACLE,
                            &"2".repeat(64),
                            rotate
                        )
                        .unwrap_err()
                        .0,
                        "profile.enable_protections_precondition"
                    );
                }
            }
        }
    }

    #[test]
    #[serial]
    fn contract_fee_rewrite_requires_signing_after_restart() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        let verified = fixture.sign_rewritten_and_verify(2);
        assert_eq!(
            verified.contract_transfer_max_fee_stroops(),
            Some(1_000_000)
        );
        fixture.args.rotate = true;
        fixture.run().unwrap();
        let public = fixture.owner.verifying_key().to_bytes();
        let load = PolicyLoad {
            path: &fixture.path(),
            profile: &fixture.profile,
            profile_name: "operator",
            owner_pubkey: &public,
            owner_source: OwnerKeySource::Keyring,
            window_path: &fixture.window,
        };
        for _ in 0..2 {
            assert!(matches!(
                load_verified_policy(&load, PolicyStateStore::new(), PinMode::CompareOnly),
                Err(PolicyError::OwnerSignatureInvalid { .. })
            ));
        }
        assert_eq!(
            fixture
                .sign_rewritten_and_verify(3)
                .contract_transfer_max_fee_stroops(),
            Some(1_000_000)
        );
    }

    #[test]
    #[serial]
    fn contract_fee_mainnet_report_tracks_verified_bytes() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fixture = Fixture::new();
        let rewritten = fixture.run().unwrap();
        assert_eq!(
            rewritten["spending_summary"]["contract_transfer_fee_cap"],
            serde_json::json!({
                "configured_stroops": 1_000_000, "effective_stroops": null, "status": "requires_signature"
            })
        );
        fixture.sign_rewritten_and_verify(2);
        fixture.args.check = true;
        let before = persisted(&fixture);
        let output = fixture.run().unwrap();
        assert_eq!(
            output["spending_summary"]["contract_transfer_fee_cap"],
            serde_json::json!({
                "configured_stroops": 1_000_000, "effective_stroops": 1_000_000, "status": "verified"
            })
        );
        assert_eq!(persisted(&fixture), before);
        let signed = std::fs::read_to_string(fixture.path()).unwrap();
        std::fs::write(
            fixture.path(),
            signed.replace(
                "contract_transfer_max_fee_stroops = 1000000",
                "contract_transfer_max_fee_stroops = 0",
            ),
        )
        .unwrap();
        let altered = fixture.run().unwrap();
        assert_eq!(check_of(&altered, "verified_policy").0, "failed");
        assert!(altered["spending_summary"].is_null());
        fixture.sign_rewritten_and_verify(3);
        let output = fixture.run().unwrap();
        assert_eq!(
            output["spending_summary"]["contract_transfer_fee_cap"],
            serde_json::json!({
                "configured_stroops": 0, "effective_stroops": 0, "status": "verified"
            })
        );
    }

    fn unbound_body(remote: bool) -> String {
        let raw = if remote {
            include_str!(
                "../../../../stellar-agent-core/tests/fixtures/policy-v2-remote-approval.toml"
            )
        } else {
            FULL
        };
        let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
        let table = doc["mainnet"].as_table_like_mut().unwrap();
        for field in [
            "profile",
            "endpoint_host",
            "oracle_host",
            "installation_nonce_sha256",
        ] {
            table.remove(field);
        }
        doc.to_string()
    }

    fn persisted(fixture: &Fixture) -> Vec<(std::path::PathBuf, Vec<u8>)> {
        fixture
            .listing()
            .into_iter()
            .filter(|path| fixture.dir.path().join(path).is_file())
            .map(|path| {
                let bytes = std::fs::read(fixture.dir.path().join(&path)).unwrap();
                (path, bytes)
            })
            .collect()
    }

    #[test]
    #[serial]
    fn state_envelope_and_exit_codes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use clap::Parser;
        #[derive(Debug, Parser)]
        struct Command {
            #[command(flatten)]
            args: EnableProtectionsArgs,
        }
        for conflict in ["--check", "--rotate"] {
            assert_eq!(
                Command::try_parse_from(["command", "--state", conflict])
                    .unwrap_err()
                    .kind(),
                clap::error::ErrorKind::ArgumentConflict
            );
        }
        for (state, status) in [("absent", 3), ("enabled", 0), ("unreadable", 1)] {
            let mut fixture = Fixture::new();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
            fixture.profile.oracle_provider_url = None;
            fixture.profile.providers.as_mut().unwrap().oracle = None;
            fixture.profile.policy.engine = PolicyEngineKind::Noop;
            loader::save_to_dir(
                "operator",
                &fixture.profile,
                &fixture.dir.path().join("profiles"),
            )
            .unwrap();
            let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
                &fixture.profile.policy_window_state_key_id,
            );
            let owner = KeyringEntryRef::default_owner_key("operator");
            let forbid_pin = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let pin_probe = forbid_pin.clone();
            keyring_mock::install_with_read_hooks(vec![
                keyring_mock::ReadHook::new(
                    &pin.service,
                    &pin.account,
                    Arc::new(move || {
                        assert!(
                            !pin_probe.load(std::sync::atomic::Ordering::SeqCst),
                            "state reads a pin"
                        )
                    }),
                ),
                keyring_mock::ReadHook::new(
                    &owner.service,
                    &owner.account,
                    Arc::new(|| panic!("state reads an owner")),
                ),
            ])
            .unwrap();
            put(&pin, "unchanged-pin");
            std::fs::write(fixture.path(), "unparseable policy").unwrap();
            std::fs::write(fixture.dir.path().join("audit.jsonl"), "unchanged-audit").unwrap();
            if state != "absent" {
                put(&fixture.nonce_ref(), "unchanged-nonce");
            }
            let before = persisted(&fixture);
            let listing = fixture.listing();
            fixture.args.state = true;
            if state == "unreadable" {
                let coordinate = fixture.nonce_ref();
                keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account)
                    .unwrap();
            }
            render::take_rendered_for_test();
            assert_eq!(run_with_keyring(&fixture.args, || Ok(())), status);
            let mut output = render::take_rendered_for_test();
            assert_eq!(output.len(), 1);
            output[0]["request_id"] = "fixed-id".into();
            let mut data = serde_json::json!({
                "profile": "operator", "state": state,
                "nonce_entry": {"service": "stellar-agent-policy-window-operator", "account": "default-mainnet-enablement"},
            });
            if state == "unreadable" {
                data["code"] = "profile.protections_enablement_invalid".into();
            }
            assert_eq!(
                output[0],
                serde_json::to_value(Envelope::ok_with_request_id(data, "fixed-id".into()))
                    .unwrap()
            );
            forbid_pin.store(false, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(get(&pin).as_deref(), Some("unchanged-pin"));
            forbid_pin.store(true, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(persisted(&fixture), before);
            assert_eq!(fixture.listing(), listing);
            assert_eq!(
                get(&fixture.nonce_ref()),
                (state != "absent").then(|| "unchanged-nonce".to_owned())
            );
            render::take_rendered_for_test();
            assert_eq!(
                run_with_keyring(&fixture.args, || Err(
                    stellar_agent_core::error::ValidationError::ProtectionsEnablementInvalid {
                        binding: "nonce"
                    }
                    .into()
                )),
                1
            );
            let output = render::take_rendered_for_test();
            assert_eq!(output[0]["ok"], false);
            assert_eq!(
                output[0]["error"]["code"],
                "profile.enable_protections_precondition"
            );
            assert!(output[0].get("data").is_none());
            fixture.args.profile = Some("missing-profile".into());
            let mut failures = Vec::new();
            for state in [false, true] {
                fixture.args.state = state;
                render::take_rendered_for_test();
                assert_eq!(
                    run_with_keyring(&fixture.args, || panic!(
                        "profile load must precede initialization"
                    )),
                    1
                );
                let mut rendered = render::take_rendered_for_test().remove(0);
                rendered["request_id"] = "fixed-id".into();
                assert_eq!(rendered["ok"], false);
                assert_eq!(
                    rendered["error"]["code"],
                    "profile.enable_protections_precondition"
                );
                failures.push(rendered);
            }
            assert_eq!(failures[0], failures[1]);
            fixture.args.profile = Some("operator".into());
            fixture.args.state = true;
            fixture.profile.policy_window_state_key_id =
                KeyringEntryRef::new("configured-window", "configured");
            if state != "absent" {
                put(&fixture.nonce_ref(), "configured-nonce");
            }
            if state == "unreadable" {
                let coordinate = fixture.nonce_ref();
                keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account)
                    .unwrap();
            }
            let result = fixture.run_with(
                |_| panic!("state emits audit"),
                |_, _| panic!("state writes policy"),
            );
            assert_eq!(exit_code(&result), status);
            let output = result.unwrap();
            assert_eq!(output["state"], state);
            assert_eq!(
                output["nonce_entry"],
                serde_json::json!({"service": "configured-window", "account": "configured-mainnet-enablement"})
            );
            assert_eq!(persisted(&fixture), before);
            assert_eq!(
                get(&fixture.nonce_ref()),
                (state != "absent").then(|| "configured-nonce".to_owned())
            );
        }
    }

    #[tokio::test]
    #[serial]
    async fn initial_pin_accepts_binding_free_body() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
        let mut profile = fixture.profile.clone();
        profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
        std::fs::write(fixture.path(), unbound_body(false)).unwrap();
        let (status, output) =
            super::super::sign_policy::tests::native_sign(&profile, &fixture.path(), false).await;
        assert_eq!(status, 0, "{output}");
        let signed = std::fs::read_to_string(fixture.path()).unwrap();
        let canonical =
            stellar_agent_core::policy::v1::canonical::canonical_bytes(&signed).unwrap();
        let expected = Pin::new(
            8,
            stellar_agent_core::policy::v1::signature::digest(&canonical),
            fixture.owner.verifying_key().to_bytes(),
        )
        .unwrap();
        assert!(
            stellar_agent_core::policy::v1::verified::validate_profile_body(
                &signed.parse().unwrap(),
                &profile
            )
            .is_err()
        );
        let load = PolicyLoad {
            path: &fixture.path(),
            profile: &profile,
            profile_name: "operator",
            owner_pubkey: &fixture.owner.verifying_key().to_bytes(),
            owner_source: OwnerKeySource::Keyring,
            window_path: &fixture.window,
        };
        assert!(
            load_verified_policy(&load, PolicyStateStore::new(), PinMode::CompareOnly).is_err()
        );
        fixture.run().unwrap();
        assert_eq!(fixture.pin(), PinState::Present(expected));
        let before = fixture.pin();
        std::fs::write(fixture.path(), "invalid policy").unwrap();
        ensure_policy_pin(
            "operator",
            &fixture.profile,
            &fixture.path(),
            &fixture.window,
            &toml_edit::DocumentMut::new(),
        )
        .unwrap();
        assert_eq!(fixture.pin(), before);
        assert_eq!(
            std::fs::read_to_string(fixture.path()).unwrap(),
            "invalid policy"
        );
    }

    #[test]
    #[serial]
    fn initial_pin_verifies_signature_sequence_and_owner() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for defect in [
            "unsigned",
            "tampered",
            "wrong-owner",
            "v1",
            "missing-sequence",
            "zero",
            "negative",
        ] {
            let fixture = Fixture::new();
            let mut doc = unbound_body(false)
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            match defect {
                "v1" => {
                    doc.remove("mainnet");
                    doc.remove("sequence");
                    doc["version"] = toml_edit::value(1);
                }
                "zero" => doc["sequence"] = toml_edit::value(0),
                "negative" => doc["sequence"] = toml_edit::value(-1),
                _ => (),
            }
            fixture.sign(&doc.to_string());
            match defect {
                "missing-sequence" => {
                    let mut signed = std::fs::read_to_string(fixture.path())
                        .unwrap()
                        .parse::<toml_edit::DocumentMut>()
                        .unwrap();
                    signed.remove("sequence");
                    std::fs::write(fixture.path(), signed.to_string()).unwrap();
                }
                "unsigned" => std::fs::write(fixture.path(), doc.to_string()).unwrap(),
                "tampered" => {
                    let raw = std::fs::read_to_string(fixture.path())
                        .unwrap()
                        .replace("review", "altered");
                    std::fs::write(fixture.path(), raw).unwrap();
                }
                "wrong-owner" => {
                    let other = SigningKey::from_bytes(&[12; 32]);
                    put(
                        &KeyringEntryRef::default_owner_key("operator"),
                        &stellar_strkey::ed25519::PublicKey(other.verifying_key().to_bytes())
                            .to_string(),
                    );
                    put(
                        &signer_identity_entry_ref(&fixture.profile.mcp_signer_default),
                        &SignerIdentityRecord::signed_for_test(
                            [2; 32],
                            "operator",
                            &fixture.profile,
                            &other,
                        )
                        .render()
                        .unwrap(),
                    );
                }
                _ => (),
            }
            let before = std::fs::read(fixture.path()).unwrap();
            let error = fixture.run().unwrap_err();
            let expected = match defect {
                "tampered" | "wrong-owner" => "policy.owner_signature_invalid",
                "v1" => "profile.enable_protections_precondition",
                _ => "policy.policy_file_parse_failed",
            };
            assert_eq!(error.0, expected, "{defect}: {error:?}");
            assert_eq!(std::fs::read(fixture.path()).unwrap(), before);
            assert_eq!(fixture.pin(), PinState::Absent);
            assert!(get(&fixture.nonce_ref()).is_none());
            assert!(!fixture.dir.path().join("audit.jsonl").exists());
        }
    }

    #[test]
    #[serial]
    fn initial_pin_loader_refuses_v1_and_nonpositive_sequence() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::verified::pin_provisioning_policy;

        for defect in ["v1", "zero", "negative"] {
            let fixture = Fixture::new();
            let mut body = unbound_body(false)
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            match defect {
                "v1" => {
                    body.remove("mainnet");
                    body.remove("sequence");
                    body["version"] = toml_edit::value(1);
                }
                "zero" => body["sequence"] = toml_edit::value(0),
                "negative" => body["sequence"] = toml_edit::value(-1),
                _ => unreachable!(),
            }
            fixture.sign(&body.to_string());
            let bytes = std::fs::read_to_string(fixture.path()).unwrap();
            let error = pin_provisioning_policy(
                &PolicyLoad {
                    path: &fixture.path(),
                    profile: &fixture.profile,
                    profile_name: "operator",
                    owner_pubkey: &fixture.owner.verifying_key().to_bytes(),
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &fixture.window,
                },
                &bytes.parse().unwrap(),
            )
            .unwrap_err();
            assert_eq!(error.wire_code(), "policy.policy_file_parse_failed");
            assert!(
                error.to_string().contains(if defect == "v1" {
                    "initial pin requires a v2 policy"
                } else {
                    "v2 sequence must be an integer in 1..=i64::MAX"
                }),
                "{defect}: {error}"
            );
            assert_eq!(fixture.pin(), PinState::Absent);
            assert_eq!(std::fs::read_to_string(fixture.path()).unwrap(), bytes);
        }
    }

    #[test]
    #[serial]
    fn unsigned_v1_reports_signature_error_before_version_refusal() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let mut body = unbound_body(false)
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        body.remove("mainnet");
        body.remove("sequence");
        body["version"] = toml_edit::value(1);
        let bytes = body.to_string();
        std::fs::write(fixture.path(), &bytes).unwrap();
        let error = fixture.run().unwrap_err();
        assert_eq!(error.0, "policy.policy_file_parse_failed");
        assert!(error.1.contains("no `[signature]` table"), "{error:?}");
        assert_eq!(fixture.pin(), PinState::Absent);
        assert_eq!(std::fs::read_to_string(fixture.path()).unwrap(), bytes);
        assert!(get(&fixture.nonce_ref()).is_none());
        assert!(!fixture.dir.path().join("audit.jsonl").exists());
    }

    #[test]
    #[serial]
    fn initial_pin_uses_the_supplied_body() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        fixture.sign(&unbound_body(false));
        let raw = std::fs::read_to_string(fixture.path()).unwrap();
        let body = raw.parse().unwrap();
        let canonical = stellar_agent_core::policy::v1::canonical::canonical_bytes(&raw).unwrap();
        std::fs::write(fixture.path(), "invalid policy").unwrap();
        ensure_policy_pin(
            "operator",
            &fixture.profile,
            &fixture.path(),
            &fixture.window,
            &body,
        )
        .unwrap();
        assert_eq!(
            fixture.pin(),
            PinState::Present(
                Pin::new(
                    7,
                    stellar_agent_core::policy::v1::signature::digest(&canonical),
                    fixture.owner.verifying_key().to_bytes(),
                )
                .unwrap()
            )
        );
        assert_eq!(
            std::fs::read_to_string(fixture.path()).unwrap(),
            "invalid policy"
        );
        assert!(get(&fixture.nonce_ref()).is_none());
        assert!(!fixture.dir.path().join("audit.jsonl").exists());
    }

    #[tokio::test]
    #[serial]
    async fn partial_binding_fields_refuse() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fields = [
            "profile",
            "endpoint_host",
            "oracle_host",
            "installation_nonce_sha256",
        ];
        for mask in 1_u8..15 {
            for nonce in ["absent", "present", "unreadable"] {
                let present = nonce == "present";
                let fixture = Fixture::new();
                let _home =
                    stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
                let mut doc = FULL.parse::<toml_edit::DocumentMut>().unwrap();
                for (index, field) in fields.iter().enumerate() {
                    if mask & (1 << index) == 0 {
                        doc["mainnet"].as_table_like_mut().unwrap().remove(field);
                    }
                }
                let strict = stellar_agent_core::policy::v1::verified::validate_profile_body(
                    &doc,
                    &fixture.profile,
                )
                .unwrap_err();
                let body = doc.to_string();
                std::fs::write(fixture.path(), &body).unwrap();
                if present {
                    put(&fixture.nonce_ref(), "fixture-nonce");
                }
                if nonce == "unreadable" {
                    let coordinate = fixture.nonce_ref();
                    keyring_mock::inject_no_logon_session(&coordinate.service, &coordinate.account)
                        .unwrap();
                }
                let (status, output) = super::super::sign_policy::tests::native_sign(
                    &fixture.profile,
                    &fixture.path(),
                    false,
                )
                .await;
                assert_eq!(status, 1);
                assert_eq!(output["error"]["code"], strict.wire_code());
                assert!(
                    output["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains(&strict.to_string())
                );
                assert_eq!(std::fs::read_to_string(fixture.path()).unwrap(), body);
                assert_eq!(fixture.pin(), PinState::Absent);
                fixture.sign(&body);
                let signed = std::fs::read(fixture.path()).unwrap();
                let error = ensure_policy_pin(
                    "operator",
                    &fixture.profile,
                    &fixture.path(),
                    &fixture.window,
                    &std::str::from_utf8(&signed).unwrap().parse().unwrap(),
                )
                .unwrap_err();
                assert_eq!(error.0, strict.wire_code());
                assert_eq!(error.1, strict.to_string());
                assert_eq!(std::fs::read(fixture.path()).unwrap(), signed);
                assert_eq!(fixture.pin(), PinState::Absent);
                assert_eq!(
                    get(&fixture.nonce_ref()),
                    present.then(|| "fixture-nonce".to_owned())
                );
                assert!(!fixture.dir.path().join("audit.jsonl").exists());
            }
        }
    }

    #[tokio::test]
    #[serial]
    async fn provisioning_nonbinding_checks_remain_strict() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for defect in [
            "scope",
            "keys",
            "fee",
            "credentials",
            "ttl",
            "thresholds",
            "origin",
            "certificate",
            "minimum",
        ] {
            let fixture = Fixture::new();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
            let mut doc = unbound_body(false)
                .parse::<toml_edit::DocumentMut>()
                .unwrap();
            match defect {
                "scope" => doc["scope"] = toml_edit::value("profile:other"),
                "keys" => doc["mainnet"]["unknown"] = toml_edit::value(true),
                "fee" => doc["mainnet"]["classic_max_fee_per_op_stroops"] = toml_edit::value(-1),
                "credentials" => {
                    doc["mainnet"]
                        .as_table_like_mut()
                        .unwrap()
                        .remove("approval_credentials");
                }
                "ttl" => doc["mainnet"]["authorization_ttl_seconds"] = toml_edit::value(-1),
                "thresholds" => {
                    doc["mainnet"]["cross_check_thresholds"]["native"] = toml_edit::value("-1")
                }
                "origin" => {
                    doc["mainnet"]["approval_origin"] =
                        toml_edit::value("http://approve.example.invalid")
                }
                "certificate" => {
                    doc["mainnet"]["approval_cert_spki_sha256"] = toml_edit::value("invalid-pin")
                }
                "minimum" => {
                    doc["rules"]
                        .as_array_of_tables_mut()
                        .unwrap()
                        .get_mut(0)
                        .unwrap()["ttl_secs"] = toml_edit::value(86401)
                }
                _ => unreachable!(),
            }
            let body = doc.to_string();
            let core_code = match defect {
                "credentials" | "fee" | "ttl" | "thresholds" | "minimum" => {
                    "policy.protected_minimum_unmet"
                }
                _ => "policy.policy_file_parse_failed",
            };
            let signing_code = match defect {
                "scope" | "origin" | "certificate" => "sign_policy.policy_body_invalid",
                "keys" => "sign_policy.canonicalization_failed",
                _ => core_code,
            };
            let mut profile = fixture.profile.clone();
            profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
            std::fs::write(fixture.path(), &body).unwrap();
            let (status, output) =
                super::super::sign_policy::tests::native_sign(&profile, &fixture.path(), false)
                    .await;
            assert_eq!(status, 1, "{defect}: {output}");
            assert_eq!(output["error"]["code"], signing_code, "{defect}: {output}");
            assert_eq!(std::fs::read_to_string(fixture.path()).unwrap(), body);
            assert_eq!(fixture.pin(), PinState::Absent);
            if defect == "keys" {
                std::fs::write(
                    fixture.path(),
                    format!(
                        "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                        stellar_strkey::ed25519::PublicKey(
                            fixture.owner.verifying_key().to_bytes()
                        ),
                        "00".repeat(64)
                    ),
                )
                .unwrap();
            } else {
                fixture.sign(&body);
            }
            let signed = std::fs::read(fixture.path()).unwrap();
            let result = fixture.run();
            assert_eq!(result.unwrap_err().0, core_code, "{defect}");
            assert_eq!(std::fs::read(fixture.path()).unwrap(), signed);
            assert_eq!(fixture.pin(), PinState::Absent);
            assert!(get(&fixture.nonce_ref()).is_none());
            assert!(!fixture.dir.path().join("audit.jsonl").exists());
        }
    }

    #[test]
    #[serial]
    fn initial_pin_concurrent_pin_returns_unchanged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::atomic::{AtomicBool, Ordering};
        let profile = Fixture::profile();
        let owner_coordinate = KeyringEntryRef::default_owner_key("operator");
        let hook_path = Arc::new(Mutex::new(None::<std::path::PathBuf>));
        let hook_path_copy = hook_path.clone();
        let armed = Arc::new(AtomicBool::new(false));
        let hook_armed = armed.clone();
        let hook_profile = profile.clone();
        let concurrent = Pin::new(12, [12; 32], [12; 32]).unwrap();
        let hook_pin = concurrent.clone();
        keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
            &owner_coordinate.service,
            &owner_coordinate.account,
            Arc::new(move || {
                if hook_armed.swap(false, Ordering::SeqCst) {
                    let path = hook_path_copy.lock().unwrap().clone().unwrap();
                    let lock = WindowStoreLock::acquire_for(
                        &path,
                        &hook_profile.policy_window_state_key_id,
                    )
                    .unwrap();
                    pin::write_for_test(
                        &lock,
                        &PinScope::for_profile(&path, &hook_profile),
                        &hook_pin,
                    )
                    .unwrap();
                }
            }),
        )])
        .unwrap();
        let fixture = Fixture::seeded(profile);
        fixture.sign(&unbound_body(false));
        let mut other_profile = fixture.profile.clone();
        other_profile.policy_window_state_key_id =
            KeyringEntryRef::default_policy_window_state_key("other");
        let other_window = fixture.dir.path().join("other.window");
        let other_pin = Pin::new(4, [4; 32], [4; 32]).unwrap();
        let other_lock =
            WindowStoreLock::acquire_for(&other_window, &other_profile.policy_window_state_key_id)
                .unwrap();
        pin::write_for_test(
            &other_lock,
            &PinScope::for_profile(&other_window, &other_profile),
            &other_pin,
        )
        .unwrap();
        drop(other_lock);
        *hook_path.lock().unwrap() = Some(fixture.window.clone());
        armed.store(true, Ordering::SeqCst);
        let bytes = std::fs::read(fixture.path()).unwrap();
        ensure_policy_pin(
            "operator",
            &fixture.profile,
            &fixture.path(),
            &fixture.window,
            &std::str::from_utf8(&bytes).unwrap().parse().unwrap(),
        )
        .unwrap();
        assert!(!armed.load(Ordering::SeqCst));
        assert_eq!(fixture.pin(), PinState::Present(concurrent.clone()));
        assert_eq!(
            read_pin_without_creating(&other_window, &other_profile).unwrap(),
            PinState::Present(other_pin.clone())
        );
        assert_eq!(std::fs::read(fixture.path()).unwrap(), bytes);
        assert!(get(&fixture.nonce_ref()).is_none());
        assert!(!fixture.dir.path().join("audit.jsonl").exists());
        fixture.run().unwrap();
        assert_eq!(fixture.pin(), PinState::Present(concurrent));
        assert_eq!(
            read_pin_without_creating(&other_window, &other_profile).unwrap(),
            PinState::Present(other_pin)
        );
        assert!(get(&fixture.nonce_ref()).is_some());
    }

    #[test]
    #[serial]
    fn initial_pin_nonce_guard_holds_the_lock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::atomic::{AtomicUsize, Ordering};
        for unreadable in [false, true] {
            let profile = Fixture::profile();
            let coordinate = protections_enablement_entry_ref(&profile.policy_window_state_key_id);
            let hook_coordinate = coordinate.clone();
            let hook_profile = profile.clone();
            let hook_path = Arc::new(Mutex::new(None::<std::path::PathBuf>));
            let path_copy = hook_path.clone();
            let probes = Arc::new(AtomicUsize::new(0));
            let count = probes.clone();
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                &coordinate.service, &coordinate.account, Arc::new(move || {
                    if count.fetch_add(1, Ordering::SeqCst) == 2 {
                        let path = path_copy.lock().unwrap().clone().unwrap();
                        assert!(matches!(WindowStoreLock::acquire_for(&path, &hook_profile.policy_window_state_key_id),
                            Err(stellar_agent_core::policy::state_lock::StateLockError::WriterLocked)), "nonce recheck holds the state lock");
                        if unreadable {
                            keyring_mock::inject_no_logon_session(&hook_coordinate.service, &hook_coordinate.account).unwrap();
                        } else { put(&hook_coordinate, "concurrent-nonce"); }
                    }
                }),
            )]).unwrap();
            let fixture = Fixture::seeded(profile);
            *hook_path.lock().unwrap() = Some(fixture.window.clone());
            fixture.sign(&unbound_body(false));
            let bytes = std::fs::read(fixture.path()).unwrap();
            let error = fixture.run().unwrap_err();
            assert_eq!(probes.load(Ordering::SeqCst), 3);
            assert_eq!(
                error.0,
                if unreadable {
                    "policy.pin_unusable"
                } else {
                    "policy.pin_absent"
                }
            );
            assert_eq!(fixture.pin(), PinState::Absent);
            assert_eq!(std::fs::read(fixture.path()).unwrap(), bytes);
            assert!(!fixture.dir.path().join("audit.jsonl").exists());
        }
    }

    fn cycle_fixture() -> (Fixture, stellar_agent_test_support::StellarAgentHomeGuard) {
        native_cycle(Fixture::new())
    }

    /// Prepares `fixture` for the native signing command.
    fn native_cycle(
        mut fixture: Fixture,
    ) -> (Fixture, stellar_agent_test_support::StellarAgentHomeGuard) {
        let home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
        fixture.profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
        fixture.window =
            stellar_agent_core::profile::schema::default_policy_window_state_path_for("operator");
        (fixture, home)
    }

    fn protected_fixture() -> Fixture {
        keyring_mock::install().unwrap();
        let base = Fixture::profile();
        let profile = Profile::builder_testnet_named(
            "operator",
            &base.mcp_signer_default.service,
            &base.mcp_signer_default.account,
            &base.mcp_nonce_key_alias.service,
            &base.mcp_nonce_key_alias.account,
        )
        .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
        .rpc_url(base.rpc_url.clone())
        .oracle_provider_url(base.oracle_provider_url.clone())
        .primary_provider(base.providers.as_ref().unwrap().primary.clone())
        .oracle_provider(base.providers.as_ref().unwrap().oracle.clone())
        .build();
        let fixture = Fixture::seeded(profile);
        let mut body: toml_edit::DocumentMut = unbound_body(false)
            .replace("stellar:mainnet", "stellar:testnet")
            .parse()
            .unwrap();
        body["mainnet"]["chain"] = toml_edit::value("stellar:testnet");
        fixture.sign(&body.to_string());
        fixture
    }

    #[test]
    #[serial]
    fn protected_enablement_modes_admit_before_backend_effects() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for mode in ["enable", "rotate", "check", "state"] {
            let mut fixture = protected_fixture();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
            fixture.args.rotate = mode == "rotate";
            fixture.args.check = mode == "check";
            fixture.args.state = mode == "state";
            let initialized = std::cell::Cell::new(false);
            render::take_rendered_for_test();
            assert_eq!(
                run_with_keyring(&fixture.args, || {
                    initialized.set(true);
                    Err(stellar_agent_core::WalletError::Validation(
                        stellar_agent_core::ValidationError::ProtectionsEnablementInvalid {
                            binding: "test_backend",
                        },
                    ))
                }),
                1
            );
            assert!(
                initialized.get(),
                "{mode} must admit protected testnet before initializing"
            );
            assert!(
                render::take_rendered_for_test()[0]["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("test_backend")
            );
            let result = fixture.run().unwrap();
            if mode == "state" {
                assert_eq!(result["state"], "absent");
            }
            if mode == "check" || mode == "state" {
                assert!(result.get("next").is_none());
            }
            let path = fixture.dir.path().join("profiles/operator.toml");
            let mut stored: toml_edit::DocumentMut =
                std::fs::read_to_string(&path).unwrap().parse().unwrap();
            let original = stored.to_string();
            let path_for_hook = path.clone();
            let original_for_hook = original.clone();
            BEFORE_ADMISSION.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(move || {
                    let mut changed: toml_edit::DocumentMut = original_for_hook.parse().unwrap();
                    changed["protections"] = toml_edit::value("standard");
                    changed["version"] = toml_edit::value(2);
                    std::fs::write(path_for_hook, changed.to_string()).unwrap();
                }))
            });
            render::take_rendered_for_test();
            initialized.set(false);
            assert_eq!(
                run_with_keyring(&fixture.args, || {
                    initialized.set(true);
                    Ok(())
                }),
                1
            );
            assert!(!initialized.get(), "scope drift initialized backend");
            assert!(
                render::take_rendered_for_test()[0]["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("stored and supplied protection requirements differ")
            );
            std::fs::write(&path, &original).unwrap();
            stored["policy_owner_key_id"]["service"] =
                toml_edit::value(KeyringEntryRef::default_owner_key("foreign").service);
            std::fs::write(&path, stored.to_string()).unwrap();
            let before = persisted(&fixture);
            assert_eq!(fixture.run().unwrap_err().0, "profile.name_mismatch");
            assert_eq!(persisted(&fixture), before);
            stored = original.parse().unwrap();
            stored["protections"] = toml_edit::value("standard");
            stored["version"] = toml_edit::value(2);
            std::fs::write(path, stored.to_string()).unwrap();
            let before = persisted(&fixture);
            assert_eq!(
                fixture.run().unwrap_err().0,
                "profile.enable_protections_precondition"
            );
            assert_eq!(persisted(&fixture), before);
            assert_eq!(
                run_with_keyring(&fixture.args, || panic!(
                    "standard profile initialized backend"
                )),
                1
            );
        }
    }

    thread_local! {
        pub(super) static BEFORE_ADMISSION: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    }

    #[test]
    #[serial]
    fn protected_enablement_keeps_actual_chain_and_write_order() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for alias in ["mainnet", "protections"] {
            let mut fixture = protected_fixture();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
            if alias == "protections" {
                let mut doc: toml_edit::DocumentMut = std::fs::read_to_string(fixture.path())
                    .unwrap()
                    .parse()
                    .unwrap();
                let table = doc.remove("mainnet").unwrap();
                doc[alias] = table;
                fixture.sign(&doc.to_string());
            }
            let result = fixture
                .run_with(
                    |audit| {
                        assert!(get(&fixture.nonce_ref()).is_none());
                        assert!(matches!(fixture.pin(), PinState::Present(_)));
                        assert_eq!(
                            serde_json::to_value(audit).unwrap()["chain_id"],
                            "stellar:testnet"
                        );
                        Ok(())
                    },
                    |path, text| {
                        assert!(get(&fixture.nonce_ref()).is_some());
                        atomic_write_string(path, text)
                    },
                )
                .unwrap();
            assert_eq!(result["policy_needs_signature"], true);
            let next = result["next"].to_string();
            assert!(!next.contains("profile.protected_writes_unavailable"));
            assert!(!next.contains("build with mainnet-write"));
            let bound: toml_edit::DocumentMut = std::fs::read_to_string(fixture.path())
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(bound[alias]["chain"].as_str(), Some("stellar:testnet"));
            let mut draft = bound.clone();
            draft[alias]
                .as_table_like_mut()
                .unwrap()
                .remove("approval_credentials");
            let hints = next_steps("operator", &fixture.profile, &draft, &[]).join("\n");
            assert!(hints.contains(&format!("[{alias}].approval_credentials")));
            fixture.args.rotate = true;
            for chain in [
                None,
                Some(toml_edit::value("stellar:mainnet")),
                Some(toml_edit::value(7)),
            ] {
                let mut invalid = bound.clone();
                invalid[alias].as_table_like_mut().unwrap().remove("chain");
                if let Some(chain) = chain {
                    invalid[alias]["chain"] = chain;
                }
                std::fs::write(fixture.path(), invalid.to_string()).unwrap();
                let before = persisted(&fixture);
                fixture.preview.borrow_mut().clear();
                assert!(fixture.run().is_err());
                assert!(fixture.preview.borrow().is_empty());
                assert_eq!(before, persisted(&fixture));
            }
            assert!(
                super::rewrite_policy(
                    &"version = 2\n".parse::<toml_edit::DocumentMut>().unwrap(),
                    "operator",
                    "rpc.example.invalid",
                    ORACLE,
                    &"2".repeat(64),
                    true,
                    fixture.profile.protection_requirements()
                )
                .is_err()
            );
        }
    }

    #[test]
    #[serial]
    fn protected_enablement_rechecks_scope_after_preview() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fixture = protected_fixture();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
        let policy = std::fs::read(fixture.path()).unwrap();
        changed_during_preview(
            &fixture,
            || {
                let path = fixture.dir.path().join("profiles/operator.toml");
                let mut stored: toml_edit::DocumentMut =
                    std::fs::read_to_string(&path).unwrap().parse().unwrap();
                stored["protections"] = toml_edit::value("standard");
                stored["version"] = toml_edit::value(2);
                std::fs::write(path, stored.to_string()).unwrap();
            },
            "stored and supplied protection requirements differ",
        );
        assert_eq!(std::fs::read(fixture.path()).unwrap(), policy);
        assert_eq!(fixture.pin(), PinState::Absent);
        assert!(get(&fixture.nonce_ref()).is_none());
    }

    #[test]
    #[serial]
    fn protected_enablement_rechecks_oracle_after_preview() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fixture = protected_fixture();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
        let policy = std::fs::read(fixture.path()).unwrap();
        let mut writer = AtPreview {
            bytes: Vec::new(),
            action: Some(|| {
                let path = fixture.dir.path().join("profiles/operator.toml");
                let mut stored: toml_edit::DocumentMut =
                    std::fs::read_to_string(&path).unwrap().parse().unwrap();
                stored["oracle_provider_url"] =
                    toml_edit::value("https://oracle.example.invalid/changed");
                std::fs::write(path, stored.to_string()).unwrap();
            }),
        };
        let result = fixture.run_into(&mut writer);
        assert!(result.is_err(), "oracle drift must refuse before commit");
        let failure = result.unwrap_err();
        assert_eq!(
            failure,
            (
                "profile.protections_enablement_invalid",
                "profile.protections_enablement_invalid: oracle_provider".into()
            )
        );
        let shown: serde_json::Value = serde_json::from_slice(&writer.bytes).unwrap();
        let envelope =
            serde_json::to_value(failure_envelope(failure.0, failure.1, Some(&shown))).unwrap();
        assert_eq!(envelope["error"]["details"]["preview"], shown);
        assert!(!fixture.dir.path().join("audit.jsonl").exists());
        assert_eq!(std::fs::read(fixture.path()).unwrap(), policy);
        assert_eq!(fixture.pin(), PinState::Absent);
        assert!(get(&fixture.nonce_ref()).is_none());
    }

    #[test]
    #[serial]
    fn protected_enablement_checks_persisted_oracle_but_state_needs_no_oracle() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for defect in ["missing", "url", "record"] {
            let mut fixture = protected_fixture();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(fixture.dir.path());
            let path = fixture.dir.path().join("profiles/operator.toml");
            let mut stored: toml_edit::DocumentMut =
                std::fs::read_to_string(&path).unwrap().parse().unwrap();
            match defect {
                "missing" => {
                    stored.remove("oracle_provider_url");
                    stored["providers"]
                        .as_table_like_mut()
                        .unwrap()
                        .remove("oracle");
                }
                "url" => {
                    stored["oracle_provider_url"] = toml_edit::value(format!(
                        "{}/different",
                        fixture.profile.oracle_provider_url.as_ref().unwrap()
                    ));
                }
                _ => {
                    stored["providers"]["oracle"]["operator"] =
                        toml_edit::value("Different independent operator");
                }
            }
            std::fs::write(path, stored.to_string()).unwrap();
            let before = persisted(&fixture);
            assert!(fixture.run().is_err(), "{defect}");
            fixture.args.rotate = true;
            assert!(fixture.run().is_err(), "{defect}");
            fixture.args.rotate = false;
            fixture.args.check = true;
            assert_eq!(fixture.run().unwrap()["valid"], false, "{defect}");
            fixture.args.check = false;
            fixture.args.state = true;
            assert_eq!(fixture.run().unwrap()["state"], "absent", "{defect}");
            assert_eq!(persisted(&fixture), before);
        }
    }

    #[test]
    fn neutral_enablement_alias_preserves_dispatch_and_preview_order() {
        use clap::Parser;
        for spelling in ["enable-protections", "enable-mainnet"] {
            let parsed = crate::Cli::try_parse_from([
                "stellar-agent",
                "profile",
                spelling,
                "--profile",
                "operator",
            ])
            .unwrap();
            assert!(crate::defers_startup_advisory(&parsed.command));
            assert_eq!(parsed.command.profile_flag(), Some("operator"));
            assert!(matches!(
                parsed.command,
                crate::Commands::Profile(super::super::ProfileArgs {
                    subcommand: super::super::ProfileSubcommand::EnableProtections(_),
                    ..
                })
            ));
        }
    }

    #[tokio::test]
    #[serial]
    async fn protected_provisioning_cycle_preserves_consent_and_signer_checks() {
        use clap::Parser;
        use stellar_agent_core::approval::{PendingApprovalStore, PresenceApprovalAuthority};
        use stellar_agent_test_support::env_guard::ScopedEnvVar;
        async fn public_routes(profile: &Profile, name: &str, nonce: &str) {
            let sends = stellar_agent_network::client::send_attempts_on_this_thread();
            let account = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
            let parsed = crate::Cli::try_parse_from([
                "stellar-agent",
                "pay",
                &account,
                "1 XLM",
                "--profile",
                name,
                "--source",
                &account,
                "--secret-env",
                "PROVISION_AGENT_SEED",
            ])
            .unwrap();
            let crate::Commands::Pay(args) = parsed.command else {
                panic!("pay command")
            };
            let directory = stellar_agent_core::profile::schema::default_profile_dir().unwrap();
            let state_root = directory.parent().unwrap();
            let before = crate::common::test_support::tree(state_root);
            render::take_rendered_for_test();
            assert_eq!(crate::commands::pay::run(&args).await, 1);
            assert_eq!(
                render::take_rendered_for_test()[0]["error"]["code"],
                "validation.protected_secret_env_refused"
            );
            let parsed = crate::Cli::try_parse_from([
                "stellar-agent",
                "approve",
                "status",
                nonce,
                "--profile",
                name,
            ])
            .unwrap();
            let crate::Commands::Approve(args) = parsed.command else {
                panic!("approval command")
            };
            render::take_rendered_for_test();
            assert_eq!(crate::commands::approve::dispatch(args).await, 0);
            assert_eq!(render::take_rendered_for_test()[0]["ok"], true);

            use stellar_agent_mcp::transport::{BoundedTransport, build_selected_server, serve_on};
            use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
            let server = build_selected_server(
                profile.clone(),
                ProfileNameSource::Flag,
                BindingCheck::Enforce,
            )
            .unwrap();
            let (client, server_io) = tokio::io::duplex(64 * 1024);
            let (server_read, server_write) = tokio::io::split(server_io);
            let serve = serve_on(server, BoundedTransport::over(server_read, server_write));
            let client = async {
                let (read, mut write) = tokio::io::split(client);
                let mut lines = BufReader::new(read).lines();
                let requests = [
                    serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"provisioning-test","version":"0"}}}),
                    serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stellar_approval_status","arguments":{"approval_id":nonce}}}),
                ];
                for request in requests {
                    let mut bytes = serde_json::to_vec(&request).unwrap();
                    bytes.push(b'\n');
                    write.write_all(&bytes).await.unwrap();
                    let response = loop {
                        let response: serde_json::Value =
                            serde_json::from_str(&lines.next_line().await.unwrap().unwrap())
                                .unwrap();
                        if response["id"] == request["id"] {
                            break response;
                        }
                    };
                    if request["id"] == 1 {
                        assert!(response.get("result").is_some(), "{response}");
                        write
                            .write_all(
                                b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
                            )
                            .await
                            .unwrap();
                    } else {
                        let envelope: serde_json::Value = serde_json::from_str(
                            response["result"]["content"][0]["text"].as_str().unwrap(),
                        )
                        .unwrap();
                        assert_eq!(envelope["ok"], true, "{envelope}");
                    }
                }
            };
            let (served, ()) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                tokio::join!(serve, client)
            })
            .await
            .unwrap();
            served.unwrap();
            assert_eq!(crate::common::test_support::tree(state_root), before);
            assert_eq!(
                stellar_agent_network::client::send_attempts_on_this_thread(),
                sends
            );
        }
        async fn command(args: &[&str]) -> serde_json::Value {
            let parsed = crate::Cli::try_parse_from(
                std::iter::once("stellar-agent").chain(args.iter().copied()),
            )
            .unwrap();
            let crate::Commands::Profile(args) = parsed.command else {
                panic!("profile command")
            };
            crate::common::render::take_rendered_for_test();
            let code = crate::commands::profile::run(&args).await;
            let output = crate::common::render::take_rendered_for_test();
            assert_eq!(code, 0, "{args:?}: {output:?}");
            output
                .first()
                .map_or(serde_json::Value::Null, |row| row["data"].clone())
        }
        for remote in [false, true] {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let name = if remote {
                "cycle-remote"
            } else {
                "cycle-local"
            };
            let (owner, _, _) = super::super::sign_policy::tests::seed_material([11; 32]);
            let (signer, _, signer_address) =
                super::super::sign_policy::tests::seed_material([12; 32]);
            let signer_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let reads = signer_reads.clone();
            keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                &format!("stellar-agent-signer-{name}"),
                &signer_address,
                Arc::new(move || {
                    reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }),
            )])
            .unwrap();
            let _owner = ScopedEnvVar::new("PROVISION_OWNER_SEED", Some(owner.as_ref()));
            let _signer = ScopedEnvVar::new("PROVISION_AGENT_SEED", Some(signer.as_ref()));
            let _tty = crate::common::tty::tests::test_tty(false, false);
            command(&[
                "profile",
                "init",
                "--profile",
                name,
                "--protections",
                "mainnet-equivalent",
                "--rpc-url",
                "https://rpc.example.invalid",
                "--asset",
                "XLM",
                "--tolerated-loss",
                "10",
                "--typical-payment",
                "1",
                "--unlisted-budget",
                "no",
            ])
            .await;
            let directory = loader::default_profile_dir().unwrap();
            let mut profile =
                loader::load_from_dir_without_overlays(name, &directory, None).unwrap();
            profile.wallet.mlock_required = stellar_agent_core::wallet::MlockRequired::Warn;
            stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(&mut profile);
            loader::save_to_dir(name, &profile, &directory).unwrap();
            command(&[
                "profile",
                "enroll-signer",
                "--profile",
                name,
                "--secret-env",
                "PROVISION_AGENT_SEED",
            ])
            .await;
            command(&[
                "profile",
                "enroll-owner-key",
                "--profile",
                name,
                "--secret-env",
                "PROVISION_OWNER_SEED",
            ])
            .await;
            command(&[
                "profile",
                "bind-signer",
                "--profile",
                name,
                "--owner-secret-env",
                "PROVISION_OWNER_SEED",
            ])
            .await;
            let mut profile =
                loader::load_from_dir_without_overlays(name, &directory, None).unwrap();
            let exported = crate::commands::approve::credential::tests::enroll_profile(
                name,
                &mut profile,
                remote,
            )
            .await;
            let path = loader::default_policy_dir()
                .unwrap()
                .join(format!("{name}.toml"));
            let mut doc: toml_edit::DocumentMut =
                std::fs::read_to_string(&path).unwrap().parse().unwrap();
            let mut entries: toml_edit::DocumentMut = format!(
                "entries = [{}]",
                exported["policy_entry_toml"].as_str().unwrap()
            )
            .parse()
            .unwrap();
            doc["protections"]["approval_credentials"] = entries.remove("entries").unwrap();
            doc["protections"]["classic_max_fee_per_op_stroops"] = toml_edit::value(i64::from(
                super::super::PROVISIONING_CLASSIC_FEE_CAP_STROOPS,
            ));
            std::fs::write(&path, doc.to_string()).unwrap();
            command(&[
                "profile",
                "sign-policy",
                "--yes",
                "--profile",
                name,
                "--secret-env",
                "PROVISION_OWNER_SEED",
            ])
            .await;
            command(&["profile", "enable-protections", "--profile", name]).await;
            command(&[
                "profile",
                "sign-policy",
                "--yes",
                "--profile",
                name,
                "--secret-env",
                "PROVISION_OWNER_SEED",
            ])
            .await;
            let authority = PresenceApprovalAuthority::for_profile(name).unwrap();
            let current = authority.load_current().unwrap();
            assert_eq!(
                current.policy().checked_requirements(),
                Some(profile.protection_requirements())
            );
            assert_eq!(
                command(&["profile", "enable-mainnet", "--profile", name, "--check"]).await["valid"],
                true
            );
            crate::commands::smart_account::common::open_audit_writer(
                &profile,
                crate::common::profile_access::ProfileOrigin::Persisted,
                name,
            )
            .unwrap()
            .0
            .lock()
            .unwrap()
            .initialize_consent_evidence()
            .unwrap();
            let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
            let destination = stellar_strkey::ed25519::PublicKey([2; 32]).to_string();
            let entry = stellar_agent_core::approval::fixtures::payment_pending(
                &source,
                &destination,
                "XLM",
                10,
                None,
                100,
                1,
                stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
                60_000,
            );
            crate::common::approval_fixture::open_record(name, &profile, &entry);
            let store_path = crate::commands::approve::approval_store_dir()
                .unwrap()
                .join(format!("{name}.toml"));
            PendingApprovalStore::open(store_path.clone())
                .unwrap()
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            let invoke = || {
                crate::commands::approve::run::run(crate::commands::approve::run::RunArgs {
                    id: Some(entry.approval_nonce.clone()),
                    profile: Some(name.into()),
                    yes: false,
                    open_by_operator: false,
                })
            };
            if remote {
                crate::common::presence::bound_listener::take();
                let browser = async {
                    let address = loop {
                        if let Some(address) = crate::common::presence::bound_listener::take() {
                            break address;
                        }
                        tokio::task::yield_now().await;
                    };
                    let mut browser = crate::common::remote_consent_fixture::Browser::new(address);
                    browser.login().await;
                    browser.consent(&entry.approval_nonce).await;
                };
                let (code, ()) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
                    tokio::join!(invoke(), browser)
                })
                .await
                .unwrap();
                assert_eq!(code, 0);
            } else {
                let _driver = crate::common::presence::listener_driver::install(5);
                assert_eq!(invoke().await, 0);
            }
            let pending = PendingApprovalStore::open(store_path).unwrap();
            assert_eq!(
                pending
                    .get(&entry.approval_nonce)
                    .unwrap()
                    .attestation_version,
                5
            );
            drop(pending);
            let status = stellar_agent_network::policy_state::ApprovalStatus::new(
                &PersistedWindowStore::for_profile(name),
                &profile,
            )
            .find_by_nonce(&entry.approval_nonce)
            .unwrap()
            .unwrap();
            assert!(status.record.consent.is_some());
            render::take_rendered_for_test();
            assert_eq!(
                invoke().await,
                1,
                "repeat approve refuses an already attested consent"
            );
            let repeated = render::take_rendered_for_test();
            assert_eq!(repeated.len(), 1, "{repeated:?}");
            assert_eq!(
                repeated[0]["error"]["code"], "approval.already_attested",
                "{repeated:?}"
            );
            let after_repeat = stellar_agent_network::policy_state::ApprovalStatus::new(
                &PersistedWindowStore::for_profile(name),
                &profile,
            )
            .find_by_nonce(&entry.approval_nonce)
            .unwrap()
            .unwrap();
            assert_eq!(
                after_repeat.record, status.record,
                "repeat preserves the same committed consent"
            );
            let reads = signer_reads.load(std::sync::atomic::Ordering::SeqCst);
            public_routes(&profile, name, &entry.approval_nonce).await;
            assert_eq!(
                signer_reads.load(std::sync::atomic::Ordering::SeqCst),
                reads,
                "public write refusals and status must not load a transaction signer"
            );
        }
    }

    async fn enable_native_body(fixture: &Fixture, remote: bool) -> serde_json::Value {
        let mut body: toml_edit::DocumentMut = unbound_body(remote)
            .replace("stellar:mainnet", fixture.profile.chain_id.caip2_str())
            .parse()
            .unwrap();
        if !fixture.profile.chain_id.is_mainnet() {
            body["mainnet"]["chain"] = toml_edit::value(fixture.profile.chain_id.caip2_str());
        }
        std::fs::write(fixture.path(), body.to_string()).unwrap();
        let (status, output) =
            super::super::sign_policy::tests::native_sign(&fixture.profile, &fixture.path(), false)
                .await;
        assert_eq!(status, 0, "{output}");
        assert_eq!(output["data"]["sequence"], 8);
        assert_eq!(fixture.pin(), PinState::Absent);
        fixture.run().unwrap()
    }

    async fn sign_bound_body(fixture: &Fixture) -> (i32, serde_json::Value) {
        super::super::sign_policy::tests::native_sign(&fixture.profile, &fixture.path(), false)
            .await
    }

    fn check_native_body(fixture: &mut Fixture) -> Result<serde_json::Value, Failure> {
        fixture.args.check = true;
        let result = fixture.run();
        fixture.args.check = false;
        result
    }

    fn native_state(fixture: &mut Fixture) -> Result<serde_json::Value, Failure> {
        fixture.args.state = true;
        let result = fixture.run();
        fixture.args.state = false;
        result
    }

    #[tokio::test]
    #[serial]
    async fn enablement_persists_while_check_fails() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (mut fixture, _home) = cycle_fixture();
        enable_native_body(&fixture, false).await;
        let snapshot = persisted(&fixture);
        let nonce = get(&fixture.nonce_ref());
        assert!(nonce.is_some());
        let stale = check_native_body(&mut fixture);
        assert_eq!(exit_code(&stale), 1);
        assert_eq!(stale.unwrap()["valid"], false);
        let state = native_state(&mut fixture);
        assert_eq!(exit_code(&state), 0);
        assert_eq!(state.unwrap()["state"], "enabled");
        assert_eq!(
            fixture.run().unwrap_err().0,
            "profile.enable_protections_nonce_exists"
        );
        assert_eq!(persisted(&fixture), snapshot);
        assert_eq!(get(&fixture.nonce_ref()), nonce);
    }

    fn assert_enabled_bindings(fixture: &Fixture, enabled: &serde_json::Value) {
        assert_eq!(enabled["policy_needs_signature"], true);
        assert!(matches!(fixture.pin(), PinState::Present(pin) if pin.sequence() == 8));
        let rewritten = std::fs::read_to_string(fixture.path()).unwrap();
        let body = rewritten.parse::<toml_edit::DocumentMut>().unwrap();
        assert_eq!(body["mainnet"]["profile"].as_str(), Some("operator"));
        assert_eq!(
            body["mainnet"]["endpoint_host"].as_str(),
            Some("rpc.example.invalid")
        );
        assert_eq!(body["mainnet"]["oracle_host"].as_str(), Some(ORACLE));
        assert_eq!(enabled["oracle_host"], ORACLE);
        assert_eq!(
            body["mainnet"]["installation_nonce_sha256"].as_str(),
            enabled["installation_nonce_sha256"].as_str()
        );
    }

    /// Asserts that the pin names the body the signing result `signed`
    /// reports.
    fn assert_pin_names(fixture: &Fixture, signed: &serde_json::Value) {
        let PinState::Present(pin) = fixture.pin() else {
            panic!("missing pin");
        };
        assert_eq!(pin.sequence(), signed["data"]["sequence"].as_i64().unwrap());
        assert_eq!(
            stellar_agent_core::hex::encode(&pin.digest()),
            signed["data"]["digest"].as_str().unwrap()
        );
    }

    #[tokio::test]
    #[serial]
    async fn post_enable_resign() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (fixture, _home) = cycle_fixture();
        let enabled = enable_native_body(&fixture, false).await;
        assert_enabled_bindings(&fixture, &enabled);
        let (status, signed) = sign_bound_body(&fixture).await;
        assert_eq!(status, 0, "{signed}");
        assert_eq!(signed["data"]["sequence"], 9);
        assert_eq!(signed["data"]["previous_sequence"], 8);
        assert_pin_names(&fixture, &signed);
    }

    #[tokio::test]
    #[serial]
    async fn final_check_after_bound_signing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (mut fixture, _home) = cycle_fixture();
        enable_native_body(&fixture, false).await;
        let (status, signed) = sign_bound_body(&fixture).await;
        assert_eq!(status, 0, "{signed}");
        let snapshot = persisted(&fixture);
        let pin = fixture.pin();
        let nonce = get(&fixture.nonce_ref());
        let final_check = check_native_body(&mut fixture);
        assert_eq!(exit_code(&final_check), 0, "{final_check:?}");
        assert_eq!(final_check.unwrap()["valid"], true);
        let state = native_state(&mut fixture);
        assert_eq!(exit_code(&state), 0);
        assert_eq!(state.unwrap()["state"], "enabled");
        assert_eq!(persisted(&fixture), snapshot);
        assert_eq!(fixture.pin(), pin);
        assert_eq!(get(&fixture.nonce_ref()), nonce);
    }

    #[tokio::test]
    #[serial]
    async fn local_cycle_completes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (mut fixture, _home) = cycle_fixture();
        enable_native_body(&fixture, false).await;
        let (status, signed) = sign_bound_body(&fixture).await;
        assert_eq!(status, 0, "{signed}");
        assert_eq!(signed["data"]["sequence"], 9);
        let checked = check_native_body(&mut fixture);
        assert_eq!(exit_code(&checked), 0, "{checked:?}");
        assert_eq!(checked.unwrap()["valid"], true);
        let state = native_state(&mut fixture);
        assert_eq!(exit_code(&state), 0);
        assert_eq!(state.unwrap()["state"], "enabled");
        assert_pin_names(&fixture, &signed);
        assert!(get(&fixture.nonce_ref()).is_some());
    }

    #[tokio::test]
    #[serial]
    async fn protected_enablement_inspection_is_compare_only() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for remote in [false, true] {
            let (mut fixture, _home) = native_cycle(protected_fixture());
            enable_native_body(&fixture, remote).await;
            let rebound = persisted(&fixture);
            assert_eq!(exit_code(&check_native_body(&mut fixture)), 1);
            assert_eq!(exit_code(&native_state(&mut fixture)), 0);
            assert_eq!(persisted(&fixture), rebound);
            let (code, signed) = sign_bound_body(&fixture).await;
            assert_eq!(code, 0, "{signed}");
            let bytes = persisted(&fixture);
            let pin = fixture.pin();
            let nonce = get(&fixture.nonce_ref());
            for _ in 0..2 {
                let check = check_native_body(&mut fixture).unwrap();
                assert_eq!(check["valid"], true, "{check}");
                assert!(check.get("next").is_none());
                assert!(
                    !check["checks"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|row| row["item"] == "runtime_writes")
                );
                assert_eq!(native_state(&mut fixture).unwrap()["state"], "enabled");
                assert_eq!(persisted(&fixture), bytes);
                assert_eq!(fixture.pin(), pin);
                assert_eq!(get(&fixture.nonce_ref()), nonce);
            }
        }
    }
    #[tokio::test]
    #[serial]
    async fn remote_bootstrap_cycle() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let (mut fixture, _home) = cycle_fixture();
        let enabled = enable_native_body(&fixture, true).await;
        assert_enabled_bindings(&fixture, &enabled);
        let snapshot = persisted(&fixture);
        let nonce = get(&fixture.nonce_ref());
        assert!(nonce.is_some());
        let stale = check_native_body(&mut fixture);
        assert_eq!(exit_code(&stale), 1);
        assert_eq!(stale.unwrap()["valid"], false);
        let state = native_state(&mut fixture);
        assert_eq!(exit_code(&state), 0);
        assert_eq!(state.unwrap()["state"], "enabled");
        assert_eq!(
            fixture.run().unwrap_err().0,
            "profile.enable_protections_nonce_exists"
        );
        assert_eq!(persisted(&fixture), snapshot);
        assert_eq!(get(&fixture.nonce_ref()), nonce);
        let (status, signed) = sign_bound_body(&fixture).await;
        assert_eq!(status, 0, "{signed}");
        assert_eq!(signed["data"]["sequence"], 9);
        assert_eq!(signed["data"]["previous_sequence"], 8);
        assert_pin_names(&fixture, &signed);
        let pin = fixture.pin();
        let snapshot = persisted(&fixture);
        let checked = check_native_body(&mut fixture);
        assert_eq!(exit_code(&checked), 0, "{checked:?}");
        assert_eq!(checked.unwrap()["valid"], true);
        let state = native_state(&mut fixture);
        assert_eq!(exit_code(&state), 0);
        assert_eq!(state.unwrap()["state"], "enabled");
        assert_eq!(persisted(&fixture), snapshot);
        assert_eq!(fixture.pin(), pin);
        assert_eq!(get(&fixture.nonce_ref()), nonce);
    }

    /// A profile whose policy already carries fee cap, approval TTL,
    /// cross-check thresholds, and approval credentials gets only the
    /// sign-policy hint after a rewrite (plus the build-feature hint when
    /// built without `mainnet-write`).
    #[test]
    #[serial]
    fn full_policy_gets_only_sign_policy_hint() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fixture = Fixture::new();
        fixture.sign(&unbound_body(false));
        let first = fixture.run().unwrap();
        let mut expected = vec![
            "stellar-agent profile sign-policy --profile operator --secret-env OWNER_SEED"
                .to_owned(),
        ];
        if !cfg!(feature = "mainnet-write") {
            expected.push("Mainnet writes require a build with mainnet-write enabled.".to_owned());
        }
        assert_eq!(first["next"], serde_json::json!(expected), "{first}");

        fixture.signed_body(9);
        fixture.args.rotate = true;
        let rotated = fixture.run().unwrap();
        assert_eq!(rotated["next"], serde_json::json!(expected), "{rotated}");
    }

    /// Fee-cap hint appears when `[mainnet].classic_max_fee_per_op_stroops` is
    /// absent in the read policy (even though rewrite inserts the preset
    /// 10000) and disappears when already present.
    #[test]
    #[serial]
    fn next_hint_fee_cap_follows_policy_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let present: toml_edit::DocumentMut = unbound_body(false).parse().unwrap();
        fixture.sign(&present.to_string());
        let with_cap = fixture.run().unwrap();
        assert!(
            !with_cap["next"]
                .to_string()
                .contains("classic_max_fee_per_op_stroops"),
            "{with_cap}"
        );

        let unconfigured = Fixture::new();
        let without_cap = unconfigured.run().unwrap();
        assert!(
            without_cap["next"]
                .to_string()
                .contains("classic_max_fee_per_op_stroops"),
            "{without_cap}"
        );

        let mut single_missing: toml_edit::DocumentMut = FULL.parse().unwrap();
        single_missing["mainnet"]
            .as_table_like_mut()
            .unwrap()
            .remove("classic_max_fee_per_op_stroops");
        let isolated = next_steps("operator", &fixture.profile, &single_missing, &[]);
        assert!(
            isolated
                .iter()
                .any(|h| h.contains("classic_max_fee_per_op_stroops")),
            "{isolated:?}"
        );
    }

    /// Approval-TTL hint appears when `[mainnet].authorization_ttl_seconds` is
    /// missing or invalid and disappears when valid.
    #[test]
    #[serial]
    fn next_hint_approval_ttl_follows_policy_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let mut present: toml_edit::DocumentMut = unbound_body(false).parse().unwrap();
        fixture.sign(&present.to_string());
        let with_ttl = fixture.run().unwrap();
        assert!(
            !with_ttl["next"]
                .to_string()
                .contains("authorization_ttl_seconds"),
            "{with_ttl}"
        );

        let fixture = Fixture::new();
        present["mainnet"]
            .as_table_like_mut()
            .unwrap()
            .remove("authorization_ttl_seconds");
        fixture.sign(&present.to_string());
        let without_ttl = fixture.run().unwrap();
        assert!(
            without_ttl["next"]
                .to_string()
                .contains("authorization_ttl_seconds"),
            "{without_ttl}"
        );

        present["mainnet"]["authorization_ttl_seconds"] = toml_edit::value(999);
        let invalid_ttl = next_steps("operator", &fixture.profile, &present, &[]);
        assert!(
            invalid_ttl
                .iter()
                .any(|h| h.contains("authorization_ttl_seconds")),
            "{invalid_ttl:?}"
        );
    }

    /// Cross-check thresholds hint appears when `[mainnet].cross_check_thresholds`
    /// is missing, empty, or invalid, and disappears when populated and valid.
    /// The rules allow XLM alone, so the rewrite adds no entry.
    #[test]
    #[serial]
    fn next_hint_cross_check_thresholds_follows_policy_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let mut present: toml_edit::DocumentMut = unbound_body(false).parse().unwrap();
        fixture.sign(&present.to_string());
        let with_thresholds = fixture.run().unwrap();
        assert!(
            !with_thresholds["next"]
                .to_string()
                .contains("cross_check_thresholds"),
            "{with_thresholds}"
        );

        let fixture = Fixture::new();
        present["mainnet"]
            .as_table_like_mut()
            .unwrap()
            .remove("cross_check_thresholds");
        fixture.sign(&present.to_string());
        let without_thresholds = fixture.run().unwrap();
        assert!(
            without_thresholds["next"]
                .to_string()
                .contains("cross_check_thresholds"),
            "{without_thresholds}"
        );
        assert_eq!(
            without_thresholds["cross_check_thresholds_added"],
            serde_json::json!([])
        );
        assert!(
            !std::fs::read_to_string(fixture.path())
                .unwrap()
                .contains("cross_check_thresholds")
        );

        present["mainnet"]["cross_check_thresholds"] =
            toml_edit::Item::Table(toml_edit::Table::new());
        let empty_thresholds = next_steps("operator", &fixture.profile, &present, &[]);
        assert!(
            empty_thresholds
                .iter()
                .any(|h| h.contains("cross_check_thresholds")),
            "{empty_thresholds:?}"
        );

        present["mainnet"]["cross_check_thresholds"]["native"] = toml_edit::value("-1");
        let invalid_thresholds = next_steps("operator", &fixture.profile, &present, &[]);
        assert!(
            invalid_thresholds
                .iter()
                .any(|h| h.contains("cross_check_thresholds")),
            "{invalid_thresholds:?}"
        );
    }

    /// A USDC preset signs without a threshold, so the witness check refuses
    /// each USDC payment. Enablement adds the entry, and the signed policy
    /// requires the second endpoint for every amount of USDC and its contract.
    /// The entry leaves the end of the protections table open for a pasted
    /// passkey entry.
    #[tokio::test]
    #[serial]
    async fn enablement_adds_the_threshold_of_every_usdc_preset() {
        use super::super::init::tests::usdc_body;
        use stellar_agent_core::{
            cross_check::{
                CrossCheckRequirement, CrossCheckValue, ThresholdSet,
                cross_check_requirement_for_requirements,
            },
            error::{NetworkError, WitnessUnavailableReason},
            policy::v1::presets::PRESETS,
        };
        use stellar_agent_stablecoin::pins::{USDC_MAINNET_ISSUER, USDC_TESTNET_ISSUER};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for (table, issuer) in [
            ("mainnet", USDC_MAINNET_ISSUER),
            ("protections", USDC_TESTNET_ISSUER),
        ] {
            for preset in PRESETS {
                let (fixture, _home) = native_cycle(if table == "mainnet" {
                    Fixture::new()
                } else {
                    protected_fixture()
                });
                let profile = &fixture.profile;
                let mut full: toml_edit::DocumentMut = unbound_body(false).parse().unwrap();
                let passkey = format!(
                    "approval_credentials ={}",
                    full["mainnet"]["approval_credentials"]
                );
                let mut body: toml_edit::DocumentMut =
                    usdc_body(profile.chain_id, "operator", preset.name, false, true)
                        .parse()
                        .unwrap();
                // Only legacy mainnet enables without a protections table.
                if table == "protections" {
                    let mut protections = full.remove("mainnet").unwrap();
                    protections["chain"] = toml_edit::value("stellar:testnet");
                    protections
                        .as_table_like_mut()
                        .unwrap()
                        .remove("cross_check_thresholds");
                    body[table] = protections;
                }
                fixture.sign(&body.to_string());

                let usdc = CanonicalAsset::classic("USDC", issuer).unwrap();
                let contract = CanonicalAsset::contract(
                    &usdc.sac_contract_id(&profile.network_passphrase).unwrap(),
                )
                .unwrap();
                let requirement = |signed, asset| {
                    cross_check_requirement_for_requirements(
                        profile.protection_requirements(),
                        CrossCheckValue::Amount {
                            asset,
                            base_units: 1,
                        },
                        &ThresholdSet::from_profile_and_signed(profile, signed),
                        profile.oracle_provider_url.is_some(),
                        false,
                    )
                };
                for asset in [&usdc, &contract] {
                    assert!(matches!(
                        requirement(None, asset),
                        Err(NetworkError::WitnessUnavailable {
                            reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
                        })
                    ));
                }

                let output = fixture.run().unwrap();
                assert_eq!(
                    output["cross_check_thresholds_added"],
                    serde_json::json!([usdc.to_string()]),
                    "{table}/{}",
                    preset.name
                );
                let next = output["next"].to_string();
                assert!(!next.contains("cross_check_thresholds"), "{next}");
                assert_eq!(
                    next.contains("Review [mainnet].classic_max_fee_per_op_stroops"),
                    table == "mainnet",
                    "{next}"
                );
                let written = std::fs::read_to_string(fixture.path()).unwrap();
                assert!(
                    written.contains(&format!(
                        "\ncross_check_thresholds = {{ \"{usdc}\" = \"1\" }}\n"
                    )),
                    "{written}"
                );

                let mut unpaired: toml_edit::DocumentMut = written.parse().unwrap();
                unpaired[table]
                    .as_table_like_mut()
                    .unwrap()
                    .remove("approval_credentials");
                std::fs::write(
                    fixture.path(),
                    append_to_table(&unpaired.to_string(), table, &passkey),
                )
                .unwrap();
                let (status, signed) = sign_bound_body(&fixture).await;
                assert_eq!(status, 0, "{table}/{}: {signed}", preset.name);
                let verified = fixture.verify_signed(2);
                let thresholds = verified
                    .protections()
                    .unwrap()
                    .cross_check_thresholds
                    .as_ref();
                assert_eq!(
                    thresholds,
                    Some(&std::collections::BTreeMap::from([(usdc.to_string(), 1)]))
                );
                for asset in [&usdc, &contract] {
                    assert_eq!(
                        requirement(thresholds, asset).unwrap(),
                        CrossCheckRequirement::Required
                    );
                }
            }
        }
    }

    /// `text` with `line` pasted at the end of `[table]`, below its subtables,
    /// where a reader sees the table end.
    fn append_to_table(text: &str, table: &str, line: &str) -> String {
        let start = text.find(&format!("[{table}]\n")).unwrap();
        let end = text[start..]
            .match_indices("\n[")
            .map(|(offset, _)| start + offset + 1)
            .find(|at| !text[*at..].starts_with(&format!("[{table}.")))
            .unwrap_or(text.len());
        format!("{}{line}\n{}", &text[..end], &text[end..])
    }

    /// `FULL` with `assets` in its allowlist and `thresholds` in place of its
    /// threshold table, under the protections name `table`.
    fn threshold_body(table: &str, assets: &[&str], thresholds: &str) -> String {
        let start = FULL.find("[mainnet.cross_check_thresholds]").unwrap();
        let end = FULL.find("\n[[rules]]").unwrap();
        format!(
            "contract_transfer_max_fee_stroops = 1000000\n{}{thresholds}{}",
            &FULL[..start],
            &FULL[end..]
        )
        .replace("assets = [\"native\"]", &format!("assets = {assets:?}"))
        .replace("[mainnet", &format!("[{table}"))
    }

    const USD: &str = "USD:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    const EUR: &str = "EUR:GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    /// The rewrite of a bound body adds the missing entries in the form of the
    /// table and in the order of the rules, keeps the entries that are there,
    /// and adds nothing on a second run.
    #[test]
    fn rewrite_extends_the_threshold_table_in_its_form() {
        for table in ["mainnet", "protections"] {
            for (assets, before, added, after) in [
                (&["native"][..], String::new(), &[][..], String::new()),
                (
                    &["native", USD, EUR],
                    String::new(),
                    &[USD, EUR],
                    format!(
                        "cross_check_thresholds = {{ \"{USD}\" = \"1\", \"{EUR}\" = \"1\" }}\n"
                    ),
                ),
                (
                    &[EUR, USD],
                    format!(
                        "cross_check_thresholds = {{ native = \"10000000000\", \"{USD}\" = \"7\" }}\n"
                    ),
                    &[EUR],
                    format!(
                        "cross_check_thresholds = {{ native = \"10000000000\", \"{USD}\" = \"7\" , \"{EUR}\" = \"1\" }}\n"
                    ),
                ),
                (
                    &[EUR, USD],
                    format!("[mainnet.cross_check_thresholds]\n\"{USD}\" = \"7\"\n"),
                    &[EUR],
                    format!(
                        "[mainnet.cross_check_thresholds]\n\"{USD}\" = \"7\"\n\"{EUR}\" = \"1\"\n"
                    ),
                ),
            ] {
                let digest = "0".repeat(64);
                let rewrite = |text: &str| {
                    let (doc, added) = super::rewrite_policy(
                        &text.parse().unwrap(),
                        "operator",
                        "rpc.example.invalid",
                        ORACLE,
                        &digest,
                        true,
                        mainnet_requirements(),
                    )
                    .unwrap();
                    let added: Vec<String> = added.iter().map(ToString::to_string).collect();
                    (doc.to_string(), added)
                };
                let (rewritten, listed) = rewrite(&threshold_body(table, assets, &before));
                assert_eq!(listed, added);
                assert_eq!(rewritten, threshold_body(table, assets, &after));
                assert_eq!(rewrite(&rewritten), (rewritten, Vec::new()));
            }
        }
    }

    /// `--rotate` adds the missing entry to a fully bound policy and keeps its
    /// hosts. A pin admits an unsigned draft, so an invalid threshold table
    /// stays as written there, and an allowlist entry that is no asset is
    /// neither copied nor listed.
    #[test]
    #[serial]
    fn rotation_adds_thresholds_and_keeps_an_invalid_table() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fixture = Fixture::new();
        fixture.run().unwrap();
        fixture.args.rotate = true;
        let contract = CanonicalAsset::classic("USD", USD.split_once(':').unwrap().1)
            .unwrap()
            .sac_contract_id(&fixture.profile.network_passphrase)
            .unwrap();
        for (assets, before, added, after) in [
            (
                &["native", USD][..],
                String::new(),
                &[USD][..],
                format!("cross_check_thresholds = {{ \"{USD}\" = \"1\" }}\n"),
            ),
            (
                &[CREDENTIAL_MARKER, USD],
                String::new(),
                &[USD],
                format!("cross_check_thresholds = {{ \"{USD}\" = \"1\" }}\n"),
            ),
            (
                &[EUR],
                format!("cross_check_thresholds = {{ \"{USD}\" = \"{CREDENTIAL_MARKER}\" }}\n"),
                &[],
                format!("cross_check_thresholds = {{ \"{USD}\" = \"{CREDENTIAL_MARKER}\" }}\n"),
            ),
            (
                &[EUR],
                format!(
                    "[mainnet.cross_check_thresholds]\n\"{USD}\" = \"5\"\n{contract} = \"5\"\n"
                ),
                &[],
                format!(
                    "[mainnet.cross_check_thresholds]\n\"{USD}\" = \"5\"\n{contract} = \"5\"\n"
                ),
            ),
        ] {
            let draft = threshold_body("mainnet", assets, &before);
            std::fs::write(fixture.path(), &draft).unwrap();
            let mut output = fixture.run().unwrap();
            assert_eq!(
                output["cross_check_thresholds_added"],
                serde_json::json!(added)
            );
            let next = output["next"].to_string();
            // The spending summary shows the owner the allowlist as written.
            output.as_object_mut().unwrap().remove("spending_summary");
            assert_no_marker_in_text(&output.to_string(), CREDENTIAL_MARKER);
            assert_eq!(
                next.contains("Set optional [mainnet].cross_check_thresholds."),
                added.is_empty(),
                "{next}"
            );
            let digest = output["installation_nonce_sha256"].as_str().unwrap();
            assert_eq!(
                std::fs::read_to_string(fixture.path()).unwrap(),
                threshold_body("mainnet", assets, &after).replace(&"0".repeat(64), digest)
            );
        }
    }

    /// Credential-enrollment hint appears when `[mainnet].approval_credentials`
    /// is absent or empty and disappears when a valid credential is present.
    #[test]
    #[serial]
    fn next_hint_approval_credentials_follows_policy_state() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let fixture = Fixture::new();
        let present: toml_edit::DocumentMut = unbound_body(false).parse().unwrap();
        fixture.sign(&present.to_string());
        let with_creds = fixture.run().unwrap();
        assert!(
            !with_creds["next"]
                .to_string()
                .contains("approval_credentials"),
            "{with_creds}"
        );

        let unconfigured = Fixture::new();
        let without_creds = unconfigured.run().unwrap();
        assert!(
            without_creds["next"]
                .to_string()
                .contains("approval_credentials"),
            "{without_creds}"
        );

        let mut single_missing: toml_edit::DocumentMut = FULL.parse().unwrap();
        single_missing["mainnet"]
            .as_table_like_mut()
            .unwrap()
            .remove("approval_credentials");
        let isolated = next_steps("operator", &fixture.profile, &single_missing, &[]);
        assert!(
            isolated.iter().any(|h| h.contains("approval_credentials")),
            "{isolated:?}"
        );
    }

    fn alias_doc(raw: &str) -> toml_edit::DocumentMut {
        let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
        let table = doc.remove("mainnet").expect("fixture must carry [mainnet]");
        doc.insert("protections", table);
        doc
    }

    #[test]
    #[serial]
    fn rewrite_policy_and_next_steps_support_protections_table_alias() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::canonical::canonical_bytes;

        let digest = "a".repeat(64);
        let bound_legacy: toml_edit::DocumentMut = FULL.parse().unwrap();
        let bound_alias = alias_doc(FULL);
        let rewritten_bound_legacy = rewrite_policy(
            &bound_legacy,
            "operator",
            "other.example.invalid",
            "other-oracle.example.invalid",
            &digest,
            true,
        )
        .unwrap();
        let rewritten_bound_alias = rewrite_policy(
            &bound_alias,
            "operator",
            "other.example.invalid",
            "other-oracle.example.invalid",
            &digest,
            true,
        )
        .unwrap();
        let bound_alias_doc: toml_edit::DocumentMut = rewritten_bound_alias.parse().unwrap();
        assert!(bound_alias_doc.contains_key("protections"));
        assert!(!bound_alias_doc.contains_key("mainnet"));
        assert_eq!(
            bound_alias_doc["protections"]["installation_nonce_sha256"].as_str(),
            Some(digest.as_str())
        );
        assert_eq!(
            canonical_bytes(&rewritten_bound_alias).unwrap(),
            canonical_bytes(&rewritten_bound_legacy).unwrap()
        );

        let mut empty_legacy: toml_edit::DocumentMut = FULL.parse().unwrap();
        empty_legacy["mainnet"] = toml_edit::Item::Table(toml_edit::Table::new());
        let mut empty_alias: toml_edit::DocumentMut = FULL.parse().unwrap();
        empty_alias.remove("mainnet");
        empty_alias["protections"] = toml_edit::Item::Table(toml_edit::Table::new());
        let rewritten_empty_legacy = rewrite_policy(
            &empty_legacy,
            "operator",
            "rpc.example.invalid",
            ORACLE,
            &digest,
            false,
        )
        .unwrap();
        let rewritten_empty_alias = rewrite_policy(
            &empty_alias,
            "operator",
            "rpc.example.invalid",
            ORACLE,
            &digest,
            false,
        )
        .unwrap();
        let empty_alias_doc: toml_edit::DocumentMut = rewritten_empty_alias.parse().unwrap();
        assert!(empty_alias_doc.contains_key("protections"));
        assert!(!empty_alias_doc.contains_key("mainnet"));
        assert_eq!(
            empty_alias_doc["protections"]["profile"].as_str(),
            Some("operator")
        );
        assert_eq!(
            empty_alias_doc["protections"]["endpoint_host"].as_str(),
            Some("rpc.example.invalid")
        );
        assert_eq!(
            empty_alias_doc["protections"]["oracle_host"].as_str(),
            Some(ORACLE)
        );
        assert_eq!(
            canonical_bytes(&rewritten_empty_alias).unwrap(),
            canonical_bytes(&rewritten_empty_legacy).unwrap()
        );

        let mut both: toml_edit::DocumentMut = FULL.parse().unwrap();
        let copy = both.get("mainnet").unwrap().clone();
        both.insert("protections", copy);
        assert_eq!(
            rewrite_policy(
                &both,
                "operator",
                "rpc.example.invalid",
                ORACLE,
                &digest,
                false
            )
            .unwrap_err(),
            (
                "profile.enable_protections_precondition",
                "the policy file holds both [protections] and [mainnet]; keep one table".to_owned()
            )
        );

        let profile = Fixture::profile();
        assert_eq!(
            next_steps("operator", &profile, &bound_alias, &[]),
            next_steps("operator", &profile, &bound_legacy, &[])
        );
    }

    #[test]
    #[serial]
    fn ceremony_reports_hosts_from_protections_table_alias() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let legacy_fixture = Fixture::new();
        let mut legacy_doc: toml_edit::DocumentMut = FULL.parse().unwrap();
        for key in [
            "profile",
            "endpoint_host",
            "oracle_host",
            "installation_nonce_sha256",
        ] {
            legacy_doc["mainnet"]
                .as_table_like_mut()
                .unwrap()
                .remove(key);
        }
        legacy_fixture.sign(&legacy_doc.to_string());
        let legacy_output = legacy_fixture.run().unwrap();

        let alias_fixture = Fixture::new();
        let alias = alias_doc(&legacy_doc.to_string());
        alias_fixture.sign(&alias.to_string());
        let alias_output = alias_fixture.run().unwrap();

        let written_alias: toml_edit::DocumentMut = std::fs::read_to_string(alias_fixture.path())
            .unwrap()
            .parse()
            .unwrap();
        assert!(written_alias.contains_key("protections"));
        assert!(!written_alias.contains_key("mainnet"));
        let expected_endpoint = written_alias["protections"]["endpoint_host"]
            .as_str()
            .unwrap();
        let expected_oracle = written_alias["protections"]["oracle_host"]
            .as_str()
            .unwrap();
        assert_eq!(
            alias_output["endpoint_host"].as_str(),
            Some(expected_endpoint)
        );
        assert_eq!(alias_output["oracle_host"].as_str(), Some(expected_oracle));
        assert_eq!(
            alias_output["endpoint_host"],
            legacy_output["endpoint_host"]
        );
        assert_eq!(alias_output["oracle_host"], legacy_output["oracle_host"]);
    }

    #[test]
    #[serial]
    fn rotate_binds_in_full_a_table_without_its_binding() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        for (table_key, other_key) in [("mainnet", "protections"), ("protections", "mainnet")] {
            let mut fixture = Fixture::new();
            let mut body: toml_edit::DocumentMut = FULL.parse().unwrap();
            for key in [
                "profile",
                "endpoint_host",
                "oracle_host",
                "installation_nonce_sha256",
            ] {
                body["mainnet"].as_table_like_mut().unwrap().remove(key);
            }
            body["sequence"] = toml_edit::value(7);
            if table_key == "protections" {
                let table = body.remove("mainnet").unwrap();
                body.insert("protections", table);
            }
            fixture.sign(&body.to_string());
            let before = std::fs::read(fixture.path()).unwrap();

            // (1) First run fails on policy rewrite after storing the nonce.
            let failed = fixture.run_with(
                |entry| {
                    fixture.append_audit(&entry);
                    Ok(())
                },
                |_, _| Err(std::io::Error::other("injected")),
            );
            assert_eq!(
                failed.unwrap_err(),
                (
                    "profile.enable_protections_precondition",
                    "policy rewrite: injected".to_owned()
                ),
                "{table_key}"
            );
            let first_nonce = get(&fixture.nonce_ref()).expect("first nonce must be stored");
            assert_eq!(
                std::fs::read(fixture.path()).unwrap(),
                before,
                "{table_key}"
            );

            // (2) Run without --rotate refuses with nonce_exists.
            assert_eq!(
                fixture.run().unwrap_err().0,
                "profile.enable_protections_nonce_exists",
                "{table_key}"
            );

            // (3) Run with --rotate binds in full and reports written hosts.
            fixture.args.rotate = true;
            let output = fixture
                .run_with(
                    |entry| {
                        fixture.append_audit(&entry);
                        Ok(())
                    },
                    atomic_write_string,
                )
                .unwrap();
            let rotated_nonce = get(&fixture.nonce_ref()).unwrap();
            assert_ne!(rotated_nonce, first_nonce, "{table_key}");
            let expected_digest =
                stellar_agent_core::hex::encode(&sha2::Sha256::digest(rotated_nonce.as_bytes()));
            let written: toml_edit::DocumentMut = std::fs::read_to_string(fixture.path())
                .unwrap()
                .parse()
                .unwrap();
            assert!(written.contains_key(table_key), "{table_key}");
            assert!(!written.contains_key(other_key), "{table_key}");
            assert_eq!(
                written[table_key]["profile"].as_str(),
                Some("operator"),
                "{table_key}"
            );
            assert_eq!(
                written[table_key]["endpoint_host"].as_str(),
                Some("rpc.example.invalid"),
                "{table_key}"
            );
            assert_eq!(
                written[table_key]["oracle_host"].as_str(),
                Some(ORACLE),
                "{table_key}"
            );
            assert_eq!(
                written[table_key]["installation_nonce_sha256"].as_str(),
                Some(expected_digest.as_str()),
                "{table_key}"
            );
            assert_eq!(
                output["endpoint_host"],
                serde_json::json!("rpc.example.invalid"),
                "{table_key}: {output}"
            );
            assert_eq!(
                output["oracle_host"],
                serde_json::json!(ORACLE),
                "{table_key}: {output}"
            );

            // (4) Written body passes provisioning validation and signs/verifies at sequence 8.
            stellar_agent_core::policy::v1::verified::validate_provisioning_body(
                &written,
                &fixture.profile,
            )
            .unwrap();
            let verified = fixture.sign_rewritten_and_verify(8);
            assert_eq!(verified.sequence(), 8, "{table_key}");
            let final_doc: toml_edit::DocumentMut = std::fs::read_to_string(fixture.path())
                .unwrap()
                .parse()
                .unwrap();
            assert!(final_doc.contains_key(table_key), "{table_key}");
            assert!(!final_doc.contains_key(other_key), "{table_key}");
        }
    }

    #[test]
    fn rotate_binding_completeness_preserves_bound_and_binds_incomplete() {
        let digest = "b".repeat(64);
        for table_key in ["mainnet", "protections"] {
            // Bound table (all three identity keys present) keeps its signed hosts.
            let mut bound: toml_edit::DocumentMut = FULL.parse().unwrap();
            if table_key == "protections" {
                let table = bound.remove("mainnet").unwrap();
                bound.insert("protections", table);
            }
            let preserved: toml_edit::DocumentMut = rewrite_policy(
                &bound,
                "new-profile",
                "new-rpc.example.invalid",
                "new-oracle.example.invalid",
                &digest,
                true,
            )
            .unwrap()
            .parse()
            .unwrap();
            assert_eq!(
                preserved[table_key]["profile"].as_str(),
                Some("operator"),
                "{table_key}"
            );
            assert_eq!(
                preserved[table_key]["endpoint_host"].as_str(),
                Some("rpc.example.invalid"),
                "{table_key}"
            );
            assert_eq!(
                preserved[table_key]["oracle_host"].as_str(),
                Some(ORACLE),
                "{table_key}"
            );
            assert_eq!(
                preserved[table_key]["installation_nonce_sha256"].as_str(),
                Some(digest.as_str()),
                "{table_key}"
            );

            // Incomplete tables: profile alone, two hosts without profile,
            // profile with only one host, and empty table.
            for (label, keep_keys) in [
                ("profile_only", &["profile"][..]),
                (
                    "hosts_without_profile",
                    &["endpoint_host", "oracle_host"][..],
                ),
                (
                    "profile_and_endpoint_only",
                    &["profile", "endpoint_host"][..],
                ),
                ("profile_and_oracle_only", &["profile", "oracle_host"][..]),
                ("empty", &[][..]),
            ] {
                let mut doc: toml_edit::DocumentMut = FULL.parse().unwrap();
                doc.remove("mainnet");
                let mut table = toml_edit::Table::new();
                for key in keep_keys {
                    table.insert(key, toml_edit::value("old.example.invalid"));
                }
                doc.insert(table_key, toml_edit::Item::Table(table));
                let rebound: toml_edit::DocumentMut = rewrite_policy(
                    &doc,
                    "new-profile",
                    "new-rpc.example.invalid",
                    "new-oracle.example.invalid",
                    &digest,
                    true,
                )
                .unwrap()
                .parse()
                .unwrap();
                assert_eq!(
                    rebound[table_key]["profile"].as_str(),
                    Some("new-profile"),
                    "{table_key}/{label}"
                );
                assert_eq!(
                    rebound[table_key]["endpoint_host"].as_str(),
                    Some("new-rpc.example.invalid"),
                    "{table_key}/{label}"
                );
                assert_eq!(
                    rebound[table_key]["oracle_host"].as_str(),
                    Some("new-oracle.example.invalid"),
                    "{table_key}/{label}"
                );
                assert_eq!(
                    rebound[table_key]["installation_nonce_sha256"].as_str(),
                    Some(digest.as_str()),
                    "{table_key}/{label}"
                );
            }
        }
    }

    include!("enable_protections_authoring_tests.rs");
    include!("enable_protections_usage_tests.rs");

    /// The next steps and the refusal of an absent pin write the profile name
    /// as one shell argument.
    #[test]
    #[serial]
    fn printed_commands_quote_the_profile_name() {
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fixture = Fixture::new();
        let steps = next_steps(
            NAME_TO_QUOTE,
            &fixture.profile,
            &toml_edit::DocumentMut::new(),
            &[],
        );
        let commands: Vec<_> = steps
            .iter()
            .filter(|step| step.contains("--profile "))
            .collect();
        assert_eq!(commands.len(), 2, "{steps:?}");
        for command in commands {
            assert_commands_quote_the_name(command);
        }
        let (_, refusal) = refuse_absent_pin(
            NAME_TO_QUOTE,
            &fixture.profile,
            &fixture.window,
            &fixture.nonce_ref(),
        )
        .unwrap_err();
        assert_commands_quote_the_name(&refusal);
    }
}
