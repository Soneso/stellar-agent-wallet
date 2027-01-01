//! Steps every `smart-account deploy-*` verb shares: the preflight before the
//! deployment call and the rendering of its result or refusal.

use crate::common::network::deployment_fee;
use stellar_agent_core::envelope::{Envelope, OutputFormat};
use stellar_agent_core::error::WalletError;
use stellar_agent_network::NetworkContext;
use stellar_agent_smart_account::SaError;
use stellar_agent_smart_account::deployment::{DeployerKeypair, ResolvedFeePerOp};

use super::common::smart_account_error;
use crate::common::network::{EndpointFlags, TargetNetwork, network_context_for_command};
use crate::common::profile_access::{
    ensure_cli_write_supported, load_profile_or_synthesize_testnet,
};
use crate::common::render::{print_error, render_json};
use crate::common::resolve_profile_name;
use crate::common::signer_ceremony::resolve_deployer_keypair;

/// The flags a `deploy-*` verb passes to [`preflight`].
pub(super) struct DeployFlags<'a> {
    /// Wallet label of the deployer, the verb's name.
    pub(super) verb: &'static str,
    pub(super) profile: Option<&'a str>,
    pub(super) deployer_secret_env: Option<&'a str>,
    pub(super) sign_with_ledger: bool,
    pub(super) account_index: u32,
    pub(super) network: Option<TargetNetwork>,
    pub(super) rpc_url: Option<&'a str>,
    pub(super) fee: Option<&'a str>,
    pub(super) dry_run: bool,
}

/// The deployer, network context, and base fee a `deploy-*` verb deploys with.
pub(super) struct Preflight {
    pub(super) deployer: DeployerKeypair,
    pub(super) context: NetworkContext,
    pub(super) fee: ResolvedFeePerOp,
}

/// The error envelope of a `deploy-*` refusal.
pub(super) struct Refusal(Envelope<()>);

impl From<WalletError> for Refusal {
    fn from(error: WalletError) -> Self {
        Self(Envelope::err(&error))
    }
}

impl From<&SaError> for Refusal {
    fn from(error: &SaError) -> Self {
        smart_account_error(error).into()
    }
}

impl Refusal {
    /// Prints the refusal through [`print_error`]: an error envelope, or one
    /// line under `--output table`. Returns exit code `1`.
    pub(super) fn print(&self, format: OutputFormat) -> i32 {
        print_error(&self.0, format);
        1
    }
}

/// Checks profile support before network flags, deployer resolution and fee
/// resolution. Dry runs also refuse protected profiles and use the default fee.
///
/// These verbs open no audit writer, so an `mlock` degradation is reported
/// only through the warning `Wallet::unlock` emits.
pub(super) async fn preflight(flags: DeployFlags<'_>) -> Result<Preflight, Refusal> {
    let resolved = resolve_profile_name(flags.profile);
    let (profile, _origin) = load_profile_or_synthesize_testnet(&resolved)
        .map_err(|e| Refusal(Envelope::err_raw(e.code(), e.message())))?;
    ensure_cli_write_supported(&profile, &resolved.name)?;
    let context = network_context_for_command(
        &profile,
        &resolved.name,
        EndpointFlags {
            network: flags.network,
            rpc_url: flags.rpc_url,
            secondary_rpc_url: None,
        },
    )?;
    let (deployer, _mlock_degradation) = resolve_deployer_keypair(
        flags.deployer_secret_env,
        flags.sign_with_ledger,
        flags.account_index,
        flags.verb,
        &profile,
        &resolved.name,
    )
    .await?;
    let fee = deployment_fee(&context, flags.fee, flags.dry_run).await?;
    Ok(Preflight {
        deployer,
        context,
        fee,
    })
}

/// The fields of a deployment result that `--output table` prints.
pub(super) struct DeployedContract<'a> {
    /// What was deployed, such as `Ed25519 verifier`.
    pub(super) subject: &'a str,
    pub(super) address: &'a str,
    pub(super) wasm_sha256: &'a str,
    pub(super) status: &'a str,
    pub(super) tx_hash: Option<&'a str>,
    pub(super) ledger: Option<u32>,
}

/// Prints a deployment result as its envelope, or under `--output table` as
/// the redacted address, WASM hash, transaction hash, and ledger. Returns
/// exit code `0`.
pub(super) fn print_success<T: serde::Serialize>(
    result: &T,
    contract: &DeployedContract<'_>,
    format: OutputFormat,
) -> i32 {
    match format {
        OutputFormat::Table => {
            use stellar_agent_core::observability::redact_strkey_first5_last5;
            use stellar_agent_network::submit::redact_tx_hash;

            #[allow(clippy::print_stdout, reason = "CLI binary intentional user output")]
            {
                println!(
                    "{} {}: {}",
                    contract.subject,
                    contract.status,
                    redact_strkey_first5_last5(contract.address)
                );
                let wasm_display =
                    stellar_agent_core::hex::redact_hex_first8_last8(contract.wasm_sha256);
                println!("  wasm_sha256    {wasm_display}");
                if let Some(tx_hash) = contract.tx_hash {
                    println!("  tx_hash        {}", redact_tx_hash(tx_hash));
                } else {
                    let reason = if contract.status == "dry_run" {
                        "(dry-run)"
                    } else {
                        "(already deployed)"
                    };
                    println!("  tx_hash        {reason}");
                }
                if let Some(ledger) = contract.ledger {
                    println!("  ledger         {ledger}");
                }
            }
        }
        _ => render_json(&Envelope::ok(result)),
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A smart-account error refuses under its own `sa.*` wire code, with its
    /// message in the smart-account error text.
    #[test]
    fn a_smart_account_error_refuses_under_its_wire_code() {
        let error = SaError::RuleExpired {
            rule_id: 7,
            valid_until: 10,
            current: 11,
        };
        let message = format!("smart-account operation failed (sa.rule_expired): {error}");
        let hash = "ab".repeat(32);
        let sent = SaError::AfterSignedRequest(
            Box::new(error),
            stellar_agent_core::error::SignedRequest {
                ledger: None,
                tx_hash: None,
                envelope_hash: Some(hash.clone()),
            },
        );
        let local = Refusal::from(sent.inner()).0;
        assert!(
            matches!(local.error, Some(e) if e.code == "sa.rule_expired" && e.message == message)
        );
        let reply = Refusal::from(&sent).0;
        assert!(matches!(reply.error, Some(e) if e.code == "sa.rule_expired"
            && e.message == format!("{message}. {}", stellar_agent_core::error::signed_retry(None))
            && e.details.as_ref().is_some_and(|d| d["envelope_hash"] == hash)));
    }
}
