//! Help texts of the options that several subcommands share.
//!
//! An option has one text here for as long as it behaves the same. A command
//! whose option behaves differently uses the constant that names the
//! difference, or a doc comment on its own field.

// ── Profile ──────────────────────────────────────────────────────────────────

/// The profile must exist, except for a command that reads only the name.
pub(crate) const PROFILE: &str = "Profile to use. Default: `STELLAR_AGENT_PROFILE`, then `default`";

/// For commands that load through `load_profile_or_synthesize_testnet`.
pub(crate) const PROFILE_OR_TESTNET: &str = "Profile to use. Default: `STELLAR_AGENT_PROFILE`, \
     then `default`. Without any of them, public testnet settings apply";

/// For commands that never fall back to another name.
pub(crate) const PROFILE_REQUIRED: &str =
    "Profile to use; required. `STELLAR_AGENT_PROFILE` is not read";

/// For reads that ask an endpoint through `read_endpoint`.
pub(crate) const PROFILE_OF_READ: &str = "Profile whose endpoint is asked, else the one that \
     `STELLAR_AGENT_PROFILE` names. Without a name the command asks `--rpc-url`, else public testnet";

/// The positional half of the `profile_target` argument group.
pub(crate) const PROFILE_NAME: &str = "Name of the profile; required here or as `--profile`";

/// The flag half of the `profile_target` argument group.
pub(crate) const PROFILE_INSTEAD_OF_NAME: &str = "Name of the profile, in place of `NAME`";

// ── Network and output ───────────────────────────────────────────────────────

pub(crate) const NETWORK: &str =
    "`testnet` or `mainnet`; must equal the profile's network, which is the default";

pub(crate) const RPC_URL: &str = "RPC endpoint in place of the profile's; standard testnet only. It must not \
     contain a user name or password";

/// For reads that ask an endpoint through `read_endpoint`.
pub(crate) const RPC_URL_OF_READ: &str =
    "RPC endpoint to ask. With a profile it replaces the profile's; standard testnet only";

pub(crate) const SECONDARY_RPC_URL: &str =
    "Second RPC endpoint, on another host than the first. Default: the profile's";

pub(crate) const OUTPUT: &str = "`json` or `table`";

// ── Sending a transaction ────────────────────────────────────────────────────

/// The default is `DEFAULT_CLASSIC_FEE_STROOPS` of `stellar_agent_core::protocol_consts`, and
/// `auto` is the percentile that `parse_classic_fee_choice` of `stellar_agent_network` selects.
pub(crate) const FEE: &str = "Fee per operation: stroops, `auto` (95th percentile of recent fees) \
     or `auto:pNN`, for example `auto:p50`. Default: the profile's, then 100";

/// The default is `DEFAULT_SUBMIT_TIMEOUT_SECS` of `stellar_agent_core::profile::schema`.
pub(crate) const TIMEOUT: &str =
    "Seconds to wait for the send and the confirmation. Default: the profile's, then 60";

/// The limit is `BUSINESS_ID_MAX` of `stellar_agent_network::policy_state::operations`;
/// `BusinessId::parse` checks the characters.
pub(crate) const BUSINESS_ID: &str = "Your own name for this operation: 1 to 64 printable ASCII \
     characters, no spaces. Required on a protected profile, where a repeat continues the \
     operation or prints its state; the exit code is then 1 until the operation has succeeded";

pub(crate) const SECRET_ENV: &str = "Name of the environment variable that holds the secret key, \
     never the key itself; standard testnet only";

pub(crate) const SIGN_WITH_LEDGER: &str = "Sign with the connected Ledger";

pub(crate) const LEDGER_ACCOUNT_INDEX: &str = "Account index on the Ledger";

pub(crate) const BUILD_ONLY: &str =
    "Print the unsigned transaction and stop; standard testnet only";

pub(crate) const SIGN_ONLY: &str =
    "Sign this transaction, print it and stop; standard testnet only";

pub(crate) const SUBMIT_ONLY: &str = "Send this signed transaction; standard testnet only";

// ── Vaults ───────────────────────────────────────────────────────────────────

pub(crate) const VAULT: &str = "C address of the vault";

pub(crate) const VAULT_ACCOUNT: &str = "C address of your smart account";

pub(crate) const OVERRIDE_UPGRADABLE: &str =
    "Use the vault although its owner can replace its code; refused without this";

// ── Keys, approvals and records ──────────────────────────────────────────────

pub(crate) const OWNER_SECRET_ENV: &str = "Name of the environment variable that holds the \
     owner's secret key, never the key itself";

pub(crate) const REPLACE_KEY: &str = "Replace the key that is already stored; refused without this";

pub(crate) const EXPECTED_ADDRESS: &str = "Refuse unless the secret key belongs to this G address";

pub(crate) const APPROVAL_ID: &str = "Approval id that the payment command or the agent reported";

pub(crate) const AUTHORIZATION_ID: &str =
    "The `authorization_id` that `mpp charge authorize` returned";

pub(crate) const AUDIT_REASON: &str =
    "Your reason, stored in the audit log; a secret key in it is replaced with `[REDACTED]`";

pub(crate) const HOME_DOMAIN: &str =
    "Domain in lowercase ASCII, for example `testanchor.stellar.org`";

pub(crate) const TOOLSETS_DIR: &str =
    "Folder that holds the installed toolsets. Default: the wallet's own";

pub(crate) const TOOLSET_NAME: &str = "Name of the installed toolset";

// ── One command under two names ──────────────────────────────────────────────

/// The first line, as a macro because `concat!` accepts only literals.
macro_rules! rotate_counterparty_key {
    () => {
        "Replace the key that protects the stored `stellar.toml` files"
    };
}

/// Short help of `profile rotate-counterparty-key` and `counterparty rotate-hmac-key`.
pub(crate) const ROTATE_COUNTERPARTY_KEY: &str = rotate_counterparty_key!();

/// Long help of the same two commands.
pub(crate) const ROTATE_COUNTERPARTY_KEY_LONG: &str = concat!(
    rotate_counterparty_key!(),
    ".\n\nEvery stored file becomes invalid: run `counterparty warm-up` or `counterparty refresh` \
     afterwards. `profile rotate-counterparty-key` and `counterparty rotate-hmac-key` do the same."
);
