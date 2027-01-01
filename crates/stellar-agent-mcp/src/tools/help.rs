//! Texts that an MCP client reads for the fields and tools that share a meaning.
//!
//! A field has one text here for as long as it behaves the same. A tool whose field behaves
//! differently uses the macro that names the difference, or a text on its own field.
//!
//! These are macros because `#[doc = …]` and `concat!` take only literals. A schema joins the doc
//! lines of a field with line breaks, so a text that needs more than one line stands in one
//! `#[doc = "…"]`.

// ── Chain and account ────────────────────────────────────────────────────────

macro_rules! chain_id {
    () => {
        "`stellar:testnet` or `stellar:mainnet`; must equal the chain of the wallet's profile."
    };
}
pub(super) use chain_id;

/// For the tools that `unsupported_write_refusal` stops on mainnet and on a protected testnet
/// profile.
macro_rules! testnet_chain_id {
    () => {
        "`stellar:testnet`: this tool works only on a testnet profile without protections."
    };
}
pub(super) use testnet_chain_id;

/// For the SEP-43 getters, which take the chain of the profile when the field is missing.
macro_rules! optional_chain_id {
    () => {
        "May be missing. When given, it must equal the chain of the wallet's profile: \
         `stellar:testnet` or `stellar:mainnet`."
    };
}
pub(super) use optional_chain_id;

/// The commit compares the key that signs with this account.
macro_rules! source {
    () => {
        "G address of the wallet's account, which pays; stellar_sep43_get_address returns it."
    };
}
pub(super) use source;

macro_rules! signer_address {
    () => {
        "May be missing. When given, it must equal the wallet's address, or the call refuses."
    };
}
pub(super) use signer_address;

macro_rules! network_passphrase {
    () => {
        "May be missing. When given, it is only compared: it must equal the network passphrase of \
         the wallet's profile."
    };
}
pub(super) use network_passphrase;

// ── Preparation ──────────────────────────────────────────────────────────────

/// The limit is `BUSINESS_ID_MAX` of `stellar_agent_network::policy_state::operations`;
/// `BusinessId::parse` checks the characters.
macro_rules! business_id {
    () => {
        "Your own name for this operation: 1 to 64 printable ASCII characters, no spaces. \
         Required on a protected profile, where a repeat continues the operation or reports its \
         state. Other profiles only echo it: there it prevents no second payment."
    };
}
pub(super) use business_id;

/// The default is `DEFAULT_CLASSIC_FEE_STROOPS` of `stellar_agent_core::protocol_consts`, and
/// `auto` is the percentile that `parse_classic_fee_choice` of `stellar_agent_network` selects.
macro_rules! fee {
    () => {
        "Fee per operation: stroops, `auto` (95th percentile of recent fees) or `auto:pNN`, for \
         example `auto:p50`. Default: the profile's, then 100."
    };
}
pub(super) use fee;

/// The end of each preparation tool's text.
macro_rules! prepared {
    () => {
        "The answer holds envelope_xdr, nonce and expires_at_unix_ms for the commit. When it \
         holds approval, tell the owner what it is for, wait for the approval, then commit with \
         its approval_nonce. A protected profile needs business_id. The same id again resumes or \
         reports the operation; an answer without an envelope is such a report, and there is \
         nothing to commit."
    };
}
pub(super) use prepared;

// ── Commit ───────────────────────────────────────────────────────────────────

macro_rules! as_in_preparation {
    () => {
        "As in the preparation."
    };
}
pub(super) use as_in_preparation;

/// The envelope route compares these bytes with a fresh build. The canonical route of a protected
/// profile rebuilds the envelope from the stored operation.
macro_rules! envelope_xdr {
    () => {
        "`envelope_xdr` of the preparation, unchanged. Only an operation that a protected profile \
         stored under `business_id` commits without it."
    };
}
pub(super) use envelope_xdr;

/// The nonce is an HMAC over the envelope, the expiry and the name of the commit tool. It is
/// checked before anything is signed.
macro_rules! nonce {
    () => {
        "`nonce` of the preparation; needed whenever `envelope_xdr` is."
    };
}
pub(super) use nonce;

/// The expiry is part of what the nonce authenticates, so another value refuses.
macro_rules! expires_at_unix_ms {
    () => {
        "`expires_at_unix_ms` of the preparation, unchanged; needed whenever `envelope_xdr` is."
    };
}
pub(super) use expires_at_unix_ms;

/// A protected profile verifies a nonce that is given also where its policy asks for no approval.
macro_rules! approval_nonce {
    () => {
        "`approval_nonce` from the `approval` of the preparation, once the owner has approved. \
         Leave out when there was no `approval`."
    };
}
pub(super) use approval_nonce;

/// The end of each tool's text that sends a transaction.
macro_rules! open_outcome {
    () => {
        "When an error carries error.details.tx_hash, never send again: ask \
         stellar_transaction_status about that hash. After submission.tx_already_submitted this \
         call sent nothing. The hash names an earlier transaction: your own first try, or \
         another one that blocks this. Find out which before you try again."
    };
}
pub(super) use open_outcome;

/// A commit answers with success when the primary endpoint reports it. The operation stays open
/// until the checks with the second endpoint confirm it.
macro_rules! protected_success {
    () => {
        "On a protected profile ask stellar_transaction_status even after a successful commit, and \
         follow next_action in recovery.attempts or recovery.subject while the outcome is open."
    };
}
pub(super) use protected_success;

/// The end of each commit tool's text.
macro_rules! commit {
    () => {
        concat!(
            "If the preparation asked for an approval, commit only after the owner has approved. \
             When the nonce has expired and no earlier commit may have gone through, \
             prepare again with the same fields; an approval still \
             counts while envelope_xdr stays the same. The answer holds tx_hash; one with status \
             replayed only reports the operation. ",
            $crate::tools::help::protected_success!(),
            " ",
            $crate::tools::help::open_outcome!(),
        )
    };
}
pub(super) use commit;

// ── Calls that act at once ───────────────────────────────────────────────────

/// For the SEP-43 transaction tools and the x402 payments, where the approval binds the fields of
/// the first call.
macro_rules! repeat_approval_nonce {
    () => {
        "Leave out in the first call. When its answer holds `approval`, nothing was signed: repeat \
         the same call with this `approval_nonce` once the owner has approved."
    };
}
pub(super) use repeat_approval_nonce;

/// `dispatch_gate` refuses because these tools keep no state between two calls.
macro_rules! no_approval_route {
    () => {
        "This call cannot wait for an approval: report policy.approval_required_unsupported to the \
         owner."
    };
}
pub(super) use no_approval_route;

/// SEP-43 lets only these operations wait, because an approval must name what it pays.
macro_rules! approvable_transactions {
    () => {
        "Only one payment, path payment, account creation or trustline change can wait for an \
         approval; for anything else report policy.approval_required_unsupported. Each signed call \
         counts against the spending limits again."
    };
}
pub(super) use approvable_transactions;

/// For the two SEP-43 transaction tools.
macro_rules! transaction_xdr {
    () => {
        "The transaction envelope, as base64 XDR. It may already carry signatures, but needs room \
         for one more."
    };
}
pub(super) use transaction_xdr;

// ── x402 ─────────────────────────────────────────────────────────────────────

/// The wallet decodes base64 first, then reads the text as JSON.
macro_rules! payment_required {
    () => {
        "A string with the JSON or base64 of one `accepts` entry of the server's demand, not of the \
         whole 402 answer. Pick one with `scheme` `exact`, the wallet's network and \
         `extra.areFeesSponsored` true. `amount` is in the token's smallest unit."
    };
}
pub(super) use payment_required;

/// The requirements are checked before the chain, so invalid ones answer their own `x402.*` code.
macro_rules! x402_chain_id {
    () => {
        "`stellar:testnet` or `stellar:mainnet`; must equal the chain of the wallet's profile. The \
         requirements call mainnet `stellar:pubnet`, this field does not."
    };
}
pub(super) use x402_chain_id;

macro_rules! x402_payment {
    () => {
        concat!(
            "Before the call check payTo, asset and amount against the owner's order. ",
            "A new business_id for the same order can pay twice. \
             An answer with status replayed signed nothing and is no receipt: operation.state is \
             what the wallet has stored, and payload_released there means handed out, not paid. \
             next approve: the owner has to approve first; next wait: ask \
             stellar_transaction_status with business_id; next none: the operation has ended. \
             When an error says that a retry could pay twice, do not call again: tell the owner."
        )
    };
}
pub(super) use x402_payment;

// ── DeFi ─────────────────────────────────────────────────────────────────────

macro_rules! smart_account {
    () => {
        "C address of the owner's smart account."
    };
}
pub(super) use smart_account;

/// URLs with a user name or a password are refused.
macro_rules! secondary_rpc_url {
    () => {
        "Second RPC endpoint, on another host than the first. Default: the profile's."
    };
}
pub(super) use secondary_rpc_url;

/// The pin of the vault's code has no such override.
macro_rules! override_upgradable {
    () => {
        "`true` uses the vault although its owner can replace its code; refused without this. Only \
         the owner may decide it. Default: false."
    };
}
pub(super) use override_upgradable;

/// What the two vault tools have in common after the sentence that says what they do.
macro_rules! vault_call {
    () => {
        concat!(
            "This one call signs and sends. Works only on a testnet profile without protections. \
             status submitted means that the transaction is confirmed; the answer holds no \
             transaction hash. After vault.upgradable_refused ask the owner; never override on \
             your own. ",
            $crate::tools::help::no_approval_route!(),
            " ",
            $crate::tools::help::open_outcome!(),
        )
    };
}
pub(super) use vault_call;

macro_rules! vault_address {
    () => {
        "C address of the vault."
    };
}
pub(super) use vault_address;

/// The least amounts are required fields, so that a missing protection is never a default.
macro_rules! least_amounts {
    () => {
        "Least amount to accept for each asset of the vault, in its order. Each is a whole number \
         in a string in the smallest unit of the asset. `\"0\"` gives no protection against a worse \
         price; ask the owner first."
    };
}
pub(super) use least_amounts;

// ── MPP ──────────────────────────────────────────────────────────────────────

/// The states that `is_unclaimed` of the MPP store names. The status view shows an expired one as
/// `expired_unresolved`.
macro_rules! unclaimed_status {
    () => {
        "status prepared, approval_pending or ready"
    };
}
pub(super) use unclaimed_status;

/// For the tools that answer an audit error with `stored_without_audit_row`, whose message names
/// the next step.
macro_rules! state_stored {
    () => {
        "When an error carries details.state_stored true, the result is stored: follow the \
         error's message."
    };
}
pub(super) use state_stored;

// ── Contracts, anchors and messages ──────────────────────────────────────────

macro_rules! message_encoding {
    () => {
        "How `message` is written: `utf8` (default) or `base64` for binary data."
    };
}
pub(super) use message_encoding;

macro_rules! anchor_domain {
    () => {
        "Domain of the anchor, for example `testanchor.stellar.org`. Give this or the server URL; \
         the domain wins over the URL."
    };
}
pub(super) use anchor_domain;

/// For the tools that call the transfer server of an anchor. The wallet reads the anchor's network
/// from its stellar.toml, which a direct URL does not have and which may leave the network out.
macro_rules! anchor_network {
    () => {
        "sep24.chain_anchor_network_mismatch: the anchor serves another network; ask the owner for \
         another anchor. When warnings has an entry, the anchor's network was not checked: tell the \
         owner."
    };
}
pub(super) use anchor_network;

macro_rules! language {
    () => {
        "Language of the anchor's texts, for example `en`."
    };
}
pub(super) use language;

macro_rules! authorization_id {
    () => {
        "`authorization_id` that stellar_mpp_charge_prepare returned."
    };
}
pub(super) use authorization_id;
