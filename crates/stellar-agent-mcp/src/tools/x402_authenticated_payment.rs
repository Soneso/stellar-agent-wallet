//! `stellar_x402_authenticated_payment` MCP tool: verifies the counterparty
//! with SEP-10, then builds an x402 payment.
//!
//! x402 has no wire field for an identity. The tool therefore returns two
//! values for the host's HTTP request: the `PAYMENT-SIGNATURE` header and the
//! `Authorization: Bearer` token of the sign-in. The token never enters the
//! transaction, the authorization entry or a log.
//!
//! A failed sign-in stops the call before the payment is built or signed. An
//! approval or an operation record of the call can already exist then.
//!
//! The payment requirements are validated before the policy gate and the
//! sign-in, so an invalid request costs no usage and sends nothing to the
//! counterparty. The sign-in uses an ephemeral key, never the payer's.
use super::x402_create_payment::payment_error_result;
use rmcp::{
    handler::server::wrapper::Parameters, model::CallToolResult, schemars, serde, tool, tool_router,
};
use stellar_agent_core::error::SignedRequest;
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_network::CheckedChain;

use stellar_agent_x402_identity::{
    IdentityError, resolve_and_verify_counterparty, resolve_and_verify_counterparty_authorized,
};

use super::help;
use crate::server::WalletServer;
use crate::tools::x402_create_payment::X402CreatePaymentArgs;

/// Whether the verified domain declares the `payTo` account.
///
/// It is a display signal and refuses nothing, because the `ACCOUNTS` list of
/// SEP-1 does not reliably name payment recipients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PaytoAnchored {
    /// The payee is in the domain's `ACCOUNTS` list.
    Anchored,
    /// The domain lists accounts, and the payee is not one of them.
    NotAnchored,
    /// The list is empty or absent, or the payee is no classic account.
    Unknown,
}

impl PaytoAnchored {
    /// The wire string of the tool's JSON output.
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Anchored => "anchored",
            Self::NotAnchored => "not_anchored",
            Self::Unknown => "unknown",
        }
    }
}

/// Compares `pay_to` with the `accounts` of a verified counterparty session.
///
/// An M payee counts as its base G account. A C or W payee is `Unknown`,
/// because SEP-1 lists classic accounts only.
pub(super) fn compute_payto_anchored(pay_to: &str, accounts: &[String]) -> PaytoAnchored {
    if accounts.is_empty() {
        return PaytoAnchored::Unknown;
    }
    let account = match stellar_strkey::Strkey::from_string(pay_to) {
        Ok(stellar_strkey::Strkey::PublicKeyEd25519(key)) => key.to_string(),
        Ok(stellar_strkey::Strkey::MuxedAccountEd25519(m)) => {
            stellar_strkey::ed25519::PublicKey(m.ed25519).to_string()
        }
        _ => return PaytoAnchored::Unknown,
    };
    if accounts.iter().any(|a| a == account.as_str()) {
        PaytoAnchored::Anchored
    } else {
        PaytoAnchored::NotAnchored
    }
}

/// Arguments for the `stellar_x402_authenticated_payment` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct X402AuthenticatedPaymentArgs {
    #[doc = help::payment_required!()]
    pub payment_required: String,

    #[doc = help::x402_chain_id!()]
    pub chain_id: String,

    // A failure of the sign-in stops the call before a payment is built. The key of the sign-in is
    // made for one call and is not the key that pays.
    #[doc = "Domain of the server that is paid, in lowercase ASCII, from the owner: \
        `testanchor.stellar.org`. The wallet signs in there first."]
    pub home_domain: String,

    #[doc = help::signer_address!()]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,

    #[doc = help::repeat_approval_nonce!()]
    #[serde(default)]
    pub approval_nonce: Option<String>,

    #[doc = help::business_id!()]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_id: Option<String>,
}

/// Maps [`IdentityError`] to a tool error with its `identity.*` code.
///
/// The text carries no token and no response body. The gate quotes server text
/// that it could not validate to a fixed shape, and names an endpoint by host
/// and port only.
///
/// The mainnet signing refusal answers `network.mainnet_write_forbidden`. A
/// refused authorization of the SEP-10 challenge arises only on a protected
/// profile, which answers it with [`authorization_refusal`].
pub(super) fn identity_error_to_tool_result(err: &IdentityError) -> CallToolResult {
    match err {
        IdentityError::Sep10AuthFailed { posted: true, .. } => {
            super::x402_create_payment::payment_error_result(
                err.wire_code(),
                err.to_string(),
                Some(&Default::default()),
            )
        }
        IdentityError::MainnetSigningForbidden { .. } => {
            crate::tools::common::x402_mainnet_signing_forbidden_result()
        }
        other => crate::tools::common::business_error_result(other.wire_code(), other.to_string()),
    }
}

/// The word that names mainnet in a text about a protected call. Any other chain
/// gets none.
fn mainnet_word<C: CheckedChain>() -> &'static str {
    if C::CHAIN.is_mainnet() {
        "mainnet "
    } else {
        ""
    }
}

/// Answers a refused authorization of `action` with
/// `network.protected_authorization_refused`. The text ends with `outcome` and
/// names no precondition.
fn authorization_refusal<C: CheckedChain>(
    action: &str,
    outcome: &str,
    request: Option<&SignedRequest>,
) -> CallToolResult {
    let chain = mainnet_word::<C>();
    payment_error_result(
        stellar_agent_core::error::NetworkError::ProtectedAuthorizationRefused.code(),
        format!("the {chain}authorization for this {action} was refused; {outcome}"),
        request,
    )
}

/// Answers a refused intent, submission or release authorization after sign-in.
fn payment_authorization_refusal<C: CheckedChain>(
    transmitted: Option<&SignedRequest>,
) -> CallToolResult {
    authorization_refusal::<C>("payment", "the payment payload was withheld", transmitted)
}

/// Router of the `stellar_x402_authenticated_payment` tool.
///
/// The tool sends no transaction and does not call the resource. The host does
/// both with the returned values.
///
/// # Errors
///
/// A `chain_id` other than the profile's is a JSON-RPC error. Invalid
/// requirements answer as in `stellar_x402_create_payment`, and a failed sign-in
/// answers its `identity.*` code. A sign-in endpoint must be on the home domain or below
/// it.
///
/// Endpoint, credential, clock, witness, policy and approval refusals keep
/// their own codes. Any other failure to build the payment is
/// `x402.payment_build_failed`.
#[mcp_tool_router]
#[tool_router(router = x402_authenticated_payment_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_x402_authenticated_payment",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_x402_authenticated_payment",
        description = concat!(
            "Sign an x402 payment after a sign-in at home_domain (SEP-10) that proves whose server \
            it is. Without that need use stellar_x402_create_payment. Repeat the HTTP request once \
            with paymentSignature as the PAYMENT-SIGNATURE header and authorization as the \
            Authorization header; keep both secret. payto_anchored not_anchored means that the \
            domain does not list the recipient as its account: ask the owner before you send the \
            request. Read the reply with stellar_x402_parse_receipt. ",
            help::x402_payment!(),
        ),
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_x402_authenticated_payment(
        &self,
        Parameters(args): Parameters<X402AuthenticatedPaymentArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_x402_authenticated_payment", None) {
            return Ok(result);
        }
        let home_domain = args.home_domain;
        let payment_args = X402CreatePaymentArgs {
            approval_nonce: args.approval_nonce,
            payment_required: args.payment_required,
            chain_id: args.chain_id,
            address: args.address,
            business_id: args.business_id,
        };
        if self.protected() {
            // Mainnet without the enabled context answers the signing refusal
            // rather than the admission's.
            let refused = self.write_context.is_none() && self.context.chain_id.is_mainnet();
            // A fixed test session would stand in for the authorized sign-in.
            #[cfg(any(test, feature = "test-helpers"))]
            let refused = refused || self.x402_identity_session_override.is_some();
            if refused {
                return Ok(crate::tools::common::x402_mainnet_signing_forbidden_result());
            }
            return self
                .protected_x402_payment(payment_args, Some(home_domain))
                .await;
        }
        self.ordinary_x402_payment(payment_args, Some(home_domain))
            .await
    }
}

pub(super) fn validate_home_domain_for_x402(home_domain: &str) -> Result<(), IdentityError> {
    stellar_agent_network::counterparty::fetch::validate_home_domain(home_domain).map_err(|error| {
        let detail = match error {
            stellar_agent_network::counterparty::CounterpartyError::HomeDomainInvalid {
                detail,
            } => detail,
            other => other.to_string(),
        };
        IdentityError::HomeDomainInvalid { detail }
    })
}

impl WalletServer {
    /// Runs the SEP-10 identity gate for `home_domain`.
    ///
    /// A test build can replace the session. Production always runs the gate.
    pub(super) async fn verify_x402_counterparty(
        &self,
        home_domain: &str,
        network_passphrase: &str,
    ) -> Result<stellar_agent_x402_identity::VerifiedCounterpartySession, IdentityError> {
        #[cfg(test)]
        IDENTITY_CALLS.with(|count| count.set(count.get() + 1));
        #[cfg(test)]
        if IDENTITY_FAILURE.with(std::cell::Cell::get) {
            return Err(IdentityError::HomeDomainUnresolvable {
                authority: home_domain.to_owned(),
                reason: "test fault".to_owned(),
            });
        }
        #[cfg(any(test, feature = "test-helpers"))]
        if let Some(probe) = &self.x402_identity_probe
            && let Err(authority) = probe(home_domain)
        {
            return Err(IdentityError::HomeDomainUnresolvable {
                authority,
                reason: "test probe".to_owned(),
            });
        }
        #[cfg(any(test, feature = "test-helpers"))]
        if let Some((jwt, sub, accounts)) = &self.x402_identity_session_override {
            return Ok(stellar_agent_x402_identity::VerifiedCounterpartySession {
                jwt: jwt.clone(),
                sub: sub.clone(),
                home_domain: home_domain.to_owned(),
                accounts: accounts.clone(),
            });
        }
        resolve_and_verify_counterparty(home_domain, network_passphrase).await
    }
}

impl WalletServer {
    /// Signs in to `home_domain` over the protected `inputs`.
    ///
    /// The returned session is the only source of the receipt that an
    /// authenticated payment continues. A test build can replace the transport,
    /// which carries the stellar.toml fetch and the SEP-10 requests only.
    pub(super) async fn x402_sign_in<C: CheckedChain>(
        &self,
        home_domain: &str,
        inputs: stellar_agent_x402_identity::CheckedIdentityInputs<'_, C>,
    ) -> Result<stellar_agent_x402_identity::CheckedCounterpartySession<C>, CallToolResult> {
        #[cfg(any(test, feature = "test-helpers"))]
        let verified = if let Some(transport) = &self.x402_identity_transport_override {
            stellar_agent_x402_identity::resolve_and_verify_counterparty_authorized_at(
                home_domain,
                &transport.toml_base_url,
                &transport.http,
                transport.web_auth_override.as_deref(),
                inputs,
            )
            .await
        } else {
            resolve_and_verify_counterparty_authorized(home_domain, inputs).await
        };
        #[cfg(not(any(test, feature = "test-helpers")))]
        let verified = resolve_and_verify_counterparty_authorized(home_domain, inputs).await;
        verified.map_err(|err| {
            // A refused authorization was logged with its cause where it was
            // refused.
            if matches!(err, IdentityError::ProtectedAuthorizationRefused) {
                return authorization_refusal::<C>(
                    "SEP-10 authentication",
                    "no signed challenge was submitted",
                    None,
                );
            }
            // The home domain stays out of the log, because it can be the very
            // argument whose form the gate refused.
            tracing::warn!(
                error_code = %err.wire_code(),
                "x402_authenticated_payment: {}identity gate aborted before payment",
                mainnet_word::<C>(),
            );
            identity_error_to_tool_result(&err)
        })
    }
}

/// Renders a protected payment failure after the sign-in.
///
/// A refused authorization answers `network.protected_authorization_refused`
/// and names no precondition. Policy denials, total-budget epoch, unsupported
/// muxed contract, readiness, deadline, endpoint identity and cross-check
/// refusals keep their own codes. Every other failure is
/// `x402.payment_build_failed`.
///
/// `transmitted` adds the advice for a request that already left the wallet,
/// with the authorization's last ledger once the signed simulation started.
pub(super) fn authenticated_payment_error<C: CheckedChain>(
    error: &stellar_agent_x402::X402Error,
    withheld: &str,
    transmitted: Option<&SignedRequest>,
) -> CallToolResult {
    use crate::tools::x402_create_payment::protected_x402_error;
    use stellar_agent_network::checked::CheckedAuthorizationError;
    use stellar_agent_x402::X402Error;
    match error {
        X402Error::MuxedContractProtocolUnsupported { .. } => {
            payment_error_result(error.wire_code(), error.to_string(), transmitted)
        }
        X402Error::CheckedAuthorization(
            CheckedAuthorizationError::PolicyDenied(_) | CheckedAuthorizationError::TotalEpoch(_),
        )
        | X402Error::Readiness(_)
        | X402Error::Deadline
        | X402Error::Margin => protected_x402_error::<C>(error, withheld, transmitted),
        X402Error::CheckedAuthorization(_) | X402Error::ProtectedAuthorizationRefused => {
            payment_authorization_refusal::<C>(transmitted)
        }
        X402Error::EndpointIdentity(refusal) | X402Error::CrossCheck(refusal) => {
            payment_error_result(
                refusal.code(),
                refusal.signed_request_message(),
                transmitted,
            )
        }
        other => payment_error_result("x402.payment_build_failed", other.to_string(), transmitted),
    }
}

/// Renders an approval or release record failure after release consumption.
///
/// A refused authorization answers with the payment refusal text. Every other
/// error keeps its code and names where the payment was withheld.
pub(super) fn authenticated_terminal_error<C: CheckedChain>(
    error: &stellar_agent_core::WalletError,
    withheld: &str,
    transmitted: Option<&SignedRequest>,
) -> CallToolResult {
    let code = error.code();
    if code == stellar_agent_core::error::NetworkError::ProtectedAuthorizationRefused.code() {
        return payment_authorization_refusal::<C>(transmitted);
    }
    payment_error_result(
        code,
        format!(
            "payment withheld {withheld}: {}",
            error.signed_request_message()
        ),
        transmitted,
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_x402_authenticated_payment` with the given args,
    /// bypassing the rmcp transport.
    ///
    /// Integration-test entry point for handler-level checks.
    ///
    /// # Errors
    ///
    /// Propagates `rmcp::ErrorData` from the `dispatch_gate` preamble.
    /// Identity gate and X402 semantic errors are returned as
    /// `Ok(CallToolResult)` with `is_error = Some(true)`.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_x402_authenticated_payment(
        &self,
        args: X402AuthenticatedPaymentArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_x402_authenticated_payment(Parameters(args))
            .await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
thread_local! {
    pub(super) static IDENTITY_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static IDENTITY_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
mod approval_boundary_tests {
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn x402_queue_reads_no_signer_and_runs_no_identity_gate() {
        crate::tools::x402_create_payment::approval_tests::queue_key_case(true).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn authenticated_x402_queue_skips_sep10() {
        crate::tools::x402_create_payment::approval_tests::queue_key_case(true).await;
    }
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn approval_expiring_during_preparation_signs_nothing() {
        crate::tools::x402_create_payment::approval_tests::expiry_case(true, false).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn key_read_crossing_expiry_signs_nothing() {
        crate::tools::x402_create_payment::approval_tests::expiry_case(true, true).await;
    }
}

#[cfg(test)]
pub(super) fn identity_calls_on_this_thread() -> u64 {
    IDENTITY_CALLS.with(std::cell::Cell::get)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use crate::tools::common::decode_payment_required_input;
    use stellar_agent_network::{Mainnet, Testnet};

    // ── compute_payto_anchored ─────────────────────────────────────────────────

    #[test]
    fn muxed_payee_anchoring_uses_only_the_account_base() {
        let m = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [1; 32],
            id: 7,
        }
        .to_string();
        let base = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .as_str()
            .to_owned();
        assert_eq!(
            compute_payto_anchored(&m, std::slice::from_ref(&base)),
            PaytoAnchored::Anchored
        );
        assert_eq!(
            compute_payto_anchored(&m, &[PAY_TO_A.to_owned()]),
            PaytoAnchored::NotAnchored
        );
        assert_eq!(compute_payto_anchored(&m, &[]), PaytoAnchored::Unknown);
        let w = stellar_strkey::MuxedContract {
            contract_id: [1; 32],
            id: 7,
        }
        .to_string();
        assert_eq!(compute_payto_anchored(&w, &[base]), PaytoAnchored::Unknown);
    }

    #[test]
    fn mainnet_muxed_protocol_error_keeps_its_code() {
        let error = stellar_agent_x402::X402Error::MuxedContractProtocolUnsupported {
            protocol_version: 29,
        };
        let result = authenticated_payment_error::<Mainnet>(&error, "before signing", None);
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "x402.muxed_contract_protocol_unsupported");
        assert_eq!(message, error.to_string());
    }

    const PAY_TO_A: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const PAY_TO_B: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";
    const PAY_TO_C: &str = "GBBHQ7H4V6RRORKYLHTCAWP6MOHNORRFJSDPXDFYDGJB2LPZUFPXUEW3";
    // A C-strkey (SAC contract) destination, the dominant x402 `payTo` shape.
    const PAY_TO_SAC: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

    /// Empty ACCOUNTS list → "unknown".
    #[test]
    fn payto_anchored_unknown_when_accounts_empty() {
        let signal = compute_payto_anchored(PAY_TO_A, &[]);
        assert_eq!(
            signal,
            PaytoAnchored::Unknown,
            "empty accounts must yield Unknown"
        );
        assert_eq!(signal.as_str(), "unknown");
    }

    /// payTo in non-empty ACCOUNTS → "anchored".
    #[test]
    fn payto_anchored_anchored_when_paytoin_accounts() {
        let accounts = vec![PAY_TO_A.to_owned(), PAY_TO_B.to_owned()];
        let signal = compute_payto_anchored(PAY_TO_A, &accounts);
        assert_eq!(
            signal,
            PaytoAnchored::Anchored,
            "payTo in accounts must yield Anchored"
        );
        assert_eq!(signal.as_str(), "anchored");
    }

    /// payTo NOT in non-empty ACCOUNTS → "not_anchored".
    #[test]
    fn payto_anchored_not_anchored_when_paytomissing_from_accounts() {
        let accounts = vec![PAY_TO_A.to_owned(), PAY_TO_B.to_owned()];
        let signal = compute_payto_anchored(PAY_TO_C, &accounts);
        assert_eq!(
            signal,
            PaytoAnchored::NotAnchored,
            "payTo absent from non-empty accounts must yield NotAnchored"
        );
        assert_eq!(signal.as_str(), "not_anchored");
    }

    /// A C-strkey `payTo` (SAC destination) against a non-empty G-only
    /// ACCOUNTS list → "unknown", NOT "not_anchored"; SEP-1 ACCOUNTS only lists
    /// G-strkeys, so a C destination can never match and anchoring is
    /// indeterminate (avoids a false-alarm warning on the dominant x402 case).
    #[test]
    fn payto_anchored_unknown_when_payto_is_c_strkey() {
        let accounts = vec![PAY_TO_A.to_owned(), PAY_TO_B.to_owned()];
        let signal = compute_payto_anchored(PAY_TO_SAC, &accounts);
        assert_eq!(
            signal,
            PaytoAnchored::Unknown,
            "a C-strkey payTo against G-only ACCOUNTS must yield Unknown, not NotAnchored"
        );
        assert_eq!(signal.as_str(), "unknown");
    }

    /// Single-element ACCOUNTS, payTo matches → "anchored".
    #[test]
    fn payto_anchored_single_entry_match() {
        let accounts = vec![PAY_TO_B.to_owned()];
        let signal = compute_payto_anchored(PAY_TO_B, &accounts);
        assert_eq!(signal, PaytoAnchored::Anchored);
    }

    /// Single-element ACCOUNTS, payTo differs → "not_anchored".
    #[test]
    fn payto_anchored_single_entry_no_match() {
        let accounts = vec![PAY_TO_B.to_owned()];
        let signal = compute_payto_anchored(PAY_TO_A, &accounts);
        assert_eq!(signal, PaytoAnchored::NotAnchored);
    }

    // ── decode_payment_required_input ──────────────────────────────────────────

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn muxed_contract_payment_refuses_before_state() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                serde_json::json!({
                    "passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    "protocolVersion": 29
                }),
            ))
            .mount(&rpc)
            .await;
        let mut server = make_require_approval_server();
        server.context =
            stellar_agent_network::NetworkContext::new(server.profile.chain_id, rpc.uri());
        let mut requirements: serde_json::Value =
            serde_json::from_str(&sample_requirements_json()).unwrap();
        requirements["payTo"] = serde_json::json!(
            stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string()
        );
        let before = std::fs::read_dir(home.path()).unwrap().count();
        let result = server
            .call_stellar_x402_authenticated_payment(X402AuthenticatedPaymentArgs {
                payment_required: requirements.to_string(),
                chain_id: "stellar:testnet".to_owned(),
                home_domain: String::new(),
                address: None,
                business_id: None,
                approval_nonce: None,
            })
            .await
            .unwrap();
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "x402.muxed_contract_protocol_unsupported");
        assert_eq!(
            message,
            "a W (muxed contract) payee requires Stellar protocol 30 or later; the network reports protocol 29"
        );
        assert!(!text.contains("paymentSignature"));
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), before);
    }

    fn sample_requirements_json() -> String {
        serde_json::json!({
            "scheme": "exact",
            "network": "stellar:testnet",
            "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
            "amount": "1000000",
            "payTo": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "maxTimeoutSeconds": 300,
            "extra": { "areFeesSponsored": true }
        })
        .to_string()
    }

    #[test]
    fn decode_raw_json_input() {
        let json_str = sample_requirements_json();
        let result = decode_payment_required_input(&json_str);
        assert!(result.is_ok(), "raw JSON must be accepted; got {result:?}");
    }

    #[test]
    fn decode_base64_encoded_json_input() {
        use base64::Engine as _;
        let json_str = sample_requirements_json();
        let encoded = base64::engine::general_purpose::STANDARD.encode(json_str.as_bytes());
        let result = decode_payment_required_input(&encoded);
        assert!(
            result.is_ok(),
            "base64-encoded JSON must be accepted; got {result:?}"
        );
    }

    #[test]
    fn decode_invalid_input_returns_error() {
        let result = decode_payment_required_input("not_json_not_base64!!!");
        assert!(
            matches!(
                result,
                Err(stellar_agent_x402::X402Error::InvalidPaymentRequired { .. })
            ),
            "invalid input must return InvalidPaymentRequired; got {result:?}"
        );
    }

    // ── identity_error_to_tool_result ──────────────────────────────────────────

    #[test]
    fn identity_error_to_tool_result_is_error_true() {
        let err = IdentityError::SigningKeyMissing {
            home_domain: "example.com".to_owned(),
        };
        let result = identity_error_to_tool_result(&err);
        assert_eq!(
            result.is_error,
            Some(true),
            "identity error tool result must have is_error = true"
        );
    }

    #[test]
    fn identity_error_to_tool_result_contains_wire_code() {
        let err = IdentityError::WebAuthEndpointMissing {
            home_domain: "example.com".to_owned(),
        };
        let result = identity_error_to_tool_result(&err);
        assert_eq!(
            result.is_error,
            Some(true),
            "identity error tool result must have is_error = true"
        );
        // The content vector must have at least one element.
        assert!(
            !result.content.is_empty(),
            "identity error tool result must have content"
        );
    }

    // ── Security regression: RequireApproval is fail-closed ─────────────────────

    use stellar_agent_core::policy::ToolDescriptor;
    use stellar_agent_core::policy::v1::{
        AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
        Sep45SessionView,
    };
    use stellar_agent_core::policy::{
        ApprovalRequest, Decision, DenyReason, PolicyEngine, PolicyError,
    };
    use stellar_agent_core::profile::schema::Profile;

    struct RequireApprovalEngine;

    impl PolicyEngine for RequireApprovalEngine {
        fn evaluate(
            &self,
            _tool: &ToolDescriptor,
            _args: &serde_json::Value,
            _profile: &Profile,
            _account_view: Option<&dyn AccountReservesView>,
            _identity_view: Option<&dyn AccountIdentityView>,
            _counterparty_cache: Option<&dyn CounterpartyCacheView>,
            _sep10_sessions: Option<&dyn Sep10SessionView>,
            _sep45_sessions: Option<&dyn Sep45SessionView>,
            _now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            Ok(Decision::RequireApproval(ApprovalRequest::new(
                "test-nonce".into(),
                120,
            )))
        }
    }

    struct DenyEngine;

    impl PolicyEngine for DenyEngine {
        fn evaluate(
            &self,
            _tool: &ToolDescriptor,
            _args: &serde_json::Value,
            _profile: &Profile,
            _account_view: Option<&dyn AccountReservesView>,
            _identity_view: Option<&dyn AccountIdentityView>,
            _counterparty_cache: Option<&dyn CounterpartyCacheView>,
            _sep10_sessions: Option<&dyn Sep10SessionView>,
            _sep45_sessions: Option<&dyn Sep45SessionView>,
            _now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            Ok(Decision::Deny(DenyReason::NoMatchingRule))
        }
    }

    fn make_require_approval_server() -> crate::server::WalletServer {
        use std::sync::Arc;
        let profile = Profile::builder_testnet(
            "svc",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "n-svc",
            "n-acct",
        )
        .with_noop_engine()
        .build();
        // Queueing requires no signer, attestation, or audit key.
        let mut server = crate::server::WalletServer::new(profile)
            .expect("WalletServer::new must not fail in tests");
        server.policy_engine = Arc::new(RequireApprovalEngine);
        server
    }

    /// A Noop-engine mainnet server over a fresh mock keyring store; callers
    /// hold the `keyring` serial key.
    fn make_mainnet_server() -> crate::server::WalletServer {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        crate::server::WalletServer::new(
            Profile::builder_mainnet(
                "https://rpc.example.invalid",
                "svc",
                "acct",
                "n-svc",
                "n-acct",
            )
            .with_noop_engine()
            .build(),
        )
        .expect("WalletServer::new must not fail in tests")
    }

    /// A mainnet profile MUST refuse `stellar_x402_authenticated_payment`
    /// structurally before any key access or the SEP-10 identity gate: the
    /// result is an `is_error` x402 envelope carrying the canonical
    /// `network.mainnet_write_forbidden` wire code, and it MUST NOT contain a
    /// `paymentSignature`.
    ///
    /// The keyring mock is intentionally NOT installed, and `home_domain` is a
    /// placeholder that is never resolved: reaching either the identity gate or
    /// the keyring would surface a different message, so this test also proves
    /// the refusal fires before any of that work.
    #[cfg(not(feature = "mainnet-write"))]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn mainnet_profile_refuses_before_signing_no_signature_produced() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_mainnet_server();
        let args = X402AuthenticatedPaymentArgs {
            chain_id: "stellar:mainnet".to_owned(),
            home_domain: "example.com".to_owned(),
            payment_required: sample_requirements_json(),
            address: None,
            approval_nonce: None,
            business_id: None,
        };
        let result = server
            .call_stellar_x402_authenticated_payment(args)
            .await
            .expect("structural mainnet refusal is surfaced as Ok(is_error), not Err");
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(
            code, "network.mainnet_write_forbidden",
            "mainnet refusal must carry the canonical wire code"
        );
        assert_eq!(message, "this mainnet write is structurally refused");
        assert!(
            !text.contains("keyring") && !text.contains("unlock"),
            "refusal must fire before key access; envelope must not mention keyring/unlock: {text}"
        );
        assert!(
            !text.contains("\"paymentSignature\""),
            "no payment signature must be produced on mainnet; got: {text}"
        );
    }

    /// Queueing requires no keys and persists the complete payment intent.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn require_approval_verdict_queues_the_payment_and_signs_nothing() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let mut server = make_require_approval_server();
        server.set_approval_dir_for_test(home.path().join("approvals"));
        let result = server
            .call_stellar_x402_authenticated_payment(X402AuthenticatedPaymentArgs {
                approval_nonce: None,
                chain_id: "stellar:testnet".to_owned(),
                address: None,
                business_id: None,
                payment_required: sample_requirements_json(),
                home_domain: "example.com".to_owned(),
            })
            .await
            .unwrap();
        let text = &result.content[0].as_text().unwrap().text;
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_ne!(result.is_error, Some(true), "{value}");
        let approval = &value["data"]["approval"];
        assert!(approval.get("endpoint_host").is_none());
        assert!(!text.contains("paymentSignature"));
        let requirements: serde_json::Value =
            serde_json::from_str(&sample_requirements_json()).unwrap();
        for field in ["payTo", "amount", "asset"] {
            assert_eq!(approval["summary"][field], requirements[field]);
        }
        let store = server.x402_approval_store().unwrap();
        let entry = store
            .get(approval["approval_nonce"].as_str().unwrap())
            .unwrap();
        assert_eq!(entry.expires_at_unix_ms, entry.created_at_unix_ms + 120_000);
        let stellar_agent_core::approval::ApprovalKind::X402Payment { home_domain, .. } =
            &entry.kind
        else {
            panic!("queue must persist an x402 approval");
        };
        assert_eq!(home_domain.as_deref(), Some("example.com"));
        assert!(!server.profile.audit_log_path.exists());
    }

    /// A home domain the identity gate refuses for its form aborts before any
    /// fetch, and no event at the most verbose level carries the domain or its
    /// authority.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn x402_home_domain_marker_is_not_logged() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.seed_audit();
        let server = fixture.server();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        for home_domain in ["credmarker7_invalid.example", "credmarker7.example:1"] {
            let mut result = None;
            let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
                result = Some(
                    runtime.block_on(server.call_stellar_x402_authenticated_payment(
                        X402AuthenticatedPaymentArgs {
                            chain_id: "stellar:testnet".to_owned(),
                            home_domain: home_domain.to_owned(),
                            payment_required: sample_requirements_json(),
                            address: None,
                            approval_nonce: None,
                            business_id: None,
                        },
                    )),
                );
            });
            let result = result
                .expect("the call ran")
                .expect("the identity abort is a business envelope");
            let (code, _message, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "identity.home_domain_invalid");
            assert!(!text.contains("credmarker7"), "{text}");
            assert!(
                logs.contains("identity gate aborted before payment"),
                "{logs}"
            );
            assert!(!logs.contains("fetching stellar.toml"), "{logs}");
            assert!(!logs.contains("credmarker7"), "{logs}");
        }
    }

    /// A policy denial precedes the audit pre-flight: with a denying engine
    /// AND an unminted audit chain key, the surfaced wire code is the policy
    /// denial; a denial authorizes no payment, runs no SEP-10 session, and
    /// needs no audit setup, so it must never be masked by
    /// `audit.chain_key_unavailable`.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn policy_denial_precedes_the_audit_preflight() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::Arc;
        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = Profile::builder_testnet(
            "svc-x402ap-denyfirst",
            "acct-x402ap-denyfirst",
            "n-svc",
            "n-acct",
        )
        .with_noop_engine()
        .build();
        let mut server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new in tests");
        server.policy_engine = Arc::new(DenyEngine);
        let args = X402AuthenticatedPaymentArgs {
            chain_id: "stellar:testnet".to_owned(),
            home_domain: "example.com".to_owned(),
            payment_required: sample_requirements_json(),
            address: None,
            approval_nonce: None,
            business_id: None,
        };
        let result = server
            .call_stellar_x402_authenticated_payment(args)
            .await
            .expect("denial must be a business envelope, not a protocol error");
        let (code, _message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.deny.no_matching_rule");
        assert!(
            !text.contains("\"paymentSignature\""),
            "no payment signature may be produced on a policy denial; got: {text}"
        );
    }

    /// A build with mainnet writes still refuses on a mainnet server that
    /// holds no mainnet context, before any key access or SEP-10 request.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_mainnet_server_without_a_context_refuses() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_mainnet_server();
        assert!(server.write_context.is_none());
        let result = server
            .call_stellar_x402_authenticated_payment(X402AuthenticatedPaymentArgs {
                chain_id: "stellar:mainnet".to_owned(),
                home_domain: "example.com".to_owned(),
                payment_required: sample_requirements_json(),
                address: None,
                approval_nonce: None,
                business_id: Some(crate::tools::common::tests::fresh_business_id()),
            })
            .await
            .unwrap();
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "network.mainnet_write_forbidden");
        let canonical = crate::tools::common::x402_mainnet_signing_forbidden_result();
        assert_eq!(
            message,
            crate::tools::common::assert_business_envelope(&canonical).1,
            "the signing refusal, before the mainnet admission"
        );
        assert!(!text.contains("\"paymentSignature\""), "{text}");
    }

    /// The approval nonce is an optional property and the required fields are
    /// the three the testnet flow requires.
    #[test]
    fn the_approval_nonce_is_optional_in_the_schema() {
        let schema =
            serde_json::to_value(schemars::schema_for!(X402AuthenticatedPaymentArgs)).unwrap();
        let properties = schema["properties"].as_object().unwrap();
        assert!(properties.contains_key("approval_nonce"));
        let mut required = schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        required.sort();
        assert_eq!(required, ["chain_id", "home_domain", "payment_required"]);
    }

    /// Preconditions whose labels must never reach an agent-facing text.
    fn precondition_labels() -> Vec<&'static str> {
        use stellar_agent_network::checked::CheckedPrecondition as P;
        [
            P::MessageUseMismatch,
            P::MessageClientAccount,
            P::ApprovalNonceReused,
            P::NotYetValid,
            P::Expired,
            P::ChainNotMainnet,
            P::SignatureInvalid,
            P::ClockUnavailable,
            P::NotOpen,
        ]
        .into_iter()
        .map(P::label)
        .collect()
    }

    /// The mainnet signing refusal and a refused SEP-10 authorization answer
    /// the network codes. The authorization refusal says that no signed
    /// challenge was submitted, names no precondition, and names mainnet only
    /// on mainnet.
    #[test]
    fn the_mainnet_identity_errors_map_to_the_network_codes() {
        let forbidden = identity_error_to_tool_result(&IdentityError::MainnetSigningForbidden {
            detail: stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
        });
        let (code, message, _) = crate::tools::common::assert_business_envelope(&forbidden);
        assert_eq!(code, "network.mainnet_write_forbidden");
        for label in precondition_labels() {
            assert!(!message.contains(label), "{label}: {message}");
        }
        let outcome = "no signed challenge was submitted";
        for (refused, expected) in [
            (
                authorization_refusal::<Mainnet>("SEP-10 authentication", outcome, None),
                "the mainnet authorization for this SEP-10 authentication was refused; no signed \
                 challenge was submitted",
            ),
            (
                authorization_refusal::<Testnet>("SEP-10 authentication", outcome, None),
                "the authorization for this SEP-10 authentication was refused; no signed \
                 challenge was submitted",
            ),
        ] {
            let (code, message, _) = crate::tools::common::assert_business_envelope(&refused);
            assert_eq!(code, "network.protected_authorization_refused");
            assert_eq!(message, expected);
        }
    }

    /// A refused authorization of the payment says that the payload was
    /// withheld; a denial keeps its policy code, and every other error its own
    /// code.
    #[test]
    fn library_errors_map_to_the_payment_codes() {
        use stellar_agent_network::checked::{
            CheckedAuthorizationError as A, CheckedPrecondition as P,
        };
        use stellar_agent_x402::X402Error;
        const PAYMENT: &str = "authorization for this payment was refused; the payment payload was \
             withheld";
        for error in [
            X402Error::CheckedAuthorization(A::Refused(P::ApprovalNonceReused)),
            X402Error::ProtectedAuthorizationRefused,
        ] {
            for (result, chain) in [
                (
                    authenticated_payment_error::<Mainnet>(
                        &error,
                        "after intent authorization",
                        None,
                    ),
                    "the mainnet ",
                ),
                (
                    authenticated_payment_error::<Testnet>(
                        &error,
                        "after intent authorization",
                        None,
                    ),
                    "the ",
                ),
            ] {
                let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "network.protected_authorization_refused", "{error:?}");
                assert_eq!(message, format!("{chain}{PAYMENT}"), "{error:?}");
            }
        }
        let denied = authenticated_payment_error::<Mainnet>(
            &X402Error::CheckedAuthorization(A::PolicyDenied(Box::new(DenyReason::NoMatchingRule))),
            "before signed transmission",
            None,
        );
        assert_eq!(
            crate::tools::common::assert_business_envelope(&denied).0,
            "policy.deny.no_matching_rule"
        );
        let other = authenticated_payment_error::<Mainnet>(
            &X402Error::TransactionBuildFailed {
                detail: "build failed".to_owned(),
            },
            "before signed transmission",
            None,
        );
        assert_eq!(
            crate::tools::common::assert_business_envelope(&other).0,
            "x402.payment_build_failed"
        );
    }

    /// A total-budget epoch refusal of the ledger authorization keeps its
    /// own code on the authenticated payment tool.
    #[test]
    fn a_ledger_epoch_refusal_keeps_its_payment_code() {
        use stellar_agent_network::checked::{CheckedAuthorizationError, TotalEpochRefusal};
        use stellar_agent_x402::X402Error;
        for (refusal, code) in [
            (
                TotalEpochRefusal::Unavailable {
                    detail: "pin unreadable".to_owned(),
                },
                "policy.total_epoch_unavailable",
            ),
            (TotalEpochRefusal::Stale, "policy.total_epoch_stale"),
            (TotalEpochRefusal::Retired, "policy.total_epoch_retired"),
        ] {
            let result = authenticated_payment_error::<Mainnet>(
                &X402Error::CheckedAuthorization(CheckedAuthorizationError::TotalEpoch(refusal)),
                "after intent authorization",
                None,
            );
            assert_eq!(
                crate::tools::common::assert_business_envelope(&result).0,
                code
            );
        }
    }

    /// After the transmit gate the refusal, denial, build-failure and
    /// terminal-approval texts end with the sentence naming the signature
    /// expiration ledger, under unchanged codes; before it they do not.
    #[test]
    fn post_gate_payment_errors_name_the_transmitted_authorization() {
        use stellar_agent_network::checked::{
            CheckedAuthorizationError as A, CheckedPrecondition as P,
        };
        use stellar_agent_x402::X402Error;
        const SENTENCE: &str = "; the signed authorization may have reached the configured RPC \
                                and is valid through ledger 1060";
        let errors = [
            (
                X402Error::CheckedAuthorization(A::Refused(P::NotOpen)),
                "network.protected_authorization_refused",
            ),
            (
                X402Error::CheckedAuthorization(A::PolicyDenied(Box::new(
                    DenyReason::NoMatchingRule,
                ))),
                "policy.deny.no_matching_rule",
            ),
            (
                X402Error::RpcSimulateFailed {
                    detail: "re-simulate returned error".to_owned(),
                },
                "x402.payment_build_failed",
            ),
        ];
        for (error, expected) in &errors {
            let before =
                authenticated_payment_error::<Mainnet>(error, "before signed transmission", None);
            let (code, message, _) = crate::tools::common::assert_business_envelope(&before);
            assert_eq!(code, *expected, "{error:?}");
            assert!(!message.contains("valid through ledger"), "{message}");
            let after = authenticated_payment_error::<Mainnet>(
                error,
                "after intent authorization",
                Some(&SignedRequest {
                    ledger: Some(1060),
                    tx_hash: None,
                    envelope_hash: None,
                }),
            );
            let (code, message, _) = crate::tools::common::assert_business_envelope(&after);
            assert_eq!(code, *expected, "{error:?}");
            assert!(message.ends_with(SENTENCE), "{message}");
        }
        for (error, expected, prefix) in [
            (
                stellar_agent_core::WalletError::from(
                    stellar_agent_core::error::NetworkError::ProtectedAuthorizationRefused,
                ),
                "network.protected_authorization_refused",
                "the mainnet authorization for this payment was refused; the payment payload was \
                 withheld"
                    .to_owned(),
            ),
            (
                stellar_agent_core::WalletError::from(
                    stellar_agent_core::error::ValidationError::ConfigInvalid {
                        component: "approval",
                        reason: "locked".to_owned(),
                    },
                ),
                "validation.config_invalid",
                "payment withheld at terminal approval: ".to_owned(),
            ),
        ] {
            let result = authenticated_terminal_error::<Mainnet>(
                &error,
                "at terminal approval",
                Some(&SignedRequest {
                    ledger: Some(1060),
                    tx_hash: None,
                    envelope_hash: None,
                }),
            );
            let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, expected);
            assert!(message.starts_with(&prefix), "{message}");
            assert!(message.ends_with(SENTENCE), "{message}");
        }
    }

    /// Each failure point of the payment after the identity gate selects the
    /// cleanup stage, the withheld row's stage and the message the tool
    /// passes on.
    #[test]
    fn each_failure_point_selects_its_stage() {
        use crate::tools::x402_create_payment::{
            ReleaseFailure, X402Failure, release_decision, x402_withheld_stage,
        };
        use stellar_agent_network::checked::resolve::InvalidationStage;
        let simulate = stellar_agent_x402::X402Error::RpcSimulateFailed {
            detail: "re-simulate returned error".to_owned(),
        };
        let build = stellar_agent_x402::X402Error::TransactionBuildFailed {
            detail: "build failed".to_owned(),
        };
        // A library failure records its row with the gate's verdict.
        assert_eq!(
            x402_withheld_stage(false, X402Failure::CreatePayment(&build)),
            None
        );
        assert_eq!(
            x402_withheld_stage(true, X402Failure::CreatePayment(&simulate)),
            Some("resimulation")
        );
        assert_eq!(
            x402_withheld_stage(true, X402Failure::CreatePayment(&build)),
            Some("response_processing")
        );
        // The release failures select the cleanup and the row themselves.
        for (failure, cleanup, stage, withheld_at) in [
            (
                ReleaseFailure::Encoding,
                Some(InvalidationStage::PayloadReleaseRefused),
                "encoding",
                "at payload encoding",
            ),
            (
                ReleaseFailure::DeadlineBeforeConsume,
                Some(InvalidationStage::PayloadReleaseRefused),
                "payload_release",
                "at payload release",
            ),
            (
                ReleaseFailure::ReleaseConsume,
                Some(InvalidationStage::PayloadReleaseRefused),
                "payload_release",
                "at payload release",
            ),
            (
                ReleaseFailure::TerminalApproval,
                None,
                "terminal_approval",
                "at terminal approval",
            ),
            (
                ReleaseFailure::DeadlineAfterConsume,
                None,
                "payload_release",
                "at payload release",
            ),
            (
                ReleaseFailure::ReleaseRecord,
                None,
                "release_record",
                "while recording release",
            ),
        ] {
            let decision = release_decision(failure);
            assert_eq!(
                format!("{:?}", decision.cleanup),
                format!("{cleanup:?}"),
                "{failure:?}"
            );
            assert_eq!(
                x402_withheld_stage(true, decision.withheld),
                Some(stage),
                "{failure:?}"
            );
            assert_eq!(decision.withheld_at, withheld_at, "{failure:?}");
        }
        // Rule 7: deadline, readiness, margin, and clock errors keep their
        // typed wire codes through authenticated_payment_error.
        let readiness_err = stellar_agent_x402::X402Error::Readiness(
            stellar_agent_core::error::NetworkError::EndpointNotReady {
                reason: "stale".to_owned(),
            }
            .into(),
        );
        let clock_err = stellar_agent_x402::X402Error::Readiness(
            stellar_agent_core::error::WalletStateError::ClockError {
                detail: "clock unavailable".to_owned(),
            }
            .into(),
        );
        for (err, expected_code) in [
            (&readiness_err, "network.endpoint_not_ready"),
            (&clock_err, "wallet.clock_error"),
            (
                &stellar_agent_x402::X402Error::Deadline,
                "network.protected_authorization_refused",
            ),
            (
                &stellar_agent_x402::X402Error::Margin,
                "network.protected_authorization_refused",
            ),
        ] {
            let rendered = authenticated_payment_error::<Mainnet>(
                err,
                "at payload release",
                Some(&SignedRequest {
                    ledger: Some(1060),
                    tx_hash: None,
                    envelope_hash: None,
                }),
            );
            let (code, _, _) = crate::tools::common::assert_business_envelope(&rendered);
            assert_eq!(code, expected_code, "{err:?}");
        }
    }
}
