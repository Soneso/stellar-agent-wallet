//! Checks how many authorizations a swap asks of the wallet.

use stellar_agent_core::protocol_consts::{
    DEFAULT_CLASSIC_FEE_STROOPS, MAX_TRANSACTION_OPERATIONS,
};
use stellar_agent_defi::scval::contract_strkey_to_sc_address;
use stellar_agent_network::quote_server_text;
use stellar_agent_network::simulated_resources::decode_simulation_results;
use stellar_rpc_client::Client;
use stellar_xdr::{
    HostFunction, InvokeContractArgs, InvokeHostFunctionOp, Memo, MuxedAccount, Operation,
    OperationBody, Preconditions, ScAddress, ScSymbol, ScVal, SequenceNumber, SorobanCredentials,
    StringM, Transaction, TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256,
    VecM,
};
use tracing::{debug, warn};

use crate::abi::SWAP_FN;

/// Refusal of [`count_wallet_auth_entries`]. No message contains an address in
/// full.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AuthGuardError {
    /// The address of the wallet is not a `C...` address.
    #[error("multi-auth guard: wallet address is not a valid C-strkey: {reason}")]
    InvalidWalletAddress {
        /// What is wrong with it.
        reason: String,
    },

    /// The address of the router is not a `C...` address.
    #[error("multi-auth guard: router address is not a valid C-strkey: {reason}")]
    InvalidRouterAddress {
        /// What is wrong with it.
        reason: String,
    },

    /// The simulation could not be built, failed or reported an error, or its
    /// result does not decode.
    #[error("multi-auth guard: simulate failed: {reason}")]
    SimulateFailed {
        /// The cause.
        reason: String,
    },

    /// The simulation asks for no authorization of the wallet, or has no result.
    #[error(
        "multi-auth guard: simulate returned 0 wallet-credentialled root auth entries; \
         expected exactly 1 for a Soroswap ROUTER-DIRECT swap"
    )]
    NoWalletEntry,

    /// The simulation asks for more than one authorization of the wallet.
    #[error(
        "multi-auth guard: simulate returned {count} wallet-credentialled root auth entries; \
         expected exactly 1 for a Soroswap ROUTER-DIRECT swap — refusing (unexpected contract shape)"
    )]
    UnexpectedMultipleEntries {
        /// Number of authorization entries of the wallet.
        count: usize,
    },
}

/// Simulates the swap and refuses unless it asks for exactly one authorization
/// of the wallet.
///
/// The router authorizes the wallet once, and the token transfer hangs below
/// that entry. Another number means that the router behaves differently from what
/// this wallet expects. `swap_args` comes from
/// [`crate::scval::encode_swap_args`].
///
/// # Errors
///
/// [`AuthGuardError`] when an address is invalid, the simulation fails, its
/// result does not decode or the number of entries is not one.
pub async fn count_wallet_auth_entries(
    wallet_address: &str,
    router_address: &str,
    swap_args: &[ScVal],
    rpc_url: &str,
) -> Result<usize, AuthGuardError> {
    let wallet_sc_addr = contract_strkey_to_sc_address(wallet_address).map_err(|e| {
        AuthGuardError::InvalidWalletAddress {
            reason: format!("wallet address parse failed: {e}"),
        }
    })?;

    let router_sc_addr = contract_strkey_to_sc_address(router_address).map_err(|e| {
        AuthGuardError::InvalidRouterAddress {
            reason: format!("router address parse failed: {e}"),
        }
    })?;

    let swap_fn_sym: StringM<32> =
        SWAP_FN
            .try_into()
            .map_err(|_| AuthGuardError::SimulateFailed {
                reason: "SWAP_FN symbol too long (unexpected)".to_owned(),
            })?;

    let swap_args_vecm: VecM<ScVal> =
        swap_args
            .to_vec()
            .try_into()
            .map_err(|_| AuthGuardError::SimulateFailed {
                reason: "swap args VecM overflow (unexpected)".to_owned(),
            })?;

    let invoke_args = InvokeContractArgs {
        contract_address: router_sc_addr,
        function_name: ScSymbol(swap_fn_sym),
        args: swap_args_vecm,
    };

    let operation = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(invoke_args),
            auth: VecM::default(),
        }),
    };

    let operations: VecM<Operation, MAX_TRANSACTION_OPERATIONS> = vec![operation]
        .try_into()
        .map_err(|_| AuthGuardError::SimulateFailed {
            reason: "operations VecM conversion failed (unexpected)".to_owned(),
        })?;

    // The simulation needs no real source account.
    let tx = Transaction {
        source_account: MuxedAccount::Ed25519(Uint256([0u8; 32])),
        fee: DEFAULT_CLASSIC_FEE_STROOPS,
        seq_num: SequenceNumber(0),
        cond: Preconditions::None,
        memo: Memo::None,
        operations,
        ext: TransactionExt::V0,
    };

    let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx,
        signatures: VecM::default(),
    });

    let client = Client::new(rpc_url).map_err(|e| AuthGuardError::SimulateFailed {
        reason: format!(
            "RPC client construction failed: {}",
            quote_server_text(&e.to_string())
        ),
    })?;

    let simulate_response = stellar_agent_network::retry::retry_preflight_busy(None, || {
        client.simulate_transaction_envelope(&envelope, None)
    })
    .await
    .map_err(|e| AuthGuardError::SimulateFailed {
        reason: format!("simulate_transaction_envelope failed: {e}"),
    })?;

    if let Some(err_msg) = &simulate_response.error {
        return Err(AuthGuardError::SimulateFailed {
            reason: format!("simulation returned error: {}", quote_server_text(err_msg)),
        });
    }

    // An absent result gives an empty list, which the count check refuses.
    let auth_entries: Vec<_> = decode_simulation_results(&simulate_response)
        .map_err(|e| AuthGuardError::SimulateFailed {
            reason: format!("simulate results decode failed: {e}"),
        })?
        .into_iter()
        .next()
        .map(|r| r.auth)
        .unwrap_or_default();

    let wallet_credentialled_count =
        count_wallet_credentialled_entries(&auth_entries, &wallet_sc_addr);

    debug!(
        wallet_credentialled_count,
        total_auth_entries = auth_entries.len(),
        "multi-auth guard: auth-entry count from simulate"
    );

    let result = classify_auth_entry_count(wallet_credentialled_count);
    match &result {
        Ok(_) => debug!("multi-auth guard: exactly 1 wallet-credentialled root entry — OK"),
        Err(AuthGuardError::NoWalletEntry) => warn!(
            total_entries = auth_entries.len(),
            "multi-auth guard: 0 wallet-credentialled root entries; expected 1"
        ),
        Err(AuthGuardError::UnexpectedMultipleEntries { count }) => warn!(
            count = *count,
            "multi-auth guard: unexpected multi-entry auth; refusing (unexpected contract shape)"
        ),
        Err(_) => {}
    }
    result
}

fn count_wallet_credentialled_entries(
    entries: &[stellar_xdr::SorobanAuthorizationEntry],
    wallet_sc_addr: &ScAddress,
) -> usize {
    entries
        .iter()
        .filter(|entry| match &entry.credentials {
            SorobanCredentials::Address(creds) => &creds.address == wallet_sc_addr,
            // The submission signs `Address` credentials only. Counting another
            // kind would accept an entry that it cannot sign.
            SorobanCredentials::SourceAccount
            | SorobanCredentials::AddressV2(_)
            | SorobanCredentials::AddressWithDelegates(_) => false,
        })
        .count()
}

fn classify_auth_entry_count(count: usize) -> Result<usize, AuthGuardError> {
    match count {
        0 => Err(AuthGuardError::NoWalletEntry),
        1 => Ok(1),
        n => Err(AuthGuardError::UnexpectedMultipleEntries { count: n }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;
    use stellar_xdr::{
        ContractId, Hash, InvokeContractArgs, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    };

    // ── Helpers ──────────────────────────────────────────────────────────────

    const TEST_WALLET: &str = "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";

    fn make_wallet_sc_addr() -> ScAddress {
        let bytes = stellar_strkey::Contract::from_string(TEST_WALLET)
            .expect("valid C-strkey")
            .0;
        ScAddress::Contract(ContractId(Hash(bytes)))
    }

    fn make_other_sc_addr() -> ScAddress {
        // Different address (not the wallet).
        let bytes = stellar_strkey::Contract::from_string(
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
        )
        .expect("valid C-strkey")
        .0;
        ScAddress::Contract(ContractId(Hash(bytes)))
    }

    fn make_auth_entry_for(addr: ScAddress) -> SorobanAuthorizationEntry {
        let dummy_invocation = SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: addr.clone(),
                function_name: ScSymbol(StringM::default()),
                args: VecM::default(),
            }),
            sub_invocations: VecM::default(),
        };
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: addr,
                nonce: 0,
                signature_expiration_ledger: 0,
                signature: ScVal::Void,
            }),
            root_invocation: dummy_invocation,
        }
    }

    // ── Unit tests for the production counting + classification logic ─────────

    #[tokio::test]
    async fn the_guard_retries_busy_and_names_each_simulation_failure() {
        use stellar_xdr::{Limits, WriteXdr};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let refusal = format!("contract error:\n\"swap\" {}", "x".repeat(300));
        let counted = serde_json::json!({"latestLedger": 100, "minResourceFee": "100",
            "results": [{"xdr": ScVal::Void.to_xdr_base64(Limits::none()).unwrap(),
                "auth": [make_auth_entry_for(make_wallet_sc_addr())
                    .to_xdr_base64(Limits::none()).unwrap()]}]});
        let mut undecodable = counted.clone();
        undecodable["results"][0]["auth"][0] = "AAAA".into();
        let failed = |reason: String| Err(format!("multi-auth guard: simulate failed: {reason}"));
        for (busy, answered, expected, sent) in [
            (1, counted.clone(), Ok(1), 2),
            (
                4,
                counted,
                failed(format!(
                    r#"simulate_transaction_envelope failed: "ErrorObject {{ code: ServerError(-32004), message: \"{}"..."#,
                    "q".repeat(148)
                )),
                4,
            ),
            (
                0,
                serde_json::json!({"latestLedger": 100, "error": refusal}),
                failed(format!(
                    r#"simulation returned error: "contract error: \"swap\" {}"..."#,
                    "x".repeat(175)
                )),
                1,
            ),
            (
                0,
                undecodable,
                failed(
                    "simulate results decode failed: xdr processing error: failed to fill whole \
                     buffer"
                        .to_owned(),
                ),
                1,
            ),
            (
                0,
                serde_json::json!({"latestLedger": 100}),
                Err(
                    "multi-auth guard: simulate returned 0 wallet-credentialled root auth \
                     entries; expected exactly 1 for a Soroswap ROUTER-DIRECT swap"
                        .to_owned(),
                ),
                1,
            ),
        ] {
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let requests = std::cell::Cell::new(0);
            let serve = async {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let mut bytes = Vec::new();
                    loop {
                        let mut byte = [0];
                        stream.read_exact(&mut byte).await.unwrap();
                        bytes.push(byte[0]);
                        if bytes.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    let headers = String::from_utf8(bytes).unwrap();
                    let length: usize = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse().unwrap())
                        })
                        .unwrap();
                    let mut body = vec![0; length];
                    stream.read_exact(&mut body).await.unwrap();
                    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(body["method"], "simulateTransaction");
                    requests.set(requests.get() + 1);
                    let answer = if requests.get() <= busy {
                        serde_json::json!({"jsonrpc": "2.0", "id": body["id"],
                            "error": {"code": -32004, "message": "q".repeat(300)}})
                    } else {
                        serde_json::json!({"jsonrpc": "2.0", "id": body["id"], "result": answered})
                    }
                    .to_string();
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        answer.len(),
                        answer
                    );
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            };
            let result = tokio::select! {
                result = count_wallet_auth_entries(TEST_WALLET, TEST_WALLET, &[], &url) => result,
                () = serve => panic!("the endpoint stays available"),
            };
            assert_eq!(result.map_err(|e| e.to_string()), expected);
            assert_eq!(requests.get(), sent);
        }
    }

    /// Each address that does not parse is refused by its own name.
    #[tokio::test]
    async fn an_unparsable_address_names_the_router_or_the_wallet() {
        let refusal = async |wallet: &str, router: &str| {
            count_wallet_auth_entries(wallet, router, &[], "http://127.0.0.1:1")
                .await
                .unwrap_err()
        };
        let router = refusal(TEST_WALLET, "not-a-strkey").await;
        assert!(
            matches!(router, AuthGuardError::InvalidRouterAddress { .. }),
            "{router:?}"
        );
        let wallet = refusal("not-a-strkey", TEST_WALLET).await;
        assert!(
            matches!(wallet, AuthGuardError::InvalidWalletAddress { .. }),
            "{wallet:?}"
        );
    }

    /// Exactly 1 wallet-credentialled entry → count = 1 (pass).
    #[test]
    fn one_wallet_entry_returns_one() {
        let wallet_addr = make_wallet_sc_addr();
        let entries = vec![make_auth_entry_for(wallet_addr.clone())];
        let count = count_wallet_credentialled_entries(&entries, &wallet_addr);
        assert_eq!(count, 1, "one wallet entry must yield count=1");
    }

    /// 2 wallet-credentialled entries → count = 2 (guard would refuse).
    #[test]
    fn two_wallet_entries_returns_two() {
        let wallet_addr = make_wallet_sc_addr();
        let entries = vec![
            make_auth_entry_for(wallet_addr.clone()),
            make_auth_entry_for(wallet_addr.clone()),
        ];
        let count = count_wallet_credentialled_entries(&entries, &wallet_addr);
        assert_eq!(count, 2, "two wallet entries must yield count=2");
        let result = classify_auth_entry_count(count);
        assert!(
            matches!(
                result,
                Err(AuthGuardError::UnexpectedMultipleEntries { count: 2 })
            ),
            "two entries must produce UnexpectedMultipleEntries(2)"
        );
    }

    /// 0 wallet-credentialled entries (different address only) → count = 0 (guard would refuse).
    #[test]
    fn no_wallet_entries_returns_zero() {
        let wallet_addr = make_wallet_sc_addr();
        let other_addr = make_other_sc_addr();
        let entries = vec![make_auth_entry_for(other_addr)];
        let count = count_wallet_credentialled_entries(&entries, &wallet_addr);
        assert_eq!(count, 0, "non-wallet entry must not count");
        let result = classify_auth_entry_count(count);
        assert!(
            matches!(result, Err(AuthGuardError::NoWalletEntry)),
            "zero wallet entries must produce NoWalletEntry"
        );
    }

    /// Mixed: 1 wallet + 1 non-wallet → count = 1 (only wallet-credentialled root entries count).
    #[test]
    fn mixed_entries_counts_only_wallet_credentialled() {
        let wallet_addr = make_wallet_sc_addr();
        let other_addr = make_other_sc_addr();
        let entries = vec![
            make_auth_entry_for(wallet_addr.clone()),
            make_auth_entry_for(other_addr),
        ];
        let count = count_wallet_credentialled_entries(&entries, &wallet_addr);
        assert_eq!(count, 1, "only wallet-credentialled root entries count");
        let result = classify_auth_entry_count(count);
        assert!(result.is_ok(), "one wallet entry among others must pass");
    }

    /// SourceAccount credentials are never counted; only `Address`-credentialled
    /// root entries count toward the wallet total.
    #[test]
    fn source_account_credential_not_counted() {
        let wallet_addr = make_wallet_sc_addr();
        let source_entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: wallet_addr.clone(),
                    function_name: ScSymbol(StringM::default()),
                    args: VecM::default(),
                }),
                sub_invocations: VecM::default(),
            },
        };
        let entries = vec![source_entry, make_auth_entry_for(wallet_addr.clone())];
        // Only the Address-credentialled entry counts; the SourceAccount one is excluded.
        assert_eq!(
            count_wallet_credentialled_entries(&entries, &wallet_addr),
            1
        );
    }

    // ── Error Display audit ──────────────────────────────────────────────────

    #[test]
    fn no_wallet_entry_display_no_address_leak() {
        let err = AuthGuardError::NoWalletEntry;
        let display = err.to_string();
        // Must not echo a full C-strkey.
        assert!(
            !display.contains(TEST_WALLET),
            "NoWalletEntry display must not leak full address"
        );
    }

    #[test]
    fn multi_entry_display_contains_count() {
        let err = AuthGuardError::UnexpectedMultipleEntries { count: 3 };
        let display = err.to_string();
        assert!(display.contains('3'), "display must contain count");
        assert!(
            !display.contains(TEST_WALLET),
            "display must not leak full wallet address"
        );
    }
}
