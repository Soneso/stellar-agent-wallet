//! Real provider prerequisites; missing configuration fails the test.
mod acceptance;

#[tokio::test]
#[allow(clippy::print_stdout, reason = "retained acceptance evidence")]
async fn independent_testnet_providers_pass_preflight() {
    let result = acceptance::providers::live().await;
    assert!(result.is_ok(), "provider-preflight-refused {result:?}");
    if let Ok(result) = result {
        println!("{result}");
    }
}
