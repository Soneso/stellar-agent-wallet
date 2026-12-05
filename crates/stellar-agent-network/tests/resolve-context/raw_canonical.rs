use stellar_agent_network::mainnet::resolve::{TxSignRequest, resolve_canonical_tx_sign};
use stellar_agent_network::{NetworkContext, Testnet};

async fn canonical<'a>(request: TxSignRequest<'a, Testnet>, context: &'a NetworkContext) {
    let _ = resolve_canonical_tx_sign(TxSignRequest { context, ..request }).await;
}

fn main() {}
