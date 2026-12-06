use stellar_agent_network::mainnet::authorization::{Authorization, Transaction};
use stellar_agent_network::{Mainnet, MainnetSubmitGrant, SubmitGrant};

fn forge(authorization: Authorization<Mainnet, Transaction>) -> MainnetSubmitGrant {
    let Authorization { header, payload } = authorization;
    SubmitGrant::Tx(Authorization { header, payload })
}

fn main() {
    let _ = forge;
}
