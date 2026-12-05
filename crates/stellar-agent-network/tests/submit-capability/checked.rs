use stellar_agent_network::{Mainnet, MainnetSubmitGrant, RecorderSubmitGrant, SubmitGrant, Testnet};

fn testnet(grant: SubmitGrant<Testnet>) -> RecorderSubmitGrant {
    grant.into()
}

fn mainnet(grant: SubmitGrant<Mainnet>) -> MainnetSubmitGrant {
    grant
}

fn main() {
    let _ = testnet;
    let _ = mainnet;
}
