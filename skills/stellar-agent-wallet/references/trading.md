# Trading and vaults

Read when the owner wants to swap tokens on Soroswap or use a DeFindex vault.

This works only with play money: on a testnet profile without protections, and only
from a smart account, whose address starts with `C`. The wallet's normal account
cannot trade. Smart accounts are experimental and will be rebuilt, so if the owner has
none, say so and stop. On mainnet, the wallet can quote a price, but not trade. Do not
build the swap another way.

All amounts are whole numbers in the smallest unit.

**Swap.**

1. `stellar_dex_quote` shows what the swap would give now.
2. Ask the owner how much less they accept, and calculate `qty_out_min` from it. With
   a quote of `1000000` and 1 percent, it is `"990000"`. Never use `"0"` to get past an
   error, because it accepts any price.
3. `stellar_dex_trade` signs and sends in one call, so get the owner's word before it.

**Vault.** `stellar_defindex_vault_deposit` and `stellar_defindex_vault_withdraw` also
act in one call. Agree on the least amounts with the owner first. The code
`vault.upgradable_refused` means that somebody can replace the code of the vault. Tell
the owner, because only they can decide to use it anyway.

These tools cannot wait for an approval. Report `policy.approval_required_unsupported`
to the owner, and stop.

A success answer holds no transaction hash. If the outcome is unclear, do not repeat
the call: let the owner look at the smart account in a public Stellar explorer.
