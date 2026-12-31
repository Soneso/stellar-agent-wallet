# The command line without MCP

Read when you have a terminal, but no `stellar_*` tools. If you had them before, use the skill
`stellar-agent-wallet-setup` first: it finds out why they are gone.

If the owner wants more than one payment, connect the wallet as an MCP server first,
with the skill `stellar-agent-wallet-setup`. x402, message signing, and anchors have no
command. If the tools refused something before, do not come here to go around it.

**Find the profile.** `stellar-agent profile list` shows the names.
`stellar-agent profile show NAME` shows the network, the account, and whether the
profile is stopped. Then give `--profile NAME` in every command, because without it the
wallet can use another profile or the public testnet.

**Read a balance.** An issued asset appears only if you name it:

```bash
stellar-agent balances --profile main --account G... --asset USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN
```

**See how much of each limit is used and left:**
`stellar-agent profile policy usage --profile main --output table`.

**Pay on a protected profile**, which is every mainnet profile and a testnet rehearsal.
This one command prepares, signs, and sends, so check
recipient, amount, and memo with the owner before it:

```bash
stellar-agent pay G... "5 USDC" USDC --source G... --profile main --business-id invoice-2041
```

If the rules ask for an approval, the command waits until the owner approves in the
browser with their passkey. Tell them before you start it, and give the command time.

If it ends early, do not repeat it at once. Look up the payment as below.
If `operation.approval.state` is `revoked` or
`stellar-agent approve status APPROVAL_ID --profile main` reports `rejected`,
the owner said no: stop and ask what they want instead.
If `operation.approval.state` is `invalidated`, nothing was sent. Tell the owner and,
if they still want the payment, prepare it again with another `--business-id`.
After a signer change, use the newly enrolled source account.
Otherwise, repeat the command with the same `--business-id` only if `operation.state`
is `prepared`, `awaiting_approval`, or `authorized`. In every other case,
also when the wallet does not know the id, the outcome is open.

**Pay on a normal testnet profile.** The command needs the secret key of the account and
refuses a payment that needs approval. Use the MCP tools instead.

**Look up a payment.** Read the result, because exit code 0 only means that the lookup
worked:

```bash
stellar-agent tx status --profile main --business-id invoice-2041
```

On a normal testnet profile, give the transaction hash in place of `--business-id`.

[What to do when the wallet does not simply pay](../SKILL.md#when-the-wallet-does-not-simply-pay)
holds here too.
