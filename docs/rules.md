# Rules

After this page, you can set what your agent may spend, on whom, and when the
wallet asks you first.

The rules of a profile are one file, `policies/<profile>.toml` in the
[wallet folder](settings.md#where-the-files-are). For every file:

- What no rule allows is refused.
- A payment above a limit is refused. A payment above the approval amount waits
  for you.
- Changes count only after you sign them with the owner key.

## Choose a preset

A preset is a ready set of rules for a
[mainnet profile](getting-started.md#set-up-mainnet-writes). All amounts are in USDC.

| Preset | The agent pays for | Most you can lose | Per payment | Per day | Asks you above |
|---|---|---|---|---|---|
| `api-day` | web services, tiny amounts | 2 | 0.20 | 2 | never |
| `api-week` | | 20 | 0.50 | 5 | never |
| `api-2weeks` | | 50 | 0.70 | 7 | never |
| `compute-day` | computing time | 20 | 5 | 20 | never |
| `compute-week` | | 120 | 7.50 | 30 | never |
| `compute-2weeks` | | 300 | 10 | 40 | never |
| `shop-day` | purchases | 50 | 50 | 50 | 25 |
| `shop-week` | | 500 | 140 | 140 | 70 |
| `shop-2weeks` | | 1,000 | 140 | 140 | 70 |
| `business-day` | invoices | 400 | 200 | 400 | 100 |
| `business-week` | | 2,000 | 280 | 560 | 140 |
| `business-2weeks` | | 5,000 | 350 | 700 | 175 |

`profile init` asks you two more things:

- **Unlisted budget** (`api` presets only): may the agent also pay addresses that
  you did not list? With `yes`, `api-day` allows 0.10 USDC per payment and 0.50 a
  day to such addresses. Anything beyond waits for your approval.
- **Total budget**: with `yes`, all payments together stop at the amount in "Most
  you can lose". With `no`, only the daily and weekly limits hold, and the loss
  can grow week by week.

For XLM in place of USDC, add `--asset XLM`. The wallet then asks for the loss you
accept and the size of a usual payment.

No preset lets the agent create accounts.

## Read the preview

`profile init --output table` shows these lines, here for `api-day` with an unlisted budget:

```text
limits[USDC:...].approval_above: none
limits[USDC:...].per_tx_cap: 0.2 USDC
limits[USDC:...].period_caps[1d].amount: 2 USDC
limits[USDC:...].total_budget: 2 USDC
limits[USDC:...].unlisted_per_tx_cap: 0.1 USDC
limits[USDC:...].unlisted_period_cap.amount: 0.5 USDC
tolerated_loss: 2
Recommended balance R: 2 XLM
```

In this order: when the wallet asks you, the limit per payment, per day, and in
total, the two limits for unlisted addresses, and the loss you accept. The last
line is the XLM that the account needs for fees and its minimum balance.

When rules differ between tools, the table shows shared limits once and groups
tools that have the same rules. Each group lists what differs, including how
the tools treat each recipient. If the table cannot summarize an asset safely,
it shows the full details for that asset. `profile init --output json` shows
the full preview.

Run `stellar-agent profile policy usage --profile main` to see how much of each
rolling limit and total budget is used and how much is left.

## Allow a recipient

```bash
stellar-agent profile policy add-counterparty --profile main --recipient G...
```

If the rules are signed, the wallet shows the change, asks for the owner key, and
signs. Then [restart the agent](#change-a-limit). If they are still a draft, sign them later.

To remove a recipient, delete the address from every `allowlist` in the file, and
sign.

## Change a limit

```bash
stellar-agent profile policy set-limit per-day 3 --profile main
```

This sets the daily limit to 3 units of the asset in your payment rules.
For USDC, that means 3 USDC over the last 24 hours. Check the asset and
issuer in the preview.

Choose `per-payment`, `per-day`, `per-week`, `total`, or `approval-above`.
Use a positive amount with up to seven decimal places. Keep `approval-above`
below `per-payment`. The command can add an approval threshold or a total
budget. It never removes a limit. It leaves limits for unlisted recipients
and account creation alone.
`total` and `approval-above` do not apply to rules that ask the owner before
every payment.

For signed rules, review the change and enter the owner key at the hidden
prompt. A draft stays unsigned. If the amount already applies, the wallet
leaves the file alone. Every new signature, including one for a recipient,
starts the total budget at zero again.

After signing, restart the agent program. Until then, its server refuses
payments on mainnet and in rehearsals. On normal testnet it uses the old
rules. If you approve from [another device](daily-use.md#on-a-mainnet-profile),
restart that page too.

For other changes, such as rate limits, unlisted recipients, a memo, or a
minimum balance, edit the file by hand. In a preset, change all four payment
rules together. File amounts count in units of 0.0000001, so `"2000000"`
means 0.2 USDC in a USDC rule.

You can change these parts:

| What you want | Part of the rule |
|---|---|
| Limit per payment | `per_tx_cap` |
| Limit per day or week | `per_period_cap` with `window = "1d"` or `"1w"`. It counts the last 24 hours or 7 days. |
| Limit for all payments together | `total_budget` |
| Be asked above an amount | `approval_above`, lower than `per_tx_cap` |
| Allowed recipients | `allowlist` in `counterparty_allowlist` |
| Limits for other recipients | `unlisted` in `counterparty_allowlist` |
| Number of payments per minute or hour | `rate_limit` |
| XLM that stays in the account | `balance_floor`. The presets set it for normal payments, not for x402. |
| A fixed memo for a recipient, as exchanges need it | `memo_binding` |

To be asked before every payment, change all four payment rules. Delete the lines
with `approval_above` and `total_budget`, and the part `, unlisted = { ... }` if it
is there. Then replace `decision = "allow"` with:

```toml
decision = "require_approval"
ttl_secs = 86400
```

There is no total budget then. The other limits stay, and only listed recipients get
money.

To fix the memo for an exchange, add this line to all four rules:

```toml
{ kind = "memo_binding", bindings = [{ destination = "G...", kind = "id", value = "123456" }] },
```

Close the agent before signing a draft or edit. Enter the owner key in your
terminal. Check the profile, network, file, scope, limits, full addresses,
protections, passkey fingerprints, and decisions. Escapes like `\u{43e}` show
non-ASCII characters. `require_approval` always asks. `allow` pays within limits
but asks above the `approval_above` amount, if set. `any recipient` means no list
limits who gets the money. `any asset` means no asset allowlist. Other assets may
have no limit.

Type `yes` only if the preview matches. Any other answer cancels signing.
Clear the variable even if you cancel. Restart the agent after signing.

Scripts without a terminal on stdin and stderr need `--yes`. It skips the question
and keeps the preview on stderr. The JSON answer stays on stdout.

```bash
printf 'OWNER_KEY: ' && read -rs OWNER_KEY && echo && export OWNER_KEY
```

```bash
stellar-agent profile sign-policy --profile main --secret-env OWNER_KEY
```

```bash
unset OWNER_KEY
```

## See the current rules

Look at the rules file. For a profile with protections switched on, this shows a
summary and how much of the total budget is used:

```bash
stellar-agent profile enable-protections --profile main --check
```

## Practice on testnet

A normal testnet profile gets no preset. You need two
[test accounts](getting-started.md#2-create-a-test-account): the first pays, and the
secret key of the second is your owner key. Paste the secret key of the first here:

```bash
stellar-agent profile init --profile practice
```

Save [these rules](../skills/stellar-agent-wallet-setup/assets/practice.toml) as
`policies/practice.toml` in the wallet folder.

The agent may now pay up to 100 XLM at once and 200 XLM a day, and the wallet asks
you above 10 XLM. Type the owner key as in [Change a limit](#change-a-limit), then:

```bash
stellar-agent profile enroll-owner-key --profile practice --secret-env OWNER_KEY
stellar-agent profile sign-policy --profile practice --secret-env OWNER_KEY
```

```bash
unset OWNER_KEY
```

[Connect your agent](getting-started.md#4-connect-your-agent) with `practice` in place
of `trial`, and ask it to send 20 XLM. The payment waits until you
[approve it](daily-use.md#approve-a-payment).
