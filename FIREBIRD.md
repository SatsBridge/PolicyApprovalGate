# Firebird fork of PolicyApprovalGate

This fork serves the Firebird MCP server. Base: upstream commit `c5f994a`.

- Fork: `SatsBridge/PolicyApprovalGate`, branch `firebird`.
- Remote `upstream`: `nobuo-miura/PolicyApprovalGate`.

## Rules

- Keep `main` equal to upstream. All Firebird changes go to `firebird`.
- Keep the upstream `LICENSE` (MIT) unchanged.
- Put new code and its tests in new files.
- Keep changes to upstream files small, so that a rebase on a new upstream
  release stays simple.
- Consumers pin a commit SHA and check it with `git rev-parse HEAD`. A branch
  name does not select the source.

## Changes to upstream files

| File | Change |
|---|---|
| `internal/hook/hook.go` | `ToolInput` arguments and snapshot, `DecisionAllow`. |
| `cmd/policygate/main.go` | Route calls of the `mcp` host to the MCP analyzer. Dispatch and usage of `record`, `replay`, `backtest`, `report`. |
| `cmd/policygate/commands.go` | `evaluate --tool-input`. |
| `internal/audit/audit.go` | Optional record fields of the `mcp` host. |
| `internal/rules/rules.go` | Strict `mcp` section, `mode: paper`, no missing-rule warning for an MCP policy without shell rules. |

## MCP policy

The analyzer is in `internal/mcppolicy`. The `mcp` section of the policy:

```yaml
config_version: 1
mode: enforce                  # enforce | observe | paper
audit:
  command_mode: hash
mcp:
  tool_prefix: mcp__firebird__
  audit_reads: false           # also record allowed read calls
  limits:
    max_payment_sat: 100
    session_budget_sat: 300
    daily_budget_sat: 1000
    # ask_above_sat: 50        # optional; a larger pay_invoice asks the user
  lightning_fee_reserve: { base_sat: 5, ppm: 10000 }
  tools:                       # named without the prefix
    get_info: { kind: read }
    create_invoice: { kind: write, max_amount_sat: 5000, require_amount: true }
    create_offer: { kind: write, max_amount_sat: 5000 }
    pay_invoice: { kind: spend }
    commit: { kind: spend, max_fee_sat: 100 }
    deploy_vault: { kind: spend, max_fee_sat: 100 }
  evm:
    recipients: []             # quoted addresses: native and tokens
    contracts: []              # targets of raw calls
    allow_raw_calls: false
    assets:                    # base units as decimal strings
      native: { max_batch: "1000000000000000", max_daily: "3000000000000000" }
      # ask_above: "100000000000000"   optional; a larger batch sum asks
    gas_caps:
      call_gas_limit: 5000000
      verification_gas_limit: 5000000
      pre_verification_gas: 600000
      max_fee_per_gas: 50000000000
      max_priority_fee_per_gas: 10000000000
      paymaster_verification_gas_limit: 500000
      paymaster_post_op_gas_limit: 500000
```

Every limit shown without a comment is required; 0 allows nothing. A tool
entry may set its own `mode`. The kinds of `pay_invoice`, `commit` and `deploy_vault` (spend)
and of the tools that sign or create something (write) are fixed, and no other
tool can be a spend.

The snapshot sent with a call:

```json
{"node_chain":"testnet3",
 "invoice":{"chain":"testnet3","amount_msat":1000000,"payment_hash":"<hex>"},
 "outgoing_status":"none",
 "batch":{"fee_paid":false},
 "spent":{"session_sat":0,"daily_sat":4100,"held_sat":0},
 "tools":["get_info"]}
```

For `commit` and `deploy_vault`, `invoice` is the fee invoice, `batch` is
required and `outgoing_status` is not read. `held_sat` counts against both budgets. When
`tools` is present it must match the table exactly.

Invariants that no setting turns off: a spend needs a complete snapshot, an
invoice for the chain of the node and a known amount; an invoice that states an
amount takes no `amountSat`; `pay_invoice` needs a payment status of `none` or
`failed`; `observe` acts as `enforce` unless the node names a test chain.

### EVM batches

`prepare_batch` and `commit` are judged call by call from the wire calls
`{to, value, data}`. The class of a call is told from its calldata:

| Class | Calldata | Checked |
|---|---|---|
| `native` | `0x` | `to` in `recipients` |
| `transfer` | canonical ERC-20 `transfer` | recipient in `recipients`, token in `assets`; with a native value also `to` in `recipients` |
| `forbidden` | canonical `approve` or `transferFrom` | always denied |
| `malformed` | one of these three selectors, other encoding | always denied |
| `raw` | anything else | `allow_raw_calls`, `to` in `contracts` |
| `swap`, `swap_approve` | the swap group below | `evm.swaps` |
| `router` | any other call to the swap router | always denied |

A native value counts against the `native` asset in every class. Of a raw call
only the target and the native value are checked: it can still spend tokens or
grant rights (`increaseAllowance`, `permit`, methods of the contract itself).

Every key of the `evm` section is required, an empty list allows nothing and an
asset that is not listed cannot be moved. `max_batch` bounds the sum of one
batch. `max_daily` bounds the sum of the operations whose signature was
requested in the last 24 hours; a signed operation can stay valid after that, so
it is not a bound on what executes in a day. `commit` also checks `gas_caps` and
refuses a call to the Safe itself (`self_call`).

Invariants: `self_call`, `malformed_call`, `method_forbidden`, `not_a_deployment`,
`router_call_forbidden`, `snapshot_missing`. Limits: `raw_disabled`, `recipient_not_allowed`,
`contract_not_allowed`, `asset_not_allowed`, `asset_batch_limit`,
`asset_daily_budget`, `gas_cap`, `insufficient_balance`. A repeated `commit` whose fee is paid signs
nothing, so none of these apply to it.

### Deployment

`deploy_vault` signs and pays an operation that only deploys the Safe. Its
`evm.calls` must be exactly one call `{to: 0x0000…0000, value: "0", data: "0x"}`;
anything else is denied with `not_a_deployment`. The call moves nothing, so
`recipients`, `assets` and the balances do not apply and `evm.spent` and
`evm.chain` are not read. The fee (`mcp.tools.deploy_vault.max_fee_sat`), both
budgets and `gas_caps` apply, as for `commit`. A repeated call whose fee is paid
is allowed at cost 0. It never asks and permits no EVM spend. `commit` still
judges the same call as a native payment to an address that is not listed. The
server checks that the operation carries the factory of a Safe without code.

### Swaps

Uniswap v3 on Sepolia. The router (SwapRouter02) and WETH are constants of the
code. The section is optional; without it every swap is denied:

```yaml
  evm:
    swaps:
      max_slippage_bps: 100          # 0..9999
      pairs:                         # directed; token_in may be "native"
        - token_in: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238"
          token_out: "0xfFf9976782d46CC05630D1f6eBAb18b2324d6B14"
          min_rate: { in: "1000000", out: "20000000000000" }
```

A swap is a group of adjacent calls in one of two forms:

| Input | Calls |
|---|---|
| ERC-20 | `approve(router, amountIn)` on `tokenIn`; `router.multicall(deadline, [exactInputSingle])`; `approve(router, 0)` on `tokenIn`; no value |
| native | `router.multicall(deadline, [exactInputSingle, refundETH()])` with value `amountIn` and WETH as `tokenIn` |

`recipient` is `address(1)` (the calling Safe), `sqrtPriceLimitX96` is 0,
`amountIn` and `amountOutMinimum` are over 0. The calldata is built again from
its fields and compared byte for byte. Any other call to the router is denied
with `router_call_forbidden`, whatever `allow_raw_calls`, `contracts` and
`recipients` say; any other `approve` stays `method_forbidden`.

The pair must be listed, the input asset must be in `assets`, and
`amountOutMinimum * min_rate.in >= amountIn * min_rate.out`. `amountIn` counts
once against the limits of the input asset. `recipients` and `contracts` are not
read. The snapshot of a batch with a swap also holds the time of the server and
one quote per swap, `token_in` written as in `pairs`:

```json
{"now":1764842400000,
 "evm":{"quotes":[{"token_in":"native","token_out":"0x<40 hex>","fee":500,
                   "amount_in":"1000","amount_out":"905","block":"123"}]}}
```

`amountOutMinimum` over `amount_out` is `swap_would_revert`; under
`amount_out * (1 - max_slippage_bps)` is `swap_floor_too_low`; the deadline must
be after `now` and at most 20 minutes ahead (`swap_deadline`). A missing time or
quote, or two quotes of one swap, is `snapshot_missing`. Other limits:
`swap_disabled`, `swap_pair_not_allowed`, `swap_rate_below_floor`.

The quote comes from the same pool, so it does not guard against a bad pool
price: only `min_rate` does, and it does not move with the market.

`prepare_swap` (kind `write`) takes the arguments `tokenIn`, `tokenOut`,
`amountIn`, `slippageBps`; its wire calls come in `snapshot.evm.calls` and are
judged as `prepare_batch`.

### Approval

The host answers `allow`, `deny` or `ask`. Only two rules ask, and only after
every rule that denies: `limits.ask_above_sat` for `pay_invoice`, and
`ask_above` of an asset for the batch sum of an unpaid `commit`. Neither has a
default. `prepare_batch` never asks, and no deny turns into an ask.

An ask carries `approval`:

```json
{"digest":"<64 hex>","question":"The agent wants to send funds from your vault (testnet3). ..."}
```

The question holds addresses and numbers only. Once the user agreed, the server
sends the digest back as `snapshot.approved`; the call is judged again in full
and an ask for that very operation becomes an allow with the source `mcp.ask`.
The digest covers the tool, the network, the payment hash and the amount of a
payment; for a batch the Safe, the operation, the calls (with the SHA-256 of
their calldata) and the fee. Time, budgets, gas and the configuration are not
covered. An approval is an answer of the client, not a boundary: the limits are.

The server has to refuse an ask that it cannot put to a user, in `enforce`. In
`paper` it records the ask, and in `observe` it runs the call.

The snapshot holds an `evm` object. `prepare_batch` needs `spent`, and `chain`
only if the server knows the Safe; `commit` needs every field:

```json
{"safe":"0x<40 hex>",
 "operation":"0x<userOpHash>",
 "calls":[{"to":"0x<40 hex>","value":"0","data":"0x"}],
 "gas":{"call_gas_limit":"100000","verification_gas_limit":"100000",
        "pre_verification_gas":"50000","max_fee_per_gas":"1000000000",
        "max_priority_fee_per_gas":"1000000000",
        "paymaster_verification_gas_limit":"100000",
        "paymaster_post_op_gas_limit":"100000"},
 "spent":{"native":"0","0x<token>":"0"},
 "chain":{"block":"123","balances":{"native":"0","0x<token>":"0"}}}
```

`spent` is what other operations were permitted to move in the last 24 hours; an
asset that is left out of `spent` counts as 0.

`chain.balances` holds what the Safe has, in base units; a balance that the
server could not read is left out. The native sum is the value of every call, a
token sum is its exact `transfer` amounts. A batch over a balance is denied with
`insufficient_balance`, and a needed balance that is missing with
`snapshot_missing`. This is a heuristic that protects the fee: what the batch
itself brings in does not count, and two batches can each pass. The answer to an unpaid `commit` carries
`evm_spend`, the sums by asset that the server has to hold for this operation.

The reserve is `base_sat` plus `ppm` of the amount, rounded up. If the
configuration cannot be used, tools that the tool table marks as read still
run and everything else is denied.

## MCP audit log

Decisions, intents and outcomes go to the one log, through the upstream writer
and lock. Added fields: `record` (`decision`, `intent`, `outcome`),
`decision_id`, `session`, `mode`, `code`, `policy_hash`, `cost_sat`, `input`,
`snapshot`, `status`. `input` and `snapshot` hold only the normalized fields a
decision reads; any other string in their place is kept as a digest. `approval`
is `requested` for a decision that asks and `granted` for the allow that
followed the user's agreement.
For a batch, `input.calls` holds `to`, `value`, class, selector, counterparty,
amount and the SHA-256 of the calldata of every call, and for a swap the pair,
fee tier, floor and deadline; the calldata itself is not
stored. `audit.command_mode: full` still keeps the raw arguments in `command`.

`policy_hash` is the SHA-256 of the policy file, and `configs/<hash>.yaml`
beside the log keeps its copy. A decision made while the policy cannot be used
is not recorded; a line on stderr says so.

## MCP commands

None of them calls a node or the network.

| Command | Effect |
|---|---|
| `evaluate --tool NAME --tool-input FILE` | One decision, nothing recorded. The file holds the `tool_input` object: `{"args":{...},"snapshot":{...}}`. |
| `record --kind intent\|outcome` | Appends one record read from stdin. Exit code 0 only if it was written. |
| `replay --log FILE` | Decides every recorded call again under its recorded policy. Exit code 1 if a decision differs or cannot be checked. |
| `backtest --log FILE --config FILE` | Runs the recorded calls in order under another policy and lists the decisions that change. |
| `report --log FILE` | Size of the log and totals by tool, decision, code, day (UTC), outcome status and call class, and what allowed commits could move by asset. |

`record` takes one JSON object with no other keys:

```json
{"decision_id":"<id>","session_id":"<id>","tool_name":"mcp__firebird__pay_invoice",
 "mode":"enforce","cost_sat":16,"code":"","status":"succeeded"}
```

`decision_id` and `tool_name` are required. An outcome needs a `status`
(lower-case letters and `_`), an intent has none.

`replay` and `backtest` skip records of other hosts, intents, outcomes,
decisions without `input` (unreadable hook input, or written before the field
existed) and failed analyses. A `commit` recorded before `evm.chain` existed is
denied when it is decided again: start a new log with that upgrade too. Both read one file, not rotated ones.

`backtest` computes the sums itself: only what the candidate allows within the
log counts, with its full reserve, once per payment hash. The session is the
`session` field, the daily window is the 24 hours before the record, paper
spends are counted apart, and `held_sat` is 0. Outcome records are not read, and
spends from before the log or outside it are unknown. The EVM sums are computed
the same way, once per operation.

A policy without `mcp.evm` is no longer usable, so `replay` reports decisions
recorded under such a policy as unverifiable. Start a new log with the upgrade.

## Tests

Run `go test ./...`, `go vet ./...`, `gofmt -l .` and `go mod tidy -diff` with
the Go version from `go.mod`. All upstream tests must pass.
