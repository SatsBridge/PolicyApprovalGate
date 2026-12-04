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
| `cmd/policygate/main.go` | Route calls of the `mcp` host to the MCP analyzer. |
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
    # ask_above_sat: 50        # optional; the mcp host turns ask into deny
  lightning_fee_reserve: { base_sat: 5, ppm: 10000 }
  tools:                       # named without the prefix
    get_info: { kind: read }
    create_invoice: { kind: write, max_amount_sat: 5000, require_amount: true }
    create_offer: { kind: write, max_amount_sat: 5000 }
    pay_invoice: { kind: spend }
    commit: { kind: spend, max_fee_sat: 100 }
```

Every limit shown without a comment is required; 0 allows nothing. A tool
entry may set its own `mode`. The kinds of `pay_invoice` and `commit` (spend)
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

For `commit`, `invoice` is the fee invoice, `batch` is required and
`outgoing_status` is not read. `held_sat` counts against both budgets. When
`tools` is present it must match the table exactly.

Invariants that no setting turns off: a spend needs a complete snapshot, an
invoice for the chain of the node and a known amount; an invoice that states an
amount takes no `amountSat`; `pay_invoice` needs a payment status of `none` or
`failed`; `observe` acts as `enforce` unless the node names a test chain.

The reserve is `base_sat` plus `ppm` of the amount, rounded up. If the
configuration cannot be used, tools that the tool table marks as read still
run and everything else is denied.

## Tests

Run `go test ./...`, `go vet ./...`, `gofmt -l .` and `go mod tidy -diff` with
the Go version from `go.mod`. All upstream tests must pass.
