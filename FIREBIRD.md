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

## Tests

Run `go test ./...`, `go vet ./...`, `gofmt -l .` and `go mod tidy -diff` with
the Go version from `go.mod`. All upstream tests must pass.
