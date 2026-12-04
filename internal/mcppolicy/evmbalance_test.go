package mcppolicy

import (
	"strings"
	"testing"
)

func testChain() map[string]any {
	return map[string]any{"block": "100", "balances": map[string]any{"native": "1000000000000000000", token: "1000000000000000000"}}
}

func balances(native, tokens string) map[string]any {
	out := map[string]any{}
	if native != "" {
		out["native"] = native
	}
	if tokens != "" {
		out[token] = tokens
	}
	return out
}

func TestEVMBalance(t *testing.T) {
	cfg := loadTestConfig(t)
	calls := []map[string]any{call(alice, "300", "0x"), call(alice, "300", "0x"),
		call(token, "0", transferData(alice, 4)), call(token, "0", transferData(alice, 3))}
	for _, tc := range []struct {
		name          string
		native, token string
		code, missing string
	}{
		{name: "exactly enough", native: "600", token: "7"},
		{name: "native short", native: "599", token: "7", code: "insufficient_balance", missing: "native"},
		{name: "token short", native: "600", token: "6", code: "insufficient_balance", missing: token},
		{name: "native unread", token: "7", code: "snapshot_missing", missing: "native"},
		{name: "token unread", native: "600", code: "snapshot_missing", missing: token},
		{name: "native unusable", native: "-1", token: "7", code: "snapshot_missing", missing: "native"},
		// What is known to be short wins over what is unknown.
		{name: "short and unread", token: "1", code: "insufficient_balance", missing: token},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := make([]any, len(calls))
			for i, c := range calls {
				list[i] = c
			}
			chain := map[string]any{"block": "100", "balances": balances(tc.native, tc.token)}
			prepare := Evaluate(cfg, request("prepare_batch", prepareArgs(t, calls...), snap(t, "evm.chain", chain)))
			commit := Evaluate(cfg, request("commit", commitArgs, snap(t, "evm.calls", list, "evm.chain", chain)))
			for _, got := range []struct {
				res  Result
				cost int64
			}{{prepare, 0}, {commit, 16}} {
				switch tc.code {
				case "":
					check(t, got.res, allowed(got.cost))
					continue
				case "insufficient_balance":
					check(t, got.res, limit(tc.code, got.cost))
					if got.res.MatchedBy != "evm.chain.balances."+tc.missing {
						t.Errorf("matched_by = %q", got.res.MatchedBy)
					}
				default:
					check(t, got.res, invariant(tc.code, got.cost))
				}
				if !strings.Contains(got.res.Reason, tc.missing) {
					t.Errorf("reason = %q", got.res.Reason)
				}
			}
		})
	}
}

// A commit needs the section even when its batch moves nothing; before a login
// there is no Safe to read, so prepare_batch goes on without it.
func TestEVMBalanceSection(t *testing.T) {
	cfg := loadTestConfig(t)
	prepare := func(changes ...any) Result {
		return Evaluate(cfg, request("prepare_batch", prepareArgs(t, call(alice, "1", "0x")), snap(t, changes...)))
	}
	check(t, prepare("evm.chain", nil), allowed(0))
	check(t, prepare("evm.chain", map[string]any{}), invariant("snapshot_missing", 0))
	for name, chain := range map[string]any{"no section": nil, "no balances": map[string]any{"block": "1"}} {
		t.Run(name, func(t *testing.T) {
			got := Evaluate(cfg, request("commit", commitArgs, snap(t, "evm.chain", chain, "evm.calls", []any{call(alice, "0", "0x")})))
			check(t, got, invariant("snapshot_missing", 16))
		})
	}
	check(t, Evaluate(cfg, request("commit", commitArgs, snap(t, "evm.calls", []any{call(alice, "0", "0x")},
		"evm.chain", map[string]any{"balances": map[string]any{}}))), allowed(16))
	check(t, Evaluate(cfg, request("commit", commitArgs, snap(t, "batch.fee_paid", true, "evm.chain", nil))), allowed(0))
}

func TestStoredEVMBalances(t *testing.T) {
	cfg := loadTestConfig(t)
	marker := "lntb1qqsecretinvoice"
	short := request("commit", commitArgs, snap(t, "evm.chain", map[string]any{"block": "7", "balances": map[string]any{"native": "0"}}))
	want := Evaluate(cfg, short)
	check(t, want, limit("insufficient_balance", 16))
	if got := Judge(cfg, roundTrip(t, cfg.Facts(short))); got.Code != want.Code || got.Reason != want.Reason {
		t.Errorf("replayed %+v, want %+v", got, want)
	}
	strange := request("commit", commitArgs, snap(t, "evm.chain", map[string]any{"block": marker, "balances": map[string]any{marker: marker}}))
	input, snapshot := cfg.Facts(strange).Encode()
	if stored := string(input) + string(snapshot) + Evaluate(cfg, strange).Reason; strings.Contains(stored, marker) {
		t.Errorf("stored %s", stored)
	}
}
