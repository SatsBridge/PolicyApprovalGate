package mcppolicy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

// The vectors were encoded with viem; the TypeScript side shares them.
type swapVector struct {
	TokenIn  string           `json:"token_in"`
	TokenOut string           `json:"token_out"`
	Fee      int              `json:"fee"`
	AmountIn string           `json:"amount_in"`
	Floor    string           `json:"floor"`
	Calls    []map[string]any `json:"calls"`
}

type swapVectors struct {
	Router   string     `json:"router"`
	USDC     string     `json:"usdc"`
	WETH     string     `json:"weth"`
	Deadline int64      `json:"deadline"`
	ERC20    swapVector `json:"erc20"`
	Native   swapVector `json:"native"`
}

const swapNow = int64(1764842400000)

func vectors(t testing.TB) swapVectors {
	t.Helper()
	data, err := os.ReadFile("testdata/swap_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v swapVectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// swapSection allows USDC -> WETH at 1 USDC >= 0.00002 WETH and native -> USDC
// at 1000 wei >= 900.
func swapSection(t testing.TB) string {
	v := vectors(t)
	return `  swaps:
    max_slippage_bps: 100
    pairs:
      - {token_in: "` + v.USDC + `", token_out: "` + v.WETH + `", min_rate: {in: "1000000", out: "20000000000000"}}
      - {token_in: "native", token_out: "` + v.USDC + `", min_rate: {in: "1000", out: "900"}}
`
}

func swapAssets(t testing.TB) string {
	return `  assets:
    "` + vectors(t).USDC + `": {max_batch: "2000000", max_daily: "3000000"}
`
}

func swapConfig(t testing.TB) *Config {
	t.Helper()
	return loadTestConfig(t,
		"  assets:\n", swapSection(t)+swapAssets(t),
		"prepare_batch: {kind: write}", "prepare_batch: {kind: write}\n  prepare_swap: {kind: write}")
}

func quoteOf(v swapVector, amountOut string) map[string]any {
	return map[string]any{
		"token_in": v.TokenIn, "token_out": v.TokenOut, "fee": v.Fee,
		"amount_in": v.AmountIn, "amount_out": amountOut, "block": "100",
	}
}

// swapSnap is a complete snapshot of a swap whose quote equals its floor.
func swapSnap(t testing.TB, calls []map[string]any, quotes []any, changes ...any) json.RawMessage {
	t.Helper()
	v := vectors(t)
	list := make([]any, len(calls))
	for i, c := range calls {
		list[i] = c
	}
	base := []any{
		"evm.calls", list, "evm.quotes", quotes,
		"evm.chain", map[string]any{"block": "100", "balances": map[string]any{"native": "1000000", v.USDC: "10000000"}},
	}
	return snap(t, append(base, changes...)...)
}

// swapBoth judges a swap as prepare_batch and as commit.
func swapBoth(t testing.TB, cfg *Config, calls []map[string]any, quotes []any, changes ...any) (prepare, commit Result) {
	t.Helper()
	s := swapSnap(t, calls, quotes, changes...)
	prepare = Evaluate(cfg, request("prepare_batch", prepareArgs(t, calls...), s))
	commit = Evaluate(cfg, request("commit", commitArgs, s))
	return prepare, commit
}

func wantBoth(t *testing.T, prepare, commit Result, w want) {
	t.Helper()
	cost := int64(16)
	if w.source == sourceInput {
		cost = 0
	}
	p := w
	p.cost = 0
	check(t, prepare, p)
	w.cost = cost
	check(t, commit, w)
}

// edit copies the calls and changes the data of one of them.
func edit(calls []map[string]any, i int, key string, change func(string) string) []map[string]any {
	out := make([]map[string]any, len(calls))
	for j, c := range calls {
		copied := map[string]any{"to": c["to"], "value": c["value"], "data": c["data"]}
		if j == i {
			copied[key] = change(copied[key].(string))
		}
		out[j] = copied
	}
	return out
}

func replaceLast(old, new string) func(string) string {
	return func(s string) string {
		i := strings.LastIndex(s, old)
		if i < 0 {
			panic("vector lacks " + old)
		}
		return s[:i] + new + s[i+len(old):]
	}
}

func TestSwapIsAllowed(t *testing.T) {
	v := vectors(t)
	for name, vec := range map[string]swapVector{"erc20": v.ERC20, "native": v.Native} {
		t.Run(name, func(t *testing.T) {
			prepare, commit := swapBoth(t, swapConfig(t), vec.Calls, []any{quoteOf(vec, vec.Floor)})
			wantBoth(t, prepare, commit, allowed(0))
			if got := commit.EVMSpend[vec.TokenIn]; got != vec.AmountIn || len(commit.EVMSpend) != 1 {
				t.Errorf("evm spend = %v, want %s of %s", commit.EVMSpend, vec.AmountIn, vec.TokenIn)
			}
		})
	}
}

func TestSwapFacts(t *testing.T) {
	v := vectors(t)
	s := swapSnap(t, v.ERC20.Calls, []any{quoteOf(v.ERC20, v.ERC20.Floor)})
	f := swapConfig(t).Facts(request("commit", commitArgs, s))
	if len(f.Input.Calls) != 3 {
		t.Fatalf("calls = %+v", f.Input.Calls)
	}
	first, swap, last := f.Input.Calls[0], f.Input.Calls[1], f.Input.Calls[2]
	if first.Class != classSwapApprove || first.Amount != v.ERC20.AmountIn || last.Class != classSwapApprove || last.Amount != "0" {
		t.Errorf("approvals = %+v, %+v", first, last)
	}
	want := SwapFact{TokenIn: v.USDC, TokenOut: v.WETH, Floor: v.ERC20.Floor, Fee: 500, Deadline: "1764843000"}
	if swap.Class != classSwap || swap.Amount != v.ERC20.AmountIn || swap.Swap == nil || *swap.Swap != want {
		t.Errorf("swap = %+v %+v", swap, swap.Swap)
	}
	input, snapshot := f.Encode()
	if strings.Contains(string(input), "5ae401dc0000") {
		t.Error("the calldata is stored")
	}
	again, err := DecodeFacts(f.Tool, input, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	check(t, Judge(swapConfig(t), again), allowed(16))
}

func TestSwapConfigRules(t *testing.T) {
	v := vectors(t)
	quotes := []any{quoteOf(v.ERC20, v.ERC20.Floor)}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		code string
	}{
		{"no section", func(c *Config) { c.EVM.Swaps = nil }, "swap_disabled"},
		{"pair not listed", func(c *Config) { c.EVM.Swaps.Pairs = c.EVM.Swaps.Pairs[1:] }, "swap_pair_not_allowed"},
		{"pair is directed", func(c *Config) {
			p := &c.EVM.Swaps.Pairs[0]
			p.TokenIn, p.TokenOut = p.TokenOut, p.TokenIn
		}, "swap_pair_not_allowed"},
		{"asset not listed", func(c *Config) { delete(c.EVM.Assets, v.USDC) }, "asset_not_allowed"},
		{"below the rate", func(c *Config) { c.EVM.Swaps.Pairs[0].MinRate.Out = text("20000000000001") }, "swap_rate_below_floor"},
		{"over the batch", func(c *Config) { a := c.EVM.Assets[v.USDC]; a.MaxBatch = text("999999"); c.EVM.Assets[v.USDC] = a }, "asset_batch_limit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := swapConfig(t)
			tc.edit(cfg)
			prepare, commit := swapBoth(t, cfg, v.ERC20.Calls, quotes)
			wantBoth(t, prepare, commit, limit(tc.code, 0))
		})
	}
}

func text(s string) *string { return &s }

func TestSwapsAddUp(t *testing.T) {
	v := vectors(t)
	two := append(append([]map[string]any{}, v.ERC20.Calls...), v.ERC20.Calls...)
	quotes := []any{quoteOf(v.ERC20, v.ERC20.Floor)}
	prepare, commit := swapBoth(t, swapConfig(t), two, quotes)
	wantBoth(t, prepare, commit, allowed(0))
	three := append(append([]map[string]any{}, two...), v.ERC20.Calls...)
	prepare, commit = swapBoth(t, swapConfig(t), three, quotes)
	wantBoth(t, prepare, commit, limit("asset_batch_limit", 0))
}

func TestSwapQuoteAndDeadline(t *testing.T) {
	v := vectors(t)
	floor := v.Native.Floor // 900; 100 bps below 909 is 899.91
	for _, tc := range []struct {
		name    string
		quotes  []any
		changes []any
		want    want
	}{
		{"floor at the slippage", []any{quoteOf(v.Native, "909")}, nil, allowed(0)},
		{"floor too low", []any{quoteOf(v.Native, "910")}, nil, limit("swap_floor_too_low", 0)},
		{"would revert", []any{quoteOf(v.Native, "899")}, nil, limit("swap_would_revert", 0)},
		{"no quotes", nil, nil, invariant("snapshot_missing", 0)},
		{"quote of another amount", []any{quoteOf(swapVector{TokenIn: "native", TokenOut: v.USDC, Fee: 500, AmountIn: "999"}, floor)}, nil, invariant("snapshot_missing", 0)},
		{"quote of another tier", []any{quoteOf(swapVector{TokenIn: "native", TokenOut: v.USDC, Fee: 100, AmountIn: "1000"}, floor)}, nil, invariant("snapshot_missing", 0)},
		{"two quotes of one swap", []any{quoteOf(v.Native, floor), quoteOf(v.Native, "901")}, nil, invariant("snapshot_missing", 0)},
		{"unusable quote", []any{quoteOf(v.Native, "many")}, nil, invariant("snapshot_missing", 0)},
		{"no time", []any{quoteOf(v.Native, floor)}, []any{"now", nil}, invariant("snapshot_missing", 0)},
		{"deadline now", []any{quoteOf(v.Native, floor)}, []any{"now", v.Deadline * 1000}, limit("swap_deadline", 0)},
		{"deadline in 20 minutes", []any{quoteOf(v.Native, floor)}, []any{"now", (v.Deadline - 1200) * 1000}, allowed(0)},
		{"deadline too far", []any{quoteOf(v.Native, floor)}, []any{"now", (v.Deadline-1200)*1000 - 1}, limit("swap_deadline", 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prepare, commit := swapBoth(t, swapConfig(t), v.Native.Calls, tc.quotes, tc.changes...)
			wantBoth(t, prepare, commit, tc.want)
		})
	}
}

func TestAPaidCommitOfASwapJudgesNothing(t *testing.T) {
	v := vectors(t)
	s := swapSnap(t, v.Native.Calls, nil, "batch.fee_paid", true)
	check(t, Evaluate(swapConfig(t), request("commit", commitArgs, s)), allowed(0))
}

// open lifts every other restriction, so that only the swap rules are left.
func open(cfg *Config) {
	yes := true
	cfg.EVM.AllowRawCalls = &yes
	cfg.EVM.Contracts = []string{swapRouter}
	cfg.EVM.Recipients = []string{swapRouter}
}

func TestSwapMalformedGroups(t *testing.T) {
	v := vectors(t)
	if v.Router != swapRouter || v.WETH != wrappedNative {
		t.Fatalf("constants differ from the vectors")
	}
	erc, native := v.ERC20.Calls, v.Native.Calls
	word := func(address string) string { return strings.Repeat("0", 24) + address[2:] }
	amount := "00000000000000000000000000000000000000000000000000000000000f4240"
	one := strings.Repeat("0", 63) + "1"
	router, forbidden := "router_call_forbidden", "method_forbidden"
	for _, tc := range []struct {
		name  string
		calls []map[string]any
		code  string
	}{
		{"foreign recipient", edit(erc, 1, "data", replaceLast(one, word(stranger))), forbidden},
		{"foreign recipient alone", edit(erc, 1, "data", replaceLast(one, word(stranger)))[1:2], router},
		{"another spender", edit(erc, 0, "data", replaceLast(word(v.Router), word(stranger))), forbidden},
		{"approve of more", edit(erc, 0, "data", replaceLast(amount, strings.Repeat("0", 56)+"000f4241")), forbidden},
		{"approve of less", edit(erc, 0, "data", replaceLast(amount, strings.Repeat("0", 63)+"1")), forbidden},
		{"approve of another token", edit(erc, 0, "to", func(string) string { return v.WETH }), forbidden},
		{"approve with a value", edit(erc, 0, "value", func(string) string { return "1" }), forbidden},
		{"clearing leaves an allowance", edit(erc, 2, "data", func(s string) string { return s[:len(s)-1] + "1" }), forbidden},
		{"no clearing", erc[:2], forbidden},
		{"no approve", erc[1:], router},
		{"swap alone", erc[1:2], router},
		{"approve alone", erc[:1], forbidden},
		{"two swaps under one approve", []map[string]any{erc[0], erc[1], erc[1], erc[2]}, forbidden},
		{"approve after the group", append(append([]map[string]any{}, erc...), erc[0]), forbidden},
		{"call inside the group", []map[string]any{erc[0], call(v.Router, "0", "0x12210e8a"), erc[1], erc[2]}, forbidden},
		{"extra byte", edit(erc, 1, "data", func(s string) string { return s + "00" }), forbidden},
		{"missing byte", edit(erc, 1, "data", func(s string) string { return s[:len(s)-2] }), forbidden},
		{"value on a token swap", edit(erc, 1, "value", func(string) string { return "1" }), forbidden},
		{"native without refund", edit(native, 0, "data", replaceLast("12210e8a", "12210e8b")), router},
		{"native extra byte", edit(native, 0, "data", func(s string) string { return s + "00" }), router},
		{"native missing byte", edit(native, 0, "data", func(s string) string { return s[:len(s)-2] }), router},
		{"native value differs", edit(native, 0, "value", func(string) string { return "1001" }), router},
		{"native of another token", edit(native, 0, "data", func(s string) string { return strings.Replace(s, v.WETH[2:], v.USDC[2:], 1) }), router},
		{"native foreign recipient", edit(native, 0, "data", replaceLast(one, word(stranger))), router},
		{"plain transfer to the router", []map[string]any{call(v.Router, "1", "0x")}, router},
		{"another router method", []map[string]any{call(v.Router, "0", "0x12210e8a")}, router},
		{"router answers like a token", []map[string]any{call(v.Router, "0", transferData(v.Router, 1))}, router},
		{"approve on the router", []map[string]any{call(v.Router, "0", approveData(v.Router, 1))}, router},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := swapConfig(t)
			open(cfg)
			prepare, commit := swapBoth(t, cfg, tc.calls, []any{quoteOf(v.ERC20, v.ERC20.Floor), quoteOf(v.Native, v.Native.Floor)})
			wantBoth(t, prepare, commit, invariant(tc.code, 0))
		})
	}
}

func TestRouterIsClosedWithoutTheSection(t *testing.T) {
	v := vectors(t)
	cfg := loadTestConfig(t)
	open(cfg)
	prepare, commit := swapBoth(t, cfg, []map[string]any{call(v.Router, "1", "0x12345678")}, nil)
	wantBoth(t, prepare, commit, invariant("router_call_forbidden", 0))
}

// A swap that has no amount would spend the whole balance of the router.
func TestSwapAmountsMustBePositive(t *testing.T) {
	v := vectors(t)
	zero := strings.Repeat("0", 64)
	thousand := strings.Repeat("0", 61) + "3e8"
	nineHundred := strings.Repeat("0", 61) + "384"
	for name, calls := range map[string][]map[string]any{
		"amount in": edit(edit(v.Native.Calls, 0, "data", replaceLast(thousand, zero)), 0, "value", func(string) string { return "0" }),
		"floor":     edit(v.Native.Calls, 0, "data", replaceLast(nineHundred, zero)),
	} {
		t.Run(name, func(t *testing.T) {
			prepare, commit := swapBoth(t, swapConfig(t), calls, nil)
			wantBoth(t, prepare, commit, invariant("router_call_forbidden", 0))
		})
	}
}

func TestPrepareSwapIsJudgedAsABatch(t *testing.T) {
	v := vectors(t)
	cfg := swapConfig(t)
	args := `{"tokenIn":"native","tokenOut":"` + v.USDC + `","amountIn":"1000","slippageBps":100}`
	quotes := []any{quoteOf(v.Native, v.Native.Floor)}
	check(t, Evaluate(cfg, request("prepare_swap", args, swapSnap(t, v.Native.Calls, quotes))), allowed(0))
	check(t, Evaluate(cfg, request("prepare_swap", args, swapSnap(t, v.Native.Calls, nil))), invariant("snapshot_missing", 0))
	check(t, Evaluate(cfg, request("prepare_swap", `{"calls":[]}`, swapSnap(t, v.Native.Calls, quotes))), invalid())
	check(t, Evaluate(cfg, request("prepare_swap", args, swapSnap(t, nil, quotes))), invalid())
}

func TestSwapApprovalQuestion(t *testing.T) {
	v := vectors(t)
	cfg := swapConfig(t)
	asset := cfg.EVM.Assets[v.USDC]
	asset.AskAbove = text("1")
	cfg.EVM.Assets[v.USDC] = asset
	quotes := []any{quoteOf(v.ERC20, v.ERC20.Floor)}
	changes := []any{"outgoing_status", nil}
	got := Evaluate(cfg, request("commit", commitArgs, swapSnap(t, v.ERC20.Calls, quotes, changes...)))
	if got.Decision != hook.DecisionAsk || got.Approval == nil {
		t.Fatalf("result = %+v", got)
	}
	for _, part := range []string{"swap 1000000 of " + v.USDC, "at least 20000000000000 of " + v.WETH, "approve the Uniswap router"} {
		if !strings.Contains(got.Approval.Question, part) {
			t.Errorf("question lacks %q:\n%s", part, got.Approval.Question)
		}
	}
	// A newer quote leaves the agreement in force.
	newer := []any{quoteOf(v.ERC20, "20100000000000")}
	again := Evaluate(cfg, request("commit", commitArgs, swapSnap(t, v.ERC20.Calls, newer, append(changes, "approved", got.Approval.Digest)...)))
	check(t, again, granted(16))
}

func TestSwapSectionIsValidated(t *testing.T) {
	v := vectors(t)
	if errs := swapConfig(t).Validate(); len(errs) != 0 {
		t.Fatalf("errors = %v", errs)
	}
	for _, tc := range []struct {
		name, field string
		edit        func(*Swaps)
	}{
		{"no slippage", "max_slippage_bps", func(s *Swaps) { s.MaxSlippageBps = nil }},
		{"slippage over all", "max_slippage_bps", func(s *Swaps) { n := int64(10000); s.MaxSlippageBps = &n }},
		{"no pairs", "pairs", func(s *Swaps) { s.Pairs = nil }},
		{"bad input", "token_in", func(s *Swaps) { s.Pairs[0].TokenIn = "usdc" }},
		{"native output", "token_out", func(s *Swaps) { s.Pairs[0].TokenOut = "native" }},
		{"one token", "token_out", func(s *Swaps) { s.Pairs[0].TokenOut = v.USDC }},
		{"no rate", "min_rate", func(s *Swaps) { s.Pairs[0].MinRate = nil }},
		{"zero rate", "min_rate.out", func(s *Swaps) { s.Pairs[0].MinRate.Out = text("0") }},
		{"missing side", "min_rate.in", func(s *Swaps) { s.Pairs[0].MinRate.In = nil }},
		{"pair twice", "twice", func(s *Swaps) { s.Pairs = append(s.Pairs, s.Pairs[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := swapConfig(t)
			tc.edit(cfg.EVM.Swaps)
			errs := cfg.Validate()
			if len(errs) != 1 || !strings.Contains(errs[0], tc.field) {
				t.Errorf("errors = %v, want one about %s", errs, tc.field)
			}
		})
	}
}
