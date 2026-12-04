package mcppolicy

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

var testHash = strings.Repeat("ab", 32)

// snap builds a complete spend snapshot, then applies each change. A nil value
// removes the field that the dotted path names.
func snap(t testing.TB, changes ...any) json.RawMessage {
	t.Helper()
	s := map[string]any{
		"now":             1764842400000,
		"node_chain":      "testnet3",
		"invoice":         map[string]any{"chain": "testnet3", "amount_msat": 10000, "payment_hash": testHash},
		"outgoing_status": "none",
		"batch":           map[string]any{"fee_paid": false},
		"spent":           map[string]any{"session_sat": 0, "daily_sat": 0, "held_sat": 0},
		"evm":             testEVMSnapshot(),
	}
	for i := 0; i < len(changes); i += 2 {
		path, ok := changes[i].(string)
		if !ok {
			t.Fatalf("change %d is not a path", i)
		}
		parts := strings.Split(path, ".")
		target := s
		for _, p := range parts[:len(parts)-1] {
			if target, ok = target[p].(map[string]any); !ok {
				t.Fatalf("snapshot has no object %q", p)
			}
		}
		if changes[i+1] == nil {
			delete(target, parts[len(parts)-1])
		} else {
			target[parts[len(parts)-1]] = changes[i+1]
		}
	}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("encode snapshot: %v", err)
	}
	return data
}

const payArgs = `{"invoice":"lntb1qq"}`

var commitArgs = `{"accAbstOpK1":"` + testHash + `"}`

func request(tool, args string, snapshot json.RawMessage) Request {
	return Request{Tool: "mcp__firebird__" + tool, Args: json.RawMessage(args), Snapshot: snapshot}
}

type want struct {
	decision     hook.Decision
	source, code string
	cost         int64
}

func check(t *testing.T, got Result, w want) {
	t.Helper()
	if got.Decision != w.decision || got.Source != w.source || got.Code != w.code || got.CostSat != w.cost {
		t.Errorf("result = %+v, want %+v", got, w)
	}
	if got.Reason == "" {
		t.Error("result has no reason")
	}
}

func allowed(cost int64) want { return want{hook.DecisionAllow, "mcp.allow", "", cost} }

func invariant(code string, cost int64) want {
	return want{hook.DecisionDeny, "mcp.invariant", code, cost}
}

func limit(code string, cost int64) want { return want{hook.DecisionDeny, "mcp.limit", code, cost} }

func invalid() want { return want{hook.DecisionDeny, "mcp.input", "invalid_input", 0} }

func unknownTool() want { return want{hook.DecisionDeny, "mcp.table", "unknown_tool", 0} }

func TestEvaluateTable(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  Request
		want want
	}{
		{"read", request("get_info", `{}`, nil), allowed(0)},
		{"write without rules", request("vault_status", `{}`, nil), allowed(0)},
		{"unknown tool", request("pay_offer", `{}`, nil), unknownTool()},
		{"empty name", request("", `{}`, nil), unknownTool()},
		{"other prefix", Request{Tool: "mcp__other__get_info"}, unknownTool()},
		{"no prefix", Request{Tool: "get_info"}, unknownTool()},
		{"shell tool", Request{Tool: "Bash"}, unknownTool()},
		{"bad snapshot on a read", request("get_info", `{}`, json.RawMessage(`[1]`)), invalid()},
	} {
		t.Run(tc.name, func(t *testing.T) { check(t, Evaluate(loadTestConfig(t), tc.req), tc.want) })
	}
}

func TestEvaluateTakesThePrefixFromTheConfig(t *testing.T) {
	cfg := loadTestConfig(t, "mcp__firebird__", "mcp__other__")
	check(t, Evaluate(cfg, Request{Tool: "mcp__other__get_info"}), allowed(0))
	check(t, Evaluate(cfg, request("get_info", `{}`, nil)), unknownTool())
}

func TestAnEmptyToolTableAllowsNothing(t *testing.T) {
	cfg := loadTestConfig(t)
	cfg.Tools = map[string]Tool{}
	for _, tool := range []string{"get_info", "create_invoice", "pay_invoice", "commit"} {
		check(t, Evaluate(cfg, request(tool, `{}`, snap(t))), unknownTool())
	}
}

func TestPayInvoice(t *testing.T) {
	// 10 sat: the reserve is 5 + ceil(10 * 1%) = 6.
	for _, tc := range []struct {
		name, args string
		snapshot   json.RawMessage
		want       want
	}{
		{"allowed", payArgs, snap(t), allowed(16)},
		{"msat rounds up", payArgs, snap(t, "invoice.amount_msat", 9001), allowed(16)},
		{"reserve rounds up", payArgs, snap(t, "invoice.amount_msat", 100000), allowed(106)},
		{"reserve above a whole percent", payArgs, snap(t, "invoice.amount_msat", 99000, "spent.daily_sat", 0), allowed(105)},
		{"amountless invoice", `{"invoice":"lntb1qq","amountSat":10}`, snap(t, "invoice.amount_msat", nil), allowed(16)},
		{"null amountSat", `{"invoice":"lntb1qq","amountSat":null}`, snap(t), allowed(16)},
		{"prefix and spaces", `{"invoice":"  LIGHTNING:LNTB1QQ "}`, snap(t), allowed(16)},
		{"upper-case chain and hash", payArgs, snap(t, "invoice.chain", "TESTNET3", "invoice.payment_hash", strings.ToUpper(testHash)), allowed(16)},
		{"failed before", payArgs, snap(t, "outgoing_status", "failed"), allowed(16)},

		{"mixed case", `{"invoice":"lntb1Qq"}`, snap(t), invalid()},
		{"empty invoice", `{"invoice":" lightning: "}`, snap(t), invalid()},
		{"no invoice", `{}`, snap(t), invalid()},
		{"invoice not a string", `{"invoice":1}`, snap(t), invalid()},
		{"unknown argument", `{"invoice":"lntb1qq","amount_sat":1}`, snap(t), invalid()},
		{"argument in another case", `{"invoice":"lntb1qq","AmountSat":1}`, snap(t), invalid()},
		{"fractional amount", `{"invoice":"lntb1qq","amountSat":1.5}`, snap(t), invalid()},
		{"zero amount", `{"invoice":"lntb1qq","amountSat":0}`, snap(t, "invoice.amount_msat", nil), invalid()},
		{"negative amount", `{"invoice":"lntb1qq","amountSat":-1}`, snap(t, "invoice.amount_msat", nil), invalid()},
		{"amount as text", `{"invoice":"lntb1qq","amountSat":"1"}`, snap(t), invalid()},
		{"no arguments", ``, snap(t), invalid()},
		{"arguments not an object", `[]`, snap(t), invalid()},
		{"snapshot not an object", payArgs, json.RawMessage(`"x"`), invalid()},
		{"snapshot with a wrong type", payArgs, snap(t, "spent.daily_sat", "1"), invalid()},

		{"no snapshot", payArgs, nil, invariant("snapshot_missing", 0)},
		{"null snapshot", payArgs, json.RawMessage(`null`), invariant("snapshot_missing", 0)},
		{"no node chain", payArgs, snap(t, "node_chain", nil), invariant("snapshot_missing", 0)},
		{"no invoice facts", payArgs, snap(t, "invoice", nil), invariant("snapshot_missing", 0)},
		{"no invoice chain", payArgs, snap(t, "invoice.chain", nil), invariant("snapshot_missing", 0)},
		{"no payment hash", payArgs, snap(t, "invoice.payment_hash", nil), invariant("snapshot_missing", 0)},
		{"short payment hash", payArgs, snap(t, "invoice.payment_hash", "ab"), invariant("snapshot_missing", 0)},
		{"no payment status", payArgs, snap(t, "outgoing_status", nil), invariant("snapshot_missing", 0)},
		{"no spent", payArgs, snap(t, "spent", nil), invariant("snapshot_missing", 0)},
		{"no session sum", payArgs, snap(t, "spent.session_sat", nil), invariant("snapshot_missing", 0)},
		{"no daily sum", payArgs, snap(t, "spent.daily_sat", nil), invariant("snapshot_missing", 0)},
		{"no held sum", payArgs, snap(t, "spent.held_sat", nil), invariant("snapshot_missing", 0)},
		{"negative sum", payArgs, snap(t, "spent.daily_sat", -100000), invariant("snapshot_missing", 0)},
		{"huge sum", payArgs, snap(t, "spent.daily_sat", int64(9e18)), invariant("snapshot_missing", 0)},

		{"other chain", payArgs, snap(t, "invoice.chain", "mainnet"), invariant("chain_mismatch", 0)},
		{"two amounts", `{"invoice":"lntb1qq","amountSat":10}`, snap(t), invariant("amount_override", 0)},
		{"no amount", payArgs, snap(t, "invoice.amount_msat", nil), invariant("amount_unknown", 0)},
		{"zero invoice amount", payArgs, snap(t, "invoice.amount_msat", 0), invariant("amount_unknown", 0)},
		{"huge invoice amount", payArgs, snap(t, "invoice.amount_msat", int64(9e18)), invariant("amount_unknown", 0)},
		{"pending before", payArgs, snap(t, "outgoing_status", "pending"), invariant("duplicate_hash", 16)},
		{"succeeded before", payArgs, snap(t, "outgoing_status", "succeeded"), invariant("duplicate_hash", 16)},
		{"unknown status", payArgs, snap(t, "outgoing_status", "?"), invariant("duplicate_hash", 16)},

		{"at the payment limit", payArgs, snap(t, "invoice.amount_msat", 100000), allowed(106)},
		{"over the payment limit", payArgs, snap(t, "invoice.amount_msat", 100001), limit("max_payment", 108)},
		{"at the session budget", payArgs, snap(t, "spent.session_sat", 284), allowed(16)},
		{"over the session budget", payArgs, snap(t, "spent.session_sat", 285), limit("session_budget", 16)},
		{"held counts in the session", payArgs, snap(t, "spent.session_sat", 200, "spent.held_sat", 85), limit("session_budget", 16)},
		{"at the daily budget", payArgs, snap(t, "spent.daily_sat", 984), allowed(16)},
		{"over the daily budget", payArgs, snap(t, "spent.daily_sat", 985), limit("daily_budget", 16)},
		{"held counts in the day", payArgs, snap(t, "spent.daily_sat", 900, "spent.held_sat", 85), limit("daily_budget", 16)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, Evaluate(loadTestConfig(t), request("pay_invoice", tc.args, tc.snapshot)), tc.want)
		})
	}
}

func TestLimitNamesItsRule(t *testing.T) {
	got := Evaluate(loadTestConfig(t), request("pay_invoice", payArgs, snap(t, "spent.daily_sat", 5000)))
	if got.MatchedBy != "mcp.limits.daily_budget_sat=1000" {
		t.Errorf("matched_by = %q", got.MatchedBy)
	}
}

func TestAZeroLimitAllowsNothing(t *testing.T) {
	for _, tc := range []struct{ old, new, code string }{
		{"max_payment_sat: 100", "max_payment_sat: 0", "max_payment"},
		{"session_budget_sat: 300", "session_budget_sat: 0", "session_budget"},
		{"daily_budget_sat: 1000", "daily_budget_sat: 0", "daily_budget"},
	} {
		check(t, Evaluate(loadTestConfig(t, tc.old, tc.new), request("pay_invoice", payArgs, snap(t))), limit(tc.code, 16))
	}
}

func TestAskAbove(t *testing.T) {
	cfg := loadTestConfig(t, "max_payment_sat: 100", "max_payment_sat: 100\n  ask_above_sat: 10")
	check(t, Evaluate(cfg, request("pay_invoice", payArgs, snap(t))), allowed(16))
	check(t, Evaluate(cfg, request("pay_invoice", payArgs, snap(t, "invoice.amount_msat", 11000))),
		want{hook.DecisionAsk, "mcp.ask", "ask_above", 17})
	// A limit wins over a question.
	check(t, Evaluate(cfg, request("pay_invoice", payArgs, snap(t, "invoice.amount_msat", 101000))), limit("max_payment", 108))
}

func TestCommit(t *testing.T) {
	fee := func(changes ...any) json.RawMessage {
		return snap(t, append([]any{"outgoing_status", nil}, changes...)...)
	}
	for _, tc := range []struct {
		name, args string
		snapshot   json.RawMessage
		want       want
	}{
		{"allowed", commitArgs, fee(), allowed(16)},
		{"prefixed upper-case k1", `{"accAbstOpK1":"0x` + strings.ToUpper(testHash) + `","waitMs":0}`, fee(), allowed(16)},
		{"repeated call is not a duplicate", commitArgs, fee("outgoing_status", "pending"), allowed(16)},
		{"paid fee costs nothing", commitArgs, fee("batch.fee_paid", true, "spent.daily_sat", 5000, "invoice.amount_msat", 500000), allowed(0)},

		{"no k1", `{}`, fee(), invalid()},
		{"short k1", `{"accAbstOpK1":"ab"}`, fee(), invalid()},
		{"unknown argument", `{"accAbstOpK1":"` + testHash + `","fee":0}`, fee(), invalid()},

		{"no snapshot", commitArgs, nil, invariant("snapshot_missing", 0)},
		{"no batch", commitArgs, fee("batch", nil), invariant("snapshot_missing", 0)},
		{"no paid state", commitArgs, fee("batch.fee_paid", nil), invariant("snapshot_missing", 0)},
		{"no invoice facts", commitArgs, fee("invoice", nil), invariant("snapshot_missing", 0)},
		{"no spent", commitArgs, fee("spent", nil), invariant("snapshot_missing", 0)},
		{"other chain", commitArgs, fee("node_chain", "mainnet"), invariant("chain_mismatch", 0)},
		{"other chain with a paid fee", commitArgs, fee("node_chain", "mainnet", "batch.fee_paid", true), invariant("chain_mismatch", 0)},
		{"no fee amount", commitArgs, fee("invoice.amount_msat", nil), invariant("amount_unknown", 0)},

		{"over the fee ceiling", commitArgs, fee("invoice.amount_msat", 101000), limit("max_fee", 108)},
		{"over the daily budget", commitArgs, fee("spent.daily_sat", 985), limit("daily_budget", 16)},
		{"over the session budget", commitArgs, fee("spent.session_sat", 285), limit("session_budget", 16)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, Evaluate(loadTestConfig(t), request("commit", tc.args, tc.snapshot)), tc.want)
		})
	}
}

func TestReceivingTools(t *testing.T) {
	for _, tc := range []struct {
		name, tool, args string
		want             want
	}{
		{"invoice at the ceiling", "create_invoice", `{"description":"d","amountSat":5000}`, allowed(0)},
		{"invoice over the ceiling", "create_invoice", `{"amountSat":5001}`, limit("max_amount", 0)},
		{"invoice without an amount", "create_invoice", `{"description":"d","expirySeconds":1,"externalId":"e","descriptionHash":"x"}`, limit("amount_required", 0)},
		{"offer without an amount", "create_offer", `{"description":"d"}`, allowed(0)},
		{"offer over the ceiling", "create_offer", `{"amountSat":5001}`, limit("max_amount", 0)},
		{"invoice with an unknown argument", "create_invoice", `{"amountSat":1,"AMOUNTSAT":9000}`, invalid()},
		{"offer with a bad amount", "create_offer", `{"amountSat":-1}`, invalid()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, Evaluate(loadTestConfig(t), request(tc.tool, tc.args, nil)), tc.want)
		})
	}
}

// The server sends the tools it registers; any difference from the table is a
// configuration error, under which only read tools run.
func TestToolListDifference(t *testing.T) {
	cfg := loadTestConfig(t)
	var names []string
	for name := range cfg.Tools {
		names = append(names, name)
	}
	policyError := want{hook.DecisionDeny, "policy_error", "policy_error", 0}
	for name, tools := range map[string][]string{
		"server has more": append([]string{"get_new"}, names...),
		"server has less": {"get_info", "pay_invoice"},
		"empty":           {},
	} {
		t.Run(name, func(t *testing.T) {
			s := snap(t, "tools", tools)
			check(t, Evaluate(cfg, request("get_info", `{}`, s)), allowed(0))
			check(t, Evaluate(cfg, request("pay_invoice", payArgs, s)), policyError)
			check(t, Evaluate(cfg, request("create_offer", `{}`, s)), policyError)
			check(t, Evaluate(cfg, request("get_new", `{}`, s)), policyError)
			if mode := Mode(cfg, "observe", false, request("pay_invoice", payArgs, s)); mode != "enforce" {
				t.Errorf("mode = %q, want enforce", mode)
			}
		})
	}
	check(t, Evaluate(cfg, request("pay_invoice", payArgs, snap(t, "tools", names))), allowed(16))
}

// No value of the table, the limits or the mode turns an invariant off.
func TestNoConfigTurnsAnInvariantOff(t *testing.T) {
	loosest := func(t *testing.T) *Config {
		cfg := loadTestConfig(t)
		huge := int64(maxSat)
		cfg.Limits = &Limits{MaxPaymentSat: &huge, SessionBudgetSat: &huge, DailyBudgetSat: &huge, AskAboveSat: &huge}
		for name, tool := range cfg.Tools {
			tool.Mode, tool.RequireAmount = "observe", false
			if tool.MaxFeeSat != nil {
				tool.MaxFeeSat = &huge
			}
			cfg.Tools[name] = tool
		}
		if errs := cfg.Validate(); len(errs) != 0 {
			t.Fatalf("Validate() = %v", errs)
		}
		return cfg
	}
	for _, tc := range []struct {
		code, tool, args string
		changes          []any
	}{
		{"snapshot_missing", "pay_invoice", payArgs, []any{"spent", nil}},
		{"snapshot_missing", "commit", commitArgs, []any{"batch", nil}},
		{"chain_mismatch", "pay_invoice", payArgs, []any{"invoice.chain", "mainnet"}},
		{"chain_mismatch", "commit", commitArgs, []any{"invoice.chain", "mainnet"}},
		{"amount_unknown", "pay_invoice", payArgs, []any{"invoice.amount_msat", nil}},
		{"amount_unknown", "commit", commitArgs, []any{"invoice.amount_msat", nil}},
		{"amount_override", "pay_invoice", `{"invoice":"lntb1qq","amountSat":1}`, nil},
		{"duplicate_hash", "pay_invoice", payArgs, []any{"outgoing_status", "succeeded"}},
	} {
		t.Run(tc.code+" "+tc.tool, func(t *testing.T) {
			got := Evaluate(loosest(t), request(tc.tool, tc.args, snap(t, tc.changes...)))
			if got.Decision != hook.DecisionDeny || got.Source != "mcp.invariant" || got.Code != tc.code {
				t.Errorf("result = %+v, want invariant %s", got, tc.code)
			}
		})
	}
	// observe_on_mainnet: neither the file, the tool nor the subcommand can
	// observe a node that is not known to be on a test chain.
	for _, chain := range []any{"mainnet", "bitcoin", "", nil} {
		req := request("pay_invoice", payArgs, snap(t, "node_chain", chain))
		if mode := Mode(loosest(t), "observe", true, req); mode != "enforce" {
			t.Errorf("node chain %v: mode = %q, want enforce", chain, mode)
		}
	}
}

func TestMode(t *testing.T) {
	for _, tc := range []struct {
		global, tool string
		override     bool
		chain, want  string
	}{
		{"enforce", "", false, "testnet3", "enforce"},
		{"observe", "", false, "testnet3", "observe"},
		{"observe", "", false, "TESTNET", "observe"},
		{"observe", "", false, "signet", "observe"},
		{"observe", "", false, "regtest", "observe"},
		{"observe", "", false, "mainnet", "enforce"},
		{"enforce", "", true, "testnet3", "observe"},
		{"paper", "", false, "mainnet", "paper"},
		{"paper", "", true, "testnet3", "paper"},
		{"enforce", "paper", false, "testnet3", "paper"},
		{"paper", "enforce", false, "testnet3", "enforce"},
		{"enforce", "observe", false, "testnet3", "observe"},
		{"enforce", "observe", false, "mainnet", "enforce"},
	} {
		cfg := loadTestConfig(t)
		cfg.Tools["pay_invoice"] = Tool{Kind: KindSpend, Mode: tc.tool}
		got := Mode(cfg, tc.global, tc.override, request("pay_invoice", payArgs, snap(t, "node_chain", tc.chain)))
		if got != tc.want {
			t.Errorf("%+v: mode = %q", tc, got)
		}
	}
}

func TestEvaluateWithoutAUsableConfig(t *testing.T) {
	broken := "no_such_key: 1\nmcp:" + strings.ReplaceAll(testConfig, "\n", "\n  ") + "\n"
	policyError := want{hook.DecisionDeny, "policy_error", "policy_error", 0}
	run := func(data, tool string) Result {
		return EvaluateBroken([]byte(data), "mcp__firebird__"+tool, "bad")
	}
	check(t, run(broken, "get_info"), allowed(0))
	for _, tool := range []string{"create_invoice", "prepare_batch", "pay_invoice", "commit", "not_listed"} {
		check(t, run(broken, tool), policyError)
	}
	check(t, EvaluateBroken([]byte(broken), "get_info", "bad"), policyError)
	for name, data := range map[string]string{
		"no file":           "",
		"not YAML":          "mcp: [",
		"no section":        "mode: enforce\n",
		"no prefix":         "mcp:\n  tools:\n    get_info: {kind: read}\n",
		"table not a map":   "mcp:\n  tool_prefix: mcp__firebird__\n  tools: [get_info]\n",
		"one broken entry":  "mcp:\n  tool_prefix: mcp__firebird__\n  tools:\n    get_info: {kind: read}\n    x: 1\n",
		"duplicate entry":   "mcp:\n  tool_prefix: mcp__firebird__\n  tools:\n    get_info: {kind: write}\n    get_info: {kind: read}\n",
		"spend marked read": "mcp:\n  tool_prefix: mcp__firebird__\n  tools:\n    get_info: {kind: write}\n",
	} {
		t.Run(name, func(t *testing.T) { check(t, run(data, "get_info"), policyError) })
	}
	for _, tool := range []string{"pay_invoice", "commit", "create_invoice", "vault_status"} {
		data := fmt.Sprintf("mcp:\n  tool_prefix: mcp__firebird__\n  tools:\n    %s: {kind: read}\n", tool)
		check(t, run(data, tool), policyError)
	}
}

func FuzzEvaluate(f *testing.F) {
	for _, seed := range []struct{ tool, args, snapshot string }{
		{"pay_invoice", payArgs, string(snap(f))},
		{"pay_invoice", `{"invoice":"lntb1qq","amountSat":9223372036854775807}`, `{}`},
		{"pay_invoice", payArgs, `{"spent":{"session_sat":-1}}`},
		{"commit", commitArgs, string(snap(f))},
		{"commit", `null`, `null`},
		{"prepare_batch", prepareArgs(f, call(token, "1", transferData(alice, 1))), string(snap(f))},
		{"prepare_batch", `{"calls":[null,{"to":1}]}`, `{"evm":{"spent":{"x":""}}}`},
		{"create_invoice", `{"amountSat":1e999}`, `{"tools":[]}`},
		{"get_info", ``, ``},
	} {
		f.Add(seed.tool, seed.args, seed.snapshot)
	}
	cfg := loadTestConfig(f)
	f.Fuzz(func(t *testing.T, tool, args, snapshot string) {
		got := Evaluate(cfg, request(tool, args, json.RawMessage(snapshot)))
		if got.Decision != hook.DecisionAllow && got.Decision != hook.DecisionDeny {
			t.Fatalf("decision = %q", got.Decision)
		}
		if got.CostSat < 0 {
			t.Fatalf("cost = %d", got.CostSat)
		}
		if got.Decision == hook.DecisionAllow && got.Kind == KindSpend && got.CostSat > 106 {
			t.Fatalf("allowed a spend of %d sat", got.CostSat)
		}
	})
}
