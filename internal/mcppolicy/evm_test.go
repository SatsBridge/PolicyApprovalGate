package mcppolicy

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

var (
	safeAddr     = "0x" + strings.Repeat("11", 20)
	alice        = "0x" + strings.Repeat("aa", 20)
	token        = "0x" + strings.Repeat("bb", 20)
	contractAddr = "0x" + strings.Repeat("cc", 20)
	stranger     = "0x" + strings.Repeat("dd", 20)
	testOp       = "0x" + strings.Repeat("ef", 32)
)

func word(address string) string { return strings.Repeat("0", 24) + address[2:] }

func transferData(to string, amount int) string {
	return fmt.Sprintf("0xa9059cbb%s%064x", word(to), amount)
}

func approveData(spender string, amount int) string {
	return fmt.Sprintf("0x095ea7b3%s%064x", word(spender), amount)
}

func transferFromData(from, to string, amount int) string {
	return fmt.Sprintf("0x23b872dd%s%s%064x", word(from), word(to), amount)
}

func call(to, value, data string) map[string]any {
	return map[string]any{"to": to, "value": value, "data": data}
}

func testGas() map[string]any {
	return map[string]any{
		"call_gas_limit": "100000", "verification_gas_limit": "100000", "pre_verification_gas": "50000",
		"max_fee_per_gas": "1000000000", "max_priority_fee_per_gas": "1000000000",
		"paymaster_verification_gas_limit": "100000", "paymaster_post_op_gas_limit": "100000",
	}
}

func testEVMSnapshot() map[string]any {
	return map[string]any{
		"safe": safeAddr, "operation": testOp, "gas": testGas(), "spent": map[string]any{},
		"calls": []any{call(alice, "1", "0x")},
		"chain": testChain(),
	}
}

func prepareArgs(t testing.TB, calls ...map[string]any) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"calls": calls})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// both judges the same calls as prepare_batch and as commit.
func both(t *testing.T, cfg *Config, spent map[string]any, calls ...map[string]any) (prepare, commit Result) {
	t.Helper()
	list := make([]any, len(calls))
	for i, c := range calls {
		list[i] = c
	}
	if spent == nil {
		spent = map[string]any{}
	}
	prepare = Evaluate(cfg, request("prepare_batch", prepareArgs(t, calls...), snap(t, "evm.spent", spent)))
	commit = Evaluate(cfg, request("commit", commitArgs, snap(t, "evm.calls", list, "evm.spent", spent)))
	return prepare, commit
}

func rawAllowed(t testing.TB) *Config {
	return loadTestConfig(t, "allow_raw_calls: false", "allow_raw_calls: true")
}

func TestEVMCalls(t *testing.T) {
	const raw = "0xdeadbeef00"
	one := func(c ...map[string]any) []map[string]any { return c }
	for _, tc := range []struct {
		name  string
		raw   bool
		calls []map[string]any
		spent map[string]any
		code  string
	}{
		{"native", false, one(call(alice, "1000", "0x")), nil, ""},
		{"nothing moved", false, one(call(alice, "0", "0x")), nil, ""},
		{"upper-case address", false, one(call("0x"+strings.ToUpper(alice[2:]), "1", "0x")), nil, ""},
		{"transfer", false, one(call(token, "0", transferData(alice, 100))), nil, ""},
		{"upper-case calldata", false, one(call(token, "0", "0x"+strings.ToUpper(transferData(alice, 100)[2:]))), nil, ""},
		{"raw", true, one(call(contractAddr, "0", raw)), nil, ""},
		{"raw with value", true, one(call(contractAddr, "5", raw)), nil, ""},
		{"short data is raw", true, one(call(contractAddr, "0", "0xa9")), nil, ""},

		{"approve", false, one(call(token, "0", approveData(alice, 1))), nil, "method_forbidden"},
		{"approve with raw", true, one(call(contractAddr, "0", approveData(alice, 0))), nil, "method_forbidden"},
		{"transferFrom with raw", true, one(call(contractAddr, "0", transferFromData(alice, alice, 1))), nil, "method_forbidden"},
		{"bare selector", true, one(call(contractAddr, "0", "0xa9059cbb")), nil, "malformed_call"},
		{"truncated", true, one(call(contractAddr, "0", transferData(alice, 1)[:136])), nil, "malformed_call"},
		{"trailing byte", true, one(call(contractAddr, "0", transferData(alice, 1)+"00")), nil, "malformed_call"},
		{"dirty address", true, one(call(contractAddr, "0", "0xa9059cbb01"+transferData(alice, 1)[12:])), nil, "malformed_call"},
		{"malformed approve", true, one(call(contractAddr, "0", approveData(alice, 1)+"00")), nil, "malformed_call"},
		{"malformed transferFrom", true, one(call(contractAddr, "0", "0x23b872dd")), nil, "malformed_call"},
		{"invariant before limit", false, one(call(stranger, "1", "0x"), call(token, "0", approveData(alice, 1))), nil, "method_forbidden"},

		{"raw disabled", false, one(call(contractAddr, "0", raw)), nil, "raw_disabled"},
		{"unknown recipient", false, one(call(stranger, "1", "0x")), nil, "recipient_not_allowed"},
		{"unknown recipient of nothing", false, one(call(stranger, "0", "0x")), nil, "recipient_not_allowed"},
		{"contract is no recipient", false, one(call(contractAddr, "1", "0x")), nil, "recipient_not_allowed"},
		{"unknown token recipient", false, one(call(token, "0", transferData(stranger, 1))), nil, "recipient_not_allowed"},
		{"value to an unlisted token", false, one(call(token, "1", transferData(alice, 1))), nil, "recipient_not_allowed"},
		{"unknown contract", true, one(call(stranger, "0", raw)), nil, "contract_not_allowed"},
		{"recipient is no contract", true, one(call(alice, "0", raw)), nil, "contract_not_allowed"},
		{"unknown token", false, one(call(stranger, "0", transferData(alice, 1))), nil, "asset_not_allowed"},
		{"unknown token, no amount", false, one(call(stranger, "0", transferData(alice, 0))), nil, "asset_not_allowed"},
		{"batch limit", false, one(call(alice, "1001", "0x")), nil, "asset_batch_limit"},
		{"batch sum", false, one(call(alice, "600", "0x"), call(alice, "401", "0x")), nil, "asset_batch_limit"},
		{"token batch sum", false, one(call(token, "0", transferData(alice, 60)), call(token, "0", transferData(alice, 41))), nil, "asset_batch_limit"},
		{"raw value counts", true, one(call(alice, "999", "0x"), call(contractAddr, "2", raw)), nil, "asset_batch_limit"},
		{"huge value", false, one(call(alice, "115792089237316195423570985008687907853269984665640564039457584007913129639935", "0x")), nil, "asset_batch_limit"},
		{"daily budget reached", false, one(call(alice, "1000", "0x")), map[string]any{"native": "2000"}, ""},
		{"daily budget", false, one(call(alice, "1000", "0x")), map[string]any{"native": "2001"}, "asset_daily_budget"},
		{"token daily budget", false, one(call(token, "0", transferData(alice, 51))), map[string]any{token: "100"}, "asset_daily_budget"},
		{"another asset spent", false, one(call(alice, "1000", "0x")), map[string]any{token: "150"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := loadTestConfig(t)
			if tc.raw {
				cfg = rawAllowed(t)
			}
			prepare, commit := both(t, cfg, tc.spent, tc.calls...)
			wantPrepare, wantCommit := allowed(0), allowed(16)
			if tc.code != "" {
				source := "mcp.limit"
				if tc.code == "method_forbidden" || tc.code == "malformed_call" {
					source = "mcp.invariant"
				}
				wantPrepare = want{hook.DecisionDeny, source, tc.code, 0}
				wantCommit = want{hook.DecisionDeny, source, tc.code, 16}
			}
			check(t, prepare, wantPrepare)
			check(t, commit, wantCommit)
		})
	}
}

func TestEVMLimitsNameTheirRule(t *testing.T) {
	for matched, c := range map[string]map[string]any{
		"mcp.evm.allow_raw_calls=false":              call(contractAddr, "0", "0xdeadbeef"),
		"mcp.evm.recipients":                         call(stranger, "1", "0x"),
		"mcp.evm.assets":                             call(stranger, "0", transferData(alice, 1)),
		"mcp.evm.assets.native.max_batch=1000":       call(alice, "1001", "0x"),
		"mcp.evm.assets." + token + ".max_batch=100": call(token, "0", transferData(alice, 101)),
	} {
		if prepare, _ := both(t, loadTestConfig(t), nil, c); prepare.MatchedBy != matched {
			t.Errorf("matched_by = %q, want %q", prepare.MatchedBy, matched)
		}
	}
}

func TestEmptyEVMListsAllowNoBatch(t *testing.T) {
	cfg := rawAllowed(t)
	cfg.EVM.Recipients, cfg.EVM.Contracts, cfg.EVM.Assets = []string{}, []string{}, map[string]Asset{}
	if errs := cfg.Validate(); len(errs) != 0 {
		t.Fatalf("Validate() = %v", errs)
	}
	for _, c := range []map[string]any{
		call(alice, "0", "0x"), call(alice, "1", "0x"),
		call(token, "0", transferData(alice, 0)), call(contractAddr, "0", "0xdeadbeef"),
	} {
		prepare, commit := both(t, cfg, nil, c)
		if prepare.Decision != hook.DecisionDeny || commit.Decision != hook.DecisionDeny {
			t.Errorf("%v: prepare %+v, commit %+v", c, prepare, commit)
		}
	}
}

func TestPrepareBatchArguments(t *testing.T) {
	good := prepareArgs(t, call(alice, "1", "0x"))
	check(t, Evaluate(loadTestConfig(t), request("prepare_batch", good, snap(t))), allowed(0))
	for name, args := range map[string]string{
		"nothing":          `{}`,
		"no calls":         `{"calls":[]}`,
		"not a list":       `{"calls":{}}`,
		"unknown argument": `{"calls":[],"x":1}`,
		"unknown field":    `{"calls":[{"to":"` + alice + `","value":"1","data":"0x","operation":1}]}`,
		"operation form":   `{"calls":[{"op":"transfer","asset":"native","to":"` + alice + `","amount":"1"}]}`,
		"no data":          `{"calls":[{"to":"` + alice + `","value":"1"}]}`,
		"upper-case name":  `{"calls":[{"To":"` + alice + `","value":"1","data":"0x"}]}`,
		"short address":    prepareArgs(t, call("0xaa", "1", "0x")),
		"signed value":     prepareArgs(t, call(alice, "-1", "0x")),
		"hex value":        prepareArgs(t, call(alice, "0x1", "0x")),
		"empty value":      prepareArgs(t, call(alice, "", "0x")),
		"value too large":  prepareArgs(t, call(alice, "115792089237316195423570985008687907853269984665640564039457584007913129639936", "0x")),
		"empty calldata":   prepareArgs(t, call(alice, "1", "")),
		"odd calldata":     prepareArgs(t, call(alice, "1", "0xa")),
		"not hex":          prepareArgs(t, call(alice, "1", "0xzz")),
	} {
		t.Run(name, func(t *testing.T) {
			check(t, Evaluate(loadTestConfig(t), request("prepare_batch", args, snap(t))), invalid())
		})
	}
}

func TestEVMSnapshot(t *testing.T) {
	args := prepareArgs(t, call(alice, "1", "0x"))
	prepare := func(changes ...any) Result {
		return Evaluate(loadTestConfig(t), request("prepare_batch", args, snap(t, changes...)))
	}
	// prepare_batch has no operation yet, so it reads only what was spent.
	check(t, prepare("evm.safe", nil, "evm.gas", nil, "evm.calls", nil, "evm.operation", nil), allowed(0))
	for name, changes := range map[string][]any{
		"no section":     {"evm", nil},
		"no spent":       {"evm.spent", nil},
		"bad spent":      {"evm.spent", map[string]any{"native": "-1"}},
		"spent is a sum": {"evm.spent", map[string]any{"native": "1e3"}},
	} {
		t.Run("prepare "+name, func(t *testing.T) { check(t, prepare(changes...), invariant("snapshot_missing", 0)) })
	}
	for name, changes := range map[string][]any{
		"no section":    {"evm", nil},
		"no safe":       {"evm.safe", nil},
		"bad safe":      {"evm.safe", "0x1"},
		"no operation":  {"evm.operation", nil},
		"bad operation": {"evm.operation", "0x1"},
		"no calls":      {"evm.calls", nil},
		"empty calls":   {"evm.calls", []any{}},
		"bad call":      {"evm.calls", []any{call("x", "1", "0x")}},
		"no gas":        {"evm.gas", nil},
		"no gas field":  {"evm.gas.paymaster_post_op_gas_limit", nil},
		"bad gas field": {"evm.gas.call_gas_limit", "0x1"},
		"no spent":      {"evm.spent", nil},
		"bad spent":     {"evm.spent", map[string]any{"native": ""}},
	} {
		t.Run("commit "+name, func(t *testing.T) {
			check(t, Evaluate(loadTestConfig(t), request("commit", commitArgs, snap(t, changes...))), invariant("snapshot_missing", 16))
		})
	}
}

func TestCommitSelfCall(t *testing.T) {
	cfg := rawAllowed(t)
	cfg.EVM.Recipients = append(cfg.EVM.Recipients, safeAddr)
	cfg.EVM.Contracts = append(cfg.EVM.Contracts, safeAddr)
	for _, c := range []map[string]any{call(safeAddr, "0", "0x"), call(safeAddr, "0", "0xdeadbeef")} {
		check(t, Evaluate(cfg, request("commit", commitArgs, snap(t, "evm.calls", []any{c}))), invariant("self_call", 16))
		check(t, Evaluate(cfg, request("prepare_batch", prepareArgs(t, c), snap(t))), invariant("self_call", 0))
	}
}

func TestCommitGasCaps(t *testing.T) {
	for field := range testGas() {
		t.Run(field, func(t *testing.T) {
			got := Evaluate(loadTestConfig(t), request("commit", commitArgs, snap(t, "evm.gas."+field, "50000000001")))
			check(t, got, limit("gas_cap", 16))
			if !strings.HasPrefix(got.MatchedBy, "mcp.evm.gas_caps."+field+"=") {
				t.Errorf("matched_by = %q", got.MatchedBy)
			}
		})
	}
	check(t, Evaluate(loadTestConfig(t), request("commit", commitArgs, snap(t, "evm.gas.call_gas_limit", "5000000"))), allowed(16))
}

// A repeated commit whose fee is paid signs nothing, so the batch rules have
// nothing to stop.
func TestPaidCommitSkipsTheBatchRules(t *testing.T) {
	got := Evaluate(loadTestConfig(t), request("commit", commitArgs, snap(t, "batch.fee_paid", true, "evm", nil)))
	check(t, got, allowed(0))
	if got.EVMSpend != nil {
		t.Errorf("evm_spend = %v", got.EVMSpend)
	}
}

func TestCommitReportsWhatItPermits(t *testing.T) {
	cfg := rawAllowed(t)
	prepare, commit := both(t, cfg, nil, call(alice, "600", "0x"), call(contractAddr, "5", "0xdeadbeef"),
		call(token, "0", transferData(alice, 7)), call(alice, "0", "0x"))
	if want := map[string]string{"native": "605", token: "7"}; !maps.Equal(commit.EVMSpend, want) {
		t.Errorf("evm_spend = %v, want %v", commit.EVMSpend, want)
	}
	if prepare.EVMSpend != nil {
		t.Errorf("prepare reserves %v", prepare.EVMSpend)
	}
	// A deny carries the sums too: observe runs the call all the same.
	_, over := both(t, cfg, nil, call(alice, "1001", "0x"))
	if over.EVMSpend["native"] != "1001" {
		t.Errorf("evm_spend of a deny = %v", over.EVMSpend)
	}
}

func TestNoConfigTurnsAnEVMInvariantOff(t *testing.T) {
	huge := "115792089237316195423570985008687907853269984665640564039457584007913129639935"
	cfg := rawAllowed(t)
	everyone := []string{safeAddr, alice, token, contractAddr}
	cfg.EVM.Recipients, cfg.EVM.Contracts = everyone, everyone
	cfg.EVM.Assets = map[string]Asset{"native": {MaxBatch: &huge, MaxDaily: &huge}, token: {MaxBatch: &huge, MaxDaily: &huge}}
	tool := cfg.Tools["commit"]
	tool.Mode = "observe"
	cfg.Tools["commit"] = tool
	for code, changes := range map[string][]any{
		"self_call":        {"evm.calls", []any{call(safeAddr, "0", "0x")}},
		"malformed_call":   {"evm.calls", []any{call(token, "0", "0xa9059cbb")}},
		"method_forbidden": {"evm.calls", []any{call(token, "0", approveData(alice, 1))}},
		"snapshot_missing": {"evm.gas", nil},
	} {
		got := Evaluate(cfg, request("commit", commitArgs, snap(t, changes...)))
		if got.Source != "mcp.invariant" || got.Code != code {
			t.Errorf("%s: result = %+v", code, got)
		}
	}
}

func TestStoredEVMFacts(t *testing.T) {
	cfg := loadTestConfig(t)
	data := transferData(alice, 5)
	bytes := append([]byte{0xa9, 0x05, 0x9c, 0xbb}, make([]byte, 64)...)
	for i := 16; i < 36; i++ {
		bytes[i] = 0xaa
	}
	bytes[67] = 5
	secret := "0xdeadbeef" + strings.Repeat("5ec2", 20)
	calls := []any{call(token, "0", data), call(contractAddr, "0", secret)}
	for name, r := range map[string]Request{
		"prepare": request("prepare_batch", prepareArgs(t, call(token, "0", data), call(contractAddr, "0", secret)), snap(t, "evm.calls", calls)),
		"commit":  request("commit", commitArgs, snap(t, "evm.calls", calls)),
		"pay":     request("pay_invoice", payArgs, snap(t, "evm.calls", calls)),
	} {
		t.Run(name, func(t *testing.T) {
			facts := cfg.Facts(r)
			input, snapshot := facts.Encode()
			stored := string(input) + string(snapshot)
			if strings.Contains(stored, "5ec25ec2") || strings.Contains(stored, data[10:]) {
				t.Errorf("stored calldata: %s", stored)
			}
			want := Evaluate(cfg, r)
			if got := Judge(cfg, roundTrip(t, facts)); !reflect.DeepEqual(got, want) {
				t.Errorf("replayed %+v, want %+v", got, want)
			}
			if name == "pay" {
				return
			}
			fact := fmt.Sprintf(`{"to":%q,"value":"0","class":"transfer","selector":"0xa9059cbb","counterparty":%q,"amount":"5","data_sha256":"%x"}`,
				token, alice, sha256.Sum256(bytes))
			if !strings.Contains(string(input), fact) || !strings.Contains(string(input), `"class":"raw","selector":"0xdeadbeef"`) {
				t.Errorf("input = %s", input)
			}
		})
	}
}

// A string that cannot be what it claims to be is not kept as it came.
func TestStoredEVMSnapshotKeepsNoStrangeText(t *testing.T) {
	cfg := loadTestConfig(t)
	marker := "lntb1qqsecretinvoice"
	r := request("commit", commitArgs, snap(t, "evm.safe", marker, "evm.operation", marker,
		"evm.gas.call_gas_limit", marker, "evm.spent", map[string]any{marker: marker},
		"evm.calls", []any{call(marker, marker, marker)}))
	input, snapshot := cfg.Facts(r).Encode()
	if stored := string(input) + string(snapshot) + Evaluate(cfg, r).Reason; strings.Contains(stored, marker) {
		t.Errorf("stored %s", stored)
	}
}

func TestValidateRejectsEVM(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"no recipients", `  recipients: ["` + alice + `"]` + "\n", "", "mcp.evm.recipients"},
		{"no contracts", `  contracts: ["` + contractAddr + `"]` + "\n", "", "mcp.evm.contracts"},
		{"no raw switch", "  allow_raw_calls: false\n", "", "mcp.evm.allow_raw_calls"},
		{"bad recipient", alice, "0xaa", "mcp.evm.recipients[0]"},
		{"bad contract", contractAddr, "alice.eth", "mcp.evm.contracts[0]"},
		{"bad asset", "    native:", "    ether:", "mcp.evm.assets"},
		{"asset twice", "    native:", `    "0x` + strings.Repeat("BB", 20) + `":`, "mcp.evm.assets"},
		{"no batch limit", `max_batch: "1000", `, "", "native.max_batch"},
		{"no daily limit", `, max_daily: "3000"`, "", "native.max_daily"},
		{"negative amount", `max_batch: "1000"`, `max_batch: "-1"`, "native.max_batch"},
		{"fraction amount", `max_batch: "1000"`, `max_batch: "1.5"`, "native.max_batch"},
		{"hex amount", `max_batch: "1000"`, `max_batch: "0x10"`, "native.max_batch"},
		{"negative gas", "call_gas_limit: 5000000", "call_gas_limit: -1", "gas_caps.call_gas_limit"},
	}
	for field := range testGas() {
		old := ""
		for _, line := range strings.Split(testConfig, "\n") {
			if strings.HasPrefix(line, "    "+field+":") {
				old = line + "\n"
			}
		}
		cases = append(cases, struct{ name, old, new, want string }{"no " + field, old, "", "gas_caps." + field})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.old == "" || !strings.Contains(testConfig, tc.old) {
				t.Fatalf("test config holds no %q", tc.old)
			}
			errs := strings.Join(loadTestConfig(t, tc.old, tc.new).Validate(), "; ")
			if !strings.Contains(errs, tc.want) {
				t.Errorf("Validate() = %q, want an error naming %q", errs, tc.want)
			}
		})
	}
	for name, change := range map[string]func(*Config){
		"mcp.evm:":          func(c *Config) { c.EVM = nil },
		"mcp.evm.assets:":   func(c *Config) { c.EVM.Assets = nil },
		"mcp.evm.gas_caps:": func(c *Config) { c.EVM.GasCaps = nil },
	} {
		cfg := loadTestConfig(t)
		change(cfg)
		if errs := strings.Join(cfg.Validate(), "; "); !strings.Contains(errs, name) {
			t.Errorf("Validate() = %q, want an error naming %q", errs, name)
		}
	}
}

func TestStoredFactsWithoutCallsAreRefused(t *testing.T) {
	cfg := loadTestConfig(t)
	facts := cfg.Facts(request("prepare_batch", prepareArgs(t, call(alice, "1", "0x")), snap(t)))
	facts.Input.Calls = nil
	check(t, Judge(cfg, facts), invalid())
}
