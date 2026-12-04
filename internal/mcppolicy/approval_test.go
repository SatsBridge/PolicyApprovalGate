package mcppolicy

import (
	"maps"
	"regexp"
	"strings"
	"testing"

	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

func askAt(t testing.TB, sat string, more ...string) *Config {
	t.Helper()
	return loadTestConfig(t, append([]string{"max_payment_sat: 100", "max_payment_sat: 100\n  ask_above_sat: " + sat}, more...)...)
}

func askNative(t testing.TB, above string) *Config {
	t.Helper()
	return loadTestConfig(t, `max_batch: "1000", max_daily: "3000"`, `max_batch: "1000", max_daily: "3000", ask_above: "`+above+`"`)
}

func commitOf(calls ...map[string]any) []any {
	list := make([]any, len(calls))
	for i, c := range calls {
		list[i] = c
	}
	return []any{"outgoing_status", nil, "evm.calls", list}
}

func asked(cost int64) want { return want{hook.DecisionAsk, "mcp.ask", "ask_above", cost} }

func granted(cost int64) want { return want{hook.DecisionAllow, "mcp.ask", "", cost} }

// digestOf judges a request that must ask and returns what has to be approved.
func digestOf(t *testing.T, cfg *Config, r Request) string {
	t.Helper()
	got := Evaluate(cfg, r)
	if got.Decision != hook.DecisionAsk || got.Approval == nil {
		t.Fatalf("result = %+v, want an ask with an approval", got)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(got.Approval.Digest) {
		t.Fatalf("digest = %q", got.Approval.Digest)
	}
	return got.Approval.Digest
}

func TestAnApprovedPaymentIsAllowed(t *testing.T) {
	cfg := askAt(t, "9")
	digest := digestOf(t, cfg, request("pay_invoice", payArgs, snap(t)))
	got := Evaluate(cfg, request("pay_invoice", payArgs, snap(t, "approved", strings.ToUpper(digest))))
	check(t, got, granted(16))
	if !got.Granted || got.Approval != nil || got.MatchedBy != "mcp.limits.ask_above_sat=9" {
		t.Errorf("result = %+v", got)
	}
	check(t, Evaluate(cfg, request("pay_invoice", payArgs, snap(t, "approved", strings.Repeat("0", 64)))), asked(16))
}

func TestAnApprovalNeverLiftsADeny(t *testing.T) {
	cfg := askAt(t, "9")
	digest := digestOf(t, cfg, request("pay_invoice", payArgs, snap(t)))
	check(t, Evaluate(cfg, request("pay_invoice", payArgs, snap(t, "approved", digest, "spent.daily_sat", 985))), limit("daily_budget", 16))
	check(t, Evaluate(cfg, request("pay_invoice", payArgs, snap(t, "approved", digest, "outgoing_status", "pending"))), invariant("duplicate_hash", 16))
}

func TestAPaymentDigestCoversThePaymentOnly(t *testing.T) {
	cfg := askAt(t, "9")
	digest := digestOf(t, cfg, request("pay_invoice", payArgs, snap(t)))
	same := digestOf(t, askAt(t, "1", "base_sat: 5", "base_sat: 7"),
		request("pay_invoice", payArgs, snap(t, "now", 1, "spent.daily_sat", 5, "invoice.payment_hash", strings.ToUpper(testHash))))
	if same != digest {
		t.Error("time, budgets or the configuration changed the digest")
	}
	for name, r := range map[string]Request{
		"amount":  request("pay_invoice", payArgs, snap(t, "invoice.amount_msat", 11000)),
		"hash":    request("pay_invoice", payArgs, snap(t, "invoice.payment_hash", strings.Repeat("12", 32))),
		"network": request("pay_invoice", payArgs, snap(t, "node_chain", "signet", "invoice.chain", "signet")),
	} {
		if digestOf(t, cfg, r) == digest {
			t.Errorf("%s did not change the digest", name)
		}
	}
}

func TestACommitAsksAboveTheSumOfAnAsset(t *testing.T) {
	cfg := askNative(t, "500")
	at := commitOf(call(alice, "250", "0x"), call(alice, "250", "0x"))
	over := commitOf(call(alice, "250", "0x"), call(alice, "251", "0x"))
	check(t, Evaluate(cfg, request("commit", commitArgs, snap(t, at...))), allowed(16))
	got := Evaluate(cfg, request("commit", commitArgs, snap(t, over...)))
	check(t, got, asked(16))
	if got.MatchedBy != "mcp.evm.assets.native.ask_above=500" || !maps.Equal(got.EVMSpend, map[string]string{"native": "501"}) {
		t.Errorf("result = %+v", got)
	}
	approved := Evaluate(cfg, request("commit", commitArgs, snap(t, append(over, "approved", digestOf(t, cfg, request("commit", commitArgs, snap(t, over...))))...)))
	check(t, approved, granted(16))
	if !maps.Equal(approved.EVMSpend, map[string]string{"native": "501"}) {
		t.Errorf("evm_spend = %v", approved.EVMSpend)
	}
}

func TestPrepareBatchAndAPaidCommitNeverAsk(t *testing.T) {
	cfg := askNative(t, "0")
	prepare, commit := both(t, cfg, nil, call(alice, "5", "0x"))
	check(t, prepare, allowed(0))
	check(t, commit, asked(16))
	check(t, Evaluate(cfg, request("commit", commitArgs, snap(t, "batch.fee_paid", true))), allowed(0))
}

func TestACommitDenyWinsOverAQuestion(t *testing.T) {
	cfg := askNative(t, "0")
	check(t, Evaluate(cfg, request("commit", commitArgs, snap(t, commitOf(call(alice, "1001", "0x"))...))), limit("asset_batch_limit", 16))
	check(t, Evaluate(cfg, request("commit", commitArgs, snap(t, "evm.gas.call_gas_limit", "5000001"))), limit("gas_cap", 16))
}

func TestACommitDigestCoversTheOperation(t *testing.T) {
	cfg := askNative(t, "0")
	of := func(changes ...any) string {
		t.Helper()
		base := commitOf(call(token, "7", transferData(alice, 3)))
		cfg := cfg
		return digestOf(t, cfg, request("commit", commitArgs, snap(t, append(base, changes...)...)))
	}
	cfg = loadTestConfig(t, `recipients: ["`+alice+`"]`, `recipients: ["`+alice+`", "`+token+`", "`+stranger+`"]`,
		`max_batch: "1000", max_daily: "3000"`, `max_batch: "1000", max_daily: "3000", ask_above: "0"`)
	digest := of()
	if of("now", 1, "evm.gas.call_gas_limit", "99999", "evm.spent", map[string]any{"native": "5"}, "spent.daily_sat", 4) != digest {
		t.Error("time, gas or budgets changed the digest")
	}
	for name, changes := range map[string][]any{
		"safe":      {"evm.safe", "0x" + strings.Repeat("22", 20)},
		"operation": {"evm.operation", "0x" + strings.Repeat("34", 32)},
		"recipient": {"evm.calls", []any{call(token, "7", transferData(stranger, 3))}},
		"amount":    {"evm.calls", []any{call(token, "7", transferData(alice, 4))}},
		"value":     {"evm.calls", []any{call(token, "8", transferData(alice, 3))}},
		"fee":       {"invoice.amount_msat", 11000},
		"hash":      {"invoice.payment_hash", strings.Repeat("12", 32)},
	} {
		if of(changes...) == digest {
			t.Errorf("%s did not change the digest", name)
		}
	}
}

func TestTheQuestionNamesWhatMoves(t *testing.T) {
	cfg := loadTestConfig(t, "allow_raw_calls: false", "allow_raw_calls: true",
		`recipients: ["`+alice+`"]`, `recipients: ["`+alice+`", "`+token+`"]`,
		`max_batch: "1000", max_daily: "3000"`, `max_batch: "1000", max_daily: "3000", ask_above: "0"`)
	got := Evaluate(cfg, request("commit", commitArgs, snap(t, commitOf(
		call(alice, "600", "0x"), call(token, "2", transferData(alice, 7)), call(contractAddr, "5", "0xdeadbeefcafe"))...)))
	if got.Approval == nil {
		t.Fatalf("result = %+v", got)
	}
	want := strings.Join([]string{
		"The agent wants to send funds from your vault (testnet3). Amounts are in base units.",
		"Safe: " + safeAddr,
		"1. send 600 of native to " + alice,
		"2. send 7 of " + token + " to " + alice + ", and 2 of native to " + token,
		"3. raw call to " + contractAddr + " with 5 of native, selector 0xdeadbeef: what it does is not judged",
		"Batch fee: 10 sat. Routing fee: reserved up to 6 sat.",
	}, "\n")
	if got.Approval.Question != want {
		t.Errorf("question:\n%s\nwant:\n%s", got.Approval.Question, want)
	}
	pay := Evaluate(askAt(t, "9"), request("pay_invoice", payArgs, snap(t)))
	if want := "The agent wants to pay a Lightning invoice (testnet3).\nAmount: 10 sat. Routing fee: reserved up to 6 sat.\nPayment hash: " + testHash; pay.Approval.Question != want {
		t.Errorf("question:\n%s\nwant:\n%s", pay.Approval.Question, want)
	}
}

func TestStoredFactsKeepTheApproval(t *testing.T) {
	cfg := askNative(t, "0")
	r := request("commit", commitArgs, snap(t, "outgoing_status", nil))
	approved := request("commit", commitArgs, snap(t, "outgoing_status", nil, "approved", digestOf(t, cfg, r)))
	input, snapshot := cfg.Facts(approved).Encode()
	facts, err := DecodeFacts(approved.Tool, input, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	check(t, Judge(cfg, facts), granted(16))
	_, strange := cfg.Facts(request("commit", commitArgs, snap(t, "approved", "lntb1secret"))).Encode()
	if strings.Contains(string(strange), "lntb1secret") {
		t.Errorf("snapshot = %s", strange)
	}
}

func TestValidateRejectsAnAskThreshold(t *testing.T) {
	if errs := askNative(t, "0").Validate(); len(errs) != 0 {
		t.Errorf("Validate() = %v", errs)
	}
	errs := askNative(t, "1.5").Validate()
	if len(errs) != 1 || !strings.Contains(errs[0], "ask_above") {
		t.Errorf("Validate() = %v", errs)
	}
}
