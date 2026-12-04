package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nobuo-miura/policyapprovalgate/internal/audit"
	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

func historySection(maxPayment, session, daily int) string {
	return historyEVM(maxPayment, session, daily, 1000000)
}

// historyEVM also sets the daily budget of the native coin.
func historyEVM(maxPayment, session, daily, weiDaily int) string {
	return fmt.Sprintf("mcp:\n  tool_prefix: mcp__firebird__\n"+
		"  limits: {max_payment_sat: %d, session_budget_sat: %d, daily_budget_sat: %d}\n"+
		"  lightning_fee_reserve: {base_sat: 5, ppm: 10000}\n"+
		"  tools:\n    get_info: {kind: read}\n    pay_invoice: {kind: spend}\n"+
		"    commit: {kind: spend, max_fee_sat: 100}\n    create_invoice: {kind: write, max_amount_sat: 5000}\n"+
		"    prepare_batch: {kind: write}\n"+
		"  evm:\n    recipients: [%q]\n    contracts: []\n    allow_raw_calls: false\n"+
		"    assets:\n      native: {max_batch: \"1000000\", max_daily: \"%d\"}\n"+
		"    gas_caps: {call_gas_limit: 9, verification_gas_limit: 9, pre_verification_gas: 9, max_fee_per_gas: 9,\n"+
		"      max_priority_fee_per_gas: 9, paymaster_verification_gas_limit: 9, paymaster_post_op_gas_limit: 9}\n",
		maxPayment, session, daily, testRecipient, weiDaily)
}

// useAudited installs a policy that writes its log and returns the log path.
func useAudited(t *testing.T, head string) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	useMCPHost(t, fmt.Sprintf("%saudit:\n  enabled: true\n  path: %q\n", head, logPath)+historySection(100, 300, 1000))
	return logPath
}

func payHash(n int) string { return strings.Repeat(fmt.Sprintf("%02x", n), 32) }

var testRecipient = "0x" + strings.Repeat("aa", 20)

const testGasSnapshot = `{"call_gas_limit":"1","verification_gas_limit":"1","pre_verification_gas":"1",` +
	`"max_fee_per_gas":"1","max_priority_fee_per_gas":"1","paymaster_verification_gas_limit":"1","paymaster_post_op_gas_limit":"1"}`

func paySnapshot(sat, n int) string { return batchSnapshot(sat, n, 1) }

// batchSnapshot describes operation n, which sends wei to the recipient and
// costs a fee of sat.
func batchSnapshot(sat, n, wei int) string {
	return fmt.Sprintf(`{"now":1,"node_chain":"testnet3","invoice":{"chain":"testnet3","amount_msat":%d,"payment_hash":"%s"},`+
		`"outgoing_status":"none","batch":{"fee_paid":false},"spent":{"session_sat":0,"daily_sat":0,"held_sat":0},`+
		`"evm":{"safe":"0x%s","operation":"0x%s","calls":[{"to":%q,"value":"%d","data":"0x"}],"gas":%s,"spent":{},"chain":{"block":"1","balances":{"native":"1000000000"}}}}`,
		sat*1000, payHash(n), strings.Repeat("11", 20), payHash(n), testRecipient, wei, testGasSnapshot)
}

func payPayload(session string, sat, n int) string {
	return fmt.Sprintf(`{"tool_name":"mcp__firebird__pay_invoice","session_id":%q,"cwd":"/",`+
		`"tool_input":{"args":{"invoice":"lntb1secret"},"snapshot":%s}}`, session, paySnapshot(sat, n))
}

func logRecords(t *testing.T, path string) []audit.Record {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	var out []audit.Record
	for line := range strings.Lines(string(data)) {
		var rec audit.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func writeLog(t *testing.T, path string, records ...audit.Record) {
	t.Helper()
	var buf bytes.Buffer
	for _, rec := range records {
		if err := json.NewEncoder(&buf).Encode(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDecisionRecordCarriesWhatReplayNeeds(t *testing.T) {
	logPath := useAudited(t, "")
	resp := runMCP(t, payPayload("sess-1", 10, 1), false)
	rec := logRecords(t, logPath)[0]
	if rec.Record != "decision" || rec.DecisionID != resp.DecisionID || rec.Session != "sess-1" ||
		rec.Mode != "enforce" || rec.Code != "" || rec.CostSat != 16 || rec.Source != "mcp.allow" {
		t.Errorf("record = %+v", rec)
	}
	if string(rec.Input) != `{}` || !strings.Contains(string(rec.Snapshot), payHash(1)) {
		t.Errorf("input = %s, snapshot = %s", rec.Input, rec.Snapshot)
	}
	data, err := os.ReadFile(os.Getenv("POLICYGATE_CONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("%x", sha256.Sum256(data)); rec.PolicyHash != want {
		t.Errorf("policy_hash = %q, want %q", rec.PolicyHash, want)
	}
	if saved, err := audit.LoadConfigCopy(logPath, rec.PolicyHash); err != nil || !bytes.Equal(saved, data) {
		t.Errorf("config copy = %q, %v", saved, err)
	}
	if raw, err := os.ReadFile(logPath); err != nil || strings.Contains(string(raw), "lntb1secret") {
		t.Errorf("log holds the invoice: %s", raw)
	}
}

func TestUnreadableInputLeavesNoFacts(t *testing.T) {
	logPath := useAudited(t, "")
	runMCP(t, `{`, false)
	if rec := logRecords(t, logPath)[0]; rec.Record != "decision" || rec.Input != nil || rec.Snapshot != nil {
		t.Errorf("record = %+v", rec)
	}
}

const intentJSON = `{"decision_id":"D1","session_id":"s","tool_name":"mcp__firebird__pay_invoice","mode":"enforce","cost_sat":16}`
const outcomeJSON = `{"decision_id":"D1","tool_name":"mcp__firebird__pay_invoice","status":"succeeded"}`

func TestRecordAppendsIntentAndOutcome(t *testing.T) {
	logPath := useAudited(t, "")
	for kind, body := range map[string]string{"intent": intentJSON, "outcome": outcomeJSON} {
		if code := runRecord([]string{"--kind", kind}, strings.NewReader(body)); code != 0 {
			t.Fatalf("record %s = %d", kind, code)
		}
	}
	byKind := map[string]audit.Record{}
	for _, rec := range logRecords(t, logPath) {
		byKind[rec.Record] = rec
	}
	in, out := byKind["intent"], byKind["outcome"]
	if in.DecisionID != "D1" || in.Session != "s" || in.CostSat != 16 || in.Mode != "enforce" || in.Host != "mcp" || in.Time.IsZero() {
		t.Errorf("intent = %+v", in)
	}
	if out.DecisionID != "D1" || out.Status != "succeeded" || out.ToolName != "mcp__firebird__pay_invoice" {
		t.Errorf("outcome = %+v", out)
	}
}

func TestRecordFailsWhenNothingWasWritten(t *testing.T) {
	for name, tc := range map[string]struct{ kind, body string }{
		"no kind":             {"", intentJSON},
		"unknown kind":        {"decision", intentJSON},
		"empty":               {"intent", ""},
		"not JSON":            {"intent", "x"},
		"two values":          {"intent", intentJSON + intentJSON},
		"unknown field":       {"intent", `{"decision_id":"D1","tool_name":"t","preimage":"ab"}`},
		"no decision id":      {"intent", `{"tool_name":"t"}`},
		"no tool":             {"intent", `{"decision_id":"D1"}`},
		"status on intent":    {"intent", outcomeJSON},
		"outcome sans status": {"outcome", intentJSON},
		"free text status":    {"outcome", `{"decision_id":"D1","tool_name":"t","status":"paid lntb1 x"}`},
		"negative cost":       {"intent", `{"decision_id":"D1","tool_name":"t","cost_sat":-1}`},
		"bad mode":            {"intent", `{"decision_id":"D1","tool_name":"t","mode":"off"}`},
	} {
		t.Run(name, func(t *testing.T) {
			logPath := useAudited(t, "")
			if code := runRecord([]string{"--kind", tc.kind}, strings.NewReader(tc.body)); code == 0 {
				t.Error("record = 0, want a failure")
			}
			if _, err := os.Stat(logPath); err == nil {
				t.Error("something was written")
			}
		})
	}
	for name, config := range map[string]string{
		"audit disabled": quietMCP,
		"broken config":  "no_such_key: 1\n" + mcpSection,
		"unwritable log": "audit:\n  enabled: true\n  path: /proc/none/audit.jsonl\n" + mcpSection,
	} {
		t.Run(name, func(t *testing.T) {
			useMCPHost(t, config)
			if code := runRecord([]string{"--kind", "intent"}, strings.NewReader(intentJSON)); code == 0 {
				t.Error("record = 0, want a failure")
			}
		})
	}
}

func TestEvaluateToolInputIsADryRun(t *testing.T) {
	logPath := useAudited(t, "mode: paper\n")
	file := writeTemp(t, "input.json", `{"args":{"invoice":"lntb1qq"},"snapshot":`+paySnapshot(10, 1)+`}`)
	var out bytes.Buffer
	if code := runEvaluateMCP("mcp__firebird__pay_invoice", file, &out); code != 0 {
		t.Fatalf("evaluate = %d", code)
	}
	var resp mcpResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode %q: %v", out.String(), err)
	}
	if resp.Decision != hook.DecisionAllow || resp.Mode != "paper" || resp.CostSat != 16 || resp.DecisionID != "" {
		t.Errorf("response = %+v", resp)
	}
	if entries, err := os.ReadDir(filepath.Dir(logPath)); err != nil || len(entries) != 0 {
		t.Errorf("dry run wrote %v, %v", entries, err)
	}
}

func TestEvaluateToolInputRefusesAnotherShape(t *testing.T) {
	useAudited(t, "")
	for name, content := range map[string]string{
		"bare arguments": `{"invoice":"lntb1qq"}`,
		"not JSON":       `x`,
		"two values":     `{}{}`,
	} {
		if code := runEvaluateMCP("mcp__firebird__pay_invoice", writeTemp(t, "i.json", content), &bytes.Buffer{}); code == 0 {
			t.Errorf("%s: evaluate = 0", name)
		}
	}
	if code := runEvaluateMCP("mcp__firebird__pay_invoice", "/no/such/file", &bytes.Buffer{}); code == 0 {
		t.Error("missing file: evaluate = 0")
	}
	file := writeTemp(t, "i.json", `{}`)
	for name, args := range map[string][]string{
		"no tool":      {"--tool-input", file},
		"with command": {"--tool", "t", "--tool-input", file, "--command", "ls"},
	} {
		if code := runEvaluate(args); code != 2 {
			t.Errorf("%s: evaluate = %d, want 2", name, code)
		}
	}
}

func runJSON(t *testing.T, run func([]string, *bytes.Buffer) int, into any, args ...string) int {
	t.Helper()
	var out bytes.Buffer
	code := run(args, &out)
	if out.Len() != 0 {
		if err := json.Unmarshal(out.Bytes(), into); err != nil {
			t.Fatalf("decode %q: %v", out.String(), err)
		}
	}
	return code
}

func replay(t *testing.T, args ...string) (int, replayReport) {
	t.Helper()
	var r replayReport
	code := runJSON(t, func(a []string, out *bytes.Buffer) int { return runReplay(a, out) }, &r, args...)
	return code, r
}

// recordedHistory runs calls of every shape through the hook.
func recordedHistory(t *testing.T) string {
	t.Helper()
	logPath := useAudited(t, "")
	calls := []string{
		payPayload("s", 10, 1),
		payPayload("s", 200, 2),
		`{"tool_name":"mcp__firebird__pay_invoice","tool_input":{"args":{"invoice":"lnTB1x"},"snapshot":` + paySnapshot(1, 3) + `}}`,
		`{"tool_name":"mcp__firebird__pay_invoice","tool_input":{"args":{"invoice":"lntb1x","extra":1},"snapshot":` + paySnapshot(1, 4) + `}}`,
		`{"tool_name":"mcp__firebird__pay_invoice","tool_input":{"args":{"invoice":"lntb1x"},"snapshot":{"spent":1}}}`,
		`{"tool_name":"mcp__firebird__pay_invoice","tool_input":{"args":{},"snapshot":{"tools":["get_info"]}}}`,
		`{"tool_name":"mcp__firebird__no_such"}`,
		`{`,
	}
	for _, call := range calls {
		runMCP(t, call, false)
	}
	runMCP(t, payPayload("s", 10, 5), true)
	if code := runRecord([]string{"--kind", "intent"}, strings.NewReader(intentJSON)); code != 0 {
		t.Fatal("record intent failed")
	}
	if err := audit.Append(logPath, audit.Record{Time: time.Now(), ToolName: "Bash", Host: "claude", Command: "ls"}); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func TestReplayRepeatsEveryDecision(t *testing.T) {
	logPath := recordedHistory(t)
	// A later policy must not change what the log says.
	useMCPHost(t, "mode: paper\n"+quietMCP)
	code, r := replay(t, "--log", logPath)
	if code != 0 || r.Replayed != 8 || len(r.Mismatches) != 0 || len(r.Unverifiable) != 0 {
		t.Errorf("replay = %d, %+v", code, r)
	}
	if r.Skipped["no_facts"] != 1 || r.Skipped["not_a_decision"] != 1 || r.Skipped["other_host"] != 1 {
		t.Errorf("skipped = %v", r.Skipped)
	}
}

func TestReplayReportsADecisionThatDiffers(t *testing.T) {
	for name, damage := range map[string]func(*audit.Record){
		"decision":   func(r *audit.Record) { r.Decision = "deny" },
		"source":     func(r *audit.Record) { r.Source = "mcp.limit" },
		"code":       func(r *audit.Record) { r.Code = "max_payment" },
		"matched_by": func(r *audit.Record) { r.MatchedBy = "x" },
		"cost":       func(r *audit.Record) { r.CostSat++ },
		"mode":       func(r *audit.Record) { r.Mode = "paper" },
		"facts":      func(r *audit.Record) { r.Input = json.RawMessage(`{"amount_sat":3}`) },
	} {
		t.Run(name, func(t *testing.T) {
			logPath := useAudited(t, "")
			runMCP(t, payPayload("s", 10, 1), false)
			rec := logRecords(t, logPath)[0]
			damage(&rec)
			writeLog(t, logPath, rec)
			if code, r := replay(t, "--log", logPath); code != 1 || len(r.Mismatches) != 1 {
				t.Errorf("replay = %d, %+v", code, r)
			}
		})
	}
}

func TestReplayFailsWhenADecisionCannotBeChecked(t *testing.T) {
	for name, damage := range map[string]func(*audit.Record){
		"no hash":      func(r *audit.Record) { r.PolicyHash = "" },
		"unknown hash": func(r *audit.Record) { r.PolicyHash = payHash(9) },
		"bad facts":    func(r *audit.Record) { r.Snapshot = json.RawMessage(`1`) },
	} {
		t.Run(name, func(t *testing.T) {
			logPath := useAudited(t, "")
			runMCP(t, payPayload("s", 10, 1), false)
			rec := logRecords(t, logPath)[0]
			damage(&rec)
			writeLog(t, logPath, rec)
			if code, r := replay(t, "--log", logPath); code != 1 || len(r.Unverifiable) != 1 {
				t.Errorf("replay = %d, %+v", code, r)
			}
		})
	}
	t.Run("damaged line", func(t *testing.T) {
		if code, r := replay(t, "--log", writeTemp(t, "a.jsonl", "{\n")); code != 1 || len(r.Unverifiable) != 1 {
			t.Errorf("replay = %d, %+v", code, r)
		}
	})
	t.Run("no log", func(t *testing.T) {
		if code, _ := replay(t, "--log", "/no/such/log"); code != 1 {
			t.Errorf("replay = %d", code)
		}
		if code, _ := replay(t); code != 2 {
			t.Errorf("replay without --log = %d", code)
		}
	})
}

var historyStart = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// spendRecord is a decision as the hook stores it, made at a chosen time.
func spendRecord(t *testing.T, hours int, session, tool, snapshot string) audit.Record {
	t.Helper()
	logPath := useAudited(t, "")
	args := `{"invoice":"lntb1x"}`
	if tool == "commit" {
		args = `{"accAbstOpK1":"` + testK1 + `"}`
	}
	runMCP(t, fmt.Sprintf(`{"tool_name":"mcp__firebird__%s","session_id":%q,"tool_input":{"args":%s,"snapshot":%s}}`,
		tool, session, args, snapshot), false)
	rec := logRecords(t, logPath)[0]
	rec.Time = historyStart.Add(time.Duration(hours) * time.Hour)
	return rec
}

var testK1 = strings.Repeat("cd", 32)

func backtest(t *testing.T, config string, records ...audit.Record) (int, backtestReport) {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	writeLog(t, logPath, records...)
	var r backtestReport
	code := runJSON(t, func(a []string, out *bytes.Buffer) int { return runBacktest(a, out) }, &r,
		"--log", logPath, "--config", writeTemp(t, "candidate.yaml", config))
	return code, r
}

func decisions(r backtestReport) string {
	var changed []string
	for _, c := range r.Changed {
		changed = append(changed, fmt.Sprintf("%d:%s/%s", c.Line, c.Candidate.Decision, c.Candidate.Code))
	}
	return strings.Join(changed, " ")
}

func TestBacktestCountsTheCandidatesOwnAllows(t *testing.T) {
	// Each payment of 10 sat reserves 16.
	records := []audit.Record{
		spendRecord(t, 0, "a", "pay_invoice", paySnapshot(10, 1)),
		spendRecord(t, 1, "a", "pay_invoice", paySnapshot(10, 2)),
		spendRecord(t, 2, "b", "pay_invoice", paySnapshot(10, 3)),
		spendRecord(t, 25, "b", "pay_invoice", paySnapshot(10, 4)),
	}
	for name, tc := range map[string]struct {
		session, daily int
		changed        string
		spent          int64
	}{
		"same policy":    {300, 1000, "", 64},
		"session budget": {20, 1000, "2:deny/session_budget 4:deny/session_budget", 32},
		"daily budget":   {300, 40, "3:deny/daily_budget", 48},
		"daily window":   {300, 20, "2:deny/daily_budget 3:deny/daily_budget", 32},
	} {
		t.Run(name, func(t *testing.T) {
			code, r := backtest(t, historySection(100, tc.session, tc.daily), records...)
			if code != 0 || r.Judged != 4 || decisions(r) != tc.changed || r.SpentSat != tc.spent {
				t.Errorf("backtest = %d, %q, %+v", code, decisions(r), r)
			}
		})
	}
}

func TestBacktestCountsACallTheOldPolicyDenied(t *testing.T) {
	denied := spendRecord(t, 0, "a", "pay_invoice", paySnapshot(200, 1))
	code, r := backtest(t, historySection(500, 600, 1000), denied)
	if code != 0 || r.SpentSat != 207 || r.ByDecision["allow"] != 1 || r.ByCode["none"] != 1 || decisions(r) != "1:allow/" {
		t.Errorf("backtest = %d, %+v", code, r)
	}
	if got := r.Changed[0].Recorded; got.Decision != "deny" || got.Code != "max_payment" {
		t.Errorf("recorded = %+v", got)
	}
}

func TestBacktestCountsOnePaymentHashOnce(t *testing.T) {
	// The server does not hand a commit its own hold when it is repeated.
	first := spendRecord(t, 0, "a", "commit", paySnapshot(10, 1))
	again := spendRecord(t, 1, "a", "commit", paySnapshot(10, 1))
	paid := spendRecord(t, 2, "a", "commit", strings.Replace(paySnapshot(10, 1), `"fee_paid":false`, `"fee_paid":true`, 1))
	next := spendRecord(t, 3, "a", "pay_invoice", paySnapshot(10, 2))
	code, r := backtest(t, historySection(100, 32, 32), first, again, paid, next)
	if code != 0 || decisions(r) != "" || r.SpentSat != 32 {
		t.Errorf("backtest = %d, %q, %+v", code, decisions(r), r)
	}
}

func TestBacktestKeepsPaperSpendApart(t *testing.T) {
	records := []audit.Record{
		spendRecord(t, 0, "a", "pay_invoice", paySnapshot(10, 1)),
		spendRecord(t, 1, "a", "pay_invoice", paySnapshot(10, 2)),
	}
	code, r := backtest(t, "mode: paper\n"+historySection(100, 300, 20), records...)
	if code != 0 || r.SpentSat != 0 || r.PaperSat != 16 || decisions(r) != "1:allow/ 2:deny/daily_budget" {
		t.Errorf("backtest = %d, %q, %+v", code, decisions(r), r)
	}
}

func TestBacktestNeedsAUsableCandidate(t *testing.T) {
	rec := spendRecord(t, 0, "a", "pay_invoice", paySnapshot(10, 1))
	for name, config := range map[string]string{"broken": "no_such_key: 1\n" + mcpSection, "no mcp": "mode: paper\n"} {
		if code, _ := backtest(t, config, rec); code != 1 {
			t.Errorf("%s: backtest = %d, want 1", name, code)
		}
	}
	if code := runBacktest([]string{"--log", "x"}, &bytes.Buffer{}); code != 2 {
		t.Errorf("without --config: %d", code)
	}
}

func TestReportTotalsTheLog(t *testing.T) {
	logPath := recordedHistory(t)
	var r logReport
	code := runJSON(t, func(a []string, out *bytes.Buffer) int { return runReport(a, out) }, &r, "--log", logPath)
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if code != 0 || r.SizeBytes != info.Size() {
		t.Fatalf("report = %d, %+v", code, r)
	}
	if r.Records["decision"] != 9 || r.Records["intent"] != 1 || r.Records["other"] != 1 {
		t.Errorf("records = %v", r.Records)
	}
	if r.ByTool["mcp__firebird__pay_invoice"] != 7 || r.ByDecision["allow"] != 2 || r.ByCode["max_payment"] != 1 {
		t.Errorf("report = %+v", r)
	}
	if r.ByDay[time.Now().UTC().Format(time.DateOnly)] != 9 {
		t.Errorf("by_day = %v", r.ByDay)
	}
}

func TestReportCountsOutcomeStatuses(t *testing.T) {
	logPath := useAudited(t, "")
	if code := runRecord([]string{"--kind", "outcome"}, strings.NewReader(outcomeJSON)); code != 0 {
		t.Fatal("record failed")
	}
	var r logReport
	runJSON(t, func(a []string, out *bytes.Buffer) int { return runReport(a, out) }, &r, "--log", logPath)
	if r.ByStatus["succeeded"] != 1 {
		t.Errorf("by_status = %v", r.ByStatus)
	}
}

// A dry run must see absent arguments as the hook does, not as null.
func TestEvaluateToolInputMatchesTheHook(t *testing.T) {
	useAudited(t, "")
	for _, input := range []string{`{}`, `{"args":null}`, `{"args":{}}`} {
		hooked := runMCP(t, `{"tool_name":"mcp__firebird__create_invoice","tool_input":`+input+`}`, false)
		var out bytes.Buffer
		if code := runEvaluateMCP("mcp__firebird__create_invoice", writeTemp(t, "i.json", input), &out); code != 0 {
			t.Fatalf("evaluate = %d", code)
		}
		var resp mcpResponse
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		hooked.DecisionID = ""
		if !reflect.DeepEqual(resp, hooked) {
			t.Errorf("%s: evaluate %+v, hook %+v", input, resp, hooked)
		}
	}
}

func prepareRecord(t *testing.T, hours, wei int) audit.Record {
	t.Helper()
	logPath := useAudited(t, "")
	runMCP(t, fmt.Sprintf(`{"tool_name":"mcp__firebird__prepare_batch","session_id":"a","tool_input":{"args":{"calls":[{"to":%q,"value":"%d","data":"0x"}]},"snapshot":{"node_chain":"testnet3","evm":{"spent":{}}}}}`,
		testRecipient, wei), false)
	rec := logRecords(t, logPath)[0]
	rec.Time = historyStart.Add(time.Duration(hours) * time.Hour)
	return rec
}

func TestCommitAnswerNamesWhatItPermits(t *testing.T) {
	useAudited(t, "")
	resp := runMCP(t, fmt.Sprintf(`{"tool_name":"mcp__firebird__commit","tool_input":{"args":{"accAbstOpK1":%q},"snapshot":%s}}`,
		testK1, batchSnapshot(10, 1, 600)), false)
	if resp.Decision != hook.DecisionAllow || !maps.Equal(resp.EVMSpend, map[string]string{"native": "600"}) {
		t.Errorf("response = %+v", resp)
	}
}

func TestReplayRepeatsBatchDecisions(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	policy := historySection(100, 300, 1000)
	useMCPHost(t, fmt.Sprintf("audit:\n  enabled: true\n  path: %q\n", logPath)+policy)
	runMCP(t, fmt.Sprintf(`{"tool_name":"mcp__firebird__commit","tool_input":{"args":{"accAbstOpK1":%q},"snapshot":%s}}`,
		testK1, batchSnapshot(10, 1, 600)), false)
	runMCP(t, fmt.Sprintf(`{"tool_name":"mcp__firebird__prepare_batch","tool_input":{"args":{"calls":[{"to":%q,"value":"0","data":"0xfeedfacecafe"}]},"snapshot":{"evm":{"spent":{}}}}}`,
		testRecipient), false)
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "feedfacecafe") || !strings.Contains(string(data), `"data_sha256"`) {
		t.Errorf("log = %s", data)
	}
	code, r := replay(t, "--log", logPath)
	if code != 0 || r.Replayed != 2 || len(r.Mismatches)+len(r.Unverifiable) != 0 {
		t.Errorf("replay = %d, %+v", code, r)
	}
}

func TestBacktestCountsEVMPermissions(t *testing.T) {
	commit := func(hours, n int) audit.Record {
		return spendRecord(t, hours, "a", "commit", batchSnapshot(10, n, 600))
	}
	paid := commit(3, 4)
	paid.Snapshot = []byte(strings.Replace(string(paid.Snapshot), `"fee_paid":false`, `"fee_paid":true`, 1))
	records := []audit.Record{
		commit(0, 1),
		commit(1, 2),
		// A repeated operation is not counted twice, and its time moves.
		commit(2, 1),
		// A paid fee signs nothing.
		paid,
		prepareRecord(t, 4, 600),
		prepareRecord(t, 5, 400),
		commit(25, 3),
		commit(27, 3),
	}
	code, r := backtest(t, historyEVM(100, 3000, 3000, 1000), records...)
	want := "2:deny/asset_daily_budget 4:allow/ 5:deny/asset_daily_budget 7:deny/asset_daily_budget"
	if code != 0 || decisions(r) != want {
		t.Errorf("backtest = %d, %q, %+v", code, decisions(r), r)
	}
	if !maps.Equal(r.EVMPermitted, map[string]string{"native": "1200"}) || len(r.EVMPaper) != 0 {
		t.Errorf("permitted = %v, paper = %v", r.EVMPermitted, r.EVMPaper)
	}
	_, paperRun := backtest(t, "mode: paper\n"+historySection(100, 3000, 3000), commit(0, 1))
	if len(paperRun.EVMPermitted) != 0 || paperRun.EVMPaper["native"] != "600" {
		t.Errorf("paper run = %+v", paperRun)
	}
}

func TestReportTotalsBatches(t *testing.T) {
	commit := func(n int) audit.Record { return spendRecord(t, 0, "a", "commit", batchSnapshot(10, n, 600)) }
	denied := spendRecord(t, 0, "a", "commit", batchSnapshot(200, 3, 600))
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	writeLog(t, logPath, commit(1), commit(1), commit(2), denied, prepareRecord(t, 0, 5))
	var r logReport
	code := runJSON(t, func(a []string, out *bytes.Buffer) int { return runReport(a, out) }, &r, "--log", logPath)
	if code != 0 || !maps.Equal(r.ByCallClass, map[string]int{"native": 5}) || !maps.Equal(r.EVMPermitted, map[string]string{"native": "1200"}) {
		t.Errorf("report = %d, %+v", code, r)
	}
}
