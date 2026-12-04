package main

import (
	"bytes"
	"fmt"
	"maps"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

// useAsking installs a policy that asks for every native value a commit moves.
func useAsking(t *testing.T, head string) string {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	policy := strings.Replace(historySection(100, 300, 1000), `max_daily: "1000000"`, `max_daily: "1000000", ask_above: "0"`, 1)
	useMCPHost(t, fmt.Sprintf("%saudit:\n  enabled: true\n  path: %q\n", head, logPath)+policy)
	return logPath
}

func commitPayload(approved string) string {
	snapshot := batchSnapshot(10, 1, 600)
	if approved != "" {
		snapshot = fmt.Sprintf(`{"approved":%q,%s`, approved, snapshot[1:])
	}
	return fmt.Sprintf(`{"tool_name":"mcp__firebird__commit","session_id":"s","tool_input":{"args":{"accAbstOpK1":%q},"snapshot":%s}}`, testK1, snapshot)
}

func TestMCPHostAsksAndRecordsTheApproval(t *testing.T) {
	logPath := useAsking(t, "")
	ask := runMCP(t, commitPayload(""), false)
	if ask.Decision != hook.DecisionAsk || ask.Code != "ask_above" || ask.Approval == nil || ask.Approval.Question == "" {
		t.Fatalf("response = %+v", ask)
	}
	allow := runMCP(t, commitPayload(ask.Approval.Digest), false)
	if allow.Decision != hook.DecisionAllow || allow.Source != "mcp.ask" || allow.Approval != nil {
		t.Fatalf("response = %+v", allow)
	}
	records := logRecords(t, logPath)
	if len(records) != 2 || records[0].Decision != "ask" || records[0].Approval != "requested" ||
		records[1].Decision != "allow" || records[1].Approval != "granted" {
		t.Fatalf("records = %+v", records)
	}
	code, r := replay(t, "--log", logPath)
	if code != 0 || r.Replayed != 2 || len(r.Mismatches)+len(r.Unverifiable) != 0 {
		t.Errorf("replay = %d, %+v", code, r)
	}
	var totals logReport
	runJSON(t, func(a []string, out *bytes.Buffer) int { return runReport(a, out) }, &totals, "--log", logPath)
	if totals.ByDecision["ask"] != 1 || totals.ByDecision["allow"] != 1 || !maps.Equal(totals.EVMPermitted, map[string]string{"native": "600"}) {
		t.Errorf("report = %+v", totals)
	}
	code, back := backtest(t, historySection(100, 300, 1000), records...)
	if code != 0 || decisions(back) != "1:allow/" {
		t.Errorf("backtest without the threshold = %d, %q", code, decisions(back))
	}
}

func TestMCPHostRecordsAQuestionInPaperMode(t *testing.T) {
	logPath := useAsking(t, "mode: paper\n")
	resp := runMCP(t, commitPayload(""), false)
	if resp.Decision != hook.DecisionAsk || resp.Mode != "paper" {
		t.Errorf("response = %+v", resp)
	}
	if rec := logRecords(t, logPath)[0]; rec.Decision != "ask" || rec.Source != "paper:mcp.ask" {
		t.Errorf("record = %+v", rec)
	}
}
