package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A swap is recorded with its time and quote, so that it can be decided again
// alike, and backtest and report count its input once.
func TestReplayBacktestAndReportOfASwap(t *testing.T) {
	data, err := os.ReadFile("../../internal/mcppolicy/testdata/swap_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		USDC   string `json:"usdc"`
		Native struct {
			Calls json.RawMessage `json:"calls"`
		} `json:"native"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var calls []map[string]string
	if err := json.Unmarshal(v.Native.Calls, &calls); err != nil {
		t.Fatal(err)
	}
	compact, err := json.Marshal(calls)
	if err != nil {
		t.Fatal(err)
	}
	policy := historySection(100, 300, 1000) +
		fmt.Sprintf("    swaps:\n      max_slippage_bps: 100\n      pairs:\n        - {token_in: native, token_out: %q, min_rate: {in: \"1000\", out: \"900\"}}\n", v.USDC)
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	useMCPHost(t, fmt.Sprintf("audit:\n  enabled: true\n  path: %q\n", logPath)+policy)
	snapshot := strings.Replace(batchSnapshot(10, 1, 1), `"now":1,`, `"now":1764842400000,`, 1)
	start, end := strings.Index(snapshot, `"calls":`), strings.Index(snapshot, `,"gas":`)
	snapshot = snapshot[:start] + `"calls":` + string(compact) +
		fmt.Sprintf(`,"quotes":[{"token_in":"native","token_out":%q,"fee":500,"amount_in":"1000","amount_out":"900","block":"1"}]`, v.USDC) +
		snapshot[end:]
	runMCP(t, `{"tool_name":"mcp__firebird__commit","session_id":"a","cwd":"/","tool_input":{"args":{"accAbstOpK1":"`+
		payHash(1)+`"},"snapshot":`+snapshot+`}}`, false)
	records := logRecords(t, logPath)
	if len(records) != 1 || records[0].Decision != "allow" {
		t.Fatalf("records = %+v", records)
	}
	if code, r := replay(t, "--log", logPath); code != 0 {
		t.Errorf("replay = %d, %+v", code, r)
	}
	code, r := backtest(t, policy, records[0])
	if code != 0 || decisions(r) != "" || r.EVMPermitted["native"] != "1000" {
		t.Errorf("backtest = %d, %q, %v", code, decisions(r), r.EVMPermitted)
	}
	var report logReport
	if code := runJSON(t, func(args []string, out *bytes.Buffer) int { return runReport(args, out) }, &report, "--log", logPath); code != 0 ||
		report.ByCallClass["swap"] != 1 || report.EVMPermitted["native"] != "1000" {
		t.Errorf("report = %d, %+v", code, report)
	}
}
