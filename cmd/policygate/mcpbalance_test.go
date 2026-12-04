package main

import (
	"strings"
	"testing"
)

// A denied balance is recorded, decided again alike, and stays denied under
// another policy: no limit lifts it.
func TestReplayAndBacktestKeepTheBalance(t *testing.T) {
	logPath := useAudited(t, "")
	short := strings.Replace(batchSnapshot(10, 1, 600), `"native":"1000000000"`, `"native":"599"`, 1)
	runMCP(t, `{"tool_name":"mcp__firebird__commit","session_id":"a","cwd":"/","tool_input":{"args":{"accAbstOpK1":"`+
		payHash(1)+`"},"snapshot":`+short+`}}`, false)
	records := logRecords(t, logPath)
	if len(records) != 1 || records[0].Code != "insufficient_balance" {
		t.Fatalf("records = %+v", records)
	}
	if code, r := replay(t, "--log", logPath); code != 0 {
		t.Errorf("replay = %d, %+v", code, r)
	}
	code, r := backtest(t, historyEVM(100, 3000, 3000, 5000), records[0])
	if code != 0 || decisions(r) != "" {
		t.Errorf("backtest = %d, %q", code, decisions(r))
	}
}
