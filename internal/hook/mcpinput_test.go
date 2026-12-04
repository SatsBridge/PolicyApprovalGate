package hook

import (
	"bytes"
	"strings"
	"testing"
)

func TestReadInputKeepsToolArgumentsAndSnapshotRaw(t *testing.T) {
	raw := `{
		"tool_name": "mcp__firebird__pay_invoice",
		"tool_input": {"args": {"amountSat": 9007199254740993}, "snapshot": {"node_chain": "testnet"}}
	}`
	in, err := ReadInput(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ReadInput error: %v", err)
	}
	if got, want := string(in.ToolInput.Args), `{"amountSat": 9007199254740993}`; got != want {
		t.Errorf("Args = %s, want %s", got, want)
	}
	if got, want := string(in.ToolInput.Snapshot), `{"node_chain": "testnet"}`; got != want {
		t.Errorf("Snapshot = %s, want %s", got, want)
	}
}

func TestWriteDecisionAllow(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteDecision(&buf, DecisionAllow, "within limits"); err != nil {
		t.Fatalf("WriteDecision error: %v", err)
	}
	if got := buf.String(); !strings.Contains(got, `"permissionDecision":"allow"`) {
		t.Errorf("output %q missing the allow decision", got)
	}
}
