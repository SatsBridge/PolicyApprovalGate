package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nobuo-miura/policyapprovalgate/internal/audit"
	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
	"github.com/nobuo-miura/policyapprovalgate/internal/rules"
)

const mcpPayload = `{"tool_name":"mcp__firebird__pay_invoice","session_id":"s","cwd":"/",` +
	`"tool_input":{"args":{"invoice":"lntb1secret"},"snapshot":{}}}`

func useMCPHost(t *testing.T, configYAML string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policygate.yaml")
	if err := os.WriteFile(path, []byte(configYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("POLICYGATE_CONFIG", path)
	t.Setenv("POLICYGATE_HOST", "mcp")
}

func decodeMCPResponse(t *testing.T, data []byte) mcpResponse {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var resp mcpResponse
	if err := dec.Decode(&resp); err != nil {
		t.Fatalf("decode response %q: %v", data, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		t.Fatalf("response %q holds more than one value", data)
	}
	if resp.Decision != hook.DecisionAllow && resp.Decision != hook.DecisionDeny {
		t.Fatalf("decision = %q, want allow or deny", resp.Decision)
	}
	if resp.Mode == "" || resp.DecisionID == "" {
		t.Fatalf("response %q lacks mode or decision_id", data)
	}
	return resp
}

func runMCP(t *testing.T, payload string, observe bool) mcpResponse {
	t.Helper()
	var out bytes.Buffer
	if code := runHook(strings.NewReader(payload), &out, observe); code != 0 {
		t.Fatalf("runHook() = %d, want 0", code)
	}
	return decodeMCPResponse(t, out.Bytes())
}

func TestMCPHostDeniesEveryCallWithoutARule(t *testing.T) {
	useMCPHost(t, "audit:\n  enabled: false\n")
	cases := []struct{ name, payload, source, code string }{
		{"firebird tool", mcpPayload, "mcp.table", "unknown_tool"},
		{"firebird read tool", `{"tool_name":"mcp__firebird__get_info"}`, "mcp.table", "unknown_tool"},
		{"harmless shell command", `{"tool_name":"Bash","tool_input":{"command":"ls"}}`, "mcp.table", "unknown_tool"},
		{"file tool", `{"tool_name":"Read","tool_input":{"file_path":"/tmp/a"}}`, "mcp.table", "unknown_tool"},
		{"no tool name", `{}`, "mcp.table", "unknown_tool"},
		{"empty input", ``, "mcp.input", "invalid_input"},
		{"not JSON", `pay`, "mcp.input", "invalid_input"},
		{"truncated", `{"tool_name":`, "mcp.input", "invalid_input"},
		{"trailing data", mcpPayload + `{}`, "mcp.input", "invalid_input"},
		{"wrong type", `{"tool_name":"mcp__firebird__get_info","tool_input":"x"}`, "mcp.input", "invalid_input"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := runMCP(t, tc.payload, false)
			if resp.Decision != hook.DecisionDeny || resp.Source != tc.source || resp.Code != tc.code {
				t.Errorf("response = %+v, want deny/%s/%s", resp, tc.source, tc.code)
			}
			if resp.Mode != "enforce" || resp.Reason == "" {
				t.Errorf("mode=%q reason=%q, want enforce and a reason", resp.Mode, resp.Reason)
			}
		})
	}
}

func TestMCPHostReportsObserveModeWithTheRealDecision(t *testing.T) {
	for name, tc := range map[string]struct {
		config   string
		override bool
	}{
		"config":     {"mode: observe\naudit:\n  enabled: false\n", false},
		"subcommand": {"audit:\n  enabled: false\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			useMCPHost(t, tc.config)
			resp := runMCP(t, mcpPayload, tc.override)
			if resp.Decision != hook.DecisionDeny || resp.Mode != "observe" {
				t.Errorf("response = %+v, want deny in observe mode", resp)
			}
		})
	}
}

// A failure of the gate itself must not be reported as observed, because the
// server runs an observed call whatever the decision says.
func TestMCPHostEnforcesWhenTheGateFails(t *testing.T) {
	t.Run("config error", func(t *testing.T) {
		useMCPHost(t, "mode: observe\nno_such_key: 1\n")
		resp := runMCP(t, mcpPayload, true)
		if resp.Decision != hook.DecisionDeny || resp.Mode != "enforce" || resp.Source != "policy_error" || resp.Code != "policy_error" {
			t.Errorf("response = %+v, want an enforced policy_error deny", resp)
		}
	})
	t.Run("unreadable input", func(t *testing.T) {
		useMCPHost(t, "mode: observe\naudit:\n  enabled: false\n")
		resp := runMCP(t, `{`, true)
		if resp.Decision != hook.DecisionDeny || resp.Mode != "enforce" {
			t.Errorf("response = %+v, want an enforced deny", resp)
		}
	})
	t.Run("panic", func(t *testing.T) {
		useMCPHost(t, "mode: observe\naudit:\n  enabled: false\n")
		stubMCPAnalyzer(t, func(*rules.Config, hook.Input) mcpResponse { panic("boom") })
		resp := runMCP(t, mcpPayload, true)
		if resp.Decision != hook.DecisionDeny || resp.Mode != "enforce" || resp.Code != "engine_error" {
			t.Errorf("response = %+v, want an enforced engine_error deny", resp)
		}
	})
}

func stubMCPAnalyzer(t *testing.T, stub func(*rules.Config, hook.Input) mcpResponse) {
	t.Helper()
	previous := analyzeMCPTool
	analyzeMCPTool = stub
	t.Cleanup(func() { analyzeMCPTool = previous })
}

func TestMCPHostWritesAllowAndTurnsEverythingElseIntoDeny(t *testing.T) {
	useMCPHost(t, "audit:\n  enabled: false\n")
	for decision, want := range map[hook.Decision]hook.Decision{
		hook.DecisionAllow: hook.DecisionAllow,
		hook.DecisionDeny:  hook.DecisionDeny,
		hook.DecisionAsk:   hook.DecisionDeny,
		"":                 hook.DecisionDeny,
		"maybe":            hook.DecisionDeny,
	} {
		stubMCPAnalyzer(t, func(*rules.Config, hook.Input) mcpResponse {
			return mcpResponse{Decision: decision, Source: "mcp.test"}
		})
		if resp := runMCP(t, mcpPayload, false); resp.Decision != want {
			t.Errorf("analyzer %q: decision = %q, want %q", decision, resp.Decision, want)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestMCPHostFailsWhenTheDecisionCannotBeWritten(t *testing.T) {
	useMCPHost(t, "audit:\n  enabled: false\n")
	if code := runHook(strings.NewReader(mcpPayload), failingWriter{}, false); code == 0 {
		t.Error("runHook() = 0, want a failure")
	}
}

func TestMCPHostRecordsTheArgumentsAsADigest(t *testing.T) {
	args := `{"invoice":"lntb1secret"}`
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(args)))
	for mode, want := range map[string]string{"redacted": digest, "hash": digest, "full": args, "none": ""} {
		t.Run(mode, func(t *testing.T) {
			logPath := filepath.Join(t.TempDir(), "audit.jsonl")
			useMCPHost(t, fmt.Sprintf("mode: observe\naudit:\n  enabled: true\n  path: %q\n  command_mode: %s\n", logPath, mode))
			runMCP(t, mcpPayload, false)
			data, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			var rec audit.Record
			if err := json.Unmarshal(data, &rec); err != nil {
				t.Fatalf("decode audit record: %v", err)
			}
			if rec.Command != want || rec.Host != "mcp" || rec.Decision != "deny" || rec.Source != "observe:mcp.table" {
				t.Errorf("record = %+v, want command %q, host mcp, deny, observe:mcp.table", rec, want)
			}
		})
	}
}

func TestOtherHostsStillIgnoreMCPTools(t *testing.T) {
	for _, host := range []string{"claude", "codex", ""} {
		useMCPHost(t, "audit:\n  enabled: false\n")
		t.Setenv("POLICYGATE_HOST", host)
		var out bytes.Buffer
		if code := runHook(strings.NewReader(mcpPayload), &out, false); code != 0 || out.Len() != 0 {
			t.Errorf("host %q: code=%d output=%q, want 0 and no output", host, code, out.String())
		}
	}
}

func FuzzMCPHostNeverDefers(f *testing.F) {
	for _, seed := range []string{
		mcpPayload,
		``,
		`{}`,
		`null`,
		`[]`,
		`{"tool_name":"mcp__firebird__"}`,
		`{"tool_name":"Bash","tool_input":{"command":"git status"}}`,
		`{"tool_name":"mcp__firebird__pay_invoice","tool_input":{"args":null,"snapshot":[1e999]}}`,
		mcpPayload + mcpPayload,
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, payload string) {
		useMCPHost(t, "audit:\n  enabled: false\n")
		if resp := runMCP(t, payload, false); resp.Decision != hook.DecisionDeny {
			t.Errorf("decision = %q, want deny", resp.Decision)
		}
	})
}
