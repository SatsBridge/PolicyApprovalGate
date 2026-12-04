package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/nobuo-miura/policyapprovalgate/internal/audit"
	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
	"github.com/nobuo-miura/policyapprovalgate/internal/rules"
)

const (
	// hostMCP is a server that asks for a decision before it runs a tool. No
	// approval prompt follows, so every answer is an explicit allow or deny.
	hostMCP = "mcp"

	mcpToolPrefix = "mcp__firebird__"
)

type mcpResponse struct {
	Decision   hook.Decision `json:"decision"`
	Mode       string        `json:"mode"`
	Source     string        `json:"source"`
	Code       string        `json:"code"`
	MatchedBy  string        `json:"matched_by"`
	Reason     string        `json:"reason"`
	CostSat    int64         `json:"cost_sat"`
	DecisionID string        `json:"decision_id"`
}

// analyzeMCPTool is a variable so that tests can replace the analyzer.
var analyzeMCPTool = evaluateMCPTool

func evaluateMCPTool(_ *rules.Config, in hook.Input) mcpResponse {
	if !strings.HasPrefix(in.ToolName, mcpToolPrefix) {
		return mcpDeny("mcp.table", "unknown_tool", fmt.Sprintf("not an MCP tool: %q", in.ToolName))
	}
	return mcpDeny("mcp.table", "unknown_tool", fmt.Sprintf("no policy covers the tool %q", in.ToolName))
}

func mcpDeny(source, code, reason string) mcpResponse {
	return mcpResponse{Decision: hook.DecisionDeny, Source: source, Code: code, Reason: reason}
}

// runMCPHook answers one call from the MCP host. A nonzero exit means that no
// usable decision was written.
func runMCPHook(stdin io.Reader, stdout io.Writer, observeOverride bool) int {
	cfg, in, resp := decideMCP(stdin, observeOverride)
	resp.DecisionID = rand.Text()

	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		warnf("write decision: %v", err)
		return 1
	}
	if cfg != nil && cfg.Audit.Enabled {
		auditMCPDecision(cfg, in, resp)
	}
	return 0
}

// decideMCP reports mode enforce for every failure of the gate itself, so that
// a call it could not judge is never run as merely observed.
func decideMCP(stdin io.Reader, observeOverride bool) (cfg *rules.Config, in hook.Input, resp mcpResponse) {
	defer func() {
		if p := recover(); p != nil {
			warnf("MCP analysis failed: %v", p)
			resp = mcpDeny("mcp.error", "engine_error", "the policy analysis failed")
			resp.Mode = "enforce"
		}
	}()

	cfg, _, configErr := loadConfig()
	in, inputErr := readMCPInput(stdin)
	switch {
	case configErr != nil:
		warnf("policy configuration could not be loaded: %v", configErr)
		resp = mcpDeny("policy_error", "policy_error", "policy configuration could not be loaded: "+configErr.Error())
		resp.Mode = "enforce"
	case inputErr != nil:
		warnf("read hook input: %v", inputErr)
		resp = mcpDeny("mcp.input", "invalid_input", "the hook input could not be read")
		resp.Mode = "enforce"
	default:
		resp = finalizeForMCP(analyzeMCPTool(cfg, in))
		resp.Mode = "enforce"
		if observeOverride || cfg.Mode == "observe" {
			resp.Mode = "observe"
		}
	}
	return cfg, in, resp
}

// readMCPInput accepts exactly one JSON value, unlike hook.ReadInput, which
// ignores whatever follows the first.
func readMCPInput(r io.Reader) (hook.Input, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return hook.Input{}, fmt.Errorf("read hook input: %w", err)
	}
	var in hook.Input
	if err := json.Unmarshal(data, &in); err != nil {
		return hook.Input{}, fmt.Errorf("decode hook input: %w", err)
	}
	return in, nil
}

// finalizeForMCP turns everything but an explicit allow into a deny: the host
// has nobody to ask and nothing to defer to.
func finalizeForMCP(resp mcpResponse) mcpResponse {
	if resp.Decision != hook.DecisionAllow {
		resp.Decision = hook.DecisionDeny
	}
	return resp
}

func auditMCPDecision(cfg *rules.Config, in hook.Input, resp mcpResponse) {
	rec := audit.Record{
		Time:      time.Now(),
		ToolName:  in.ToolName,
		Host:      hostMCP,
		CWD:       in.CWD,
		Command:   auditArguments(cfg.Audit.CommandMode, string(in.ToolInput.Args)),
		Source:    resp.Source,
		Decision:  string(resp.Decision),
		Reason:    resp.Reason,
		MatchedBy: resp.MatchedBy,
	}
	if resp.Mode == "observe" {
		rec.Source = "observe:" + rec.Source
	}
	if err := audit.Append(auditPath(cfg), rec, audit.Options{MaxBytes: cfg.Audit.MaxBytes, MaxFiles: cfg.Audit.MaxFiles}); err != nil {
		warnf("write audit log: %v", err)
	}
}

// auditArguments hashes the arguments unless the policy asks otherwise.
// Redaction is written for shell text and would leave an invoice readable.
func auditArguments(mode, args string) string {
	if mode != "full" && mode != "none" {
		mode = "hash"
	}
	return auditCommand(mode, args)
}
