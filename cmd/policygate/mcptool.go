package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/nobuo-miura/policyapprovalgate/internal/audit"
	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
	"github.com/nobuo-miura/policyapprovalgate/internal/mcppolicy"
	"github.com/nobuo-miura/policyapprovalgate/internal/rules"
)

// hostMCP is a server that asks for a decision before it runs a tool. No
// approval prompt follows, so every answer is an explicit allow or deny.
const hostMCP = "mcp"

type mcpResponse struct {
	Decision   hook.Decision `json:"decision"`
	Mode       string        `json:"mode"`
	Source     string        `json:"source"`
	Code       string        `json:"code"`
	MatchedBy  string        `json:"matched_by"`
	Reason     string        `json:"reason"`
	CostSat    int64         `json:"cost_sat"`
	DecisionID string        `json:"decision_id"`

	// unrecorded leaves the call out of the audit log.
	unrecorded bool
}

// analyzeMCPTool is a variable so that tests can replace the analyzer.
var analyzeMCPTool = evaluateMCPTool

func evaluateMCPTool(cfg *rules.Config, in hook.Input) mcpResponse {
	res := mcppolicy.Evaluate(cfg.MCP, mcpRequest(in))
	resp := mcpResult(res)
	resp.unrecorded = res.Kind == mcppolicy.KindRead && res.Decision == hook.DecisionAllow && !cfg.MCP.AuditReads
	return resp
}

func mcpRequest(in hook.Input) mcppolicy.Request {
	return mcppolicy.Request{Tool: in.ToolName, Args: in.ToolInput.Args, Snapshot: in.ToolInput.Snapshot}
}

func mcpResult(res mcppolicy.Result) mcpResponse {
	return mcpResponse{
		Decision: res.Decision, Source: res.Source, Code: res.Code,
		MatchedBy: res.MatchedBy, Reason: res.Reason, CostSat: res.CostSat,
	}
}

// brokenMCPConfig answers when the configuration cannot be used. The file is
// read again for its tool table alone.
func brokenMCPConfig(in hook.Input, configErr error) mcpResponse {
	var data []byte
	if path := configPath(); path != "" {
		read, err := os.ReadFile(path)
		if err != nil {
			warnf("read the tool table: %v", err)
		}
		data = read
	}
	return mcpResult(mcppolicy.EvaluateBroken(data, in.ToolName, configErr.Error()))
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
	if cfg != nil && cfg.Audit.Enabled && !resp.unrecorded {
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
	if configErr == nil && cfg.MCP == nil {
		cfg, configErr = nil, errors.New("the configuration has no mcp section")
	}
	in, inputErr := readMCPInput(stdin)
	switch {
	case configErr != nil:
		warnf("policy configuration could not be loaded: %v", configErr)
		// Input that could not be read names no tool, so nothing runs.
		if inputErr != nil {
			in = hook.Input{}
		}
		resp = brokenMCPConfig(in, configErr)
		resp.Mode = "enforce"
	case inputErr != nil:
		warnf("read hook input: %v", inputErr)
		resp = mcpDeny("mcp.input", "invalid_input", "the hook input could not be read")
		resp.Mode = "enforce"
	default:
		resp = finalizeForMCP(analyzeMCPTool(cfg, in))
		resp.Mode = mcppolicy.Mode(cfg.MCP, cfg.Mode, observeOverride, mcpRequest(in))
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
	if resp.Mode != "enforce" {
		rec.Source = resp.Mode + ":" + rec.Source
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
