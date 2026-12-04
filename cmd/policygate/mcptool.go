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

// hostMCP is a server that asks for a decision before it runs a tool. The
// answer is an explicit allow or deny, or an ask that the server puts to the
// user of its client.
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
	// EVMSpend is what a commit permits to move, by asset, in base units.
	EVMSpend map[string]string `json:"evm_spend,omitempty"`
	// Approval is what the user of an ask has to agree to.
	Approval *mcppolicy.Approval `json:"approval,omitempty"`

	// granted marks an allow that the user's agreement made of an ask.
	granted bool
	// unrecorded leaves the call out of the audit log.
	unrecorded bool
}

// mcpCall is a decided call with what its audit record needs. cfg is nil when
// the configuration cannot be used.
type mcpCall struct {
	cfg    *rules.Config
	policy []byte
	in     hook.Input
	// readable is false when the input named no call.
	readable bool
	resp     mcpResponse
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
		EVMSpend: res.EVMSpend, Approval: res.Approval, granted: res.Granted,
	}
}

// brokenMCPConfig answers when the configuration cannot be used. data serves
// for its tool table alone.
func brokenMCPConfig(in hook.Input, data []byte, configErr error) mcpResponse {
	return mcpResult(mcppolicy.EvaluateBroken(data, in.ToolName, configErr.Error()))
}

// loadMCPConfig reads the policy once, so that the bytes it returns are the
// ones that were parsed.
func loadMCPConfig() (*rules.Config, []byte, error) {
	path := configPath()
	if path == "" {
		return nil, nil, errNoMCPSection
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, err := parseMCPConfig(path, data)
	return cfg, data, err
}

var errNoMCPSection = errors.New("the configuration has no mcp section")

func parseMCPConfig(path string, data []byte) (*rules.Config, error) {
	cfg, warnings, err := rules.ParseWithWarnings(data)
	if err != nil {
		return nil, fmt.Errorf("load config %s: %w", path, err)
	}
	for _, warning := range warnings {
		warnf("config %s: %s", path, warning)
	}
	if cfg.MCP == nil {
		return nil, errNoMCPSection
	}
	return cfg, nil
}

func mcpDeny(source, code, reason string) mcpResponse {
	return mcpResponse{Decision: hook.DecisionDeny, Source: source, Code: code, Reason: reason}
}

// runMCPHook answers one call from the MCP host. A nonzero exit means that no
// usable decision was written.
func runMCPHook(stdin io.Reader, stdout io.Writer, observeOverride bool) int {
	call := decideMCP(stdin, observeOverride)
	call.resp.DecisionID = rand.Text()

	if err := json.NewEncoder(stdout).Encode(call.resp); err != nil {
		warnf("write decision: %v", err)
		return 1
	}
	switch {
	case call.cfg == nil:
		// Without a policy there is no known place to write to.
		warnf("decision %s is not recorded: the policy configuration cannot be used", call.resp.DecisionID)
	case call.cfg.Audit.Enabled && !call.resp.unrecorded:
		auditMCPDecision(call)
	}
	return 0
}

// decideMCP reports mode enforce for every failure of the gate itself, so that
// a call it could not judge is never run as merely observed.
func decideMCP(stdin io.Reader, observeOverride bool) (call mcpCall) {
	defer func() {
		if p := recover(); p != nil {
			warnf("MCP analysis failed: %v", p)
			call.resp = mcpDeny("mcp.error", "engine_error", "the policy analysis failed")
			call.resp.Mode = "enforce"
		}
	}()

	cfg, data, configErr := loadMCPConfig()
	call.cfg, call.policy = cfg, data
	in, inputErr := readMCPInput(stdin)
	call.in, call.readable = in, inputErr == nil
	switch {
	case configErr != nil:
		warnf("policy configuration could not be loaded: %v", configErr)
		// Input that could not be read names no tool, so nothing runs.
		if inputErr != nil {
			call.in = hook.Input{}
		}
		call.resp = brokenMCPConfig(call.in, data, configErr)
		call.resp.Mode = "enforce"
	case inputErr != nil:
		warnf("read hook input: %v", inputErr)
		call.in = hook.Input{}
		call.resp = mcpDeny("mcp.input", "invalid_input", "the hook input could not be read")
		call.resp.Mode = "enforce"
	default:
		call.resp = finalizeForMCP(analyzeMCPTool(cfg, in))
		call.resp.Mode = mcppolicy.Mode(cfg.MCP, cfg.Mode, observeOverride, mcpRequest(in))
	}
	return call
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

// finalizeForMCP turns everything but an explicit allow or ask into a deny: the
// host has nothing to defer to.
func finalizeForMCP(resp mcpResponse) mcpResponse {
	if resp.Decision != hook.DecisionAllow && resp.Decision != hook.DecisionAsk {
		resp.Decision = hook.DecisionDeny
	}
	return resp
}

func auditMCPDecision(call mcpCall) {
	cfg, in, resp := call.cfg, call.in, call.resp
	rec := audit.Record{
		Time:       time.Now(),
		ToolName:   in.ToolName,
		Host:       hostMCP,
		CWD:        in.CWD,
		Command:    auditArguments(cfg.Audit.CommandMode, string(in.ToolInput.Args)),
		Source:     resp.Source,
		Decision:   string(resp.Decision),
		Reason:     resp.Reason,
		MatchedBy:  resp.MatchedBy,
		Record:     recordDecision,
		DecisionID: resp.DecisionID,
		Session:    in.SessionID,
		Mode:       resp.Mode,
		Code:       resp.Code,
		CostSat:    resp.CostSat,
	}
	switch {
	case resp.granted:
		rec.Approval = "granted"
	case resp.Decision == hook.DecisionAsk:
		rec.Approval = "requested"
	}
	if resp.Mode != "enforce" {
		rec.Source = resp.Mode + ":" + rec.Source
	}
	if call.readable {
		rec.Input, rec.Snapshot = cfg.MCP.Facts(mcpRequest(in)).Encode()
	}
	hash, err := audit.SaveConfig(auditPath(cfg), call.policy)
	if err != nil {
		warnf("keep a copy of the policy: %v", err)
	}
	rec.PolicyHash = hash
	appendMCPRecord(cfg, rec)
}

func appendMCPRecord(cfg *rules.Config, rec audit.Record) bool {
	err := audit.Append(auditPath(cfg), rec, audit.Options{MaxBytes: cfg.Audit.MaxBytes, MaxFiles: cfg.Audit.MaxFiles})
	if err != nil {
		warnf("write audit log: %v", err)
	}
	return err == nil
}

// auditArguments hashes the arguments unless the policy asks otherwise.
// Redaction is written for shell text and would leave an invoice readable.
func auditArguments(mode, args string) string {
	if mode != "full" && mode != "none" {
		mode = "hash"
	}
	return auditCommand(mode, args)
}
