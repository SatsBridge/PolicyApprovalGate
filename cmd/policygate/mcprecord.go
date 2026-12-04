package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/nobuo-miura/policyapprovalgate/internal/audit"
)

// The kinds of MCP records.
const (
	recordDecision = "decision"
	recordIntent   = "intent"
	recordOutcome  = "outcome"
)

// sourceRecord marks a record that the server reported rather than a decision.
const sourceRecord = "mcp.record"

const maxRecordSat = 21_000_000 * 100_000_000

// recordRequest is what the server reports before and after an action. It has
// no free text, so that it cannot carry a preimage note, a password or an
// invoice into the log.
type recordRequest struct {
	DecisionID string `json:"decision_id"`
	SessionID  string `json:"session_id"`
	ToolName   string `json:"tool_name"`
	Mode       string `json:"mode"`
	CostSat    int64  `json:"cost_sat"`
	Code       string `json:"code"`
	Status     string `json:"status"`
}

var (
	recordName   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	recordID     = regexp.MustCompile(`^[A-Za-z0-9_-]{0,64}$`)
	recordMarker = regexp.MustCompile(`^[a-z_]{0,32}$`)
)

func (r recordRequest) check(kind string) error {
	switch {
	case r.DecisionID == "" || !recordID.MatchString(r.DecisionID):
		return errors.New("decision_id is required: up to 64 letters, digits, _ or -")
	case !recordName.MatchString(r.ToolName):
		return errors.New("tool_name is required: up to 128 letters, digits, _ or -")
	case !recordID.MatchString(r.SessionID):
		return errors.New("session_id: up to 64 letters, digits, _ or -")
	case r.Mode != "" && r.Mode != "enforce" && r.Mode != "observe" && r.Mode != "paper":
		return errors.New("mode must be enforce, observe or paper")
	case r.CostSat < 0 || r.CostSat > maxRecordSat:
		return errors.New("cost_sat is out of range")
	case !recordMarker.MatchString(r.Code) || !recordMarker.MatchString(r.Status):
		return errors.New("code and status: up to 32 lower-case letters or _")
	case kind == recordIntent && r.Status != "":
		return errors.New("an intent has no status")
	case kind == recordOutcome && r.Status == "":
		return errors.New("an outcome needs a status")
	}
	return nil
}

// runRecord appends one intent or outcome record. It returns 0 only if the
// record was written: the server must not act on an intent that was not.
func runRecord(args []string, stdin io.Reader) int {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	kind := fs.String("kind", "", "intent or outcome")
	fs.String("config", "", "configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *kind != recordIntent && *kind != recordOutcome {
		fmt.Fprintln(os.Stderr, "policygate record: --kind must be intent or outcome")
		return 2
	}
	var req recordRequest
	if err := decodeOne(stdin, &req); err != nil {
		warnf("record: %v", err)
		return 1
	}
	if err := req.check(*kind); err != nil {
		warnf("record: %v", err)
		return 1
	}
	cfg, _, err := loadMCPConfig()
	if err != nil {
		warnf("record: %v", err)
		return 1
	}
	if !cfg.Audit.Enabled {
		warnf("record: the audit log is disabled")
		return 1
	}
	if !appendMCPRecord(cfg, audit.Record{
		Time: time.Now(), ToolName: req.ToolName, Host: hostMCP, Source: sourceRecord,
		Record: *kind, DecisionID: req.DecisionID, Session: req.SessionID,
		Mode: req.Mode, Code: req.Code, CostSat: req.CostSat, Status: req.Status,
	}) {
		return 1
	}
	return 0
}

// decodeOne reads exactly one JSON value without unknown fields.
func decodeOne(r io.Reader, into any) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("read input: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("decode input: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("input holds more than one value")
	}
	return nil
}

// runEvaluateMCP answers what the hook would for the tool_input in a file,
// and records nothing.
func runEvaluateMCP(tool, path string, stdout io.Writer) int {
	data, err := os.ReadFile(path)
	if err != nil {
		warnf("evaluate: %v", err)
		return 1
	}
	// The file is checked for its shape and then passed on as it is.
	var shape struct {
		Args     json.RawMessage `json:"args"`
		Snapshot json.RawMessage `json:"snapshot"`
	}
	if err := decodeOne(bytes.NewReader(data), &shape); err != nil {
		warnf("evaluate: %s: %v", path, err)
		return 1
	}
	payload, err := json.Marshal(map[string]any{"tool_name": tool, "tool_input": json.RawMessage(data)})
	if err != nil {
		warnf("evaluate: %v", err)
		return 1
	}
	call := decideMCP(bytes.NewReader(payload), false)
	if err := json.NewEncoder(stdout).Encode(call.resp); err != nil {
		warnf("evaluate: write result: %v", err)
		return 1
	}
	return 0
}

// flagWasSet tells a flag that was given from one left at its default.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}
