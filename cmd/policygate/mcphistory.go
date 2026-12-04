package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/nobuo-miura/policyapprovalgate/internal/audit"
	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
	"github.com/nobuo-miura/policyapprovalgate/internal/mcppolicy"
	"github.com/nobuo-miura/policyapprovalgate/internal/rules"
)

// None of these commands calls the node or the network: they read the log and
// the policies beside it.

// Why a line of the log holds no decision that can be run again.
const (
	skipOtherHost   = "other_host"
	skipNotDecision = "not_a_decision"
	skipNoFacts     = "no_facts"
	skipEngineError = "engine_error"
)

// eachRecord calls fn for every line of the log, with the error of a line that
// is not a record.
func eachRecord(path string, fn func(line int, rec audit.Record, err error)) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open log: %w", err)
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReader(f)
	for line := 1; ; line++ {
		data, err := r.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read log: %w", err)
		}
		if len(bytes.TrimSpace(data)) != 0 {
			var rec audit.Record
			decodeErr := json.Unmarshal(data, &rec)
			fn(line, rec, decodeErr)
		}
		if err != nil {
			return nil
		}
	}
}

// skipReason returns "" for a decision of the mcp host that carries its facts.
func skipReason(rec audit.Record) string {
	switch {
	case rec.Host != hostMCP:
		return skipOtherHost
	case rec.Record != "" && rec.Record != recordDecision:
		return skipNotDecision
	case rec.Input == nil || rec.Snapshot == nil:
		return skipNoFacts
	// The analysis failed, so no policy decided.
	case rec.Code == "engine_error":
		return skipEngineError
	}
	return ""
}

type verdict struct {
	Decision  hook.Decision `json:"decision"`
	Mode      string        `json:"mode"`
	Source    string        `json:"source"`
	Code      string        `json:"code"`
	MatchedBy string        `json:"matched_by"`
	CostSat   int64         `json:"cost_sat"`
}

func recordedVerdict(rec audit.Record) verdict {
	return verdict{
		Decision: hook.Decision(rec.Decision), Mode: rec.Mode,
		Source: strings.TrimPrefix(rec.Source, rec.Mode+":"),
		Code:   rec.Code, MatchedBy: rec.MatchedBy, CostSat: rec.CostSat,
	}
}

// judge decides facts as the hook does.
func judge(cfg *rules.Config, f mcppolicy.Facts, override bool) verdict {
	resp := finalizeForMCP(mcpResult(mcppolicy.Judge(cfg.MCP, f)))
	return verdict{
		Decision: resp.Decision, Mode: mcppolicy.ModeOf(cfg.MCP, cfg.Mode, override, f),
		Source: resp.Source, Code: resp.Code, MatchedBy: resp.MatchedBy, CostSat: resp.CostSat,
	}
}

type replayProblem struct {
	Line       int      `json:"line"`
	DecisionID string   `json:"decision_id,omitempty"`
	Problem    string   `json:"problem,omitempty"`
	Recorded   *verdict `json:"recorded,omitempty"`
	Replayed   *verdict `json:"replayed,omitempty"`
}

type replayReport struct {
	Replayed     int             `json:"replayed"`
	Skipped      map[string]int  `json:"skipped"`
	Mismatches   []replayProblem `json:"mismatches"`
	Unverifiable []replayProblem `json:"unverifiable"`
}

// runReplay decides every recorded call again under the policy it was decided
// under. It returns 0 only if every decision could be checked and was the same.
func runReplay(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	log := fs.String("log", "", "audit log to replay")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *log == "" {
		fmt.Fprintln(os.Stderr, "policygate replay: --log is required")
		return 2
	}
	report := replayReport{Skipped: map[string]int{}, Mismatches: []replayProblem{}, Unverifiable: []replayProblem{}}
	policies := map[string]*rules.Config{}
	err := eachRecord(*log, func(line int, rec audit.Record, decodeErr error) {
		problem := replayProblem{Line: line, DecisionID: rec.DecisionID}
		unverifiable := func(err error) {
			problem.Problem = err.Error()
			report.Unverifiable = append(report.Unverifiable, problem)
		}
		if decodeErr != nil {
			unverifiable(decodeErr)
			return
		}
		if why := skipReason(rec); why != "" {
			report.Skipped[why]++
			return
		}
		cfg, ok := policies[rec.PolicyHash]
		if !ok {
			data, err := audit.LoadConfigCopy(*log, rec.PolicyHash)
			if err == nil {
				cfg, err = parseMCPConfig(rec.PolicyHash, data)
			}
			if err != nil {
				unverifiable(err)
				return
			}
			policies[rec.PolicyHash] = cfg
		}
		facts, err := mcppolicy.DecodeFacts(rec.ToolName, rec.Input, rec.Snapshot)
		if err != nil {
			unverifiable(err)
			return
		}
		report.Replayed++
		recorded := recordedVerdict(rec)
		replayed := judge(cfg, facts, false)
		// The record does not say whether the observe subcommand made the call.
		if replayed != recorded {
			if observed := judge(cfg, facts, true); observed == recorded {
				return
			}
			problem.Recorded, problem.Replayed = &recorded, &replayed
			report.Mismatches = append(report.Mismatches, problem)
		}
	})
	if err != nil {
		warnf("replay: %v", err)
		return 1
	}
	if !writeReport(stdout, report) || len(report.Mismatches)+len(report.Unverifiable) != 0 {
		return 1
	}
	return 0
}

type backtestChange struct {
	Line       int       `json:"line"`
	DecisionID string    `json:"decision_id,omitempty"`
	Time       time.Time `json:"time"`
	ToolName   string    `json:"tool_name"`
	Recorded   verdict   `json:"recorded"`
	Candidate  verdict   `json:"candidate"`
}

type backtestReport struct {
	Judged     int            `json:"judged"`
	Skipped    map[string]int `json:"skipped"`
	Unreadable []int          `json:"unreadable_lines"`
	ByDecision map[string]int `json:"by_decision"`
	ByCode     map[string]int `json:"by_code"`
	SpentSat   int64          `json:"spent_sat"`
	PaperSat   int64          `json:"paper_sat"`
	// EVMPermitted and EVMPaper sum by asset what the candidate allowed
	// commits to move, each operation once.
	EVMPermitted map[string]string `json:"evm_permitted"`
	EVMPaper     map[string]string `json:"evm_paper"`
	Changed      []backtestChange  `json:"changed"`
}

// spend is what the candidate allowed for one payment hash.
type spend struct {
	at      time.Time
	session string
	cost    int64
}

// ledger holds the spends by payment hash: a repeated call for a hash replaces
// its entry, as the server does not count a hold against its own retry.
type ledger map[string]spend

// sums returns what counts against the budgets of a call, its own hash left out.
func (l ledger) sums(at time.Time, session, hash string) (inSession, daily int64) {
	for other, s := range l {
		if other == hash {
			continue
		}
		if s.session == session {
			inSession += s.cost
		}
		if s.at.After(at.Add(-24 * time.Hour)) {
			daily += s.cost
		}
	}
	return inSession, daily
}

// withSums replaces the recorded sums with those of the candidate. A sum that
// the record lacks stays missing, and holds are part of the ledger.
func withSums(s mcppolicy.Snapshot, inSession, daily int64) mcppolicy.Snapshot {
	if s.Spent == nil {
		return s
	}
	spent := *s.Spent
	replace := func(v *int64, with int64) *int64 {
		if v == nil || *v < 0 {
			return v
		}
		return &with
	}
	spent.SessionSat = replace(spent.SessionSat, inSession)
	spent.DailySat = replace(spent.DailySat, daily)
	spent.HeldSat = replace(spent.HeldSat, 0)
	s.Spent = &spent
	return s
}

// runBacktest runs the recorded calls in order against another policy. The
// budgets count only what that policy allowed within the log; a call that it
// allows counts with its full reserve, whether or not it ran.
func runBacktest(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("backtest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	log := fs.String("log", "", "audit log to run")
	candidate := fs.String("config", "", "candidate policy")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *log == "" || *candidate == "" {
		fmt.Fprintln(os.Stderr, "policygate backtest: --log and --config are required")
		return 2
	}
	data, err := os.ReadFile(*candidate)
	if err != nil {
		warnf("backtest: %v", err)
		return 1
	}
	cfg, err := parseMCPConfig(*candidate, data)
	if err != nil {
		warnf("backtest: %v", err)
		return 1
	}

	report := backtestReport{
		Skipped: map[string]int{}, Unreadable: []int{}, Changed: []backtestChange{},
		ByDecision: map[string]int{}, ByCode: map[string]int{},
	}
	funds, paper := ledger{}, ledger{}
	permits, paperPermits := permitLedger{}, permitLedger{}
	err = eachRecord(*log, func(line int, rec audit.Record, decodeErr error) {
		if decodeErr != nil {
			report.Unreadable = append(report.Unreadable, line)
			return
		}
		if why := skipReason(rec); why != "" {
			report.Skipped[why]++
			return
		}
		facts, err := mcppolicy.DecodeFacts(rec.ToolName, rec.Input, rec.Snapshot)
		if err != nil {
			report.Unreadable = append(report.Unreadable, line)
			return
		}
		book, permitted := funds, permits
		if mcppolicy.ModeOf(cfg.MCP, cfg.Mode, false, facts) == "paper" {
			book, permitted = paper, paperPermits
		}
		hash := ""
		if i := facts.Snapshot.Invoice; i != nil && i.PaymentHash != nil {
			hash = *i.PaymentHash
		}
		inSession, daily := book.sums(rec.Time, rec.Session, hash)
		facts.Snapshot = withSums(facts.Snapshot, inSession, daily)
		facts = facts.WithEVMSpent(permitted.daily(rec.Time, operationOf(facts)))
		got := judge(cfg, facts, false)

		report.Judged++
		report.ByDecision[string(got.Decision)]++
		report.ByCode[codeName(got.Code)]++
		if got.Decision == hook.DecisionAllow && got.CostSat > 0 {
			total := &report.SpentSat
			if got.Mode == "paper" {
				total = &report.PaperSat
			}
			*total += got.CostSat - book[hash].cost
			book[hash] = spend{at: rec.Time, session: rec.Session, cost: got.CostSat}
		}
		if operation, amounts, ok := facts.Permits(); ok && got.Decision == hook.DecisionAllow {
			permitted[operation] = permit{at: rec.Time, amounts: amounts}
		}
		was := recordedVerdict(rec)
		if was.Decision != got.Decision || was.Code != got.Code || was.CostSat != got.CostSat || was.Mode != got.Mode {
			report.Changed = append(report.Changed, backtestChange{
				Line: line, DecisionID: rec.DecisionID, Time: rec.Time, ToolName: rec.ToolName,
				Recorded: was, Candidate: got,
			})
		}
	})
	if err != nil {
		warnf("backtest: %v", err)
		return 1
	}
	report.EVMPermitted, report.EVMPaper = permits.total(), paperPermits.total()
	if !writeReport(stdout, report) || len(report.Unreadable) != 0 {
		return 1
	}
	return 0
}

// codeName names the empty code of an allow, so that it can be a key.
func codeName(code string) string {
	if code == "" {
		return "none"
	}
	return code
}

type logReport struct {
	SizeBytes int64 `json:"size_bytes"`
	// Records counts the lines by kind: decision, intent, outcome, other for
	// another host, and unreadable.
	Records map[string]int `json:"records"`
	// The totals below count MCP decisions, except ByStatus.
	ByTool     map[string]int `json:"by_tool"`
	ByDecision map[string]int `json:"by_decision"`
	ByCode     map[string]int `json:"by_code"`
	ByDay      map[string]int `json:"by_day"`
	// ByStatus counts outcome records.
	ByStatus map[string]int `json:"by_status"`
	// ByCallClass counts the calls of the batches that were judged.
	ByCallClass map[string]int `json:"by_call_class"`
	// EVMPermitted sums by asset what commits were allowed to move outside
	// paper mode, each operation once.
	EVMPermitted map[string]string `json:"evm_permitted"`
}

// runReport totals the log.
func runReport(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	log := fs.String("log", "", "audit log to total")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *log == "" {
		fmt.Fprintln(os.Stderr, "policygate report: --log is required")
		return 2
	}
	info, err := os.Stat(*log)
	if err != nil {
		warnf("report: %v", err)
		return 1
	}
	report := logReport{
		SizeBytes: info.Size(), Records: map[string]int{}, ByTool: map[string]int{},
		ByDecision: map[string]int{}, ByCode: map[string]int{}, ByDay: map[string]int{}, ByStatus: map[string]int{},
		ByCallClass: map[string]int{},
	}
	permits := permitLedger{}
	err = eachRecord(*log, func(_ int, rec audit.Record, decodeErr error) {
		switch {
		case decodeErr != nil:
			report.Records["unreadable"]++
		case rec.Host != hostMCP:
			report.Records["other"]++
		case rec.Record == recordIntent:
			report.Records[recordIntent]++
		case rec.Record == recordOutcome:
			report.Records[recordOutcome]++
			report.ByStatus[rec.Status]++
		default:
			report.Records[recordDecision]++
			report.ByTool[rec.ToolName]++
			report.ByDecision[rec.Decision]++
			report.ByCode[codeName(rec.Code)]++
			report.ByDay[rec.Time.UTC().Format(time.DateOnly)]++
			// A record without facts that can be read adds nothing here.
			facts, err := mcppolicy.DecodeFacts(rec.ToolName, rec.Input, rec.Snapshot)
			if err != nil {
				return
			}
			for _, call := range facts.Input.Calls {
				report.ByCallClass[call.Class]++
			}
			if operation, amounts, ok := facts.Permits(); ok && rec.Decision == string(hook.DecisionAllow) && rec.Mode != "paper" {
				permits[operation] = permit{at: rec.Time, amounts: amounts}
			}
		}
	})
	if err != nil {
		warnf("report: %v", err)
		return 1
	}
	report.EVMPermitted = permits.total()
	if !writeReport(stdout, report) {
		return 1
	}
	return 0
}

func writeReport(w io.Writer, report any) bool {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		warnf("write report: %v", err)
		return false
	}
	return true
}
