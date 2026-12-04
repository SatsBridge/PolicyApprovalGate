package mcppolicy

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

// The sources of a decision.
const (
	sourcePolicyError = "policy_error"
	sourceTable       = "mcp.table"
	sourceInput       = "mcp.input"
	sourceInvariant   = "mcp.invariant"
	sourceLimit       = "mcp.limit"
	sourceAsk         = "mcp.ask"
	sourceAllow       = "mcp.allow"
)

// Request is one tool call as the server describes it.
type Request struct {
	// Tool is the full name, prefix included.
	Tool     string
	Args     json.RawMessage
	Snapshot json.RawMessage
}

// Result is the decision about a request.
type Result struct {
	Decision  hook.Decision
	Source    string
	Code      string
	MatchedBy string
	Reason    string
	// CostSat is what a spend reserves from the budgets.
	CostSat int64
	// EVMSpend is what a commit that signs permits to move, by asset, in base
	// units. The server holds it against the daily budgets.
	EVMSpend map[string]string
	// Approval is set on a question, and Granted on the allow that a user's
	// agreement made of it.
	Approval *Approval
	Granted  bool
	Kind     Kind
}

// Snapshot is the state the server read before it asked. Pointers tell a
// missing field from a zero one.
type Snapshot struct {
	// Unreadable marks a snapshot that could not be decoded.
	Unreadable bool `json:"unreadable,omitempty"`
	// Now is the time of the server in milliseconds since 1970. Only a swap
	// reads it.
	Now       *int64  `json:"now,omitempty"`
	NodeChain *string `json:"node_chain,omitempty"`
	// Invoice describes the invoice to pay: for commit, the fee invoice.
	Invoice        *SnapshotInvoice `json:"invoice,omitempty"`
	OutgoingStatus *string          `json:"outgoing_status,omitempty"`
	Batch          *SnapshotBatch   `json:"batch,omitempty"`
	Spent          *Spent           `json:"spent,omitempty"`
	EVM            *SnapshotEVM     `json:"evm,omitempty"`
	// Approved is the digest of the operation that the user agreed to. The
	// server sets it from the answer of the client, never from an argument.
	Approved *string `json:"approved,omitempty"`
	// Tools lists the tools the server registers, without the prefix. An empty
	// list differs from no list, so it is never omitted.
	Tools []string `json:"tools"`
}

// SnapshotInvoice is what the node says about an invoice.
type SnapshotInvoice struct {
	Chain       *string `json:"chain,omitempty"`
	AmountMsat  *int64  `json:"amount_msat,omitempty"`
	PaymentHash *string `json:"payment_hash,omitempty"`
}

// SnapshotBatch describes the prepared batch of a commit.
type SnapshotBatch struct {
	FeePaid *bool `json:"fee_paid,omitempty"`
}

// Spent holds the sums that count against the budgets.
type Spent struct {
	SessionSat *int64 `json:"session_sat,omitempty"`
	DailySat   *int64 `json:"daily_sat,omitempty"`
	HeldSat    *int64 `json:"held_sat,omitempty"`
}

func readSnapshot(raw json.RawMessage) (Snapshot, error) {
	var s Snapshot
	if len(raw) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return Snapshot{}, fmt.Errorf("decode snapshot: %w", err)
	}
	if s.Unreadable {
		return Snapshot{}, fmt.Errorf("the snapshot is marked unreadable")
	}
	return s, nil
}

// Evaluate decides one request under a valid configuration. The first deny
// ends the evaluation.
func Evaluate(c *Config, r Request) Result {
	return Judge(c, c.Facts(r))
}

// Judge decides a call from its facts alone.
func Judge(c *Config, f Facts) Result {
	s := f.Snapshot
	name, prefixed := strings.CutPrefix(f.Tool, c.ToolPrefix)
	tool, listed := c.Tools[name]
	listed = listed && prefixed

	if difference := c.toolListDifference(s.Tools); difference != "" {
		return unusable(f.Tool, listed && tool.Kind == KindRead, difference)
	}
	if !listed {
		return deny(sourceTable, "unknown_tool", fmt.Sprintf("no policy covers the tool %q", f.Tool))
	}

	var res Result
	switch {
	case s.Unreadable:
		res = invalidInput("the snapshot could not be read")
	case f.Input.Invalid != "":
		res = invalidInput(f.Input.Invalid)
	case name == toolPayInvoice:
		res = c.payInvoice(f.Input.AmountSat, s)
	case name == toolCommit:
		res = c.commit(tool, f.Input.Calls, s)
		if s.Batch != nil && s.Batch.FeePaid != nil && !*s.Batch.FeePaid {
			res.EVMSpend = permits(f.Input.Calls)
		}
	case name == toolDeployVault:
		res = c.deployVault(tool, f.Input.Calls, s)
	case name == toolPrepareBatch, name == toolPrepareSwap:
		res = c.prepareBatch(f.Input.Calls, s)
	case name == toolCreateInvoice, name == toolCreateOffer:
		res = receive(name, tool, f.Input.AmountSat)
	default:
		res = allow(fmt.Sprintf("%s tool", tool.Kind))
	}
	if res.Decision == hook.DecisionAsk {
		res = answer(name, f, res)
	}
	res.Kind = tool.Kind
	return res
}

// EvaluateBroken decides a call when the configuration cannot be used. Read
// tools still run, but only if the tool table in data says which those are.
func EvaluateBroken(data []byte, toolName, reason string) Result {
	var file struct {
		MCP struct {
			ToolPrefix string `yaml:"tool_prefix"`
			Tools      map[string]struct {
				Kind Kind `yaml:"kind"`
			} `yaml:"tools"`
		} `yaml:"mcp"`
	}
	read := false
	if err := yaml.Unmarshal(data, &file); err == nil && strings.TrimSpace(file.MCP.ToolPrefix) != "" {
		if name, prefixed := strings.CutPrefix(toolName, file.MCP.ToolPrefix); prefixed {
			_, known := requiredKinds[name]
			read = !known && file.MCP.Tools[name].Kind == KindRead
		}
	}
	return unusable(toolName, read, reason)
}

func unusable(toolName string, read bool, reason string) Result {
	if read {
		res := allow("read tool; the policy configuration cannot be used: " + reason)
		res.Kind = KindRead
		return res
	}
	return deny(sourcePolicyError, sourcePolicyError, fmt.Sprintf("%q cannot run: the policy configuration cannot be used: %s", toolName, reason))
}

// toolListDifference compares the table with the tools the server registers.
// A snapshot without a list has nothing to compare.
func (c *Config) toolListDifference(registered []string) string {
	if registered == nil {
		return ""
	}
	present := make(map[string]bool, len(registered))
	for _, name := range registered {
		if _, ok := c.Tools[name]; !ok {
			return fmt.Sprintf("mcp.tools lacks the registered tool %q", name)
		}
		present[name] = true
	}
	if len(present) != len(c.Tools) {
		return "mcp.tools lists a tool that the server does not register"
	}
	return ""
}

// Mode reports how the server must apply the decision about r. global is the
// mode of the configuration file, and override is the observe subcommand.
//
// Paper is stricter than observe, so the subcommand does not replace it. A
// node is treated as mainnet unless it names a test chain.
func Mode(c *Config, global string, override bool, r Request) string {
	return ModeOf(c, global, override, c.Facts(r))
}

// ModeOf is Mode for a call that is already reduced to its facts.
func ModeOf(c *Config, global string, override bool, f Facts) string {
	s := f.Snapshot
	if s.Unreadable || c.toolListDifference(s.Tools) != "" {
		return modeEnforce
	}
	mode := global
	if name, ok := strings.CutPrefix(f.Tool, c.ToolPrefix); ok && c.Tools[name].Mode != "" {
		mode = c.Tools[name].Mode
	}
	if override && mode != modePaper {
		mode = modeObserve
	}
	if mode == modeObserve && !onTestChain(s.NodeChain) {
		return modeEnforce
	}
	return mode
}

func onTestChain(chain *string) bool {
	if chain == nil {
		return false
	}
	switch lower(*chain) {
	case "testnet", "testnet3", "testnet4", "signet", "regtest":
		return true
	}
	return false
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func (c *Config) payInvoice(requested *int64, s Snapshot) Result {
	if missing := s.missingSpendField(); missing != "" {
		return snapshotMissing(missing)
	}
	if s.OutgoingStatus == nil {
		return snapshotMissing("outgoing_status")
	}
	if res, ok := s.checkChain(); !ok {
		return res
	}
	stated := s.Invoice.AmountMsat
	if stated != nil && requested != nil {
		return invariantDeny("amount_override", "the invoice states its amount, so amountSat is not accepted")
	}
	amount, ok := satFromMsat(stated)
	if requested != nil {
		amount, ok = *requested, true
	}
	if !ok {
		return invariantDeny("amount_unknown", "the amount of the payment is not known")
	}
	cost := amount + c.LightningFeeReserve.on(amount)
	if status := lower(*s.OutgoingStatus); status != "none" && status != "failed" {
		return withCost(invariantDeny("duplicate_hash", fmt.Sprintf("this payment hash already has a payment with status %q", status)), cost)
	}
	if limit := *c.Limits.MaxPaymentSat; amount > limit {
		return withCost(overLimit("max_payment", "mcp.limits.max_payment_sat", limit, fmt.Sprintf("a payment of %d sat is over the limit for one payment", amount)), cost)
	}
	if res, ok := c.checkBudgets(s, cost); !ok {
		return res
	}
	if above := c.Limits.AskAboveSat; above != nil && amount > *above {
		return Result{
			Decision: hook.DecisionAsk, Source: sourceAsk, Code: "ask_above", CostSat: cost,
			MatchedBy: fmt.Sprintf("mcp.limits.ask_above_sat=%d", *above),
			Reason:    fmt.Sprintf("a payment of %d sat needs approval", amount),
		}
	}
	return withCost(allow("the payment is within the limits"), cost)
}

// commit signs a prepared batch and pays its fee. A repeated call after the fee
// was paid only fetches the receipt: it signs nothing, so it costs nothing, and
// neither a payment status nor the batch rules stand in its way.
func (c *Config) commit(tool Tool, calls []CallFact, s Snapshot) Result {
	cost, res, done := c.batchFee(toolCommit, tool, s)
	if done {
		return res
	}
	if res, ok := c.checkOperation(calls, s); !ok {
		return withCost(res, cost)
	}
	if res, ok := c.EVM.asks(calls); ok {
		return withCost(res, cost)
	}
	return withCost(allow("the batch and its fee are within the limits"), cost)
}

// batchFee judges the fee of a prepared operation for the tool name. done
// tells that res is the decision: a deny, or the allow of a repeated call whose
// fee is paid, which signs nothing and costs nothing.
func (c *Config) batchFee(name string, tool Tool, s Snapshot) (cost int64, res Result, done bool) {
	if missing := s.missingSpendField(); missing != "" {
		return 0, snapshotMissing(missing), true
	}
	if s.Batch == nil || s.Batch.FeePaid == nil {
		return 0, snapshotMissing("batch.fee_paid"), true
	}
	if res, ok := s.checkChain(); !ok {
		return 0, res, true
	}
	fee, ok := satFromMsat(s.Invoice.AmountMsat)
	if !ok {
		return 0, invariantDeny("amount_unknown", "the fee of the batch is not known"), true
	}
	if *s.Batch.FeePaid {
		return 0, allow("the fee of this batch is already paid"), true
	}
	cost = fee + c.LightningFeeReserve.on(fee)
	if limit := *tool.MaxFeeSat; fee > limit {
		return cost, withCost(overLimit("max_fee", "mcp.tools."+name+".max_fee_sat", limit, fmt.Sprintf("a batch fee of %d sat is over the limit", fee)), cost), true
	}
	if res, ok := c.checkBudgets(s, cost); !ok {
		return cost, res, true
	}
	return cost, Result{}, false
}

// receive judges a tool that asks others to pay: a large incoming payment can
// make the node buy liquidity.
func receive(name string, tool Tool, amount *int64) Result {
	field := "mcp.tools." + name
	if amount == nil {
		if tool.RequireAmount {
			res := deny(sourceLimit, "amount_required", "the policy requires amountSat")
			res.MatchedBy = field + ".require_amount=true"
			return res
		}
		return allow("no amount to limit")
	}
	if limit := *tool.MaxAmountSat; *amount > limit {
		return overLimit("max_amount", field+".max_amount_sat", limit, fmt.Sprintf("an amount of %d sat is over the limit", *amount))
	}
	return allow("the amount is within the limit")
}

// checkBudgets counts held sums against both budgets, next to what was spent.
func (c *Config) checkBudgets(s Snapshot, cost int64) (Result, bool) {
	for _, budget := range []struct {
		code, field  string
		spent, limit int64
	}{
		{"session_budget", "mcp.limits.session_budget_sat", *s.Spent.SessionSat, *c.Limits.SessionBudgetSat},
		{"daily_budget", "mcp.limits.daily_budget_sat", *s.Spent.DailySat, *c.Limits.DailyBudgetSat},
	} {
		if total := budget.spent + *s.Spent.HeldSat + cost; total > budget.limit {
			return withCost(overLimit(budget.code, budget.field, budget.limit,
				fmt.Sprintf("this spend would bring the total to %d sat", total)), cost), false
		}
	}
	return Result{}, true
}

// on rounds the proportional part up, so that the reserve never falls short.
func (r *FeeReserve) on(amount int64) int64 {
	part := amount%ppmScale**r.PPM + ppmScale - 1
	return *r.BaseSat + amount/ppmScale**r.PPM + part/ppmScale
}

// missingSpendField names the first field that every spend needs and the
// snapshot lacks or holds an impossible value for.
func (s Snapshot) missingSpendField() string {
	switch {
	case s.NodeChain == nil || lower(*s.NodeChain) == "":
		return "node_chain"
	case s.Invoice == nil || s.Invoice.Chain == nil:
		return "invoice.chain"
	case s.Invoice.PaymentHash == nil || !isHash(lower(*s.Invoice.PaymentHash)):
		return "invoice.payment_hash"
	case s.Spent == nil || !isSum(s.Spent.SessionSat):
		return "spent.session_sat"
	case !isSum(s.Spent.DailySat):
		return "spent.daily_sat"
	case !isSum(s.Spent.HeldSat):
		return "spent.held_sat"
	}
	return ""
}

func (s Snapshot) checkChain() (Result, bool) {
	invoice, node := lower(*s.Invoice.Chain), lower(*s.NodeChain)
	if invoice != node {
		return invariantDeny("chain_mismatch", fmt.Sprintf("the invoice is for %q and the node is on %q", invoice, node)), false
	}
	return Result{}, true
}

func isSum(v *int64) bool { return v != nil && *v >= 0 && *v <= maxSat }

func isHash(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// satFromMsat rounds up. It reports false for an amount that is missing or
// cannot be paid.
func satFromMsat(msat *int64) (int64, bool) {
	if msat == nil || *msat <= 0 || *msat > maxSat*1000 {
		return 0, false
	}
	return (*msat + 999) / 1000, true
}

// readArgs decodes the arguments and refuses any name but the known ones.
// Names are compared exactly, which encoding/json does not do for a struct.
func readArgs(raw json.RawMessage, known ...string) (map[string]json.RawMessage, error) {
	var args map[string]json.RawMessage
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("the arguments must be a JSON object")
	}
	allowed := make(map[string]bool, len(known))
	for _, name := range known {
		allowed[name] = true
	}
	for name := range args {
		if !allowed[name] {
			return nil, fmt.Errorf("the arguments hold a name that this tool does not take")
		}
	}
	return args, nil
}

// readAmount returns nil for an argument that is absent or null.
func readAmount(args map[string]json.RawMessage, name string) (*int64, error) {
	raw, ok := args[name]
	if !ok {
		return nil, nil
	}
	var v *int64
	if err := json.Unmarshal(raw, &v); err != nil || (v != nil && (*v <= 0 || *v > maxSat)) {
		return nil, fmt.Errorf("%s must be a positive whole number of satoshis", name)
	}
	return v, nil
}

// checkInvoice refuses an invoice that is empty or that mixes cases, which
// bech32 does not allow.
func checkInvoice(raw json.RawMessage) error {
	var invoice string
	if err := json.Unmarshal(raw, &invoice); err != nil {
		return fmt.Errorf("invoice must be a string")
	}
	invoice = strings.TrimSpace(invoice)
	const scheme = "lightning:"
	if len(invoice) >= len(scheme) && strings.EqualFold(invoice[:len(scheme)], scheme) {
		invoice = invoice[len(scheme):]
	}
	if invoice == "" {
		return fmt.Errorf("invoice is empty")
	}
	if invoice != strings.ToLower(invoice) && invoice != strings.ToUpper(invoice) {
		return fmt.Errorf("invoice mixes upper and lower case")
	}
	return nil
}

func deny(source, code, reason string) Result {
	return Result{Decision: hook.DecisionDeny, Source: source, Code: code, Reason: reason}
}

func allow(reason string) Result {
	return Result{Decision: hook.DecisionAllow, Source: sourceAllow, Reason: reason}
}

func invalidInput(reason string) Result { return deny(sourceInput, "invalid_input", reason) }

func invariantDeny(code, reason string) Result { return deny(sourceInvariant, code, reason) }

func snapshotMissing(field string) Result {
	return invariantDeny("snapshot_missing", "the snapshot lacks a usable "+field)
}

func overLimit(code, field string, limit int64, reason string) Result {
	res := deny(sourceLimit, code, reason)
	res.MatchedBy = fmt.Sprintf("%s=%d", field, limit)
	return res
}

func withCost(res Result, cost int64) Result {
	res.CostSat = cost
	return res
}
