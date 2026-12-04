// Package mcppolicy decides MCP tool calls. Its functions are pure: they read
// the policy, the tool call and the state snapshot that came with it.
package mcppolicy

import (
	"fmt"
	"slices"
	"strings"
)

// maxSat is the number of satoshis that can ever exist. Every amount, limit
// and sum is held below it, so that adding a few of them cannot overflow.
const maxSat = 21_000_000 * 100_000_000

const ppmScale = 1_000_000

// Kind is what a tool can do.
type Kind string

const (
	// KindRead changes and signs nothing.
	KindRead Kind = "read"
	// KindWrite creates an invoice or a plan, or signs a login.
	KindWrite Kind = "write"
	// KindSpend moves funds.
	KindSpend Kind = "spend"
)

const (
	toolPayInvoice    = "pay_invoice"
	toolCommit        = "commit"
	toolCreateInvoice = "create_invoice"
	toolCreateOffer   = "create_offer"
	toolPrepareBatch  = "prepare_batch"
	toolPrepareSwap   = "prepare_swap"
	toolDeployVault   = "deploy_vault"
)

// The modes a decision can be made under.
const (
	modeEnforce = "enforce"
	modeObserve = "observe"
	modePaper   = "paper"
)

// requiredKinds holds the tools whose effects are known here. A policy cannot
// rename a spend into something the invariants do not look at, or a signature
// into a read.
var requiredKinds = map[string]Kind{
	toolPayInvoice:      KindSpend,
	toolCommit:          KindSpend,
	toolDeployVault:     KindSpend,
	toolCreateInvoice:   KindWrite,
	toolCreateOffer:     KindWrite,
	toolPrepareBatch:    KindWrite,
	toolPrepareSwap:     KindWrite,
	"vault_status":      KindWrite,
	"get_vault_balance": KindWrite,
	"get_receipts":      KindWrite,
}

// Config is the mcp section of a policy. Nothing in it has a default: a limit
// that is left out is an error rather than no limit.
type Config struct {
	ToolPrefix string `yaml:"tool_prefix"`
	// AuditReads records allowed read calls too.
	AuditReads          bool            `yaml:"audit_reads"`
	Limits              *Limits         `yaml:"limits"`
	LightningFeeReserve *FeeReserve     `yaml:"lightning_fee_reserve"`
	Tools               map[string]Tool `yaml:"tools"`
	EVM                 *EVM            `yaml:"evm"`
}

// Limits bounds what the spend tools may move.
type Limits struct {
	MaxPaymentSat    *int64 `yaml:"max_payment_sat"`
	SessionBudgetSat *int64 `yaml:"session_budget_sat"`
	DailyBudgetSat   *int64 `yaml:"daily_budget_sat"`
	AskAboveSat      *int64 `yaml:"ask_above_sat,omitempty"`
}

// FeeReserve is what a spend sets aside for Lightning routing.
type FeeReserve struct {
	BaseSat *int64 `yaml:"base_sat"`
	PPM     *int64 `yaml:"ppm"`
}

// Tool is one entry of the tool table, named without the prefix.
type Tool struct {
	Kind          Kind   `yaml:"kind"`
	Mode          string `yaml:"mode,omitempty"`
	MaxFeeSat     *int64 `yaml:"max_fee_sat,omitempty"`
	MaxAmountSat  *int64 `yaml:"max_amount_sat,omitempty"`
	RequireAmount bool   `yaml:"require_amount,omitempty"`
}

// CheckNumbers refuses a fraction anywhere in a generically decoded section.
// The YAML decoder would otherwise cut it down to a whole number.
func CheckNumbers(section any) error {
	switch v := section.(type) {
	case float32, float64:
		return fmt.Errorf("mcp: cannot unmarshal the fraction %v: want a whole number", v)
	case map[string]any:
		for _, child := range v {
			if err := CheckNumbers(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := CheckNumbers(child); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate reports everything that is wrong with the section.
func (c *Config) Validate() []string {
	var errs []string
	fail := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	number := func(field string, v *int64, highest int64) {
		switch {
		case v == nil:
			fail("%s: is required", field)
		case *v < 0 || *v > highest:
			fail("%s: must be between 0 and %d", field, highest)
		}
	}

	if strings.TrimSpace(c.ToolPrefix) == "" {
		fail("mcp.tool_prefix: is required")
	}
	limits := Limits{}
	if c.Limits != nil {
		limits = *c.Limits
	}
	number("mcp.limits.max_payment_sat", limits.MaxPaymentSat, maxSat)
	number("mcp.limits.session_budget_sat", limits.SessionBudgetSat, maxSat)
	number("mcp.limits.daily_budget_sat", limits.DailyBudgetSat, maxSat)
	if limits.AskAboveSat != nil {
		number("mcp.limits.ask_above_sat", limits.AskAboveSat, maxSat)
	}
	if r := c.LightningFeeReserve; r == nil {
		fail("mcp.lightning_fee_reserve: is required")
	} else {
		number("mcp.lightning_fee_reserve.base_sat", r.BaseSat, maxSat)
		number("mcp.lightning_fee_reserve.ppm", r.PPM, ppmScale)
	}
	if c.Tools == nil {
		fail("mcp.tools: is required")
	}
	c.EVM.validate(fail)

	names := make([]string, 0, len(c.Tools))
	for name := range c.Tools {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		tool, field := c.Tools[name], "mcp.tools."+name
		required, known := requiredKinds[name]
		switch {
		case tool.Kind != KindRead && tool.Kind != KindWrite && tool.Kind != KindSpend:
			fail("%s.kind: invalid value %q (want read, write, or spend)", field, tool.Kind)
		case known && tool.Kind != required:
			fail("%s.kind: must be %s", field, required)
		case !known && tool.Kind == KindSpend:
			fail("%s.kind: no spend rules exist for this tool", field)
		}
		switch tool.Mode {
		case "", modeEnforce, modeObserve, modePaper:
		default:
			fail("%s.mode: invalid value %q (want enforce, observe, or paper)", field, tool.Mode)
		}
		ceiling := func(key string, v *int64, applies bool) {
			switch {
			case applies:
				number(field+"."+key, v, maxSat)
			case v != nil:
				fail("%s.%s: does not apply to this tool", field, key)
			}
		}
		receives := name == toolCreateInvoice || name == toolCreateOffer
		ceiling("max_fee_sat", tool.MaxFeeSat, name == toolCommit || name == toolDeployVault)
		ceiling("max_amount_sat", tool.MaxAmountSat, receives)
		if tool.RequireAmount && !receives {
			fail("%s.require_amount: does not apply to this tool", field)
		}
	}
	return errs
}
