package rules

import (
	"strings"
	"testing"
)

const mcpYAML = `config_version: 1
mode: paper
audit:
  command_mode: hash
mcp:
  tool_prefix: mcp__firebird__
  audit_reads: false
  limits: {max_payment_sat: 100, session_budget_sat: 300, daily_budget_sat: 1000}
  lightning_fee_reserve: {base_sat: 5, ppm: 10000}
  tools:
    get_info: {kind: read}
    pay_invoice: {kind: spend}
  evm:
    recipients: []
    contracts: []
    allow_raw_calls: false
    assets: {}
    gas_caps: {call_gas_limit: 0, verification_gas_limit: 0, pre_verification_gas: 0, max_fee_per_gas: 0, max_priority_fee_per_gas: 0, paymaster_verification_gas_limit: 0, paymaster_post_op_gas_limit: 0}
`

func TestMCPSection(t *testing.T) {
	cfg, warnings, err := ParseWithWarnings([]byte(mcpYAML))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(warnings) != 0 || cfg.Mode != "paper" || cfg.MCP == nil || cfg.MCP.ToolPrefix != "mcp__firebird__" ||
		len(cfg.MCP.Tools) != 2 || *cfg.MCP.Limits.DailyBudgetSat != 1000 {
		t.Errorf("config = %+v, warnings %v", cfg.MCP, warnings)
	}
}

func TestBuiltInPolicyHasNoMCPSection(t *testing.T) {
	cfg, err := Default()
	if err != nil {
		t.Fatalf("Default(): %v", err)
	}
	if cfg.MCP != nil {
		t.Errorf("MCP = %+v, want none", cfg.MCP)
	}
}

func TestMCPSectionIsStrict(t *testing.T) {
	for name, tc := range map[string]struct{ old, new, want string }{
		"unknown section key": {"audit_reads: false", "audit_read: false", "audit_read"},
		"unknown limit":       {"max_payment_sat: 100", "max_payment_sat: 100, max_sat: 1", "max_sat"},
		"unknown reserve key": {"ppm: 10000", "ppm: 10000, percent: 1", "percent"},
		"unknown tool key":    {"kind: spend", "kind: spend, limit: 1", "limit"},
		"text for a number":   {"max_payment_sat: 100", "max_payment_sat: '100'", "cannot unmarshal"},
		"fraction":            {"ppm: 10000", "ppm: 0.5", "cannot unmarshal"},
		"whole fraction":      {"max_payment_sat: 100", "max_payment_sat: 100.9", "cannot unmarshal"},
		"duplicate tool":      {"get_info: {kind: read}", "pay_invoice: {kind: spend}", "already defined"},
		"invalid value":       {"daily_budget_sat: 1000", "daily_budget_sat: -1", "mcp.limits.daily_budget_sat"},
		"invalid mode":        {"mode: paper", "mode: dry", "mode: invalid value"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(strings.Replace(mcpYAML, tc.old, tc.new, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want one naming %q", err, tc.want)
			}
		})
	}
}

// An MCP policy runs no shell analysis, so emptying the shell rules is no loss
// worth a warning. Any shell rule left in the file brings the warning back.
func TestMCPOnlyConfigMissesNoDefaultRules(t *testing.T) {
	empty := "deny: []\nsensitive_paths: {patterns: []}\nprotected_paths: {patterns: []}\n"
	for name, tc := range map[string]struct {
		yaml    string
		missing bool
	}{
		"section only":    {mcpYAML, false},
		"emptied rules":   {mcpYAML + empty, false},
		"own shell rule":  {mcpYAML + "deny: [{pattern: x, reason: y}]\n", true},
		"emptied, no mcp": {empty, true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			missing, err := cfg.MissingDefaultRules()
			if err != nil || (len(missing) > 0) != tc.missing {
				t.Errorf("missing = %v, error %v, want missing %v", missing, err, tc.missing)
			}
		})
	}
}

func TestUpgradeKeepsTheMCPSection(t *testing.T) {
	out, _, err := Upgrade([]byte(mcpYAML))
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	cfg, err := Parse(out)
	if err != nil || cfg.MCP == nil || len(cfg.MCP.Tools) != 2 {
		t.Errorf("upgraded config = %v, error %v", cfg, err)
	}
	out, _, err = Upgrade([]byte("config_version: 1\n"))
	if err != nil || strings.Contains(string(out), "mcp:") {
		t.Errorf("upgrade added an mcp section: %v", err)
	}
}
