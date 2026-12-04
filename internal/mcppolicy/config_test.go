package mcppolicy

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const testConfig = `
tool_prefix: mcp__firebird__
limits:
  max_payment_sat: 100
  session_budget_sat: 300
  daily_budget_sat: 1000
lightning_fee_reserve: {base_sat: 5, ppm: 10000}
tools:
  get_info: {kind: read}
  pay_invoice: {kind: spend}
  commit: {kind: spend, max_fee_sat: 100}
  create_invoice: {kind: write, max_amount_sat: 5000, require_amount: true}
  create_offer: {kind: write, max_amount_sat: 5000}
  prepare_batch: {kind: write}
  vault_status: {kind: write}
  get_vault_balance: {kind: write}
  get_receipts: {kind: write}
evm:
  recipients: ["0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
  contracts: ["0xcccccccccccccccccccccccccccccccccccccccc"]
  allow_raw_calls: false
  assets:
    native: {max_batch: "1000", max_daily: "3000"}
    "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb": {max_batch: "100", max_daily: "150"}
  gas_caps:
    call_gas_limit: 5000000
    verification_gas_limit: 5000000
    pre_verification_gas: 600000
    max_fee_per_gas: 50000000000
    max_priority_fee_per_gas: 10000000000
    paymaster_verification_gas_limit: 500000
    paymaster_post_op_gas_limit: 500000
`

func loadTestConfig(t testing.TB, replace ...string) *Config {
	t.Helper()
	var cfg Config
	text := strings.NewReplacer(replace...).Replace(testConfig)
	if err := yaml.Unmarshal([]byte(text), &cfg); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	return &cfg
}

func TestValidateAcceptsTheTestConfig(t *testing.T) {
	if errs := loadTestConfig(t).Validate(); len(errs) != 0 {
		t.Errorf("Validate() = %v, want none", errs)
	}
}

func TestValidateAcceptsAnEmptyToolTable(t *testing.T) {
	cfg := loadTestConfig(t)
	cfg.Tools = map[string]Tool{}
	if errs := cfg.Validate(); len(errs) != 0 {
		t.Errorf("Validate() = %v, want none", errs)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"no prefix", "tool_prefix: mcp__firebird__", "tool_prefix: ''", "tool_prefix"},
		{"blank prefix", "tool_prefix: mcp__firebird__", "tool_prefix: '  '", "tool_prefix"},
		{"no payment limit", "max_payment_sat: 100\n", "\n", "max_payment_sat"},
		{"no session budget", "session_budget_sat: 300", "", "session_budget_sat"},
		{"no daily budget", "daily_budget_sat: 1000", "", "daily_budget_sat"},
		{"negative limit", "daily_budget_sat: 1000", "daily_budget_sat: -1", "daily_budget_sat"},
		{"huge limit", "daily_budget_sat: 1000", "daily_budget_sat: 9000000000000000000", "daily_budget_sat"},
		{"negative ask", "max_payment_sat: 100", "max_payment_sat: 100\n  ask_above_sat: -1", "ask_above_sat"},
		{"no reserve", "lightning_fee_reserve: {base_sat: 5, ppm: 10000}", "", "lightning_fee_reserve"},
		{"no reserve base", "base_sat: 5, ", "", "base_sat"},
		{"no reserve ppm", ", ppm: 10000", "", "ppm"},
		{"huge ppm", "ppm: 10000", "ppm: 1000001", "ppm"},
		{"unknown kind", "get_info: {kind: read}", "get_info: {kind: free}", "get_info.kind"},
		{"no kind", "get_info: {kind: read}", "get_info: {}", "get_info.kind"},
		{"unknown tool mode", "get_info: {kind: read}", "get_info: {kind: read, mode: off}", "get_info.mode"},
		{"spend as read", "pay_invoice: {kind: spend}", "pay_invoice: {kind: read}", "pay_invoice.kind"},
		{"commit as write", "commit: {kind: spend,", "commit: {kind: write,", "commit.kind"},
		{"other spend", "get_info: {kind: read}", "get_info: {kind: spend}", "get_info.kind"},
		{"signing tool as read", "vault_status: {kind: write}", "vault_status: {kind: read}", "vault_status.kind"},
		{"no commit fee ceiling", ", max_fee_sat: 100", "", "commit.max_fee_sat"},
		{"no invoice ceiling", "kind: write, max_amount_sat: 5000, require_amount: true", "kind: write", "create_invoice.max_amount_sat"},
		{"no offer ceiling", "create_offer: {kind: write, max_amount_sat: 5000}", "create_offer: {kind: write}", "create_offer.max_amount_sat"},
		{"negative ceiling", "max_fee_sat: 100", "max_fee_sat: -1", "commit.max_fee_sat"},
		{"fee ceiling elsewhere", "get_info: {kind: read}", "get_info: {kind: read, max_fee_sat: 1}", "get_info.max_fee_sat"},
		{"amount ceiling elsewhere", "pay_invoice: {kind: spend}", "pay_invoice: {kind: spend, max_amount_sat: 1}", "pay_invoice.max_amount_sat"},
		{"require amount elsewhere", "get_info: {kind: read}", "get_info: {kind: read, require_amount: true}", "get_info.require_amount"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(testConfig, tc.old) {
				t.Fatalf("test config holds no %q", tc.old)
			}
			errs := strings.Join(loadTestConfig(t, tc.old, tc.new).Validate(), "; ")
			if !strings.Contains(errs, tc.want) {
				t.Errorf("Validate() = %q, want an error naming %q", errs, tc.want)
			}
		})
	}
}

func TestValidateRejectsAMissingToolTable(t *testing.T) {
	cfg := loadTestConfig(t)
	cfg.Tools = nil
	if errs := strings.Join(cfg.Validate(), "; "); !strings.Contains(errs, "mcp.tools") {
		t.Errorf("Validate() = %q, want an error naming mcp.tools", errs)
	}
}
