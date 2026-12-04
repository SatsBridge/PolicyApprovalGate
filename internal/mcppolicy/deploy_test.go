package mcppolicy

import (
	"strings"
	"testing"
)

const deployArgs = `{"waitMs":30000}`

func deployCall() map[string]any { return call(zeroAddress, "0", "0x") }

// deployConfig is the test configuration with deploy_vault in the table.
func deployConfig(t *testing.T) *Config {
	t.Helper()
	return loadTestConfig(t, "  commit: {kind: spend, max_fee_sat: 100}\n",
		"  commit: {kind: spend, max_fee_sat: 100}\n  deploy_vault: {kind: spend, max_fee_sat: 50}\n")
}

func deploySnap(t *testing.T, changes ...any) []byte {
	t.Helper()
	return snap(t, append([]any{"evm.calls", []any{deployCall()}}, changes...)...)
}

func TestDeployVault(t *testing.T) {
	cfg := deployConfig(t)
	if errs := cfg.Validate(); len(errs) != 0 {
		t.Fatalf("Validate() = %v", errs)
	}
	// A fee of 10 sat: the reserve is 5 + ceil(10 * 1%) = 6.
	for _, tc := range []struct {
		name     string
		args     string
		snapshot []byte
		want     want
	}{
		{"allowed", deployArgs, deploySnap(t), allowed(16)},
		{"no arguments", `{}`, deploySnap(t), allowed(16)},
		// The policy lists no zero address and no asset is moved.
		{"no recipient needed", deployArgs, deploySnap(t, "evm.spent", map[string]any{"native": "3000"}), allowed(16)},
		{"no chain needed", deployArgs, deploySnap(t, "evm.chain", nil), allowed(16)},
		{"other argument", `{"accAbstOpK1":"` + testHash + `"}`, deploySnap(t), invalid()},
		{"over max_fee", deployArgs, deploySnap(t, "invoice.amount_msat", 51000), limit("max_fee", 57)},
		{"over the session budget", deployArgs, deploySnap(t, "spent.session_sat", 290), limit("session_budget", 16)},
		{"held counts", deployArgs, deploySnap(t, "spent.held_sat", 990), limit("session_budget", 16)},
		{"other chain", deployArgs, deploySnap(t, "invoice.chain", "bitcoin"), invariant("chain_mismatch", 0)},
		{"no batch", deployArgs, deploySnap(t, "batch", nil), invariant("snapshot_missing", 0)},
		{"no operation", deployArgs, deploySnap(t, "evm.operation", nil), invariant("snapshot_missing", 16)},
		{"no gas", deployArgs, deploySnap(t, "evm.gas", nil), invariant("snapshot_missing", 16)},
		{"no calls", deployArgs, deploySnap(t, "evm.calls", nil), invariant("snapshot_missing", 16)},
		{"gas over the cap", deployArgs, deploySnap(t, "evm.gas.call_gas_limit", "5000001"), limit("gas_cap", 16)},
		{"a transfer", deployArgs, deploySnap(t, "evm.calls", []any{call(alice, "1", "0x")}), invariant("not_a_deployment", 16)},
		{"a value", deployArgs, deploySnap(t, "evm.calls", []any{call(zeroAddress, "1", "0x")}), invariant("not_a_deployment", 16)},
		{"calldata", deployArgs, deploySnap(t, "evm.calls", []any{call(zeroAddress, "0", "0x00")}), invariant("not_a_deployment", 16)},
		{"two calls", deployArgs, deploySnap(t, "evm.calls", []any{deployCall(), deployCall()}), invariant("not_a_deployment", 16)},
		// A repeated call only waits for the receipt.
		{"fee paid", deployArgs, deploySnap(t, "batch.fee_paid", true, "evm", nil), allowed(0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Evaluate(cfg, request("deploy_vault", tc.args, tc.snapshot))
			check(t, got, tc.want)
			if got.EVMSpend != nil || got.Approval != nil {
				t.Errorf("a deployment permits %v and asks %v", got.EVMSpend, got.Approval)
			}
		})
	}
}

func TestDeployVaultNamesItsOwnFeeLimit(t *testing.T) {
	got := Evaluate(deployConfig(t), request("deploy_vault", deployArgs, deploySnap(t, "invoice.amount_msat", 51000)))
	if got.MatchedBy != "mcp.tools.deploy_vault.max_fee_sat=50" {
		t.Errorf("matched_by = %q", got.MatchedBy)
	}
}

// The deploy call alone is still refused by commit: it pays an address that is
// not listed.
func TestCommitDoesNotDeploy(t *testing.T) {
	got := Evaluate(deployConfig(t), request("commit", commitArgs, deploySnap(t)))
	check(t, got, limit("recipient_not_allowed", 16))
}

func TestDeployVaultIsASpendWithAFeeLimit(t *testing.T) {
	for _, tc := range []struct{ entry, want string }{
		{"{kind: write}", "mcp.tools.deploy_vault.kind: must be spend"},
		{"{kind: spend}", "mcp.tools.deploy_vault.max_fee_sat: is required"},
	} {
		cfg := loadTestConfig(t, "  commit: {kind: spend, max_fee_sat: 100}\n",
			"  commit: {kind: spend, max_fee_sat: 100}\n  deploy_vault: "+tc.entry+"\n")
		if errs := strings.Join(cfg.Validate(), "\n"); !strings.Contains(errs, tc.want) {
			t.Errorf("%s: Validate() = %q, want %q", tc.entry, errs, tc.want)
		}
	}
}
