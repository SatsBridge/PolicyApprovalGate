package mcppolicy

import (
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// prepareBatch judges a batch before there is an operation: every rule but the
// gas caps. It reserves nothing.
func (c *Config) prepareBatch(calls []CallFact, s Snapshot) Result {
	if len(calls) == 0 {
		return invalidInput("the arguments name no call")
	}
	if s.EVM == nil || !usableSpent(s.EVM.Spent) {
		return snapshotMissing("evm.spent")
	}
	safe := ""
	if s.EVM.Safe != nil {
		safe = *s.EVM.Safe
	}
	if res, ok := checkCallInvariants(calls, safe); !ok {
		return res
	}
	if res, ok := c.EVM.checkLimits(calls, s.EVM.Spent); !ok {
		return res
	}
	if s.EVM.Chain != nil {
		if !usableChain(s.EVM.Chain) {
			return snapshotMissing("evm.chain.balances")
		}
		if res, ok := checkBalances(calls, s.EVM.Chain); !ok {
			return res
		}
	}
	if res, ok := c.EVM.checkSwapState(calls, s); !ok {
		return res
	}
	return allow("the batch is within the limits")
}

// checkOperation judges the stored batch and the operation that is about to be
// signed.
func (c *Config) checkOperation(calls []CallFact, s Snapshot) (Result, bool) {
	if missing := s.missingOperationField(calls); missing != "" {
		return snapshotMissing(missing), false
	}
	if res, ok := checkCallInvariants(calls, *s.EVM.Safe); !ok {
		return res, false
	}
	if res, ok := c.EVM.checkLimits(calls, s.EVM.Spent); !ok {
		return res, false
	}
	if res, ok := c.EVM.checkGas(s.EVM.Gas); !ok {
		return res, false
	}
	if res, ok := checkBalances(calls, s.EVM.Chain); !ok {
		return res, false
	}
	return c.EVM.checkSwapState(calls, s)
}

// checkGas compares every gas field, which must be present, with its cap.
func (e *EVM) checkGas(gas *SnapshotGas) (Result, bool) {
	for _, f := range gasFields(e.GasCaps, gas) {
		if value, _ := parseUint(*f.value); value.Cmp(big.NewInt(*f.cap)) > 0 {
			return overLimit("gas_cap", "mcp.evm.gas_caps."+f.name, *f.cap,
				fmt.Sprintf("%s of the operation is %s", f.name, value)), false
		}
	}
	return Result{}, true
}

func (s Snapshot) missingOperationField(calls []CallFact) string {
	e := s.EVM
	switch {
	case e == nil:
		return "evm"
	case e.Safe == nil || !isAddress(*e.Safe):
		return "evm.safe"
	case e.Operation == nil || !isOperation(*e.Operation):
		return "evm.operation"
	case len(calls) == 0:
		return "evm.calls"
	case !usableSpent(e.Spent):
		return "evm.spent"
	case !usableChain(e.Chain):
		return "evm.chain"
	}
	return missingGasField(e.Gas)
}

func missingGasField(gas *SnapshotGas) string {
	for _, f := range gasFields(nil, gas) {
		if f.value == nil || *f.value == "" {
			return "evm.gas." + f.name
		}
	}
	return ""
}

func usableSpent(spent map[string]string) bool {
	for asset, sum := range spent {
		if _, ok := parseUint(sum); !ok || !isAsset(asset) {
			return false
		}
	}
	return spent != nil
}

// checkCallInvariants refuses what no setting allows. safe is "" when it is not
// known yet.
func checkCallInvariants(calls []CallFact, safe string) (Result, bool) {
	for i, call := range calls {
		switch {
		case safe != "" && call.To == safe:
			return invariantDeny("self_call", fmt.Sprintf("call %d goes to the Safe itself", i+1)), false
		case call.Class == classForbidden:
			return invariantDeny("method_forbidden", fmt.Sprintf("call %d uses approve or transferFrom", i+1)), false
		case call.Class == classRouter:
			return invariantDeny("router_call_forbidden", fmt.Sprintf("call %d calls the swap router in another form than a swap", i+1)), false
		case call.Class == classSwap && call.Swap != nil, call.Class == classSwapApprove:
		case call.Class != classNative && call.Class != classTransfer && call.Class != classRaw:
			return invariantDeny("malformed_call", fmt.Sprintf("call %d starts like an ERC-20 call but is not one", i+1)), false
		}
	}
	return Result{}, true
}

// checkLimits judges every call and then the sums of the batch by asset.
func (e *EVM) checkLimits(calls []CallFact, spent map[string]string) (Result, bool) {
	refuse := func(code, matched, reason string) (Result, bool) {
		res := deny(sourceLimit, code, reason)
		res.MatchedBy = matched
		return res, false
	}
	listed := func(list []string, address string) bool {
		return slices.ContainsFunc(list, func(a string) bool { return strings.ToLower(a) == address })
	}
	for i, call := range calls {
		n := i + 1
		recipient := func(address string) (Result, bool) {
			if listed(e.Recipients, address) {
				return Result{}, true
			}
			return refuse("recipient_not_allowed", "mcp.evm.recipients",
				fmt.Sprintf("call %d would pay %s, which is not a listed recipient", n, address))
		}
		asset := func(name string) (Result, bool) {
			if _, ok := e.asset(name); ok {
				return Result{}, true
			}
			return refuse("asset_not_allowed", "mcp.evm.assets",
				fmt.Sprintf("call %d would move %s, which is not a listed asset", n, name))
		}
		value := call.Value != "0"
		switch call.Class {
		case classSwap:
			if res, ok := e.checkSwap(n, call); !ok {
				return res, false
			}
		case classRaw:
			if !*e.AllowRawCalls {
				return refuse("raw_disabled", "mcp.evm.allow_raw_calls=false", fmt.Sprintf("call %d is a raw call", n))
			}
			if !listed(e.Contracts, call.To) {
				return refuse("contract_not_allowed", "mcp.evm.contracts",
					fmt.Sprintf("call %d goes to %s, which is not a listed contract", n, call.To))
			}
		case classNative:
			if res, ok := recipient(call.To); !ok {
				return res, false
			}
		case classTransfer:
			if res, ok := recipient(call.Counterparty); !ok {
				return res, false
			}
			// A token contract that is sent the native coin is paid too.
			if value {
				if res, ok := recipient(call.To); !ok {
					return res, false
				}
			}
			if res, ok := asset(call.To); !ok {
				return res, false
			}
		}
		if value {
			if res, ok := asset(assetNative); !ok {
				return res, false
			}
		}
	}

	moved := moves(calls)
	names := make([]string, 0, len(moved))
	for name := range moved {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		limits, _ := e.asset(name)
		over := func(code, key, limit string, total *big.Int) (Result, bool) {
			return refuse(code, fmt.Sprintf("mcp.evm.assets.%s.%s=%s", name, key, limit),
				fmt.Sprintf("this batch would bring %s to %s base units", name, total))
		}
		batch := moved[name]
		if highest, ok := parseUint(*limits.MaxBatch); !ok || batch.Cmp(highest) > 0 {
			return over("asset_batch_limit", "max_batch", *limits.MaxBatch, batch)
		}
		total := new(big.Int).Set(batch)
		if before, ok := parseUint(spent[name]); ok {
			total.Add(total, before)
		}
		if highest, ok := parseUint(*limits.MaxDaily); !ok || total.Cmp(highest) > 0 {
			return over("asset_daily_budget", "max_daily", *limits.MaxDaily, total)
		}
	}
	return Result{}, true
}

// moves sums by asset what the calls would move: the native value of every call,
// the amount of every transfer and the input of every token swap, once. Sums of
// 0 are left out.
func moves(calls []CallFact) map[string]*big.Int {
	sums := map[string]*big.Int{}
	add := func(asset, amount string) {
		n, ok := parseUint(amount)
		if !ok || n.Sign() == 0 {
			return
		}
		if sums[asset] == nil {
			sums[asset] = new(big.Int)
		}
		sums[asset].Add(sums[asset], n)
	}
	for _, call := range calls {
		add(assetNative, call.Value)
		if call.Class == classTransfer {
			add(call.To, call.Amount)
		}
		// The input of a native swap is its value.
		if call.Class == classSwap && call.Swap != nil && call.Swap.TokenIn != assetNative {
			add(call.Swap.TokenIn, call.Amount)
		}
	}
	return sums
}

// permits renders what a signature of the calls would allow to move.
func permits(calls []CallFact) map[string]string {
	sums := moves(calls)
	if len(sums) == 0 {
		return nil
	}
	out := make(map[string]string, len(sums))
	for asset, sum := range sums {
		out[asset] = sum.String()
	}
	return out
}

// Permits returns the operation that a commit would have signed and what that
// signature permits to move. It reports false for every other call, a repeated
// commit whose fee is paid included.
func (f Facts) Permits() (operation string, spend map[string]string, ok bool) {
	s := f.Snapshot
	if !strings.HasSuffix(f.Tool, toolCommit) || s.Batch == nil || s.Batch.FeePaid == nil || *s.Batch.FeePaid ||
		s.EVM == nil || s.EVM.Operation == nil || !isOperation(*s.EVM.Operation) {
		return "", nil, false
	}
	spend = permits(f.Input.Calls)
	return *s.EVM.Operation, spend, spend != nil
}

// WithEVMSpent replaces what the facts say was permitted before. Sums that are
// missing or unusable stay as they are.
func (f Facts) WithEVMSpent(spent map[string]string) Facts {
	if f.Snapshot.EVM == nil || !usableSpent(f.Snapshot.EVM.Spent) {
		return f
	}
	evm := *f.Snapshot.EVM
	evm.Spent = spent
	f.Snapshot.EVM = &evm
	return f
}

// AddAmounts adds base units by asset into sums.
func AddAmounts(sums, amounts map[string]string) {
	for asset, amount := range amounts {
		total, ok := parseUint(amount)
		if !ok {
			continue
		}
		if before, ok := parseUint(sums[asset]); ok {
			total.Add(total, before)
		}
		sums[asset] = total.String()
	}
}
