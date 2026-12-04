package mcppolicy

import (
	"crypto/sha256"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/nobuo-miura/policyapprovalgate/internal/hook"
)

// Approval is what a user has to agree to before a spend that asks may run.
type Approval struct {
	// Digest names the operation. The server returns it in snapshot.approved
	// once the user agreed.
	Digest string `json:"digest"`
	// Question holds addresses and numbers only: no text of a counterparty.
	Question string `json:"question"`
}

// approvedOperation is what a digest covers: the operation alone. The time, the
// budgets and the configuration are judged again, so they are left out.
type approvedOperation struct {
	Tool        string     `json:"tool"`
	Network     string     `json:"network"`
	Safe        string     `json:"safe,omitempty"`
	Operation   string     `json:"operation,omitempty"`
	Calls       []CallFact `json:"calls,omitempty"`
	AmountSat   int64      `json:"amount_sat,omitempty"`
	FeeSat      int64      `json:"fee_sat,omitempty"`
	PaymentHash string     `json:"payment_hash"`
}

// answer turns a question into an allow if the snapshot says that the user
// agreed to this very operation, and otherwise says what to ask. Only
// pay_invoice and commit ask, after every rule that denies: their snapshot is
// complete.
func answer(name string, f Facts, res Result) Result {
	s := f.Snapshot
	amount, _ := satFromMsat(s.Invoice.AmountMsat)
	if f.Input.AmountSat != nil {
		amount = *f.Input.AmountSat
	}
	op := approvedOperation{Tool: f.Tool, Network: lower(*s.NodeChain), PaymentHash: lower(*s.Invoice.PaymentHash)}
	var lines []string
	reserve := fmt.Sprintf("Routing fee: reserved up to %d sat.", res.CostSat-amount)
	if name == toolCommit {
		op.Safe, op.Operation = lower(*s.EVM.Safe), lower(*s.EVM.Operation)
		op.Calls, op.FeeSat = f.Input.Calls, amount
		lines = []string{fmt.Sprintf("The agent wants to send funds from your vault (%s). Amounts are in base units.", op.Network), "Safe: " + op.Safe}
		for i, call := range op.Calls {
			lines = append(lines, fmt.Sprintf("%d. %s", i+1, describe(call)))
		}
		lines = append(lines, fmt.Sprintf("Batch fee: %d sat. %s", amount, reserve))
	} else {
		op.AmountSat = amount
		lines = []string{
			fmt.Sprintf("The agent wants to pay a Lightning invoice (%s).", op.Network),
			fmt.Sprintf("Amount: %d sat. %s", amount, reserve),
			"Payment hash: " + op.PaymentHash,
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(encode(op)))
	if s.Approved != nil && lower(*s.Approved) == digest {
		res.Decision, res.Code, res.Granted = hook.DecisionAllow, "", true
		res.Reason = "approved by the user: " + res.Reason
		return res
	}
	res.Approval = &Approval{Digest: digest, Question: strings.Join(lines, "\n")}
	return res
}

func describe(call CallFact) string {
	switch call.Class {
	case classNative:
		return fmt.Sprintf("send %s of native to %s", call.Value, call.To)
	case classTransfer:
		text := fmt.Sprintf("send %s of %s to %s", call.Amount, call.To, call.Counterparty)
		if call.Value != "0" {
			text += fmt.Sprintf(", and %s of native to %s", call.Value, call.To)
		}
		return text
	case classSwap:
		return fmt.Sprintf("swap %s of %s for at least %s of %s on the Uniswap router, fee tier %d",
			call.Amount, call.Swap.TokenIn, call.Swap.Floor, call.Swap.TokenOut, call.Swap.Fee)
	case classSwapApprove:
		return fmt.Sprintf("approve the Uniswap router for %s of %s, part of the swap", call.Amount, call.To)
	}
	selector := "no selector"
	if call.Selector != "" {
		selector = "selector " + call.Selector
	}
	return fmt.Sprintf("raw call to %s with %s of native, %s: what it does is not judged", call.To, call.Value, selector)
}

// asks reports the first asset, by name, whose sum in the batch is over its
// ask_above.
func (e *EVM) asks(calls []CallFact) (Result, bool) {
	moved := moves(calls)
	names := make([]string, 0, len(moved))
	for name := range moved {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		limits, _ := e.asset(name)
		if limits.AskAbove == nil {
			continue
		}
		// A threshold that cannot be read asks.
		above, ok := parseUint(*limits.AskAbove)
		if !ok {
			above = new(big.Int)
		}
		if moved[name].Cmp(above) > 0 {
			return Result{
				Decision: hook.DecisionAsk, Source: sourceAsk, Code: "ask_above",
				MatchedBy: fmt.Sprintf("mcp.evm.assets.%s.ask_above=%s", name, *limits.AskAbove),
				Reason:    fmt.Sprintf("a batch that moves %s base units of %s needs approval", moved[name], name),
			}, true
		}
	}
	return Result{}, false
}
