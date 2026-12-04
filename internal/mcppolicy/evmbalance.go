package mcppolicy

import (
	"fmt"
	"maps"
	"slices"
)

// SnapshotChain is what the server read from the chain about the Safe. A balance
// that could not be read is left out.
type SnapshotChain struct {
	Block    *string           `json:"block,omitempty"`
	Balances map[string]string `json:"balances"`
}

// checkBalances refuses a batch that the Safe cannot cover: the fee would be
// paid for nothing. It is a heuristic: what the batch itself brings in does not
// count, and nothing is reserved between batches.
func checkBalances(calls []CallFact, chain *SnapshotChain) (Result, bool) {
	moved := moves(calls)
	unread := ""
	for _, asset := range slices.Sorted(maps.Keys(moved)) {
		held, ok := parseUint(chain.Balances[asset])
		switch {
		case !ok:
			if unread == "" {
				unread = asset
			}
		case moved[asset].Cmp(held) > 0:
			res := deny(sourceLimit, "insufficient_balance",
				fmt.Sprintf("this batch moves %s base units of %s, and the Safe holds %s", moved[asset], asset, held))
			res.MatchedBy = "evm.chain.balances." + asset
			return res, false
		}
	}
	if unread != "" {
		return snapshotMissing("evm.chain.balances." + unread), false
	}
	return Result{}, true
}

func usableChain(chain *SnapshotChain) bool { return chain != nil && chain.Balances != nil }

func (c SnapshotChain) normalized() *SnapshotChain {
	out := &SnapshotChain{Balances: normalizedAmounts(c.Balances)}
	if c.Block != nil {
		block := *c.Block
		if _, ok := parseUint(block); !ok {
			block = ""
		}
		out.Block = &block
	}
	return out
}
