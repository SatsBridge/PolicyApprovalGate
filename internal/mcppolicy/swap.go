package mcppolicy

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// The Uniswap v3 deployment on Sepolia. These are constants and not settings:
// no policy can point a swap at another contract.
const (
	swapRouter    = "0x3bfa4769fb09eefc5a80d6e87c3b9c650f7ae48e" // SwapRouter02
	wrappedNative = "0xfff9976782d46cc05630d1f6ebab18b2324d6b14" // WETH
)

// The only methods a swap is made of.
const (
	selectorMulticall        = "5ae401dc" // multicall(uint256,bytes[])
	selectorExactInputSingle = "04e45aaf"
	selectorRefundETH        = "12210e8a"
)

const (
	// maxDeadlineMs is how far ahead the deadline of a swap may be.
	maxDeadlineMs = 20 * 60 * 1000
	bpsScale      = 10_000
	// swapWords is the number of arguments of exactInputSingle.
	swapWords = 7
)

// Swaps allows swaps on the router. Without it there are none.
type Swaps struct {
	// MaxSlippageBps bounds how far below a fresh quote the floor may be.
	MaxSlippageBps *int64     `yaml:"max_slippage_bps"`
	Pairs          []SwapPair `yaml:"pairs"`
}

// SwapPair allows one direction. TokenIn is "native" or a token address.
type SwapPair struct {
	TokenIn  string `yaml:"token_in"`
	TokenOut string `yaml:"token_out"`
	MinRate  *Rate  `yaml:"min_rate"`
}

// Rate is the worst price the operator accepts: at least Out base units of the
// output for In base units of the input.
type Rate struct {
	In  *string `yaml:"in"`
	Out *string `yaml:"out"`
}

// SwapFact is what a swap call says beyond its target and its input amount.
type SwapFact struct {
	// TokenIn is "native" or a token address.
	TokenIn  string `json:"token_in"`
	TokenOut string `json:"token_out"`
	// Floor is the smallest output the swap accepts.
	Floor string `json:"floor"`
	Fee   uint32 `json:"fee"`
	// Deadline is in seconds since 1970.
	Deadline string `json:"deadline"`
}

// SnapshotQuote is what the quoter answered for one swap.
type SnapshotQuote struct {
	TokenIn   *string `json:"token_in,omitempty"`
	TokenOut  *string `json:"token_out,omitempty"`
	Fee       *int64  `json:"fee,omitempty"`
	AmountIn  *string `json:"amount_in,omitempty"`
	AmountOut *string `json:"amount_out,omitempty"`
	Block     *string `json:"block,omitempty"`
}

func (s *Swaps) validate(fail func(string, ...any)) {
	if s == nil {
		return
	}
	switch bps := s.MaxSlippageBps; {
	case bps == nil:
		fail("mcp.evm.swaps.max_slippage_bps: is required")
	case *bps < 0 || *bps >= bpsScale:
		fail("mcp.evm.swaps.max_slippage_bps: must be between 0 and %d", bpsScale-1)
	}
	if s.Pairs == nil {
		fail("mcp.evm.swaps.pairs: is required")
	}
	seen := map[[2]string]bool{}
	for i, pair := range s.Pairs {
		field := fmt.Sprintf("mcp.evm.swaps.pairs[%d]", i)
		in, out := strings.ToLower(pair.TokenIn), strings.ToLower(pair.TokenOut)
		if !isAsset(in) {
			fail("%s.token_in: want \"native\" or a token address in quotes", field)
		}
		if !isAddress(out) || out == in {
			fail("%s.token_out: want the address of another token in quotes", field)
		}
		if seen[[2]string{in, out}] {
			fail("%s: this pair is listed twice", field)
		}
		seen[[2]string{in, out}] = true
		if pair.MinRate == nil {
			fail("%s.min_rate: is required", field)
			continue
		}
		for _, side := range []struct {
			key   string
			value *string
		}{{"in", pair.MinRate.In}, {"out", pair.MinRate.Out}} {
			if !positive(side.value) {
				fail("%s.min_rate.%s: want a decimal number of base units over 0", field, side.key)
			}
		}
	}
}

func positive(v *string) bool {
	if v == nil {
		return false
	}
	n, ok := parseUint(*v)
	return ok && n.Sign() > 0
}

func (s *Swaps) pair(in, out string) (SwapPair, bool) {
	i := slices.IndexFunc(s.Pairs, func(p SwapPair) bool {
		return strings.ToLower(p.TokenIn) == in && strings.ToLower(p.TokenOut) == out
	})
	if i < 0 {
		return SwapPair{}, false
	}
	return s.Pairs[i], true
}

// readRouterCall classifies a call to the router. A native swap is complete by
// itself; a token swap stays a router call, with its facts, until groupSwaps
// finds the approvals around it.
func readRouterCall(code []byte, value string) CallFact {
	call := CallFact{Class: classRouter}
	if len(code) >= 4 {
		call.Selector = "0x" + hex.EncodeToString(code[:4])
	}
	swap, amount, native, ok := decodeSwap(code)
	switch {
	case !ok:
	case !native && value == "0":
		call.Swap, call.Amount = swap, amount
	case native && value == amount && swap.TokenIn == wrappedNative:
		swap.TokenIn = assetNative
		call.Class, call.Swap, call.Amount = classSwap, swap, amount
	}
	return call
}

// decodeSwap reads multicall(deadline, [exactInputSingle]) and the form with
// refundETH after the swap. It takes the fields, builds the calldata anew and
// compares every byte, so nothing but this one encoding is read.
func decodeSwap(code []byte) (swap *SwapFact, amountIn string, native, ok bool) {
	const head = 4 + 3*32 // selector, deadline, offset of the list, its length
	if len(code) < head {
		return nil, "", false, false
	}
	count := new(big.Int).SetBytes(code[head-32 : head])
	if !count.IsUint64() || count.Uint64() < 1 || count.Uint64() > 2 {
		return nil, "", false, false
	}
	n := int(count.Uint64())
	// The swap follows the offsets, its length and its selector.
	start := head + 32*n + 32 + 4
	if len(code) < start+32*swapWords {
		return nil, "", false, false
	}
	word := func(i int) []byte { return code[start+32*i : start+32*(i+1)] }
	address := func(i int) string { return "0x" + hex.EncodeToString(word(i)[12:]) }
	number := func(i int) *big.Int { return new(big.Int).SetBytes(word(i)) }

	deadline := new(big.Int).SetBytes(code[4:36])
	fee := uint32(binary.BigEndian.Uint32(word(2)[28:]) & 0xffffff)
	amount, floor := number(4), number(5)
	// An amount of 0 would make the router spend what it holds.
	if amount.Sign() == 0 || floor.Sign() == 0 {
		return nil, "", false, false
	}
	native = n == 2
	if !bytes.Equal(code, encodeSwap(deadline, word(0)[12:], word(1)[12:], fee, amount, floor, native)) {
		return nil, "", false, false
	}
	return &SwapFact{
		TokenIn: address(0), TokenOut: address(1), Floor: floor.String(),
		Fee: fee, Deadline: deadline.String(),
	}, amount.String(), native, true
}

// encodeSwap builds the canonical calldata. The recipient is address(1), which
// the router reads as its caller: the Safe.
func encodeSwap(deadline *big.Int, tokenIn, tokenOut []byte, fee uint32, amountIn, floor *big.Int, native bool) []byte {
	word := func(v []byte) []byte {
		out := make([]byte, 32)
		copy(out[32-len(v):], v)
		return out
	}
	number := func(v int64) []byte { return word(big.NewInt(v).Bytes()) }
	selector := func(s string) []byte {
		out, _ := hex.DecodeString(s)
		return out
	}
	inner := [][]byte{slices.Concat(
		selector(selectorExactInputSingle), word(tokenIn), word(tokenOut), number(int64(fee)),
		number(1), word(amountIn.Bytes()), word(floor.Bytes()), number(0),
	)}
	if native {
		inner = append(inner, selector(selectorRefundETH))
	}
	var offsets, items []byte
	for _, data := range inner {
		offsets = append(offsets, number(int64(32*len(inner)+len(items)))...)
		padded := make([]byte, (len(data)+31)/32*32)
		copy(padded, data)
		items = append(append(items, number(int64(len(data)))...), padded...)
	}
	return slices.Concat(
		selector(selectorMulticall), word(deadline.Bytes()), number(64),
		number(int64(len(inner))), offsets, items,
	)
}

// groupSwaps turns a token swap that stands between its exact approval and the
// clearing of it into a swap. No other approval changes its class.
func groupSwaps(calls []CallFact) {
	approval := func(c CallFact, token, amount string) bool {
		return c.Class == classForbidden && c.Selector == "0x"+selectorApprove && c.Value == "0" &&
			c.To == token && c.Counterparty == swapRouter && c.Amount == amount
	}
	for i := range calls {
		call := &calls[i]
		if call.Class != classRouter || call.Swap == nil {
			continue
		}
		token := call.Swap.TokenIn
		if i > 0 && i+1 < len(calls) && approval(calls[i-1], token, call.Amount) && approval(calls[i+1], token, "0") {
			call.Class, calls[i-1].Class, calls[i+1].Class = classSwap, classSwapApprove, classSwapApprove
			continue
		}
		call.Swap, call.Amount = nil, ""
	}
}

// checkSwap judges a swap against the policy alone.
func (e *EVM) checkSwap(n int, call CallFact) (Result, bool) {
	refuse := func(code, matched, reason string) (Result, bool) {
		res := deny(sourceLimit, code, reason)
		res.MatchedBy = matched
		return res, false
	}
	swap := call.Swap
	if e.Swaps == nil {
		return refuse("swap_disabled", "mcp.evm.swaps", fmt.Sprintf("call %d is a swap, and the policy allows none", n))
	}
	pair, ok := e.Swaps.pair(swap.TokenIn, swap.TokenOut)
	if !ok {
		return refuse("swap_pair_not_allowed", "mcp.evm.swaps.pairs",
			fmt.Sprintf("call %d would swap %s to %s, which is not a listed pair", n, swap.TokenIn, swap.TokenOut))
	}
	if _, ok := e.asset(swap.TokenIn); !ok {
		return refuse("asset_not_allowed", "mcp.evm.assets",
			fmt.Sprintf("call %d would move %s, which is not a listed asset", n, swap.TokenIn))
	}
	// floor / amount >= out / in, without a division. A rate that cannot be
	// read refuses.
	rate := pair.MinRate
	if rate != nil && positive(rate.In) && positive(rate.Out) {
		floor, floorOK := parseUint(swap.Floor)
		amount, amountOK := parseUint(call.Amount)
		in, _ := parseUint(*rate.In)
		out, _ := parseUint(*rate.Out)
		if floorOK && amountOK && new(big.Int).Mul(floor, in).Cmp(new(big.Int).Mul(amount, out)) >= 0 {
			return Result{}, true
		}
	}
	return refuse("swap_rate_below_floor", "mcp.evm.swaps.pairs.min_rate",
		fmt.Sprintf("call %d accepts %s for %s, which is below the lowest rate of the pair", n, swap.Floor, call.Amount))
}

// checkSwapState judges every swap against the time and the quote that the
// server read. It runs after checkLimits, so each swap has a section and a pair.
func (e *EVM) checkSwapState(calls []CallFact, s Snapshot) (Result, bool) {
	refuse := func(code, matched, reason string) (Result, bool) {
		res := deny(sourceLimit, code, reason)
		res.MatchedBy = matched
		return res, false
	}
	for i, call := range calls {
		if call.Class != classSwap {
			continue
		}
		n := i + 1
		if s.Now == nil || *s.Now <= 0 {
			return snapshotMissing("now"), false
		}
		deadline, ok := parseUint(call.Swap.Deadline)
		if !ok {
			return snapshotMissing("evm.calls"), false
		}
		ahead := new(big.Int).Mul(deadline, big.NewInt(1000))
		ahead.Sub(ahead, big.NewInt(*s.Now))
		if ahead.Sign() <= 0 || ahead.Cmp(big.NewInt(maxDeadlineMs)) > 0 {
			return refuse("swap_deadline", "mcp.evm.swaps",
				fmt.Sprintf("the deadline of call %d has passed or is more than 20 minutes ahead", n))
		}
		quoted, ok := s.EVM.quoteOf(call)
		floor, floorOK := parseUint(call.Swap.Floor)
		if !ok || !floorOK {
			return snapshotMissing("evm.quotes"), false
		}
		if floor.Cmp(quoted) > 0 {
			return refuse("swap_would_revert", "evm.quotes",
				fmt.Sprintf("call %d wants at least %s, and the quote is %s", n, floor, quoted))
		}
		bps := *e.Swaps.MaxSlippageBps
		lowest := new(big.Int).Mul(quoted, big.NewInt(bpsScale-bps))
		if new(big.Int).Mul(floor, big.NewInt(bpsScale)).Cmp(lowest) < 0 {
			return refuse("swap_floor_too_low", fmt.Sprintf("mcp.evm.swaps.max_slippage_bps=%d", bps),
				fmt.Sprintf("call %d accepts %s, too far below the quote of %s", n, floor, quoted))
		}
	}
	return Result{}, true
}

// quoteOf returns the output of the one quote that is about this swap. None and
// more than one leave it unknown.
func (e *SnapshotEVM) quoteOf(call CallFact) (*big.Int, bool) {
	is := func(v *string, want string) bool { return v != nil && lower(*v) == want }
	var found *big.Int
	for _, q := range e.Quotes {
		if !is(q.TokenIn, call.Swap.TokenIn) || !is(q.TokenOut, call.Swap.TokenOut) ||
			!is(q.AmountIn, call.Amount) || q.Fee == nil || *q.Fee != int64(call.Swap.Fee) {
			continue
		}
		if found != nil || !positive(q.AmountOut) {
			return nil, false
		}
		found, _ = parseUint(*q.AmountOut)
	}
	return found, found != nil
}
