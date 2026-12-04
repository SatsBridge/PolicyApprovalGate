package mcppolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
)

const assetNative = "native"

// The classes of a call, told from its calldata alone.
const (
	classNative    = "native"
	classTransfer  = "transfer"
	classForbidden = "forbidden"
	classMalformed = "malformed"
	classRaw       = "raw"
	// A swap, the two approvals of a token swap, and any other call to the
	// router.
	classSwap        = "swap"
	classSwapApprove = "swap_approve"
	classRouter      = "router"
)

// The ERC-20 selectors that are read.
const (
	selectorTransfer     = "a9059cbb"
	selectorApprove      = "095ea7b3"
	selectorTransferFrom = "23b872dd"
)

// EVM bounds what a batch of calls may do. Nothing in it has a default, and an
// empty list allows nothing.
type EVM struct {
	// Recipients may receive the native coin and tokens.
	Recipients []string `yaml:"recipients"`
	// Contracts may be the target of a raw call.
	Contracts     []string `yaml:"contracts"`
	AllowRawCalls *bool    `yaml:"allow_raw_calls"`
	// Assets is keyed by "native" or a token address. An asset that is not
	// listed cannot be moved.
	Assets  map[string]Asset `yaml:"assets"`
	GasCaps *GasCaps         `yaml:"gas_caps"`
	// Swaps is optional: without it there are no swaps.
	Swaps *Swaps `yaml:"swaps,omitempty"`
}

// Asset limits one asset, in base units written as decimal strings.
type Asset struct {
	MaxBatch *string `yaml:"max_batch"`
	// MaxDaily bounds what signatures were requested for in the last 24 hours.
	MaxDaily *string `yaml:"max_daily"`
	// AskAbove is optional: a commit whose batch moves more than this asks.
	AskAbove *string `yaml:"ask_above,omitempty"`
}

// GasCaps bounds every gas and fee field of an operation.
type GasCaps struct {
	CallGasLimit                  *int64 `yaml:"call_gas_limit"`
	VerificationGasLimit          *int64 `yaml:"verification_gas_limit"`
	PreVerificationGas            *int64 `yaml:"pre_verification_gas"`
	MaxFeePerGas                  *int64 `yaml:"max_fee_per_gas"`
	MaxPriorityFeePerGas          *int64 `yaml:"max_priority_fee_per_gas"`
	PaymasterVerificationGasLimit *int64 `yaml:"paymaster_verification_gas_limit"`
	PaymasterPostOpGasLimit       *int64 `yaml:"paymaster_post_op_gas_limit"`
}

// SnapshotEVM is what the server knows about a batch. prepare_batch needs only
// Spent: there is no operation yet.
type SnapshotEVM struct {
	Safe *string `json:"safe,omitempty"`
	// Operation is the userOpHash, which the budget counts once.
	Operation *string `json:"operation,omitempty"`
	// Calls holds the wire calls of a commit. They are reduced to the facts of
	// the input and are never stored.
	Calls json.RawMessage `json:"calls,omitempty"`
	Gas   *SnapshotGas    `json:"gas,omitempty"`
	// Quotes holds a fresh quote of every swap of the batch.
	Quotes []SnapshotQuote `json:"quotes,omitempty"`
	// Spent holds, by asset, what other operations were permitted to move in
	// the last 24 hours. An asset that is left out counts as 0.
	Spent map[string]string `json:"spent"`
	// Chain holds the balances of the Safe. A commit needs it; prepare_batch
	// has it only after a login.
	Chain *SnapshotChain `json:"chain,omitempty"`
}

// SnapshotGas holds the gas and fee fields of an operation as decimal strings.
type SnapshotGas struct {
	CallGasLimit                  *string `json:"call_gas_limit,omitempty"`
	VerificationGasLimit          *string `json:"verification_gas_limit,omitempty"`
	PreVerificationGas            *string `json:"pre_verification_gas,omitempty"`
	MaxFeePerGas                  *string `json:"max_fee_per_gas,omitempty"`
	MaxPriorityFeePerGas          *string `json:"max_priority_fee_per_gas,omitempty"`
	PaymasterVerificationGasLimit *string `json:"paymaster_verification_gas_limit,omitempty"`
	PaymasterPostOpGasLimit       *string `json:"paymaster_post_op_gas_limit,omitempty"`
}

type gasField struct {
	name  string
	cap   *int64
	value *string
}

// gasFields pairs every cap with the field it bounds. Either side may be nil.
func gasFields(c *GasCaps, g *SnapshotGas) []gasField {
	if c == nil {
		c = &GasCaps{}
	}
	if g == nil {
		g = &SnapshotGas{}
	}
	return []gasField{
		{"call_gas_limit", c.CallGasLimit, g.CallGasLimit},
		{"verification_gas_limit", c.VerificationGasLimit, g.VerificationGasLimit},
		{"pre_verification_gas", c.PreVerificationGas, g.PreVerificationGas},
		{"max_fee_per_gas", c.MaxFeePerGas, g.MaxFeePerGas},
		{"max_priority_fee_per_gas", c.MaxPriorityFeePerGas, g.MaxPriorityFeePerGas},
		{"paymaster_verification_gas_limit", c.PaymasterVerificationGasLimit, g.PaymasterVerificationGasLimit},
		{"paymaster_post_op_gas_limit", c.PaymasterPostOpGasLimit, g.PaymasterPostOpGasLimit},
	}
}

func (e *EVM) validate(fail func(string, ...any)) {
	if e == nil {
		fail("mcp.evm: is required")
		return
	}
	for _, list := range []struct {
		field     string
		addresses []string
	}{{"mcp.evm.recipients", e.Recipients}, {"mcp.evm.contracts", e.Contracts}} {
		if list.addresses == nil {
			fail("%s: is required", list.field)
		}
		for i, a := range list.addresses {
			if !isAddress(strings.ToLower(a)) {
				fail("%s[%d]: want an address in quotes: 0x and 40 hex digits", list.field, i)
			}
		}
	}
	if e.AllowRawCalls == nil {
		fail("mcp.evm.allow_raw_calls: is required")
	}
	if e.Assets == nil {
		fail("mcp.evm.assets: is required")
	}
	names := make([]string, 0, len(e.Assets))
	for name := range e.Assets {
		names = append(names, name)
	}
	slices.Sort(names)
	seen := map[string]bool{}
	for _, name := range names {
		asset, field := strings.ToLower(name), "mcp.evm.assets."+name
		switch {
		case !isAsset(asset):
			fail("mcp.evm.assets: %q is neither \"native\" nor a token address", name)
		case seen[asset]:
			fail("mcp.evm.assets: %q is listed twice", asset)
		}
		seen[asset] = true
		for _, limit := range []struct {
			key   string
			value *string
		}{{"max_batch", e.Assets[name].MaxBatch}, {"max_daily", e.Assets[name].MaxDaily}} {
			if limit.value == nil {
				fail("%s.%s: is required", field, limit.key)
			} else if _, ok := parseUint(*limit.value); !ok {
				fail("%s.%s: want a decimal number of base units", field, limit.key)
			}
		}
		if above := e.Assets[name].AskAbove; above != nil {
			if _, ok := parseUint(*above); !ok {
				fail("%s.ask_above: want a decimal number of base units", field)
			}
		}
	}
	e.Swaps.validate(fail)
	if e.GasCaps == nil {
		fail("mcp.evm.gas_caps: is required")
		return
	}
	for _, f := range gasFields(e.GasCaps, nil) {
		switch {
		case f.cap == nil:
			fail("mcp.evm.gas_caps.%s: is required", f.name)
		case *f.cap < 0:
			fail("mcp.evm.gas_caps.%s: must be between 0 and %d", f.name, int64(math.MaxInt64))
		}
	}
}

// asset finds the limits of an asset, whatever case its address is written in.
func (e *EVM) asset(name string) (Asset, bool) {
	for listed, limits := range e.Assets {
		if strings.ToLower(listed) == name {
			return limits, true
		}
	}
	return Asset{}, false
}

// CallFact is one call reduced to what a decision and the audit log read.
type CallFact struct {
	To       string `json:"to"`
	Value    string `json:"value"`
	Class    string `json:"class"`
	Selector string `json:"selector,omitempty"`
	// Counterparty receives the tokens or the allowance.
	Counterparty string `json:"counterparty,omitempty"`
	Amount       string `json:"amount,omitempty"`
	DataSHA256   string `json:"data_sha256"`
	// Swap is set on a swap; Amount is then its input.
	Swap *SwapFact `json:"swap,omitempty"`
}

// parseCalls reads a list of wire calls. Its errors repeat no part of them.
func parseCalls(raw json.RawMessage) ([]CallFact, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || len(items) == 0 {
		return nil, errors.New("calls must be a list of at least one call")
	}
	calls := make([]CallFact, len(items))
	for i, item := range items {
		call, err := parseCall(item)
		if err != nil {
			return nil, fmt.Errorf("call %d: %w", i+1, err)
		}
		calls[i] = call
	}
	groupSwaps(calls)
	return calls, nil
}

func parseCall(raw json.RawMessage) (CallFact, error) {
	args, err := readArgs(raw, "to", "value", "data")
	if err != nil {
		return CallFact{}, errors.New("a call holds to, value and data only")
	}
	var to, value, data string
	for name, into := range map[string]*string{"to": &to, "value": &value, "data": &data} {
		if json.Unmarshal(args[name], into) != nil {
			return CallFact{}, errors.New("to, value and data must be strings")
		}
	}
	to = strings.ToLower(to)
	if !isAddress(to) {
		return CallFact{}, errors.New("to must be an address")
	}
	amount, ok := parseUint(value)
	if !ok {
		return CallFact{}, errors.New("value must be a decimal number of wei")
	}
	digits, prefixed := strings.CutPrefix(data, "0x")
	code, err := hex.DecodeString(digits)
	if !prefixed || err != nil {
		return CallFact{}, errors.New("data must be 0x and whole bytes in hex")
	}
	call := readCalldata(code)
	if to == swapRouter {
		call = readRouterCall(code, amount.String())
	}
	call.To, call.Value = to, amount.String()
	call.DataSHA256 = fmt.Sprintf("%x", sha256.Sum256(code))
	return call, nil
}

// readCalldata classifies calldata. Of the three ERC-20 methods that move
// tokens or give the right to, only the canonical encoding is read; anything
// else that starts like one of them is malformed.
func readCalldata(code []byte) CallFact {
	if len(code) == 0 {
		return CallFact{Class: classNative}
	}
	if len(code) < 4 {
		return CallFact{Class: classRaw}
	}
	selector := hex.EncodeToString(code[:4])
	call := CallFact{Class: classRaw, Selector: "0x" + selector}
	var addresses int
	switch selector {
	case selectorTransfer, selectorApprove:
		addresses = 1
	case selectorTransferFrom:
		addresses = 2
	default:
		return call
	}
	call.Class = classMalformed
	words := code[4:]
	if len(words) != 32*(addresses+1) {
		return call
	}
	for i := range addresses {
		if !bytes.Equal(words[32*i:32*i+12], make([]byte, 12)) {
			return call
		}
	}
	call.Class = classForbidden
	if selector == selectorTransfer {
		call.Class = classTransfer
	}
	// The last address receives; the last word is the amount.
	call.Counterparty = "0x" + hex.EncodeToString(words[32*addresses-20:32*addresses])
	call.Amount = new(big.Int).SetBytes(words[32*addresses:]).String()
	return call
}

// parseUint reads a decimal number that fits in 256 bits.
func parseUint(s string) (*big.Int, bool) {
	if s == "" || len(s) > 78 || strings.Trim(s, "0123456789") != "" {
		return nil, false
	}
	n, ok := new(big.Int).SetString(s, 10)
	return n, ok && n.BitLen() <= 256
}

func isAddress(s string) bool {
	digits, ok := strings.CutPrefix(s, "0x")
	return ok && len(digits) == 40 && strings.Trim(digits, "0123456789abcdef") == ""
}

func isOperation(s string) bool {
	digits, ok := strings.CutPrefix(s, "0x")
	return ok && isHash(digits)
}

func isAsset(s string) bool { return s == assetNative || isAddress(s) }

// normalized keeps only what can be what it claims to be. The calls are left
// out: their facts belong to the input.
func (e SnapshotEVM) normalized() *SnapshotEVM {
	keep := func(v *string, usable func(string) bool) *string {
		if v == nil {
			return nil
		}
		out := lower(*v)
		if !usable(out) {
			out = ""
		}
		return &out
	}
	number := func(s string) bool { _, ok := parseUint(s); return ok }
	out := &SnapshotEVM{Safe: keep(e.Safe, isAddress), Operation: keep(e.Operation, isOperation)}
	if g := e.Gas; g != nil {
		out.Gas = &SnapshotGas{
			CallGasLimit:                  keep(g.CallGasLimit, number),
			VerificationGasLimit:          keep(g.VerificationGasLimit, number),
			PreVerificationGas:            keep(g.PreVerificationGas, number),
			MaxFeePerGas:                  keep(g.MaxFeePerGas, number),
			MaxPriorityFeePerGas:          keep(g.MaxPriorityFeePerGas, number),
			PaymasterVerificationGasLimit: keep(g.PaymasterVerificationGasLimit, number),
			PaymasterPostOpGasLimit:       keep(g.PaymasterPostOpGasLimit, number),
		}
	}
	for _, q := range e.Quotes {
		out.Quotes = append(out.Quotes, SnapshotQuote{
			TokenIn: keep(q.TokenIn, isAsset), TokenOut: keep(q.TokenOut, isAddress), Fee: q.Fee,
			AmountIn: keep(q.AmountIn, number), AmountOut: keep(q.AmountOut, number), Block: keep(q.Block, number),
		})
	}
	out.Spent = normalizedAmounts(e.Spent)
	if e.Chain != nil {
		out.Chain = e.Chain.normalized()
	}
	return out
}

// normalizedAmounts keeps sums by asset as far as they can be what they claim
// to be.
func normalizedAmounts(amounts map[string]string) map[string]string {
	if amounts == nil {
		return nil
	}
	out := make(map[string]string, len(amounts))
	for name, sum := range amounts {
		asset := lower(name)
		if !isAsset(asset) {
			asset = fmt.Sprintf("other:%x", sha256.Sum256([]byte(name)))[:22]
		}
		// Two spellings of one asset leave its sum unknown.
		if _, ok := parseUint(sum); !ok {
			sum = ""
		}
		if _, twice := out[asset]; twice {
			sum = ""
		}
		out[asset] = sum
	}
	return out
}
