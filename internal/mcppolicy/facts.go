package mcppolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Input holds what a decision reads from the arguments of a call. The arguments
// themselves are not kept.
type Input struct {
	// Invalid says why the arguments cannot be used. It never repeats a part of
	// them.
	Invalid string `json:"invalid,omitempty"`
	// AmountSat is the requested amount.
	AmountSat *int64 `json:"amount_sat,omitempty"`
	// Calls describes the batch: the arguments of prepare_batch, the stored
	// batch that a commit signs, or the calls of prepare_swap.
	Calls []CallFact `json:"calls,omitempty"`
}

// Facts is one tool call reduced to the fields a decision reads, so that it can
// be stored and judged again.
type Facts struct {
	// Tool is the full name, prefix included.
	Tool     string
	Input    Input
	Snapshot Snapshot
}

// Facts reduces a request. The prefix of the policy tells which tool is named,
// listed or not, so that another policy can judge the result.
func (c *Config) Facts(r Request) Facts {
	f := Facts{Tool: r.Tool}
	s, err := readSnapshot(r.Snapshot)
	if err != nil {
		f.Snapshot.Unreadable = true
	} else {
		f.Snapshot = s.normalized()
	}
	if name, ok := strings.CutPrefix(r.Tool, c.ToolPrefix); ok {
		f.Input = readInput(name, r.Args)
		// The server built these calls: the stored batch of a commit, or the
		// calls of a swap.
		if (name == toolCommit || name == toolDeployVault || name == toolPrepareSwap) && f.Input.Invalid == "" && s.EVM != nil {
			// A batch that cannot be read leaves no facts, and a call without
			// them is refused.
			f.Input.Calls, _ = parseCalls(s.EVM.Calls)
		}
	}
	// Only a swap reads the time, so no other call stores it.
	if !slices.ContainsFunc(f.Input.Calls, func(c CallFact) bool { return c.Class == classSwap }) {
		f.Snapshot.Now = nil
	}
	return f
}

// Encode renders the input and the snapshot for storage.
func (f Facts) Encode() (input, snapshot json.RawMessage) {
	return encode(f.Input), encode(f.Snapshot)
}

// encode cannot fail: both types hold only strings, numbers and booleans.
func encode(v any) json.RawMessage {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

// DecodeFacts reads what Encode stored.
func DecodeFacts(tool string, input, snapshot json.RawMessage) (Facts, error) {
	f := Facts{Tool: tool}
	for _, part := range []struct {
		name string
		data json.RawMessage
		into any
	}{{"input", input, &f.Input}, {"snapshot", snapshot, &f.Snapshot}} {
		dec := json.NewDecoder(bytes.NewReader(part.data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(part.into); err != nil {
			return Facts{}, fmt.Errorf("decode stored %s: %w", part.name, err)
		}
	}
	return f, nil
}

func readInput(name string, raw json.RawMessage) Input {
	var (
		in  Input
		err error
	)
	switch name {
	case toolPayInvoice:
		in.AmountSat, err = readPayment(raw)
	case toolCommit:
		err = readCommit(raw)
	case toolDeployVault:
		_, err = readArgs(raw, "waitMs")
	case toolCreateInvoice:
		in.AmountSat, err = readReceive(raw, "description", "descriptionHash", "expirySeconds", "externalId")
	case toolCreateOffer:
		in.AmountSat, err = readReceive(raw, "description")
	case toolPrepareBatch:
		in.Calls, err = readBatch(raw)
	case toolPrepareSwap:
		_, err = readArgs(raw, "tokenIn", "tokenOut", "amountIn", "slippageBps")
	}
	if err != nil {
		return Input{Invalid: err.Error()}
	}
	return in
}

func readPayment(raw json.RawMessage) (*int64, error) {
	args, err := readArgs(raw, "invoice", "amountSat")
	if err != nil {
		return nil, err
	}
	if err := checkInvoice(args["invoice"]); err != nil {
		return nil, err
	}
	return readAmount(args, "amountSat")
}

func readCommit(raw json.RawMessage) error {
	args, err := readArgs(raw, "accAbstOpK1", "waitMs")
	if err != nil {
		return err
	}
	var k1 string
	if err := json.Unmarshal(args["accAbstOpK1"], &k1); err != nil || !isHash(strings.TrimPrefix(lower(k1), "0x")) {
		return fmt.Errorf("accAbstOpK1 must be 32 bytes in hex")
	}
	return nil
}

func readReceive(raw json.RawMessage, others ...string) (*int64, error) {
	args, err := readArgs(raw, append(others, "amountSat")...)
	if err != nil {
		return nil, err
	}
	return readAmount(args, "amountSat")
}

func readBatch(raw json.RawMessage) ([]CallFact, error) {
	args, err := readArgs(raw, "calls")
	if err != nil {
		return nil, err
	}
	return parseCalls(args["calls"])
}

// normalized keeps the strings a decision compares in the form it compares them
// in. A value that cannot be a chain, a status, a hash or a tool name is not
// kept as it came: it might be anything, an invoice included.
func (s Snapshot) normalized() Snapshot {
	word := func(v *string) *string {
		if v == nil {
			return nil
		}
		out := opaque(lower(*v), 32)
		return &out
	}
	s.NodeChain = word(s.NodeChain)
	s.OutgoingStatus = word(s.OutgoingStatus)
	if s.Invoice != nil {
		invoice := *s.Invoice
		invoice.Chain = word(invoice.Chain)
		if invoice.PaymentHash != nil {
			hash := lower(*invoice.PaymentHash)
			if !isHash(hash) {
				hash = ""
			}
			invoice.PaymentHash = &hash
		}
		s.Invoice = &invoice
	}
	if s.EVM != nil {
		s.EVM = s.EVM.normalized()
	}
	if s.Approved != nil {
		digest := lower(*s.Approved)
		if !isHash(digest) {
			digest = ""
		}
		s.Approved = &digest
	}
	if s.Tools != nil {
		tools := make([]string, len(s.Tools))
		for i, name := range s.Tools {
			tools[i] = opaque(name, 128)
		}
		s.Tools = tools
	}
	return s
}

// opaque returns a short name as it is and a digest of anything else. Different
// values stay different, and no digest looks like a name.
func opaque(v string, longest int) string {
	plain := func(r rune) bool {
		return r == '_' || r == '-' || r == '.' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
	}
	if len(v) <= longest && strings.IndexFunc(v, func(r rune) bool { return !plain(r) }) < 0 {
		return v
	}
	return fmt.Sprintf("other:%x", sha256.Sum256([]byte(v)))[:22]
}
