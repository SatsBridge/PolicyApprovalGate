package mcppolicy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// roundTrip stores facts as the audit log does and reads them back.
func roundTrip(t testing.TB, f Facts) Facts {
	t.Helper()
	input, snapshot := f.Encode()
	got, err := DecodeFacts(f.Tool, input, snapshot)
	if err != nil {
		t.Fatalf("DecodeFacts(%s, %s): %v", input, snapshot, err)
	}
	return got
}

func TestStoredFactsRepeatTheDecision(t *testing.T) {
	cfg := loadTestConfig(t)
	for name, r := range map[string]Request{
		"allow":             request("pay_invoice", payArgs, snap(t)),
		"over the limit":    request("pay_invoice", payArgs, snap(t, "invoice.amount_msat", 101000)),
		"mixed case":        request("pay_invoice", `{"invoice":"lntB1qq"}`, snap(t)),
		"unknown argument":  request("pay_invoice", `{"invoice":"lntb1qq","x":1}`, snap(t)),
		"fraction":          request("pay_invoice", `{"invoice":"lntb1qq","amountSat":1.5}`, snap(t)),
		"override":          request("pay_invoice", `{"invoice":"lntb1qq","amountSat":5}`, snap(t)),
		"bad k1":            request("commit", `{"accAbstOpK1":"zz"}`, snap(t)),
		"commit":            request("commit", commitArgs, snap(t)),
		"receive":           request("create_invoice", `{"amountSat":6000}`, nil),
		"no snapshot":       request("pay_invoice", payArgs, nil),
		"snapshot type":     request("pay_invoice", payArgs, json.RawMessage(`{"spent":1}`)),
		"bad hash":          request("pay_invoice", payArgs, snap(t, "invoice.payment_hash", "lntb1secret")),
		"odd chains":        request("pay_invoice", payArgs, snap(t, "node_chain", "a b", "invoice.chain", "c d")),
		"odd status":        request("pay_invoice", payArgs, snap(t, "outgoing_status", "not done!")),
		"empty tool list":   request("pay_invoice", payArgs, snap(t, "tools", []string{})),
		"unknown tool":      request("no_such", `{}`, snap(t)),
		"upper case fields": request("pay_invoice", payArgs, snap(t, "node_chain", " TESTNET3 ")),
	} {
		t.Run(name, func(t *testing.T) {
			facts := cfg.Facts(r)
			want := Evaluate(cfg, r)
			if got := Judge(cfg, roundTrip(t, facts)); !reflect.DeepEqual(got, want) {
				t.Errorf("replayed %+v, want %+v", got, want)
			}
			for _, global := range []string{"enforce", "observe", "paper"} {
				if got, want := ModeOf(cfg, global, false, roundTrip(t, facts)), Mode(cfg, global, false, r); got != want {
					t.Errorf("mode %s: replayed %q, want %q", global, got, want)
				}
			}
		})
	}
}

func TestStoredFactsHoldOnlyWhatADecisionReads(t *testing.T) {
	cfg := loadTestConfig(t)
	secret := "lntb1qqsecretinvoice"
	for name, r := range map[string]Request{
		"pay": request("pay_invoice", `{"invoice":"`+secret+`","amountSat":7}`,
			snap(t, "preimage", secret, "invoice.bolt11", secret)),
		"secret as an argument name": request("pay_invoice", `{"invoice":"lntb1qq","`+secret+`":1}`, snap(t)),
		"secret as a payment hash":   request("pay_invoice", payArgs, snap(t, "invoice.payment_hash", secret+strings.Repeat("q", 40))),
		"commit":                     request("commit", `{"accAbstOpK1":"`+secret+`"}`, snap(t)),
		"offer note":                 request("create_offer", `{"description":"`+secret+`"}`, nil),
		"read":                       request("get_info", `{"note":"`+secret+`"}`, nil),
	} {
		t.Run(name, func(t *testing.T) {
			input, snapshot := cfg.Facts(r).Encode()
			stored := string(input) + string(snapshot) + Evaluate(cfg, r).Reason
			if strings.Contains(stored, secret) || strings.Contains(stored, `"now"`) {
				t.Errorf("stored %s", stored)
			}
		})
	}
	input, snapshot := cfg.Facts(request("pay_invoice", `{"invoice":"lntb1qq","amountSat":7}`, snap(t))).Encode()
	if string(input) != `{"amount_sat":7}` || !strings.Contains(string(snapshot), testHash) {
		t.Errorf("input = %s, snapshot = %s", input, snapshot)
	}
}
