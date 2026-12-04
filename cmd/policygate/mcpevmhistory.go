package main

import (
	"time"

	"github.com/nobuo-miura/policyapprovalgate/internal/mcppolicy"
)

// permit is what a signature of one operation was last requested for.
type permit struct {
	at      time.Time
	amounts map[string]string
}

// permitLedger holds the permits by operation: a repeated commit of one
// operation replaces its entry, so it counts once.
type permitLedger map[string]permit

// daily returns what counts against the budgets of a call made at a time, its
// own operation left out.
func (l permitLedger) daily(at time.Time, operation string) map[string]string {
	sums := map[string]string{}
	for other, p := range l {
		if other != operation && p.at.After(at.Add(-24*time.Hour)) {
			mcppolicy.AddAmounts(sums, p.amounts)
		}
	}
	return sums
}

// total returns the sums of the whole log.
func (l permitLedger) total() map[string]string {
	sums := map[string]string{}
	for _, p := range l {
		mcppolicy.AddAmounts(sums, p.amounts)
	}
	return sums
}

// operationOf names the operation of a call, or "" when it has none.
func operationOf(f mcppolicy.Facts) string {
	if e := f.Snapshot.EVM; e != nil && e.Operation != nil {
		return *e.Operation
	}
	return ""
}
