// SPDX-License-Identifier: BSD-3-Clause
package kernelcontracts

import (
	"errors"
	"testing"
)

type charter struct {
	Version   int
	Principal string
	Scope     string
	Oracle    string
	Remaining int
	Revoked   bool
	Actions   map[string]bool
}

type intent struct {
	ID, Principal, Scope, Action, Oracle, Parameters string
	PolicyVersion, Epoch, Cost                       int
}

type reservation struct {
	Intent intent
	State  string
}

type authority struct {
	Charter      charter
	Epoch        int
	Reservations map[string]reservation
}

func newAuthority() authority {
	return authority{
		Charter: charter{1, "agent-A", "environment/test", "contract-v1", 2, false,
			map[string]bool{"resource:create": true, "resource:delete": true}},
		Epoch: 1, Reservations: map[string]reservation{},
	}
}

func (a *authority) check(i intent) error {
	if i.ID == "" || i.Principal != a.Charter.Principal || i.Scope != a.Charter.Scope ||
		!a.Charter.Actions[i.Action] || i.Oracle != a.Charter.Oracle ||
		i.PolicyVersion != a.Charter.Version || i.Epoch != a.Epoch || a.Charter.Revoked || i.Cost != 1 {
		return errors.New("authority or precondition rejected")
	}
	return nil
}

func (a *authority) reserve(i intent) error {
	if err := a.check(i); err != nil {
		return err
	}
	if previous, exists := a.Reservations[i.ID]; exists {
		if previous.Intent != i || previous.State == "released" {
			return errors.New("reservation identity reused")
		}
		return nil
	}
	if i.Cost > a.Charter.Remaining {
		return errors.New("budget exhausted")
	}
	a.Charter.Remaining -= i.Cost
	a.Reservations[i.ID] = reservation{i, "reserved"}
	return nil
}

func (a *authority) dispatch(i intent) error {
	if err := a.check(i); err != nil {
		return err
	}
	r, exists := a.Reservations[i.ID]
	if !exists || r.Intent != i || r.State != "reserved" {
		return errors.New("no matching unspent reservation")
	}
	r.State = "dispatched"
	a.Reservations[i.ID] = r
	return nil
}

func (a *authority) release(id string) error {
	r, exists := a.Reservations[id]
	if !exists || r.State != "reserved" {
		return errors.New("cannot refund a potentially completed external effect")
	}
	r.State = "released"
	a.Reservations[id] = r
	a.Charter.Remaining += r.Intent.Cost
	return nil
}

func createIntent(id string) intent {
	return intent{id, "agent-A", "environment/test", "resource:create", "contract-v1", "size=1", 1, 1, 1}
}

func TestAuthorityRejectsScopeAndPolicyEscalation(t *testing.T) {
	changes := map[string]func(*intent){
		"principal": func(i *intent) { i.Principal = "other-agent" },
		"scope":     func(i *intent) { i.Scope = "environment/production" },
		"policy":    func(i *intent) { i.Action = "policy:update" },
		"oracle":    func(i *intent) { i.Oracle = "candidate-written-contract" },
		"negative":  func(i *intent) { i.Cost = -1 },
		"free":      func(i *intent) { i.Cost = 0 },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			a, i := newAuthority(), createIntent("operation")
			change(&i)
			if a.reserve(i) == nil || a.Charter.Remaining != 2 || len(a.Reservations) != 0 {
				t.Fatal("unauthorized request changed authority state")
			}
		})
	}
}

func TestAuthorityRechecksImmediatelyBeforeDispatch(t *testing.T) {
	changes := map[string]func(*authority){
		"revoked": func(a *authority) { a.Charter.Revoked = true },
		"version": func(a *authority) { a.Charter.Version++ },
		"epoch":   func(a *authority) { a.Epoch++ },
		"oracle":  func(a *authority) { a.Charter.Oracle = "new-contract" },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			a, i := newAuthority(), createIntent("operation")
			if err := a.reserve(i); err != nil {
				t.Fatal(err)
			}
			change(&a)
			if a.dispatch(i) == nil || a.Reservations[i.ID].State != "reserved" {
				t.Fatal("stale reserved authority reached dispatch")
			}
		})
	}
}

func TestAuthorityBudgetAndAmbiguousEffect(t *testing.T) {
	a, first, second := newAuthority(), createIntent("first"), createIntent("second")
	if a.reserve(first) != nil || a.reserve(first) != nil || a.reserve(second) != nil || a.Charter.Remaining != 0 {
		t.Fatal("reservation retries spent budget twice")
	}
	if a.reserve(createIntent("third")) == nil {
		t.Fatal("budget exhaustion ignored")
	}
	changed := first
	changed.Parameters = "size=2"
	if a.reserve(changed) == nil || a.dispatch(changed) == nil {
		t.Fatal("same reservation accepted different effect")
	}
	if a.dispatch(first) != nil || a.release(first.ID) == nil || a.Charter.Remaining != 0 {
		t.Fatal("unknown external outcome refunded before reconciliation")
	}
	if a.release(second.ID) != nil || a.Charter.Remaining != 1 {
		t.Fatal("unstarted cancellation failed to release reservation")
	}
}

func transition(from, to string) error {
	allowed := map[string]map[string]bool{
		"proposed":    {"ready": true, "blocked": true, "cancelled": true},
		"ready":       {"running": true, "blocked": true, "cancelled": true},
		"running":     {"validating": true, "repairing": true, "reconciling": true, "blocked": true, "cancelled": true},
		"validating":  {"deploying": true, "repairing": true, "blocked": true, "cancelled": true},
		"deploying":   {"observing": true, "reconciling": true, "blocked": true},
		"observing":   {"complete": true, "repairing": true, "blocked": true},
		"repairing":   {"running": true, "blocked": true, "cancelled": true},
		"reconciling": {"running": true, "observing": true, "blocked": true},
		"blocked":     {"ready": true, "cancelled": true},
	}
	if !allowed[from][to] {
		return errors.New("invalid objective transition")
	}
	return nil
}

func TestObjectiveNormalAndRepairPathsNeedNoHumanEvent(t *testing.T) {
	paths := [][]string{
		{"proposed", "ready", "running", "validating", "deploying", "observing", "complete"},
		{"running", "repairing", "running", "reconciling", "observing", "complete"},
	}
	for _, states := range paths {
		for index := 1; index < len(states); index++ {
			if err := transition(states[index-1], states[index]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if transition("complete", "running") == nil || transition("cancelled", "ready") == nil {
		t.Fatal("terminal objective resurrected")
	}
}
