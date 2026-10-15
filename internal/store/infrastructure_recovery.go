// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/synthetic"
)

func (s *Store) infrastructureIntegrity(q queryer) error {
	plans, e := ids(q, "SELECT id FROM plans ORDER BY id")
	if e != nil {
		return e
	}
	for _, id := range plans {
		p, e := s.loadPlan(q, id)
		if e != nil {
			return e
		}
		again, e := infra.Build(p.Desired, p.Observations, p.Bindings, p.Grant, p.Imports, p.PolicyEpoch, p.TrustEpoch)
		if e != nil || !infra.Same(p, again) {
			return errors.New("invalid recorded plan")
		}
	}
	operations, e := ids(q, "SELECT id FROM operations ORDER BY id")
	if e != nil {
		return e
	}
	if len(operations) > 32 {
		return errors.New("operation limit")
	}
	var reserved, spent int64
	for _, id := range operations {
		op, e := s.operation(q, id)
		if e != nil {
			return e
		}
		p, e := s.loadPlan(q, op.PlanID)
		if e != nil {
			return e
		}
		if !infra.Same(p.Effects[0], op.Parameters.Effect) {
			return errors.New("operation/plan mismatch")
		}
		reserved += op.Reserved
		if op.State == "reconciled" {
			if op.Reserved != 0 || op.Receipt == nil || op.Receipt.Outcome != "success" {
				return errors.New("invalid completed operation")
			}
			spent++
		} else if op.Receipt != nil && (op.Receipt.Outcome != "no-effect" || op.Reserved != 0 || op.State != "blocked") {
			return errors.New("invalid no-effect accounting")
		}
		if op.Receipt == nil && op.Reserved != 1 && !(op.Reserved == 0 && op.State == "blocked" && op.Reason != nil && (*op.Reason == "unstarted-refunded" || *op.Reason == "fenced-absence-refunded")) {
			return errors.New("lost reservation")
		}
	}
	o, e := s.objectiveState(q)
	if e != nil {
		return e
	}
	if o.BudgetReserved != reserved || o.BudgetSpent != spent {
		return errors.New("infrastructure accounting mismatch")
	}
	if _, e = s.bindingList(q); e != nil {
		return e
	}
	return s.releaseIntegrity(q)
}

// recoverInfrastructure observes completed effects even after revocation. It
// never dispatches an effect or treats a timeout as proof of absence.
func (s *Store) recoverInfrastructure(ctx context.Context) error {
	m, e := s.infrastructureManifest()
	if e != nil {
		return e
	}
	a, e := s.current(s.db)
	if e != nil {
		return e
	}
	snapshots := map[string]synthetic.Snapshot{}
	for _, id := range m.Grant.Adapters {
		provider := s.providers[id]
		if provider == nil {
			return errors.New("provider unavailable")
		}
		r, e := provider.Call(ctx, synthetic.Request{Action: "inventory"})
		if e != nil {
			return e
		}
		if r.Status != "ok" || r.Snapshot == nil {
			return errors.New("invalid provider inventory")
		}
		serial := r.Snapshot.Serial
		r, e = provider.Call(ctx, synthetic.Request{Action: "fence", Incarnation: a.Incarnation, Serial: serial + 1})
		if e != nil {
			return e
		}
		if r.Status != "ok" {
			return errors.New("provider fence rejected")
		}
		r, e = provider.Call(ctx, synthetic.Request{Action: "inventory"})
		if e != nil {
			return e
		}
		if r.Snapshot == nil || r.Status != "ok" || r.Snapshot.Incarnation != a.Incarnation || r.Snapshot.Serial != serial+1 || r.Snapshot.View.Capability.AdapterID != id {
			return errors.New("provider fence inventory mismatch")
		}
		snapshots[id] = *r.Snapshot
	}
	if e = s.infrastructureIntegrity(s.db); e != nil {
		return e
	}
	known := map[string]infrastructureOperation{}
	operationIDs, e := ids(s.db, "SELECT id FROM operations ORDER BY id")
	if e != nil {
		return e
	}
	for _, id := range operationIDs {
		op, e := s.operation(s.db, id)
		if e != nil {
			return e
		}
		known[id] = op
	}
	receipts := map[string]synthetic.Receipt{}
	for adapter, ss := range snapshots {
		for _, rr := range ss.Receipts {
			op, ok := known[rr.OperationID]
			if !ok {
				imported := false
				if rr.Action == "create" && rr.Outcome == "success" && rr.Resource != nil {
					for _, candidate := range known {
						f := candidate.Parameters.Effect
						if f.Action == "import" && f.AdapterID == adapter && f.BeforeID == rr.Resource.ID && f.Owner == rr.Resource.Owner && f.Scope == rr.Resource.Scope && candidate.Receipt != nil && candidate.Receipt.Outcome == "success" {
							imported = true
						}
					}
				}
				if imported {
					continue
				}
				return errors.New("orphan-provider-receipt")
			}
			if op.Parameters.Effect.AdapterID != adapter {
				return errors.New("foreign-provider-receipt")
			}
			d, e := source.ObjectID("effect", op.Parameters.Effect)
			if e != nil || rr.Digest != d {
				return errors.New("provider receipt parameter mismatch")
			}
			receipts[rr.OperationID] = rr
		}
	}
	// Record recovered effects in dispatch order. There is at most one unresolved
	// intent by construction; successful ancestors retain their bindings.
	for _, id := range operationIDs {
		op := known[id]
		rr, ok := receipts[id]
		if ok {
			if op.State == "blocked" && op.Reserved == 0 {
				if op.Receipt == nil || !infra.Same(*op.Receipt, rr) {
					return errors.New("changed blocked receipt")
				}
				continue
			}
			if e = s.transaction(func(tx *sql.Tx) error { return s.reconcileReceipt(tx, op, rr) }); e != nil {
				return e
			}
			continue
		}
		if op.Receipt != nil {
			return errors.New("provider-receipt-missing")
		}
		if op.Reserved == 0 && op.State == "blocked" {
			continue
		}
		// Complete durable token inventory after a newly registered fence proves
		// absence for this synthetic provider. Old contexts can no longer mutate it.
		reason := "unstarted-refunded"
		if op.Attempts > 0 {
			reason = "fenced-absence-refunded"
		}
		if e = s.transaction(func(tx *sql.Tx) error {
			if _, err := tx.Exec("UPDATE operations SET state='blocked',reserved_units=0,block_reason=? WHERE id=?", reason, id); err != nil {
				return err
			}
			_, err := tx.Exec("UPDATE objectives SET budget_reserved=budget_reserved-1,version=version+1 WHERE id=?", s.objective)
			return err
		}); e != nil {
			return e
		}

	}
	bindings, e := s.bindingList(s.db)
	if e != nil {
		return e
	}
	expected := map[string]infra.Observed{}
	for _, b := range bindings {
		expected[b.Resource.AdapterID+"/"+b.Resource.ID] = b.Resource
		if b.Pending != nil {
			expected[b.Pending.AdapterID+"/"+b.Pending.ID] = *b.Pending
		}
		for _, r := range b.Retiring {
			expected[r.AdapterID+"/"+r.ID] = r
		}
	}
	liveCount := 0
	for adapter, ss := range snapshots {
		for _, r := range ss.View.Resources {
			if r.Owner != s.objective {
				continue
			}
			liveCount++
			k := adapter + "/" + r.ID
			b, ok := expected[k]
			if !ok || b.Scope != r.Scope || b.LogicalID != r.LogicalID {
				return errors.New("orphan-owned-resource")
			}
			delete(expected, k)
		}
	}
	if len(expected) > 0 {
		return errors.New("bound-provider-resource-missing")
	}
	if liveCount > 16 {
		return errors.New("live resource budget")
	}
	return s.transaction(func(tx *sql.Tx) error {
		if _, e := tx.Exec("UPDATE store_meta SET mode='active' WHERE singleton=1"); e != nil {
			return e
		}
		o, e := s.objectiveState(tx)
		if e != nil {
			return e
		}
		if o.BlockReason != nil && *o.BlockReason == "provider-recovery-unavailable" {
			var body []byte
			state := "blocked"
			if e = tx.QueryRow("SELECT body FROM events WHERE kind='infrastructure-resume' ORDER BY sequence DESC LIMIT 1").Scan(&body); e == nil {
				var prior struct {
					State string `json:"state"`
				}
				if e = source.DecodeCanonical(body, &prior); e != nil {
					return e
				}
				state = prior.State
			} else if !errors.Is(e, sql.ErrNoRows) {
				return e
			}
			if !slices.Contains([]string{"proposed", "ready", "running", "validating", "deploying", "observing", "reconciling", "blocked", "cancelling", "complete", "cancelled"}, state) {
				return errors.New("invalid recovery phase")
			}
			if _, e = tx.Exec("UPDATE objectives SET state=?,block_reason=NULL,version=version+1 WHERE id=?", state, s.objective); e != nil {
				return e
			}
		}
		return s.event(tx, "infrastructure-recovered", struct {
			Adapters []string `json:"adapters"`
		}{m.Grant.Adapters}, a.LogicalTime)
	})
}
func (s *Store) blockInfrastructureRecovery(reason error) error {
	return s.transaction(func(tx *sql.Tx) error {
		if _, e := tx.Exec("UPDATE store_meta SET mode='recovering' WHERE singleton=1"); e != nil {
			return e
		}
		if _, e := tx.Exec("UPDATE objectives SET state=CASE WHEN state IN ('complete','cancelled') THEN state ELSE 'blocked' END,block_reason='provider-reconciliation-required',version=version+1 WHERE id=?", s.objective); e != nil {
			return e
		}
		return s.event(tx, "infrastructure-recovery-blocked", struct {
			Reason string `json:"reason"`
		}{fmt.Sprint(reason)}, 0)
	})
}
