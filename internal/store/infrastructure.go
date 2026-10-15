// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/synthetic"
	"github.com/gonz0w/codevium/internal/wire"
)

type infrastructureManifest struct {
	Grant  infra.Grant `json:"grant"`
	Schema string      `json:"schema"`
}

func (s *Store) infrastructureManifest() (infrastructureManifest, error) {
	var m infrastructureManifest
	b, e := security.ReadPrivate(filepath.Join(s.securityDir(), "infrastructure.manifest"), 65536)
	if e != nil {
		return m, e
	}
	if e = source.DecodeCanonical(b, &m); e != nil {
		return m, e
	}
	j, e := s.loadSecurity()
	if e != nil {
		return m, e
	}
	if m.Schema != "codevium.infrastructure-authority/v1" || m.Grant.Owner != s.objective || m.Grant.Scope != "fixture" || len(m.Grant.Adapters) != 2 || !slices.IsSorted(m.Grant.Adapters) || m.Grant.Adapters[0] == m.Grant.Adapters[1] || !infra.Label(m.Grant.Adapters[0]) || !infra.Label(m.Grant.Adapters[1]) || !infra.Same(m.Grant.Actions, infra.Actions) || !slices.Contains(j.Governed, source.ID("policy", b)) {
		return m, errors.New("invalid infrastructure authority")
	}
	return m, nil
}

// ConfigureSynthetic is initialization-only owner administration. The independent
// current journal governs names/actions/scope; ordinary clients cannot change it.
func (s *Store) ConfigureSynthetic(adapters []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(adapters) != 2 || !infra.Label(adapters[0]) || !infra.Label(adapters[1]) || adapters[0] == adapters[1] {
		return errors.New("two distinct fixture adapters required")
	}
	adapters = slices.Clone(adapters)
	slices.Sort(adapters)
	j, e := s.loadSecurity()
	if e != nil {
		return e
	}
	o, e := s.objectiveState(s.db)
	if e != nil {
		return e
	}
	if o.State != "proposed" {
		return errors.New("infrastructure setup is initialization only")
	}
	var prior int
	if e = s.db.QueryRow("SELECT count(*) FROM events WHERE kind='infrastructure-configuration'").Scan(&prior); e != nil {
		return e
	}
	if prior > 0 {
		return errors.New("infrastructure already configured")
	}
	b, e := source.Canonical(infrastructureManifest{infra.Grant{Actions: slices.Clone(infra.Actions), Adapters: adapters, Owner: s.objective, Scope: "fixture"}, "codevium.infrastructure-authority/v1"})
	if e != nil {
		return e
	}
	if e = security.Atomic(filepath.Join(s.securityDir(), "infrastructure.manifest"), b); e != nil {
		return e
	}
	if e = security.Atomic(filepath.Join(s.securityDir(), "infrastructure.configured"), []byte(source.ID("policy", b))); e != nil {
		return e
	}
	if e = security.Atomic(filepath.Join(s.securityDir(), "infrastructure.initialized"), []byte("new:"+s.objective)); e != nil {
		return e
	}
	j.Governed = append(j.Governed, source.ID("policy", b))
	slices.Sort(j.Governed)
	j.Generation++
	j.PolicyEpoch++
	if e = security.Save(s.securityDir(), j); e != nil {
		return e
	}
	return s.transaction(func(tx *sql.Tx) error {
		if e := s.mirrorSecurity(tx, j); e != nil {
			return e
		}
		if _, e := tx.Exec("INSERT INTO policies VALUES(?,?) ON CONFLICT(digest) DO NOTHING", source.ID("policy", b), b); e != nil {
			return e
		}
		return s.event(tx, "infrastructure-configuration", struct {
			Adapters []string `json:"adapters"`
		}{adapters}, j.LogicalTime)
	})
}

// ConnectSynthetic starts fixed private subprocesses. Independent provider state
// is not restored from the authority backup; owner administration supplies it.
func (s *Store) ConnectSynthetic(executable, stateRoot string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.providers) > 0 {
		return errors.New("providers already connected")
	}
	m, e := s.infrastructureManifest()
	if e != nil {
		return e
	}
	stateRoot, e = filepath.Abs(stateRoot)
	if e != nil {
		return e
	}
	if stateRoot != filepath.Join(s.root, "providers") && (stateRoot == s.root || strings.HasPrefix(stateRoot, s.root+string(os.PathSeparator)) || strings.HasPrefix(s.root, stateRoot+string(os.PathSeparator))) {
		return errors.New("provider state overlaps controller data")
	}
	if e = s.capacity(2*synthetic.MaxBytes + 16384); e != nil {
		return e
	}
	if e = security.Private(stateRoot, true); e != nil {
		return e
	}
	marker := filepath.Join(s.securityDir(), "infrastructure.initialized")
	body, e := security.ReadPrivate(marker, 128)
	if e != nil {
		return errors.New("provider initialization marker unavailable")
	}
	switch string(body) {
	case "new:" + s.objective: // Initialization cannot dispatch before this flag is sealed.
	case s.objective:
		for _, id := range m.Grant.Adapters {
			if e = security.Private(filepath.Join(stateRoot, id, "state.json"), false); e != nil {
				return errors.New("independent provider state required")
			}
		}
	default:
		return errors.New("invalid provider initialization marker")
	}

	providers := map[string]synthetic.Provider{}
	for _, id := range m.Grant.Adapters {
		p, e := synthetic.Start(executable, filepath.Join(stateRoot, id), id, s.objective)
		if e != nil {
			for _, p := range providers {
				_ = p.Close()
			}
			return e
		}
		providers[id] = p
	}
	if e = security.Atomic(marker, []byte(s.objective)); e != nil {
		for _, p := range providers {
			_ = p.Close()
		}
		return e
	}
	s.providers = providers
	s.providerRoot = stateRoot
	return nil
}
func (s *Store) providerViews(ctx context.Context) ([]infra.View, error) {
	m, e := s.infrastructureManifest()
	if e != nil {
		return nil, e
	}
	views := []infra.View{}
	for _, id := range m.Grant.Adapters {
		p := s.providers[id]
		if p == nil {
			return nil, errors.New("provider unavailable")
		}
		r, e := p.Call(ctx, synthetic.Request{Action: "inventory"})
		if e != nil {
			return nil, e
		}
		if r.Status != "ok" || r.Snapshot == nil || r.Snapshot.View.Capability.AdapterID != id {
			return nil, errors.New("invalid inventory")
		}
		views = append(views, r.Snapshot.View)
	}
	return views, nil
}
func (s *Store) bindingList(q queryer) ([]infra.Binding, error) {
	rows, e := q.Query("SELECT observation,adapter_id,logical_id,provider_id,owner_tag,observed_generation,ready FROM bindings WHERE objective_id=? ORDER BY adapter_id,logical_id", s.objective)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []infra.Binding{}
	for rows.Next() {
		var b infra.Binding
		var raw []byte
		var adapter, logical, provider, owner string
		var generation int64
		var ready bool
		if e = rows.Scan(&raw, &adapter, &logical, &provider, &owner, &generation, &ready); e != nil {
			return nil, e
		}
		if e = source.DecodeCanonical(raw, &b); e != nil {
			return nil, e
		}
		r := b.Resource
		if r.AdapterID != adapter || r.LogicalID != logical || r.ID != provider || r.Owner != owner || r.Generation != generation || r.Ready != ready || owner != s.objective {
			return nil, errors.New("invalid binding identity")
		}
		out = append(out, b)
	}
	return out, rows.Err()
}
func (s *Store) saveBinding(tx *sql.Tx, b infra.Binding) error {
	r := b.Resource
	body, e := source.Canonical(b)
	if e != nil {
		return e
	}
	_, e = tx.Exec(`INSERT INTO bindings VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(objective_id,adapter_id,logical_id) DO UPDATE SET provider_id=excluded.provider_id,owner_tag=excluded.owner_tag,observed_generation=excluded.observed_generation,ready=excluded.ready,observation=excluded.observation`, s.objective, r.AdapterID, r.LogicalID, r.ID, r.Owner, r.Generation, r.Ready, body)
	return e
}

type operationParameters struct {
	BaseRevision string       `json:"base_revision"`
	Effect       infra.Effect `json:"effect"`
	PrincipalID  string       `json:"principal_id"`
	TaskEpoch    int64        `json:"task_epoch"`
	TaskVersion  int64        `json:"task_version"`
}
type infrastructureOperation struct {
	Attempts   int64               `json:"attempts"`
	ID         string              `json:"id"`
	Parameters operationParameters `json:"parameters"`
	PlanID     string              `json:"plan_id"`
	Reason     *string             `json:"reason"`
	Receipt    *synthetic.Receipt  `json:"receipt"`
	Reserved   int64               `json:"reserved"`
	State      string              `json:"state"`
	TaskID     *string             `json:"task_id"`
}

func (s *Store) operation(q queryer, id string) (infrastructureOperation, error) {
	op := infrastructureOperation{ID: id}
	var params, receipt []byte
	var task, reason sql.NullString
	var digest, objective, adapter, logical, action string
	var max int
	e := q.QueryRow("SELECT objective_id,task_id,plan_id,adapter_id,logical_id,action,params_digest,params,state,attempts,max_attempts,reserved_units,receipt,block_reason FROM operations WHERE id=?", id).Scan(&objective, &task, &op.PlanID, &adapter, &logical, &action, &digest, &params, &op.State, &op.Attempts, &max, &op.Reserved, &receipt, &reason)
	if e != nil {
		return op, e
	}
	op.TaskID = stringPointer(task)
	op.Reason = stringPointer(reason)
	if e = source.DecodeCanonical(params, &op.Parameters); e != nil {
		return op, e
	}
	f := op.Parameters.Effect
	if objective != s.objective || !source.ValidID(id, 32) || source.ID("operation-parameters", params) != digest || adapter != f.AdapterID || logical != f.LogicalID || action != f.Action || max != 3 || op.Reserved < 0 || op.Reserved > 1 || op.Attempts < 0 || op.Attempts > 3 || !source.ValidID(op.Parameters.PrincipalID, 32) || !source.ValidID(op.Parameters.BaseRevision, 64) {
		return op, errors.New("invalid operation")
	}
	if _, e = loadRevision(q, op.Parameters.BaseRevision, s.objective); e != nil {
		return op, e
	}
	if receipt != nil {
		var rr synthetic.Receipt
		if e = source.DecodeCanonical(receipt, &rr); e != nil {
			return op, e
		}
		d, e := source.ObjectID("effect", f)
		if e != nil || rr.OperationID != id || rr.Digest != d || rr.Action != f.Action {
			return op, errors.New("invalid operation receipt")
		}
		op.Receipt = &rr
	}
	return op, nil
}
func (s *Store) loadPlan(q queryer, id string) (infra.Plan, error) {
	var p infra.Plan
	var b, observations, caps []byte
	var objective string
	var policy int64
	if e := q.QueryRow("SELECT desired,observations,capabilities,objective_id,policy_epoch FROM plans WHERE id=?", id).Scan(&b, &observations, &caps, &objective, &policy); e != nil {
		return p, e
	}
	if e := source.DecodeCanonical(b, &p); e != nil {
		return p, e
	}
	actual, e := p.ID()
	if e != nil || actual != id || objective != s.objective || policy != p.PolicyEpoch || p.Schema != "codevium.plan/v1" || len(p.Effects) != 1 {
		return p, errors.New("invalid immutable plan")
	}
	ob, _ := source.Canonical(p.Observations)
	cc, _ := source.Canonical(planCapabilities(p))
	if string(ob) != string(observations) || string(cc) != string(caps) {
		return p, errors.New("plan observation/capability mismatch")
	}
	return p, nil
}
func planCapabilities(p infra.Plan) []infra.Capability {
	out := []infra.Capability{}
	for _, v := range p.Observations {
		out = append(out, v.Capability)
	}
	return out
}

// prepareInfrastructure is the transaction integration seam for K04 acceptance.
// It is not an agent command and cannot accept source or supply validation proof.
func (s *Store) prepareInfrastructure(tx *sql.Tx, p infra.Plan, principal string, task *Task) (string, error) {
	j, e := s.loadSecurity()
	if e != nil {
		return "", e
	}
	if e = s.validationMetadata(tx); e != nil {
		return "", e
	}
	if e = s.desiredEvidence(tx, p.Desired); e != nil {
		return "", e
	}
	if e = securityMatches(tx, j); e != nil {
		return "", e
	}
	m, e := s.infrastructureManifest()
	if e != nil {
		return "", e
	}
	if p.PolicyEpoch != j.PolicyEpoch || p.TrustEpoch != j.TrustEpoch || !infra.Same(p.Grant, m.Grant) || len(p.Effects) != 1 {
		return "", errors.New("stale infrastructure authority")
	}
	rebuilt, e := infra.Build(p.Desired, p.Observations, p.Bindings, p.Grant, p.Imports, p.PolicyEpoch, p.TrustEpoch)
	if e != nil || !infra.Same(p, rebuilt) {
		return "", errors.New("invalid plan")
	}
	var pending int
	if e = tx.QueryRow("SELECT count(*) FROM operations WHERE state NOT IN ('reconciled','blocked') OR reserved_units>0").Scan(&pending); e != nil {
		return "", e
	}
	if pending > 0 {
		return "", errors.New("reconciliation required")
	}
	o, e := s.objectiveState(tx)
	if e != nil {
		return "", e
	}
	if o.State != "deploying" && o.State != "observing" && !(o.State == "cancelling" && p.Effects[0].Action == "delete") {
		return "", errors.New("governing acceptance required")
	}
	if j.LogicalTime >= o.Deadline || o.BudgetSpent+o.BudgetReserved+1 > o.BudgetLimit {
		return "", wire.Fail(429, "budget-exhausted")
	}
	var count int
	if e = tx.QueryRow("SELECT count(*) FROM operations").Scan(&count); e != nil {
		return "", e
	}
	if count >= 32 {
		return "", wire.Fail(429, "budget-exhausted")
	}
	pp, ok := j.Principal(principal)
	if !ok || pp.Revoked || !slices.Contains(j.Charter.Principals, principal) || task == nil && pp.Class != "controller" {
		return "", wire.Fail(403, "scope-rejected")
	}
	if o.AcceptedRevision == nil {
		return "", errors.New("missing accepted base")
	}
	params := operationParameters{BaseRevision: *o.AcceptedRevision, Effect: p.Effects[0], PrincipalID: principal}
	var taskID any
	if task != nil {
		if !sameID(task.SourceRevision, o.AcceptedRevision) || task.Owner == nil || *task.Owner != principal || task.State != "owned" || task.Checkpoint.Grant.Budget < 1 || !slices.Contains(task.Checkpoint.Grant.Actions, "step") || s.lineage(tx, *task, j.LogicalTime) != nil {
			return "", wire.Fail(403, "scope-rejected")
		}
		if e = s.taskEffectBudget(tx, *task, 1); e != nil {
			return "", e
		}
		params.TaskEpoch = task.OwnerEpoch
		params.TaskVersion = task.Version
		taskID = task.ID
	}
	planID, e := p.ID()
	if e != nil {
		return "", e
	}
	var identical int
	if e = tx.QueryRow("SELECT COALESCE(SUM(CASE WHEN attempts>0 THEN attempts ELSE 1 END),0) FROM operations WHERE plan_id=?", planID).Scan(&identical); e != nil {
		return "", e
	}
	if identical >= 3 {
		return "", wire.Fail(429, "budget-exhausted")
	}
	id, e := source.NewID()
	if e != nil {
		return "", e
	}
	body, _ := source.Canonical(p)
	observations, _ := source.Canonical(p.Observations)
	caps, _ := source.Canonical(planCapabilities(p))
	paramBody, _ := source.Canonical(params)
	if _, e = tx.Exec("INSERT INTO plans VALUES(?,?,?,?,?,?,'accepted') ON CONFLICT(id) DO NOTHING", planID, s.objective, body, observations, caps, p.PolicyEpoch); e != nil {
		return "", e
	}
	if _, e = tx.Exec("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,'intent',0,3,NULL,NULL,1,NULL,NULL)", id, s.objective, taskID, planID, params.Effect.AdapterID, params.Effect.LogicalID, params.Effect.Action, source.ID("operation-parameters", paramBody), paramBody); e != nil {
		return "", e
	}
	if _, e = tx.Exec("UPDATE objectives SET budget_reserved=budget_reserved+1,version=version+1 WHERE id=?", s.objective); e != nil {
		return "", e
	}
	return id, s.event(tx, "infrastructure-intent", struct {
		OperationID string `json:"operation_id"`
		PlanID      string `json:"plan_id"`
	}{id, planID}, j.LogicalTime)
}
func (s *Store) dispatchCheck(tx *sql.Tx, op infrastructureOperation, clock func() time.Time) (Authority, error) {
	if s.verifierFailed() && op.Parameters.Effect.Action != "delete" {
		return Authority{}, errors.New("fixture cleanup requires reconciliation")
	}
	a, e := s.current(tx)
	if e != nil {
		return a, e
	}
	j, e := s.loadSecurity()
	if e != nil {
		return a, e
	}
	if e = securityMatches(tx, j); e != nil {
		return a, e
	}
	m, e := s.infrastructureManifest()
	if e != nil {
		return a, e
	}
	if e = s.validationMetadata(tx); e != nil {
		return a, e
	}
	p, e := s.loadPlan(tx, op.PlanID)
	if e != nil {
		return a, e
	}
	principal, ok := j.Principal(op.Parameters.PrincipalID)
	if !ok || principal.Revoked || clock().Unix() >= principal.NotAfter || !slices.Contains(j.Charter.Principals, principal.ID) || !slices.Contains(j.Charter.Actions, "step") || p.PolicyEpoch != j.PolicyEpoch || p.TrustEpoch != j.TrustEpoch || !infra.Same(p.Grant, m.Grant) {
		return a, wire.Fail(403, "scope-rejected")
	}
	o, e := s.objectiveState(tx)
	if e != nil {
		return a, e
	}
	if o.AcceptedRevision == nil || *o.AcceptedRevision != op.Parameters.BaseRevision {
		return a, wire.Fail(409, "stale-base")
	}
	if a.Mode != "active" || j.LogicalTime >= o.Deadline || o.BudgetSpent+o.BudgetReserved > o.BudgetLimit || op.Reserved != 1 || o.State != "deploying" && o.State != "observing" && !(o.State == "cancelling" && op.Parameters.Effect.Action == "delete") {
		return a, wire.Fail(403, "scope-rejected")
	}
	if op.TaskID != nil {
		t, e := s.task(tx, *op.TaskID)
		if e != nil {
			return a, e
		}
		if t.Owner == nil || *t.Owner != principal.ID || t.OwnerEpoch != op.Parameters.TaskEpoch || t.Version != op.Parameters.TaskVersion || t.State != "owned" || a.LogicalTime >= t.LeaseDeadline || s.lineage(tx, t, a.LogicalTime) != nil {
			return a, wire.Fail(409, "stale-owner")
		}
	}
	return a, nil
}
func (s *Store) reconcileReceipt(tx *sql.Tx, op infrastructureOperation, rr synthetic.Receipt) error {
	digest, e := source.ObjectID("effect", op.Parameters.Effect)
	if e != nil || rr.OperationID != op.ID || rr.Digest != digest || rr.Action != op.Parameters.Effect.Action || !slices.Contains([]string{"success", "no-effect"}, rr.Outcome) {
		return errors.New("receipt identity mismatch")
	}
	if op.State == "reconciled" {
		if op.Receipt == nil || !infra.Same(*op.Receipt, rr) {
			return errors.New("changed receipt")
		}
		return nil
	}
	if op.Reserved != 1 {
		return errors.New("missing reservation")
	}
	f := op.Parameters.Effect
	if rr.Outcome == "no-effect" && (rr.Resource != nil || rr.DeletedID != "") {
		return errors.New("invalid no-effect receipt")
	}
	if rr.Outcome == "success" {
		if f.Action == "delete" {
			if rr.DeletedID != f.BeforeID || rr.Resource != nil {
				return errors.New("invalid deletion receipt")
			}
		} else {
			r := rr.Resource
			if r == nil || r.Key() != infra.Key(f.AdapterID, f.LogicalID) || r.Owner != f.Owner || r.Scope != f.Scope || !infra.Same(r.Parameters, f.Parameters) || !source.ValidID(r.ID, 32) || r.Generation < 1 || r.Endpoint != "synthetic://"+r.AdapterID+"/"+r.ID || !infra.Same(r.DependsOn, f.DependsOn) {
				return errors.New("invalid effect receipt")
			}
		}
		bindings, e := s.bindingList(tx)
		if e != nil {
			return e
		}
		var prior infra.Binding
		found := false
		for _, b := range bindings {
			if b.Resource.Key() == infra.Key(f.AdapterID, f.LogicalID) {
				prior = b
				found = true
			}
		}
		switch f.Phase {
		case "unbind":
			if _, e = tx.Exec("DELETE FROM bindings WHERE objective_id=? AND adapter_id=? AND logical_id=? AND provider_id=?", s.objective, f.AdapterID, f.LogicalID, f.BeforeID); e != nil {
				return e
			}
		case "retire":
			if !found || len(prior.Retiring) == 0 || prior.Retiring[0].ID != f.BeforeID {
				return errors.New("missing retirement debt")
			}
			prior.Retiring = prior.Retiring[1:]
			if e = s.saveBinding(tx, prior); e != nil {
				return e
			}
		case "replace":
			if !found || prior.Resource.ID != f.BeforeID {
				return errors.New("missing replacement binding")
			}
			if rr.Resource.Ready {
				prior.Retiring = append(prior.Retiring, prior.Resource)
				prior.Resource = *rr.Resource
				prior.DependsOn = slices.Clone(f.DependsOn)
			} else {
				prior.Pending = rr.Resource
			}
			if e = s.saveBinding(tx, prior); e != nil {
				return e
			}
		case "promote-replacement":
			if !found || prior.Pending == nil || prior.Pending.ID != f.BeforeID || !rr.Resource.Ready {
				return errors.New("replacement not ready")
			}
			prior.Retiring = append(prior.Retiring, prior.Resource)
			prior.Resource = *rr.Resource
			prior.Pending = nil
			prior.DependsOn = slices.Clone(f.DependsOn)
			if e = s.saveBinding(tx, prior); e != nil {
				return e
			}
		case "bind":
			if e = s.saveBinding(tx, infra.Binding{DependsOn: slices.Clone(f.DependsOn), Resource: *rr.Resource, Retiring: []infra.Observed{}}); e != nil {
				return e
			}
		default:
			return errors.New("invalid effect phase")
		}
	}
	raw, e := source.Canonical(rr)
	if e != nil {
		return e
	}
	state := "reconciled"
	var reason any
	spent := int64(1)
	if rr.Outcome == "no-effect" {
		state = "blocked"
		reason = "provider-no-effect"
		spent = 0
	}
	if _, e = tx.Exec("UPDATE operations SET state=?,receipt=?,reserved_units=0,block_reason=? WHERE id=?", state, raw, reason, op.ID); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE objectives SET budget_reserved=budget_reserved-1,budget_spent=budget_spent+?,version=version+1 WHERE id=?", spent, s.objective); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE plans SET state=? WHERE id=?", map[bool]string{true: "complete", false: "blocked"}[rr.Outcome == "success"], op.PlanID); e != nil {
		return e
	}
	return s.event(tx, "infrastructure-receipt", rr, 0)
}
func (s *Store) driveOperation(ctx context.Context, id string, clock func() time.Time) error {
	op, e := s.operation(s.db, id)
	if e != nil {
		return e
	}
	if op.State == "reconciled" || op.State == "blocked" {
		return nil
	}
	provider := s.providers[op.Parameters.Effect.AdapterID]
	if provider == nil {
		return errors.New("provider unavailable")
	}
	if op.State == "dispatched" || op.State == "unknown" || op.State == "observed" || op.State == "receipted" {
		n := 0
		if op.Reason != nil {
			_, _ = fmt.Sscanf(*op.Reason, "observe:%d", &n)
		}
		if n >= 3 {
			return errors.New("ambiguous effect blocked")
		}
		if e = s.transaction(func(tx *sql.Tx) error {
			_, e := tx.Exec("UPDATE operations SET state='unknown',block_reason=? WHERE id=?", fmt.Sprintf("observe:%d", n+1), id)
			return e
		}); e != nil {
			return e
		}
		r, e := provider.Call(ctx, synthetic.Request{Action: "observe", OperationID: id})
		if e != nil {
			return e
		}
		if r.Status != "ok" || r.Snapshot == nil {
			return errors.New("invalid reconciliation")
		}
		if r.Receipt != nil {
			return s.transaction(func(tx *sql.Tx) error {
				current, e := s.operation(tx, id)
				if e != nil {
					return e
				}
				return s.reconcileReceipt(tx, current, *r.Receipt)
			})
		}
		// Absence of a durable token in this qualified provider permits retry using
		// exactly the same identity and parameters. Never release its reservation.
		if n+1 >= 3 {
			return s.transaction(func(tx *sql.Tx) error {
				_, e := tx.Exec("UPDATE operations SET state='blocked',block_reason='ambiguous-effect' WHERE id=?", id)
				return e
			})
		}
	}
	op, e = s.operation(s.db, id)
	if e != nil {
		return e
	}
	if op.Attempts > 0 {
		var dispatched int64
		if e = s.db.QueryRow("SELECT created FROM events WHERE kind='infrastructure-dispatch' AND json_extract(body,'$.operation_id')=? ORDER BY sequence DESC LIMIT 1", id).Scan(&dispatched); e != nil {
			return e
		}
		a, e := s.current(s.db)
		if e != nil {
			return e
		}
		backoff := []int64{1, 2, 4}
		if a.LogicalTime < dispatched+backoff[op.Attempts-1] {
			return errors.New("retry-backoff")
		}
	}
	if op.Attempts >= 3 {
		return errors.New("attempt budget exhausted")
	}
	views, e := s.providerViews(ctx)
	if e != nil {
		return e
	}
	p, e := s.loadPlan(s.db, op.PlanID)
	if e != nil {
		return e
	}
	if !infra.Same(views, p.Observations) {
		if op.Attempts == 0 {
			return s.refundUnstarted(op.ID, "superseded")
		}
		return errors.New("stale-plan-requires-reconciliation")
	}
	if e = s.capacity(2 * synthetic.MaxBytes); e != nil {
		return e
	}
	var a Authority
	e = s.transaction(func(tx *sql.Tx) error {
		var err error
		a, err = s.dispatchCheck(tx, op, clock)
		if err != nil {
			return err
		}
		var planAttempts int
		if err = tx.QueryRow("SELECT COALESCE(SUM(attempts),0) FROM operations WHERE plan_id=?", op.PlanID).Scan(&planAttempts); err != nil {
			return err
		}
		if planAttempts >= 3 {
			return wire.Fail(429, "budget-exhausted")
		}

		_, err = tx.Exec("UPDATE operations SET state='dispatched',attempts=attempts+1,dispatch_incarnation=?,dispatch_epoch=? WHERE id=?", a.Incarnation, op.Parameters.TaskEpoch, id)
		if err != nil {
			return err
		}
		return s.event(tx, "infrastructure-dispatch", struct {
			OperationID string `json:"operation_id"`
		}{id}, a.LogicalTime)
	})
	if e != nil {
		return e
	}
	// Recheck the independent journal and all current ownership after COMMIT and
	// immediately before crossing the private effect boundary, outside any DB tx.
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	_, e = s.dispatchCheck(tx, op, clock)
	_ = tx.Rollback()
	if e != nil {
		return e
	}
	worker := s.objective
	epoch := int64(1)
	if op.TaskID != nil {
		worker = *op.TaskID
		epoch = op.Parameters.TaskEpoch
	}
	r, e := provider.Call(ctx, synthetic.Request{Action: "epoch", Epoch: epoch, Incarnation: a.Incarnation, TaskID: worker})
	if e != nil {
		return e
	}
	if r.Status != "ok" {
		return errors.New("provider worker fence rejected")
	}
	if s.effectBoundary != nil {
		if e = s.effectBoundary("before-provider", id); e != nil {
			return e
		}
	}
	views, e = s.providerViews(ctx)
	if e != nil {
		return e
	}
	if !infra.Same(views, p.Observations) {
		return errors.New("stale-plan-requires-reconciliation")
	}
	tx, e = s.db.Begin()
	if e != nil {
		return e
	}
	_, e = s.dispatchCheck(tx, op, clock)
	_ = tx.Rollback()
	if e != nil {
		return e
	}
	r, e = provider.Call(ctx, synthetic.Request{Action: "apply", Effect: &op.Parameters.Effect, Epoch: epoch, Incarnation: a.Incarnation, OperationID: id, TaskID: worker})
	if s.effectBoundary != nil {
		if err := s.effectBoundary("after-provider", id); err != nil {
			return err
		}
	}
	if e != nil || r.Status != "ok" || r.Receipt == nil {
		_ = s.transaction(func(tx *sql.Tx) error {
			_, err := tx.Exec("UPDATE operations SET state='unknown' WHERE id=?", id)
			return err
		})
		if e != nil {
			return e
		}
		return errors.New("effect-result-unknown")
	}
	return s.transaction(func(tx *sql.Tx) error {
		current, e := s.operation(tx, id)
		if e != nil {
			return e
		}
		return s.reconcileReceipt(tx, current, *r.Receipt)
	})
}
func (s *Store) advanceInfrastructure(ctx context.Context, clock func() time.Time) error {
	if e := s.releaseIntegrity(s.db); e != nil {
		return e
	}
	pending, e := ids(s.db, "SELECT id FROM operations WHERE state NOT IN ('reconciled','blocked') ORDER BY id")
	if e != nil {
		return e
	}
	for _, id := range pending {
		op, e := s.operation(s.db, id)
		if e != nil {
			return e
		}
		o, e := s.objectiveState(s.db)
		if e != nil {
			return e
		}
		if o.State == "cancelling" && op.Attempts == 0 {
			if e = s.transaction(func(tx *sql.Tx) error {
				if _, err := tx.Exec("UPDATE operations SET state='blocked',reserved_units=0,block_reason='unstarted-refunded' WHERE id=?", id); err != nil {
					return err
				}
				_, err := tx.Exec("UPDATE objectives SET budget_reserved=budget_reserved-1,version=version+1 WHERE id=?", s.objective)
				return err
			}); e != nil {
				return e
			}
			continue
		}
		if e = s.driveOperation(ctx, id, clock); e != nil {
			return e
		}
	}
	if len(pending) > 0 {
		return nil
	}
	o, e := s.objectiveState(s.db)
	if e != nil {
		return e
	}
	if o.State != "cancelling" && o.State != "deploying" && o.State != "observing" {
		return nil
	}
	var uncertain int
	if e = s.db.QueryRow("SELECT count(*) FROM operations WHERE reserved_units>0").Scan(&uncertain); e != nil {
		return e
	}
	if uncertain > 0 {
		return errors.New("uncertain effect debt")
	}
	bindings, e := s.bindingList(s.db)
	if e != nil {
		return e
	}
	views, e := s.providerViews(ctx)
	if e != nil {
		return e
	}
	m, e := s.infrastructureManifest()
	if e != nil {
		return e
	}
	j, e := s.loadSecurity()
	if e != nil {
		return e
	}
	desired := infra.Desired{Resources: []infra.Resource{}, Schema: "codevium.resources/v1"}
	imports := map[string]string{}
	retiring := false
	if s.validationConfigured() {
		var count int
		if e = s.db.QueryRow("SELECT count(*) FROM events WHERE kind='release-healthy'").Scan(&count); e != nil {
			return e
		}
		retiring = count > 0
	}
	if o.State != "cancelling" {
		var previousID string
		var at int64
		if e = s.db.QueryRow("SELECT json_extract(body,'$.operation_id'),created FROM events WHERE kind='infrastructure-intent' ORDER BY sequence DESC LIMIT 1").Scan(&previousID, &at); errors.Is(e, sql.ErrNoRows) {
			return nil
		} else if e != nil {
			return e
		}
		previous, e := s.operation(s.db, previousID)
		if e != nil {
			return e
		}
		accepted, e := s.loadPlan(s.db, previous.PlanID)
		if e != nil {
			return e
		}
		if accepted.PolicyEpoch != j.PolicyEpoch || accepted.TrustEpoch != j.TrustEpoch || o.AcceptedRevision == nil || previous.Parameters.BaseRevision != *o.AcceptedRevision {
			return errors.New("fresh-governance-required")
		}
		if previous.State == "blocked" && previous.Receipt != nil && previous.Receipt.Outcome == "no-effect" {
			var attempts int
			if e = s.db.QueryRow("SELECT count(*) FROM operations WHERE plan_id=?", previous.PlanID).Scan(&attempts); e != nil {
				return e
			}
			if attempts >= 3 {
				return errors.New("plan-attempt-budget")
			}
			if j.LogicalTime < at+[]int64{1, 2, 4}[attempts-1] {
				return errors.New("retry-backoff")
			}
		}
		desired = accepted.Desired
		imports = accepted.Imports
	}
	if retiring {
		desired = infra.Desired{Resources: []infra.Resource{}, Schema: "codevium.resources/v1"}
		imports = map[string]string{}
	}
	p, e := infra.Build(desired, views, bindings, m.Grant, imports, j.PolicyEpoch, j.TrustEpoch)
	if e != nil {
		return e
	}
	if len(p.Effects) == 0 {
		if o.State == "cancelling" && len(bindings) == 0 {
			if s.verifierCleanupDebt() || closedInventory(p) != nil {
				return errors.New("owned cleanup debt")
			}
			return s.transaction(func(tx *sql.Tx) error {
				_, e := tx.Exec("UPDATE objectives SET state='cancelled',block_reason=NULL,version=version+1 WHERE id=?", s.objective)
				return e
			})
		}
		if s.validationConfigured() && o.State != "cancelling" {
			return s.observeRelease(p, retiring)
		}
		return nil
	}

	controller := ""
	for _, principal := range j.Principals {
		if principal.Class == "controller" && !principal.Revoked && clock().Unix() < principal.NotAfter {
			controller = principal.ID
		}
	}
	var id string
	if e = s.transaction(func(tx *sql.Tx) error { var e error; id, e = s.prepareInfrastructure(tx, p, controller, nil); return e }); e != nil {
		return e
	}
	return s.driveOperation(ctx, id, clock)
}

func (s *Store) infrastructureCapabilities() []infra.Capability {
	out := []infra.Capability{}
	m, e := s.infrastructureManifest()
	if e != nil {
		return out
	}
	for _, id := range m.Grant.Adapters {
		if s.providers[id] != nil {
			out = append(out, infra.Capabilities(id))
		}
	}
	return out
}
func (s *Store) infrastructureInspection(q queryer) (any, error) {
	bindings, e := s.bindingList(q)
	if e != nil {
		return nil, e
	}
	list, e := ids(q, "SELECT id FROM operations ORDER BY id")
	if e != nil {
		return nil, e
	}
	if len(list) > 32 {
		return nil, wire.Fail(413, "limit-exceeded")
	}
	ops := []infrastructureOperation{}
	for _, id := range list {
		op, e := s.operation(q, id)
		if e != nil {
			return nil, e
		}
		ops = append(ops, op)
	}
	return struct {
		Bindings     []infra.Binding           `json:"bindings"`
		Capabilities []infra.Capability        `json:"capabilities"`
		Operations   []infrastructureOperation `json:"operations"`
	}{bindings, s.infrastructureCapabilities(), ops}, nil
}

func (s *Store) refundUnstarted(id, planState string) error {
	return s.transaction(func(tx *sql.Tx) error {
		op, e := s.operation(tx, id)
		if e != nil {
			return e
		}
		if op.Attempts != 0 || op.Reserved != 1 {
			return errors.New("uncertain reservation")
		}
		if _, e = tx.Exec("UPDATE operations SET state='blocked',reserved_units=0,block_reason='unstarted-refunded' WHERE id=?", id); e != nil {
			return e
		}
		if _, e = tx.Exec("UPDATE plans SET state=? WHERE id=?", planState, op.PlanID); e != nil {
			return e
		}
		_, e = tx.Exec("UPDATE objectives SET budget_reserved=budget_reserved-1,version=version+1 WHERE id=?", s.objective)
		return e
	})
}

func (s *Store) taskEffectBudget(tx *sql.Tx, t Task, cost int64) error {
	for {
		var used int64
		if e := tx.QueryRow(`WITH RECURSIVE descendants(id) AS (SELECT ? UNION ALL SELECT tasks.id FROM tasks JOIN descendants ON tasks.parent_id=descendants.id) SELECT COALESCE(SUM(CASE WHEN state='reconciled' THEN 1 ELSE reserved_units END),0) FROM operations WHERE task_id IN (SELECT id FROM descendants)`, t.ID).Scan(&used); e != nil {
			return e
		}
		if used+cost > t.Checkpoint.Grant.Budget {
			return wire.Fail(429, "budget-exhausted")
		}
		if t.ParentID == nil {
			return nil
		}
		var e error
		t, e = s.task(tx, *t.ParentID)
		if e != nil {
			return e
		}
	}
}

func (s *Store) infrastructureCapabilityIDs() []string {
	out := []string{}
	for _, c := range s.infrastructureCapabilities() {
		id, e := source.ObjectID("capability", c)
		if e == nil {
			out = append(out, id)
		}
	}
	return out
}
