// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

type Grant struct {
	Actions  []string `json:"actions"`
	Budget   int64    `json:"budget"`
	Deadline int64    `json:"deadline"`
	Paths    []string `json:"paths"`
}

type VerifierStatus struct {
	CleanupPending  bool `json:"cleanup_pending"`
	MaxSessions     int  `json:"max_sessions"`
	SessionsStarted int  `json:"sessions_started"`
	Unavailable     bool `json:"unavailable"`
}

func (s *Store) verifierStatus() (*VerifierStatus, error) {
	if !s.validationConfigured() {
		return nil, nil
	}
	n, e := validation.SessionStarts(s.root)
	if e != nil {
		return nil, e
	}
	return &VerifierStatus{s.verifierCleanupDebt(), validation.MaxReplacements + 1, n, s.verifierFailed()}, nil
}

type Checkpoint struct {
	Candidate *string         `json:"candidate"`
	Context   json.RawMessage `json:"context"`
	Grant     Grant           `json:"grant"`
	Reads     []source.Read   `json:"reads"`
	Role      string          `json:"role"`
	Schema    string          `json:"schema"`
}
type Task struct {
	Cancelled      bool       `json:"cancelled"`
	Checkpoint     Checkpoint `json:"checkpoint"`
	FixtureDigest  *string    `json:"fixture_digest"`
	ID             string     `json:"id"`
	Kind           string     `json:"kind"`
	LeaseDeadline  int64      `json:"lease_deadline"`
	Owner          *string    `json:"owner"`
	OwnerEpoch     int64      `json:"owner_epoch"`
	ParentID       *string    `json:"parent_id"`
	SourceRevision *string    `json:"source_revision"`
	State          string     `json:"state"`
	Version        int64      `json:"version"`
}
type Objective struct {
	AcceptedRevision *string `json:"accepted_revision"`
	BlockReason      *string `json:"block_reason"`
	BudgetLimit      int64   `json:"budget_limit"`
	BudgetReserved   int64   `json:"budget_reserved"`
	BudgetSpent      int64   `json:"budget_spent"`
	CharterDigest    string  `json:"charter_digest"`
	Deadline         int64   `json:"deadline"`
	ID               string  `json:"id"`
	State            string  `json:"state"`
	Version          int64   `json:"version"`
}

func (s *Store) objectiveState(q queryer) (Objective, error) {
	o := Objective{ID: s.objective}
	var head, reason sql.NullString
	e := q.QueryRow("SELECT accepted_revision,block_reason,budget_limit,budget_reserved,budget_spent,charter_digest,deadline,state,version FROM objectives WHERE id=?", s.objective).Scan(&head, &reason, &o.BudgetLimit, &o.BudgetReserved, &o.BudgetSpent, &o.CharterDigest, &o.Deadline, &o.State, &o.Version)
	o.AcceptedRevision = stringPointer(head)
	o.BlockReason = stringPointer(reason)
	return o, e
}
func saveCheckpoint(tx *sql.Tx, c Checkpoint) (string, error) {
	b, e := source.Canonical(c)
	if e != nil {
		return "", e
	}
	if len(b) > 65536 {
		return "", wire.Fail(413, "limit-exceeded")
	}
	id := source.ID("blob", b)
	_, e = tx.Exec("INSERT INTO blobs VALUES(?,?) ON CONFLICT(digest) DO NOTHING", id, b)
	return id, e
}
func (s *Store) task(q queryer, id string) (Task, error) {
	t := Task{ID: id}
	var parent, owner, revision, checkpoint, fixture sql.NullString
	e := q.QueryRow("SELECT parent_id,kind,state,owner,owner_epoch,version,lease_deadline,source_revision,checkpoint_digest,fixture_digest,cancelled FROM tasks WHERE id=? AND objective_id=?", id, s.objective).Scan(&parent, &t.Kind, &t.State, &owner, &t.OwnerEpoch, &t.Version, &t.LeaseDeadline, &revision, &checkpoint, &fixture, &t.Cancelled)
	if e != nil {
		return t, e
	}
	t.ParentID = stringPointer(parent)
	t.Owner = stringPointer(owner)
	t.SourceRevision = stringPointer(revision)
	t.FixtureDigest = stringPointer(fixture)
	if !checkpoint.Valid {
		return t, errors.New("missing authoritative checkpoint")
	}
	b, e := loadBlob(q, checkpoint.String)
	if e != nil {
		return t, e
	}
	if e = source.DecodeCanonical(b, &t.Checkpoint); e != nil {
		return t, e
	}
	c := t.Checkpoint
	if c.Schema != "codevium.checkpoint/v1" || c.Context == nil || c.Reads == nil || c.Grant.Budget < 0 || c.Grant.Deadline < 1 || len(c.Grant.Paths) == 0 || c.Grant.Actions == nil {
		return t, errors.New("invalid authoritative checkpoint")
	}
	return t, nil
}
func (s *Store) taskList(q queryer) ([]Task, error) {
	list, e := ids(q, "SELECT id FROM tasks ORDER BY id")
	if e != nil {
		return nil, e
	}
	out := []Task{}
	for _, id := range list {
		t, e := s.task(q, id)
		if e != nil {
			return nil, e
		}
		out = append(out, t)
	}
	return out, nil
}
func pathAllowed(paths []string, p string) bool {
	for _, allowed := range paths {
		if allowed == "." || p == allowed || strings.HasPrefix(p, allowed+"/") {
			return true
		}
	}
	return false
}
func subset(child, parent []string) bool {
	if len(child) == 0 || !slices.IsSorted(child) || len(slices.Compact(slices.Clone(child))) != len(child) {
		return false
	}
	for _, v := range child {
		if !slices.Contains(parent, v) {
			return false
		}
	}
	return true
}
func narrowed(child, parent Grant) bool {
	if child.Budget < 0 || child.Budget > parent.Budget || child.Deadline > parent.Deadline || child.Deadline < 1 || !subset(child.Actions, parent.Actions) || len(child.Paths) == 0 || !slices.IsSorted(child.Paths) || len(slices.Compact(slices.Clone(child.Paths))) != len(child.Paths) {
		return false
	}
	for _, p := range child.Paths {
		if p != "." && !source.ValidPath(p) || !pathAllowed(parent.Paths, p) {
			return false
		}
	}
	return true
}
func (s *Store) lineage(tx *sql.Tx, t Task, logical int64) error {
	seen := map[string]bool{}
	for {
		if seen[t.ID] {
			return wire.Fail(503, "recovering")
		}
		seen[t.ID] = true
		if t.Cancelled || t.State == "cancelled" || logical >= t.Checkpoint.Grant.Deadline {
			return wire.Fail(403, "scope-rejected")
		}
		if t.ParentID == nil {
			return nil
		}
		p, e := s.task(tx, *t.ParentID)
		if e != nil {
			return e
		}
		if !narrowed(t.Checkpoint.Grant, p.Checkpoint.Grant) {
			return wire.Fail(503, "recovering")
		}
		t = p
	}
}
func (s *Store) createTask(tx *sql.Tx, parent *string, base *string, c Checkpoint) (Task, error) {
	var count int
	if e := tx.QueryRow("SELECT count(*) FROM tasks WHERE state NOT IN ('complete','cancelled')").Scan(&count); e != nil {
		return Task{}, e
	}
	if count >= 8 {
		return Task{}, wire.Fail(429, "budget-exhausted")
	}
	id, e := source.NewID()
	if e != nil {
		return Task{}, e
	}
	checkpoint, e := saveCheckpoint(tx, c)
	if e != nil {
		return Task{}, e
	}
	var fixture sql.NullString
	if parent != nil {
		if e = tx.QueryRow("SELECT fixture_digest FROM tasks WHERE id=? AND objective_id=?", *parent, s.objective).Scan(&fixture); e != nil {
			return Task{}, e
		}
	}
	if _, e = tx.Exec("INSERT INTO tasks VALUES(?,?,?,'agent','ready',NULL,0,1,0,?,?,?,0)", id, s.objective, nullID(parent), nullID(base), checkpoint, fixture); e != nil {
		return Task{}, e
	}
	return s.task(tx, id)
}
func (s *Store) authorizeTask(tx *sql.Tx, c wire.Command, p security.Principal, o Objective, a Authority) (Task, error) {
	if c.TaskID == nil {
		return Task{}, wire.Fail(403, "scope-rejected")
	}
	t, e := s.task(tx, *c.TaskID)
	if e != nil {
		return t, e
	}
	if !slices.Contains(t.Checkpoint.Grant.Actions, c.Action) {
		return t, wire.Fail(403, "scope-rejected")
	}
	if e = s.lineage(tx, t, a.LogicalTime); e != nil {
		return t, e
	}
	if c.ExpectedVersion != t.Version {
		return t, wire.Fail(409, "stale-version")
	}
	if !sameID(c.BaseRevision, o.AcceptedRevision) || !sameID(c.BaseRevision, t.SourceRevision) {
		return t, wire.Fail(409, "stale-base")
	}
	if c.Action != "claim" {
		if t.Owner == nil || *t.Owner != p.ID || t.OwnerEpoch != c.WorkerEpoch || t.State != "owned" || a.LogicalTime >= t.LeaseDeadline {
			return t, wire.Fail(409, "stale-owner")
		}
	} else if c.WorkerEpoch != t.OwnerEpoch {
		return t, wire.Fail(409, "stale-owner")
	}
	return t, nil
}
func sameID(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
func (s *Store) event(tx *sql.Tx, kind string, data any, logical int64) error {
	b, e := source.Canonical(data)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO events(objective_id,kind,body,created) VALUES(?,?,?,?)", s.objective, kind, b, logical)
	return e
}
func (s *Store) workAction(tx *sql.Tx, c wire.Command, p security.Principal, j *security.Journal, o Objective, a Authority, t Task) (any, error) {
	switch c.Action {
	case "create-objective":
		if p.Class != "controller" || c.TaskID != nil || c.ExpectedVersion != o.Version || o.State != "proposed" {
			return nil, wire.Fail(409, "stale-version")
		}
		payload, e := wire.Payload[struct {
			Budget   int64 `json:"budget"`
			Deadline int64 `json:"deadline"`
		}](c)
		if e != nil {
			return nil, e
		}
		if payload.Budget < 1 || payload.Budget > 32 || payload.Deadline <= a.LogicalTime || payload.Deadline > a.LogicalTime+120 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		if _, e = tx.Exec("UPDATE objectives SET state='ready',version=version+1,budget_limit=?,deadline=?,block_reason=NULL WHERE id=?", payload.Budget, payload.Deadline, s.objective); e != nil {
			return nil, e
		}
		roles := []string{"expiration", "cache", "status"}
		if s.validationConfigured() {
			m, err := s.validationManifest(*j)
			if err != nil {
				return nil, err
			}
			if m.Profile == validation.WorkloadProfile {
				roles = validation.WorkloadRoles()
			}
		}
		for _, role := range roles {
			cp := Checkpoint{Context: json.RawMessage(`{}`), Grant: Grant{Actions: slices.Clone(j.Charter.Actions), Paths: slices.Clone(j.Charter.Paths), Budget: payload.Budget, Deadline: payload.Deadline}, Reads: []source.Read{}, Role: role, Schema: "codevium.checkpoint/v1"}
			if _, e = s.createTask(tx, nil, o.AcceptedRevision, cp); e != nil {
				return nil, e
			}
		}
		return s.objectiveState(tx)
	case "claim":
		if p.Class != "agent" || t.Kind != "agent" {
			return nil, wire.Fail(403, "scope-rejected")
		}
		if _, e := wire.Payload[struct{}](c); e != nil {
			return nil, e
		}
		if t.State != "ready" && !(t.State == "owned" && a.LogicalTime >= t.LeaseDeadline) {
			return nil, wire.Fail(409, "stale-owner")
		}
		deadline := min(a.LogicalTime+5, t.Checkpoint.Grant.Deadline)
		if _, e := tx.Exec("UPDATE tasks SET state='owned',owner=?,owner_epoch=owner_epoch+1,version=version+1,lease_deadline=? WHERE id=?", p.ID, deadline, t.ID); e != nil {
			return nil, e
		}
		return s.task(tx, t.ID)
	case "checkpoint":
		payload, e := wire.Payload[struct {
			Context json.RawMessage `json:"context"`
		}](c)
		if e != nil {
			return nil, e
		}
		normalized, e := wire.Normalize(payload.Context)
		if e != nil {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		t.Checkpoint.Context = normalized
		id, e := saveCheckpoint(tx, t.Checkpoint)
		if e != nil {
			return nil, e
		}
		if _, e = tx.Exec("UPDATE tasks SET checkpoint_digest=?,version=version+1 WHERE id=?", id, t.ID); e != nil {
			return nil, e
		}
		return s.task(tx, t.ID)
	case "publish-candidate":
		payload, e := wire.Payload[struct {
			RevisionID string `json:"revision_id"`
		}](c)
		if e != nil {
			return nil, e
		}
		r, e := loadRevision(tx, payload.RevisionID, s.objective)
		if e != nil {
			return nil, e
		}
		tree, _, e := loadTree(tx, r.TreeID)
		if e != nil {
			return nil, e
		}
		if e = validateRevision(tx, r, tree, s.objective); e != nil {
			return nil, e
		}
		if !sameID(r.ParentID, t.SourceRevision) {
			return nil, wire.Fail(409, "stale-base")
		}
		for _, path := range r.Dependencies.Writes {
			if !pathAllowed(t.Checkpoint.Grant.Paths, path) || !pathAllowed(j.Charter.Paths, path) {
				return nil, wire.Fail(403, "scope-rejected")
			}
		}
		t.Checkpoint.Candidate = &payload.RevisionID
		t.Checkpoint.Reads = r.Dependencies.Reads
		id, e := saveCheckpoint(tx, t.Checkpoint)
		if e != nil {
			return nil, e
		}
		if _, e = tx.Exec("UPDATE tasks SET checkpoint_digest=?,state='complete',version=version+1 WHERE id=?", id, t.ID); e != nil {
			return nil, e
		}
		return s.task(tx, t.ID)
	case "delegate":
		payload, e := wire.Payload[struct {
			Actions  []string `json:"actions"`
			Budget   int64    `json:"budget"`
			Deadline int64    `json:"deadline"`
			Paths    []string `json:"paths"`
		}](c)
		if e != nil {
			return nil, e
		}
		grant := Grant{payload.Actions, payload.Budget, payload.Deadline, payload.Paths}
		for _, path := range grant.Paths {
			if !pathAllowed(j.Charter.Paths, path) {
				return nil, wire.Fail(403, "scope-rejected")
			}
		}
		if !narrowed(grant, t.Checkpoint.Grant) || grant.Deadline <= a.LogicalTime || grant.Budget > o.BudgetLimit-o.BudgetSpent-o.BudgetReserved {
			return nil, wire.Fail(403, "scope-rejected")
		}
		cp := Checkpoint{Context: json.RawMessage(`{}`), Grant: grant, Reads: []source.Read{}, Role: t.Checkpoint.Role, Schema: "codevium.checkpoint/v1"}
		child, e := s.createTask(tx, &t.ID, t.SourceRevision, cp)
		if e != nil {
			return nil, e
		}
		if _, e = tx.Exec("UPDATE tasks SET version=version+1 WHERE id=?", t.ID); e != nil {
			return nil, e
		}
		return child, nil
	case "cancel":
		if o.State == "complete" || o.State == "cancelled" {
			return nil, wire.Fail(403, "scope-rejected")
		}
		if _, e := wire.Payload[struct{}](c); e != nil {
			return nil, e
		}
		if c.TaskID == nil {
			if p.Class != "controller" || c.ExpectedVersion != o.Version {
				return nil, wire.Fail(403, "scope-rejected")
			}
			if _, e := tx.Exec("UPDATE tasks SET cancelled=1,state='cancelled',owner=NULL,owner_epoch=owner_epoch+1,version=version+1"); e != nil {
				return nil, e
			}
			var pending int
			if e := tx.QueryRow("SELECT (SELECT count(*) FROM operations WHERE state NOT IN ('reconciled','blocked') OR reserved_units>0)+(SELECT count(*) FROM bindings)").Scan(&pending); e != nil {
				return nil, e
			}
			state := "cancelled"
			if s.verifierCleanupDebt() {
				pending++
			}
			// A configured provider needs a fresh inventory even when cached bindings
			// are empty. step must prove owned absence before publishing cancelled.
			if len(s.providers) > 0 {
				pending++
			}
			if pending > 0 {
				state = "cancelling"
			}
			if _, e := tx.Exec("UPDATE objectives SET state=?,version=version+1,block_reason=CASE WHEN ?='cancelling' THEN 'effect-reconciliation-required' ELSE NULL END WHERE id=?", state, state, s.objective); e != nil {
				return nil, e
			}
			return s.objectiveState(tx)
		}
		if _, e := tx.Exec(`WITH RECURSIVE descendants(id) AS (SELECT ? UNION ALL SELECT tasks.id FROM tasks JOIN descendants ON tasks.parent_id=descendants.id) UPDATE tasks SET cancelled=1,state='cancelled',owner=NULL,owner_epoch=owner_epoch+1,version=version+1 WHERE id IN (SELECT id FROM descendants)`, t.ID); e != nil {
			return nil, e
		}
		return s.task(tx, t.ID)
	case "step":
		if p.Class != "controller" || c.TaskID != nil || c.ExpectedVersion != o.Version {
			return nil, wire.Fail(403, "scope-rejected")
		}
		payload, e := wire.Payload[struct {
			Advance int64 `json:"advance"`
		}](c)
		if e != nil {
			return nil, e
		}
		if payload.Advance < 0 || payload.Advance > 120 || a.LogicalTime > 1<<60 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		j.Generation++
		j.LogicalTime += payload.Advance
		if e = security.Save(s.securityDir(), *j); e != nil {
			return nil, e
		}
		if s.afterJournal != nil {
			s.afterJournal()
		}
		if e = s.mirrorSecurity(tx, *j); e != nil {
			return nil, e
		}
		switch {
		case s.verifierFailed() && o.State != "cancelled" && o.State != "complete" && o.State != "cancelling":
			if o.State == "blocked" {
				return o, nil // Preserve the original reason and saved phase.
			}
			if e = s.event(tx, "verifier-resume", struct {
				State string `json:"state"`
			}{o.State}, j.LogicalTime); e != nil {
				return nil, e
			}
			_, e = tx.Exec("UPDATE objectives SET state='blocked',block_reason='verifier-unavailable-or-cleanup-debt',version=version+1 WHERE id=?", s.objective)
		case o.State == "cancelled" || o.State == "complete":
			return o, nil
		case j.LogicalTime >= o.Deadline && o.State != "proposed":
			_, e = tx.Exec("UPDATE objectives SET state='blocked',block_reason='objective-deadline',version=version+1 WHERE id=?", s.objective)
		case o.BudgetSpent+o.BudgetReserved >= o.BudgetLimit && o.State != "proposed":
			_, e = tx.Exec("UPDATE objectives SET state='blocked',block_reason='budget-exhausted',version=version+1 WHERE id=?", s.objective)
		case o.State == "blocked" && o.BlockReason != nil && *o.BlockReason == "verifier-unavailable-or-cleanup-debt":
			var body []byte
			if e = tx.QueryRow("SELECT body FROM events WHERE kind='verifier-resume' ORDER BY sequence DESC LIMIT 1").Scan(&body); e != nil {
				return nil, e
			}
			var prior struct {
				State string `json:"state"`
			}
			if e = source.DecodeCanonical(body, &prior); e != nil {
				return nil, e
			}
			if !slices.Contains([]string{"proposed", "ready", "running", "validating", "deploying", "observing", "reconciling"}, prior.State) {
				return nil, errors.New("invalid verifier resume phase")
			}
			_, e = tx.Exec("UPDATE objectives SET state=?,block_reason=NULL,version=version+1 WHERE id=?", prior.State, s.objective)
		case o.State == "ready":
			_, e = tx.Exec("UPDATE objectives SET state='running',version=version+1 WHERE id=?", s.objective)
		case o.State == "running":
			var remaining int
			if e = tx.QueryRow("SELECT count(*) FROM tasks WHERE state!='complete'").Scan(&remaining); e != nil {
				return nil, e
			}
			if remaining == 0 {
				if s.validationConfigured() {
					if e = s.prepareValidation(tx, *j, o); e != nil {
						return nil, e
					}
					break
				}
				_, e = tx.Exec("UPDATE objectives SET state='validating',version=version+1,block_reason='independent-validation-required' WHERE id=?", s.objective)
			}
		case o.State == "validating" && s.validationConfigured():
			// Independent verifier submits through the API; never build in SQL or HTTP.
		case o.State == "validating":
			_, e = tx.Exec("UPDATE objectives SET state='blocked',version=version+1,block_reason='independent-validation-unavailable' WHERE id=?", s.objective)
		}
		if e != nil {
			return nil, e
		}
		return s.objectiveState(tx)
	}
	return nil, wire.Fail(400, "unsupported-action")
}

func (s *Store) verifierFailed() bool {
	if !s.validationConfigured() {
		return false
	}
	for _, name := range []string{"validation.failure", "validation.unavailable", "validation.replacing"} {
		if _, e := os.Lstat(filepath.Join(s.securityDir(), name)); !os.IsNotExist(e) {
			return true
		}
	}
	return false
}

func (s *Store) verifierCleanupDebt() bool {
	if !s.validationConfigured() {
		return false
	}
	if _, e := os.Lstat(filepath.Join(s.securityDir(), "validation.failure")); !os.IsNotExist(e) {
		return true
	}
	for _, name := range []string{"validation.replacing", "validation.retiring"} {
		if _, e := os.Lstat(filepath.Join(s.securityDir(), name)); !os.IsNotExist(e) {
			return true
		}
	}
	_, e := os.Lstat(validation.SessionPath(s.root))
	return !os.IsNotExist(e)
}
