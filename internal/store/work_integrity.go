// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"errors"
	"slices"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func databaseIntegrity(q queryer) error {
	var result string
	if e := q.QueryRow("PRAGMA integrity_check").Scan(&result); e != nil {
		return e
	}
	if result != "ok" {
		return errors.New("database integrity failed")
	}
	rows, e := q.Query("PRAGMA foreign_key_check")
	if e != nil {
		return e
	}
	bad := rows.Next()
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	if bad {
		return errors.New("database foreign keys failed")
	}
	return nil
}
func (s *Store) workIntegrity(q queryer) error {
	if e := databaseIntegrity(q); e != nil {
		return e
	}
	o, e := s.objectiveState(q)
	if e != nil {
		return e
	}
	var body []byte
	if e = q.QueryRow("SELECT body FROM policies WHERE digest=?", o.CharterDigest).Scan(&body); e != nil {
		return e
	}
	var charter security.Charter
	if e = source.DecodeCanonical(body, &charter); e != nil {
		return e
	}
	if charter.Schema != "codevium.charter/v1" || source.ID("policy", body) != o.CharterDigest {
		return errors.New("invalid objective charter")
	}
	tasks, e := s.taskList(q)
	if e != nil {
		return e
	}
	byID := map[string]Task{}
	for _, t := range tasks {
		if e = s.repairIntegrity(q, t); e != nil {
			return e
		}
		grant := t.Checkpoint.Grant
		if !source.ValidID(t.ID, 32) || t.Kind != "agent" || grant.Budget > o.BudgetLimit || grant.Deadline > o.Deadline || !subset(grant.Actions, charter.Actions) || !slices.IsSorted(grant.Paths) || len(slices.Compact(slices.Clone(grant.Paths))) != len(grant.Paths) {
			return errors.New("invalid work grant")
		}
		for _, p := range grant.Paths {
			if p != "." && !source.ValidPath(p) {
				return errors.New("invalid grant path")
			}
		}
		if _, e = wire.Normalize(t.Checkpoint.Context); e != nil {
			return e
		}
		previous := ""
		for _, r := range t.Checkpoint.Reads {
			if r.Path <= previous || r.Path != "." && !source.ValidPath(r.Path) || !source.ValidID(r.Version, 64) {
				return errors.New("invalid checkpoint reads")
			}
			previous = r.Path
		}
		if t.SourceRevision != nil {
			if _, e = loadRevision(q, *t.SourceRevision, s.objective); e != nil {
				return e
			}
		}
		if t.Checkpoint.Candidate != nil {
			r, e := loadRevision(q, *t.Checkpoint.Candidate, s.objective)
			if e != nil {
				return e
			}
			if !sameID(r.ParentID, t.SourceRevision) {
				return errors.New("candidate/source mismatch")
			}
		}
		if t.State == "owned" && (t.Owner == nil || t.LeaseDeadline < 1 || t.OwnerEpoch < 1) || t.LeaseDeadline > grant.Deadline {
			return errors.New("invalid work ownership")
		}
		byID[t.ID] = t
	}
	for _, t := range tasks {
		seen := map[string]bool{}
		for t.ParentID != nil {
			if seen[t.ID] {
				return errors.New("work lineage cycle")
			}
			seen[t.ID] = true
			parent, ok := byID[*t.ParentID]
			if !ok || !narrowed(t.Checkpoint.Grant, parent.Checkpoint.Grant) {
				return errors.New("invalid delegated scope")
			}
			t = parent
		}
	}
	rows, e := q.Query("SELECT request_id,body_digest,response,objective_id,principal FROM requests")
	if e != nil {
		return e
	}
	defer rows.Close()
	for rows.Next() {
		var id, digest, objective, principal string
		var response []byte
		if e = rows.Scan(&id, &digest, &response, &objective, &principal); e != nil {
			return e
		}
		var r wire.Response
		if !source.ValidID(id, 32) || !source.ValidID(digest, 64) || !source.ValidID(principal, 32) || objective != s.objective || source.DecodeCanonical(response, &r) != nil || r.Schema != "codevium.responses/v1" || r.RequestID != id {
			return errors.New("invalid durable command receipt")
		}
	}
	if e = rows.Err(); e != nil {
		return e
	}
	rows.Close()
	return s.evidenceIntegrity(q)
}

// VerifyAuthority is an offline integrity check, not activation or provider proof.
func (s *Store) VerifyAuthority() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	if e := s.check(); e != nil {
		return e
	}
	j, e := s.loadSecurity()
	if e != nil {
		return e
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = securityMatches(tx, j); e != nil {
		return e
	}
	if e = s.workIntegrity(tx); e != nil {
		return e
	}
	return s.infrastructureIntegrity(tx)
}
