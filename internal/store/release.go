// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"database/sql"
	"errors"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
)

type acceptedSubject struct {
	Artifact      string `json:"artifact"`
	CompositionID string `json:"composition_id"`
	EvidenceID    string `json:"evidence_id"`
	RevisionID    string `json:"revision_id"`
}

// ReleaseObservation is a historical, exact synthetic inventory observation.
// It cannot assert HTTP health or compatibility of an actual deployment target.
type ReleaseObservation struct {
	Authority     Authority       `json:"authority"`
	ObservationID string          `json:"observation_id"`
	Phase         string          `json:"phase"`
	Plan          infra.Plan      `json:"plan"`
	PlanID        string          `json:"plan_id"`
	Schema        string          `json:"schema"`
	Subject       acceptedSubject `json:"subject"`
}

func (r ReleaseObservation) identity() (string, error) {
	return source.ObjectID("release-observation", struct {
		Authority Authority       `json:"authority"`
		Phase     string          `json:"phase"`
		PlanID    string          `json:"plan_id"`
		Schema    string          `json:"schema"`
		Subject   acceptedSubject `json:"subject"`
	}{r.Authority, r.Phase, r.PlanID, r.Schema, r.Subject})
}

func acceptedRelease(q queryer) (acceptedSubject, error) {
	var subject acceptedSubject
	var body []byte
	if e := q.QueryRow("SELECT body FROM events WHERE kind='governing-acceptance' ORDER BY sequence DESC LIMIT 1").Scan(&body); e != nil {
		return subject, e
	}
	if e := source.DecodeCanonical(body, &subject); e != nil {
		return subject, e
	}
	var payload []byte
	var composition string
	if e := q.QueryRow("SELECT composition_id,payload FROM evidence WHERE id=?", subject.EvidenceID).Scan(&composition, &payload); e != nil {
		return subject, e
	}
	var p validation.Predicate
	if e := source.DecodeCanonical(payload, &p); e != nil {
		return subject, e
	}
	var sourceTree, evidenceTree string
	if e := q.QueryRow("SELECT tree_id FROM revisions WHERE id=?", subject.RevisionID).Scan(&sourceTree); e != nil {
		return subject, e
	}
	if e := q.QueryRow("SELECT tree_id FROM compositions WHERE id=?", composition).Scan(&evidenceTree); e != nil {
		return subject, e
	}
	if !p.Passed || p.Purpose != "governing-acceptance" || p.ArtifactSHA256 != subject.Artifact || p.CompositionID != subject.CompositionID || composition != subject.CompositionID || sourceTree != evidenceTree {
		return subject, errors.New("release acceptance subject mismatch")
	}
	return subject, nil
}

// closedInventory additionally rejects owned resources outside the bindings.
// A cached binding disappearing is never evidence that provider cleanup passed.
func closedInventory(p infra.Plan) error {
	owned := map[string]bool{}
	for _, b := range p.Bindings {
		if b.Pending != nil || len(b.Retiring) > 0 {
			return errors.New("release replacement debt")
		}
		owned[b.Resource.AdapterID+"/"+b.Resource.ID] = true
	}
	for _, v := range p.Observations {
		for _, r := range v.Resources {
			if r.Owner != p.Grant.Owner {
				continue
			}
			key := r.AdapterID + "/" + r.ID
			if !owned[key] {
				return errors.New("release orphan debt")
			}
			delete(owned, key)
		}
	}
	if len(owned) != 0 {
		return errors.New("release missing resource")
	}
	return nil
}

// observeRelease is called only after rebuilding a whole-DAG plan against fresh
// provider inventories. A wait/readiness result is explicitly not convergence.
// The fixed proof environment is temporary: observe once, verify again on a
// later step (repairing drift in between), then retire it before completion.
func (s *Store) observeRelease(p infra.Plan, retiring bool) error {
	if len(p.Effects) != 0 || p.Wait != "" {
		return nil
	}
	if e := closedInventory(p); e != nil {
		return e
	}
	return s.transaction(func(tx *sql.Tx) error {
		j, e := s.loadSecurity()
		if e != nil {
			return e
		}
		if e = securityMatches(tx, j); e != nil {
			return e
		}
		a, e := s.current(tx)
		if e != nil {
			return e
		}
		o, e := s.objectiveState(tx)
		if e != nil {
			return e
		}
		if a.Mode != "active" || s.verifierFailed() || o.AcceptedRevision == nil || j.LogicalTime >= o.Deadline || p.PolicyEpoch != j.PolicyEpoch || p.TrustEpoch != j.TrustEpoch {
			return errors.New("release authority changed")
		}
		subject, e := acceptedRelease(tx)
		if e != nil {
			return e
		}
		if subject.RevisionID != *o.AcceptedRevision {
			return errors.New("release source changed")
		}
		if e = s.desiredEvidence(tx, p.Desired); e != nil {
			return e
		}
		state, kind := "observing", "release-observed"
		switch {
		case retiring && o.State == "observing":
			if len(p.Desired.Resources) != 0 || len(p.Bindings) != 0 || s.verifierCleanupDebt() {
				return errors.New("release cleanup incomplete")
			}
			state, kind = "complete", "release-complete"
		case !retiring && o.State == "observing":
			state, kind = "observing", "release-healthy"
		case !retiring && o.State == "deploying":
		default:
			return errors.New("invalid release phase")
		}
		if kind != "release-complete" && !infra.Same(p.Desired, validatedDesired(p.Grant, subject.Artifact)) {
			return errors.New("release target missing")
		}
		id, e := p.ID()
		if e != nil {
			return e
		}
		record := ReleaseObservation{Authority: a, Phase: kind, Plan: p, PlanID: id, Schema: "codevium.release-observation/v1", Subject: subject}
		if record.ObservationID, e = record.identity(); e != nil {
			return e
		}
		if e = s.event(tx, kind, record, j.LogicalTime); e != nil {
			return e
		}
		// Publish current observation generations; inspection remains a historical
		// projection, never a new live health check.
		for _, b := range p.Bindings {
			for _, v := range p.Observations {
				for _, r := range v.Resources {
					if b.Resource.AdapterID == r.AdapterID && b.Resource.ID == r.ID {
						b.Resource = r
					}
				}
			}
			if e = s.saveBinding(tx, b); e != nil {
				return e
			}
		}
		_, e = tx.Exec("UPDATE objectives SET state=?,block_reason=NULL,version=version+1 WHERE id=?", state, s.objective)
		return e
	})
}

func (s *Store) releaseList(q queryer) ([]ReleaseObservation, error) {
	rows, e := q.Query("SELECT kind,body FROM events WHERE kind IN ('release-observed','release-healthy','release-complete') ORDER BY sequence LIMIT 4")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []ReleaseObservation{}
	for rows.Next() {
		var body []byte
		var kind string
		var record ReleaseObservation
		if e = rows.Scan(&kind, &body); e != nil {
			return nil, e
		}
		if e = source.DecodeCanonical(body, &record); e != nil {
			return nil, e
		}
		if record.Phase != kind {
			return nil, errors.New("release event phase mismatch")
		}
		out = append(out, record)
		if len(out) > 3 {
			return nil, errors.New("release observation limit")
		}
	}
	return out, rows.Err()
}

func (s *Store) releaseIntegrity(q queryer) error {
	records, e := s.releaseList(q)
	if e != nil {
		return e
	}
	o, e := s.objectiveState(q)
	if e != nil {
		return e
	}
	if o.State == "complete" && len(records) != 3 || len(records) == 3 && o.State != "complete" {
		return errors.New("release terminal state mismatch")
	}
	if len(records) == 0 {
		return nil
	}
	subject, e := acceptedRelease(q)
	if e != nil {
		return e
	}
	if o.AcceptedRevision == nil || *o.AcceptedRevision != subject.RevisionID {
		return errors.New("release accepted source mismatch")
	}
	for index, r := range records {
		phases := []string{"release-observed", "release-healthy", "release-complete"}
		p := r.Plan
		id, err := p.ID()
		observationID, identityErr := r.identity()
		if err != nil || identityErr != nil || r.Schema != "codevium.release-observation/v1" || r.Phase != phases[index] || r.PlanID != id || r.ObservationID != observationID || r.Authority.ObjectiveID != s.objective || r.Authority.Mode != "active" || !source.ValidID(r.Authority.Incarnation, 64) || r.Authority.LogicalTime < 0 || !infra.Same(r.Subject, subject) {
			return errors.New("invalid release observation")
		}
		rebuilt, err := infra.Build(p.Desired, p.Observations, p.Bindings, p.Grant, p.Imports, p.PolicyEpoch, p.TrustEpoch)
		if err != nil || !infra.Same(p, rebuilt) || len(p.Effects) != 0 || p.Wait != "" || closedInventory(p) != nil {
			return errors.New("invalid release convergence")
		}
		if index < 2 && !infra.Same(p.Desired, validatedDesired(p.Grant, subject.Artifact)) || index == 2 && (len(p.Desired.Resources) != 0 || len(p.Bindings) != 0) {
			return errors.New("release subject or cleanup mismatch")
		}
	}
	return nil
}
