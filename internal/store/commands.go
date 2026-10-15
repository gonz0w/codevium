// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/infra"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

func (s *Store) authenticate(tx *sql.Tx, cert *x509.Certificate, j security.Journal, now time.Time) (security.Principal, error) {
	var zero security.Principal
	if cert == nil {
		return zero, wire.Fail(401, "identity-rejected")
	}
	id, e := security.Identity(cert)
	if e != nil {
		return zero, wire.Fail(401, "identity-rejected")
	}
	p, ok := j.Principal(id)
	if !ok || p.CertSHA256 != security.Fingerprint(cert.Raw) || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) || now.Unix() >= p.NotAfter {
		return zero, wire.Fail(401, "identity-rejected")
	}
	if p.Revoked {
		return zero, wire.Fail(403, "revoked")
	}
	ca, e := security.ReadPrivate(filepath.Join(s.securityDir(), "ca.crt"), 16384)
	if e != nil {
		return zero, wire.Fail(503, "recovering")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return zero, wire.Fail(503, "recovering")
	}
	if _, e = cert.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return zero, wire.Fail(401, "identity-rejected")
	}
	var class, fingerprint string
	var epoch, expiry int64
	var revoked bool
	if e = tx.QueryRow("SELECT class,cert_sha256,credential_epoch,revoked,not_after FROM principals WHERE id=?", id).Scan(&class, &fingerprint, &epoch, &revoked, &expiry); e != nil {
		if !errors.Is(e, sql.ErrNoRows) {
			return zero, e
		}
		return zero, wire.Fail(401, "identity-rejected")
	}
	if revoked {
		return zero, wire.Fail(403, "revoked")
	}
	if class != p.Class || fingerprint != p.CertSHA256 || epoch != p.Epoch || expiry != p.NotAfter {
		return zero, wire.Fail(503, "recovering")
	}
	if !slices.Contains(j.Charter.Principals, id) {
		return zero, wire.Fail(403, "scope-rejected")
	}
	return p, nil
}
func (s *Store) Authenticate(cert *x509.Certificate, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return ErrClosed
	}
	j, e := s.loadSecurity()
	if e != nil {
		return wire.Fail(503, "recovering")
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	_, e = s.authenticate(tx, cert, j, now)
	return e
}
func readAction(action string) bool {
	return action == "discover" || action == "inspect" || action == "history"
}
func externalError(e error) error {
	var fault *wire.Fault
	if errors.As(e, &fault) {
		return e
	}
	if errors.Is(e, sql.ErrNoRows) {
		return wire.Fail(404, "unknown-object")
	}
	if errors.Is(e, ErrConflict) {
		return wire.Fail(409, "stale-base")
	}
	if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		return wire.Fail(503, "unavailable")
	}
	return wire.Fail(503, "unavailable")
}
func (s *Store) Execute(ctx context.Context, cert *x509.Certificate, c wire.Command, clock func() time.Time) (wire.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var reply wire.Response
	if s.db == nil {
		return reply, wire.Fail(503, "unavailable")
	}
	if !slices.Contains(wire.Actions, c.Action) {
		return reply, wire.Fail(400, "unsupported-action")
	}
	now := clock()
	if c.ExpiresUnix <= now.Unix() || c.ExpiresUnix > now.Unix()+60 {
		return reply, wire.Fail(400, "invalid-envelope")
	}
	j, e := s.loadSecurity()
	if e != nil {
		return reply, wire.Fail(503, "recovering")
	}
	if !slices.Contains(j.Charter.Actions, c.Action) {
		return reply, wire.Fail(403, "scope-rejected")
	}
	var evidenceViews []infra.View
	if c.Action == "publish-evidence" {
		check, err := s.db.Begin()
		if err != nil {
			return reply, err
		}
		p, err := s.authenticate(check, cert, j, clock())
		var receipts int
		if err == nil {
			err = check.QueryRow("SELECT count(*) FROM requests WHERE principal=? AND objective_id=? AND request_id=?", p.ID, s.objective, c.RequestID).Scan(&receipts)
		}
		_ = check.Rollback()
		if err != nil {
			return reply, err
		}
		if p.Class != "verifier" {
			return reply, wire.Fail(403, "scope-rejected")
		}
		// Historical receipts and negative proofs do not depend on provider uptime.
		// This is only an allocation hint; full signature/result checks remain in SQL.
		if receipts == 0 {
			envelope, err := wire.Payload[validation.Envelope](c)
			if err != nil {
				return reply, err
			}
			var proposed validation.Predicate
			if err = source.DecodeCanonical(envelope.Payload, &proposed); err != nil {
				return reply, wire.Fail(400, "invalid-envelope")
			}
			if proposed.Passed {
				evidenceViews, e = s.providerViews(ctx)
				if e != nil {
					return reply, externalError(e)
				}
			}
		}
	}
	s.commandContext = ctx
	defer func() { s.commandContext = nil; s.commandGuard = nil }()
	var scratch string
	replayed := false
	e = s.transaction(func(tx *sql.Tx) error {
		if e := s.validationMetadata(tx); e != nil {
			return e
		}
		p, e := s.authenticate(tx, cert, j, clock())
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
		if c.Action != "discover" && (c.ObjectiveID == nil || *c.ObjectiveID != s.objective) {
			return wire.Fail(403, "scope-rejected")
		}
		if readAction(c.Action) {
			if c.TaskID != nil || c.BaseRevision != nil || c.Incarnation != nil || c.ExpectedVersion != 0 || c.WorkerEpoch != 0 {
				return wire.Fail(400, "invalid-envelope")
			}
		} else {
			if a.Mode != "active" {
				return wire.Fail(503, "recovering")
			}
			if c.Incarnation == nil || *c.Incarnation != a.Incarnation {
				return wire.Fail(409, "authority-changed")
			}
		}
		s.commandGuard = func(tx *sql.Tx) error {
			if c.ExpiresUnix <= clock().Unix() {
				return wire.Fail(400, "invalid-envelope")
			}
			current, e := s.loadSecurity()
			if e != nil {
				return wire.Fail(503, "recovering")
			}
			if _, e = s.authenticate(tx, cert, current, clock()); e != nil {
				return e
			}
			if e := s.validationMetadata(tx); e != nil {
				return e
			}
			return securityMatches(tx, current)
		}
		// Authorization is re-evaluated before historical receipt disclosure. Task
		// ownership/version is evaluated after receipt lookup, so a committed retry can
		// recover its original response while never reapplying the transition.
		if c.TaskID != nil {
			task, e := s.task(tx, *c.TaskID)
			if e != nil {
				return e
			}
			for _, path := range task.Checkpoint.Grant.Paths {
				if !pathAllowed(j.Charter.Paths, path) {
					return wire.Fail(403, "scope-rejected")
				}
			}
			if !slices.Contains(task.Checkpoint.Grant.Actions, c.Action) {
				return wire.Fail(403, "scope-rejected")
			}
			if e = s.lineage(tx, task, a.LogicalTime); e != nil {
				return e
			}
		}
		if !readAction(c.Action) && c.TaskID == nil && p.Class != "controller" && !(p.Class == "verifier" && (c.Action == "publish-evidence" || c.Action == "put-blob")) {
			return wire.Fail(403, "scope-rejected")
		}
		encoded, e := source.Canonical(c)
		if e != nil {
			return e
		}
		digest := source.ID("request", encoded)
		if !readAction(c.Action) {
			var prior string
			var response []byte
			e = tx.QueryRow("SELECT body_digest,response FROM requests WHERE principal=? AND objective_id=? AND request_id=?", p.ID, s.objective, c.RequestID).Scan(&prior, &response)
			if e == nil {
				if prior != digest {
					return wire.Fail(409, "request-reused")
				}
				replayed = true
				if e = source.DecodeCanonical(response, &reply); e != nil {
					return wire.Fail(503, "recovering")
				}
				return nil
			}
			if !errors.Is(e, sql.ErrNoRows) {
				return e
			}
		}
		var t Task
		if !readAction(c.Action) && c.TaskID != nil {
			t, e = s.authorizeTask(tx, c, p, o, a)
			if e != nil {
				return e
			}
		} else if !readAction(c.Action) {
			if c.ExpectedVersion != o.Version {
				return wire.Fail(409, "stale-version")
			}
			if c.WorkerEpoch != 0 || !sameID(c.BaseRevision, o.AcceptedRevision) {
				return wire.Fail(409, "stale-base")
			}
		}
		if !readAction(c.Action) && c.Action != "cancel" && c.Action != "step" && c.Action != "create-objective" && !(p.Class == "verifier" && (c.Action == "publish-evidence" || c.Action == "put-blob") && o.State == "validating") {
			if o.State != "ready" && o.State != "running" {
				return wire.Fail(403, "scope-rejected")
			}
			if a.LogicalTime >= o.Deadline {
				return wire.Fail(429, "budget-exhausted")
			}
		}

		if p.Class == "verifier" && !readAction(c.Action) && o.State != "validating" {
			return wire.Fail(403, "scope-rejected")
		}
		if !readAction(c.Action) && c.Action != "step" && c.Action != "cancel" && c.Action != "create-objective" && a.LogicalTime >= o.Deadline {
			return wire.Fail(429, "budget-exhausted")
		}
		var data any
		switch c.Action {
		case "discover":
			if _, e = wire.Payload[struct{}](c); e != nil {
				return e
			}
			data = struct {
				Actions       []string           `json:"actions"`
				Adapters      []infra.Capability `json:"adapters"`
				Authority     Authority          `json:"authority"`
				CapabilityIDs []string           `json:"capability_ids"`
				Facility      string             `json:"facility"`
				MaxCommand    int                `json:"max_command"`
				MaxResponse   int                `json:"max_response"`
				Schema        string             `json:"schema"`
			}{wire.Actions, s.infrastructureCapabilities(), a, s.infrastructureCapabilityIDs(), s.facility(), wire.MaxCommand, wire.MaxResponse, "codevium.commands/v1"}
		case "inspect":
			data, e = s.inspect(tx, c, o, a, p)
		case "history":
			data, e = s.historyCommand(tx, c)
		case "put-blob":
			var chunk Chunk
			chunk, e = wire.Payload[Chunk](c)
			if e != nil {
				return e
			}
			// Reuse the admitted chunk transaction while replacing its payload-only
			// receipt with the complete, authenticated command receipt below.
			var receipt []byte
			receipt, e = s.putChunk(tx, p.ID, c.RequestID, chunk, now.Unix())
			if e != nil {
				return wire.Fail(400, "invalid-envelope")
			}
			if _, e = tx.Exec("DELETE FROM requests WHERE principal=? AND objective_id=? AND request_id=?", p.ID, s.objective, c.RequestID); e != nil {
				return e
			}
			data = json.RawMessage(receipt)
		case "publish-evidence":
			data, e = s.evidenceAction(tx, c, p, j, o, a, evidenceViews)
		case "publish-revision":
			data, e = s.publishCommand(tx, c, p, t, j.Charter)
		case "compose":
			payload, err := wire.Payload[struct {
				Base    string   `json:"base"`
				Members []string `json:"members"`
			}](c)
			if err != nil {
				return err
			}
			if o.AcceptedRevision == nil || payload.Base != *o.AcceptedRevision {
				return wire.Fail(409, "stale-base")
			}
			for _, member := range payload.Members {
				revision, err := loadRevision(tx, member, s.objective)
				if err != nil {
					return err
				}
				for _, path := range revision.Dependencies.Writes {
					if !pathAllowed(j.Charter.Paths, path) || c.TaskID != nil && !pathAllowed(t.Checkpoint.Grant.Paths, path) {
						return wire.Fail(403, "scope-rejected")
					}
				}
			}
			var id string
			id, e = s.compose(tx, payload.Base, payload.Members)
			data = struct {
				CompositionID string `json:"composition_id"`
			}{id}
		case "materialize":
			payload, err := wire.Payload[struct {
				RevisionID string `json:"revision_id"`
			}](c)
			if err != nil {
				return err
			}
			r, err := loadRevision(tx, payload.RevisionID, s.objective)
			if err != nil {
				return err
			}
			tree, blobs, err := loadTree(tx, r.TreeID)
			if err != nil {
				return err
			}
			if err = validateRevision(tx, r, tree, s.objective); err != nil {
				return err
			}
			var size int64
			for _, entry := range tree {
				if entry.Blob != nil {
					size += int64(len(blobs[*entry.Blob]))
				}
			}
			if err = s.capacity(size + int64(len(tree)+1)*4096); err != nil {
				return wire.Fail(413, "limit-exceeded")
			}
			id, err := source.NewID()
			if err != nil {
				return err
			}
			scratch = filepath.Join(s.root, "scratch", "source-"+id)
			if err = os.Mkdir(scratch, 0700); err != nil {
				return err
			}
			if err = source.Populate(scratch, tree, blobs); err != nil {
				return err
			}
			data = struct {
				ScratchID string `json:"scratch_id"`
			}{id}
		default:
			data, e = s.workAction(tx, c, p, &j, o, a, t)
		}
		if e != nil {
			return e
		}
		a, e = s.current(tx)
		if e != nil {
			return e
		}
		o, e = s.objectiveState(tx)
		if e != nil {
			return e
		}
		versions := wire.Versions{Objective: o.Version}
		if c.TaskID != nil {
			updated, e := s.task(tx, *c.TaskID)
			if e != nil {
				return e
			}
			versions.Task = updated.Version
		}
		reply, e = wire.Reply(c, a.Incarnation, versions, data)
		if e != nil {
			return e
		}
		if !readAction(c.Action) {
			body, e := source.Canonical(reply)
			if e != nil {
				return e
			}
			if _, e = tx.Exec("INSERT INTO requests VALUES(?,?,?,?,?,200,?,?)", p.ID, s.objective, c.RequestID, digest, body, now.Unix(), c.ExpiresUnix); e != nil {
				return e
			}
			if e = s.event(tx, c.Action, struct {
				Principal string  `json:"principal"`
				RequestID string  `json:"request_id"`
				TaskID    *string `json:"task_id"`
			}{p.ID, c.RequestID, c.TaskID}, a.LogicalTime); e != nil {
				return e
			}
		}
		return nil
	})
	if e != nil {
		if scratch != "" {
			_ = os.RemoveAll(scratch)
		}
		return wire.Response{}, externalError(e)
	}
	if c.Action == "step" && !replayed && len(s.providers) > 0 && clock().Unix() < c.ExpiresUnix {
		// The step receipt commits before any external call. A retry replays it and
		// cannot dispatch twice; inspection reports the later durable effect result.
		check, err := s.db.Begin()
		if err == nil {
			current, loadErr := s.loadSecurity()
			if loadErr == nil {
				_, err = s.authenticate(check, cert, current, clock())
				if err == nil {
					err = securityMatches(check, current)
				}
			} else {
				err = loadErr
			}
			_ = check.Rollback()
		}
		if err == nil {
			if err = s.advanceInfrastructure(ctx, clock); err != nil {
				_ = s.transaction(func(tx *sql.Tx) error {
					return s.event(tx, "infrastructure-step-blocked", struct {
						Reason string `json:"reason"`
					}{"inspect-infrastructure-and-reconcile"}, 0)
				})
			}
		}
	}
	return reply, nil
}
func (s *Store) blobVisible(tx *sql.Tx, id, principal string) bool {
	// Published objects are visible within the objective. Stop at the first
	// witness; counting every private upload receipt makes shared-file repair
	// cost grow with unrelated durable command history.
	for _, witness := range []struct {
		query string
		args  []any
	}{
		{`SELECT 1 FROM tree_entries e JOIN revisions r ON r.tree_id=e.tree_id JOIN changes c ON c.id=r.change_id WHERE c.objective_id=? AND e.blob_digest=? LIMIT 1`, []any{s.objective, id}},
		{`SELECT 1 FROM evidence e JOIN compositions c ON c.id=e.composition_id WHERE c.objective_id=? AND e.artifact_digest=? LIMIT 1`, []any{s.objective, id}},
		{`SELECT 1 FROM tasks WHERE objective_id=? AND (checkpoint_digest=? OR fixture_digest=?) LIMIT 1`, []any{s.objective, id, id}},
		{`SELECT 1 FROM requests WHERE principal=? AND objective_id=? AND json_extract(response,'$.data.blob_id')=? AND json_extract(response,'$.data.complete')=1 LIMIT 1`, []any{principal, s.objective, id}},
	} {
		var n int
		err := tx.QueryRow(witness.query, witness.args...).Scan(&n)
		if err == nil {
			return n == 1
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false
		}
	}
	return false
}
func (s *Store) publishCommand(tx *sql.Tx, c wire.Command, p security.Principal, t Task, charter security.Charter) (Published, error) {
	var out Published
	payload, e := wire.Payload[struct {
		ChangeID         string  `json:"change_id"`
		DependenciesBlob string  `json:"dependencies_blob"`
		Intent           string  `json:"intent"`
		ManifestBlob     string  `json:"manifest_blob"`
		ParentID         *string `json:"parent_id"`
		TreeID           string  `json:"tree_id"`
	}](c)
	if e != nil {
		return out, e
	}
	if !source.ValidID(payload.ChangeID, 32) || !validIntent(payload.Intent) || !sameID(payload.ParentID, c.BaseRevision) {
		return out, wire.Fail(400, "invalid-envelope")
	}
	if !s.blobVisible(tx, payload.ManifestBlob, p.ID) || !s.blobVisible(tx, payload.DependenciesBlob, p.ID) {
		return out, wire.Fail(403, "scope-rejected")
	}
	manifest, e := loadBlob(tx, payload.ManifestBlob)
	if e != nil {
		return out, e
	}
	dependencies, e := loadBlob(tx, payload.DependenciesBlob)
	if e != nil {
		return out, e
	}
	var tree source.Tree
	var deps source.Dependencies
	if source.DecodeCanonical(manifest, &tree) != nil || source.DecodeCanonical(dependencies, &deps) != nil {
		return out, wire.Fail(400, "invalid-envelope")
	}
	paths := charter.Paths
	if c.TaskID != nil {
		paths = t.Checkpoint.Grant.Paths
	}
	for _, path := range deps.Writes {
		if !pathAllowed(paths, path) || !pathAllowed(charter.Paths, path) {
			return out, wire.Fail(403, "scope-rejected")
		}
	}
	for _, read := range deps.Reads {
		if !pathAllowed(paths, read.Path) || !pathAllowed(charter.Paths, read.Path) {
			return out, wire.Fail(403, "scope-rejected")
		}
	}
	for _, entry := range tree {
		if entry.Blob != nil && !s.blobVisible(tx, *entry.Blob, p.ID) {
			return out, wire.Fail(403, "scope-rejected")
		}
	}
	var owner, intent string
	e = tx.QueryRow("SELECT objective_id,intent FROM changes WHERE id=?", payload.ChangeID).Scan(&owner, &intent)
	if errors.Is(e, sql.ErrNoRows) {
		if _, e = tx.Exec("INSERT INTO changes VALUES(?,?,?)", payload.ChangeID, s.objective, payload.Intent); e != nil {
			return out, e
		}
	} else if e != nil {
		return out, e
	} else if owner != s.objective || intent != payload.Intent {
		return out, wire.Fail(409, "request-reused")
	}
	out, e = s.publish(tx, Proposal{Revision: source.Revision{ChangeID: payload.ChangeID, Dependencies: deps, ParentID: payload.ParentID, TreeID: payload.TreeID}, Tree: tree})
	if e != nil {
		return out, wire.Fail(400, "invalid-envelope")
	}
	return out, nil
}
func (s *Store) historyCommand(tx *sql.Tx, c wire.Command) ([]HistoryEntry, error) {
	p, e := wire.Payload[struct {
		After string `json:"after"`
		Limit int    `json:"limit"`
	}](c)
	if e != nil {
		return nil, e
	}
	if p.Limit < 1 || p.Limit > 100 || p.After != "" && !source.ValidID(p.After, 64) {
		return nil, wire.Fail(400, "invalid-envelope")
	}
	rows, e := tx.Query("SELECT r.id,r.change_id,r.tree_id,r.parent_id FROM revisions r JOIN changes c ON c.id=r.change_id WHERE c.objective_id=? AND r.id>? ORDER BY r.id LIMIT ?", s.objective, p.After, p.Limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []HistoryEntry{}
	for rows.Next() {
		var h HistoryEntry
		var parent sql.NullString
		if e = rows.Scan(&h.RevisionID, &h.ChangeID, &h.TreeID, &parent); e != nil {
			return nil, e
		}
		h.ParentID = stringPointer(parent)
		out = append(out, h)
	}
	return out, rows.Err()
}
func (s *Store) inspect(tx *sql.Tx, c wire.Command, o Objective, a Authority, p security.Principal) (any, error) {
	payload, e := wire.Payload[struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}](c)
	if e != nil {
		return nil, e
	}
	switch payload.Kind {
	case "release":
		if payload.ID != nil || payload.Offset != 0 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		return s.releaseList(tx)
	case "evidence":
		if payload.ID != nil || payload.Offset != 0 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		return s.evidenceList(tx)
	case "validation":
		if payload.ID != nil || payload.Offset != 0 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		j, err := s.loadSecurity()
		if err != nil {
			return nil, err
		}
		return s.validationJob(tx, j)
	case "infrastructure":
		if payload.ID != nil || payload.Offset != 0 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		return s.infrastructureInspection(tx)
	case "objective":
		if payload.ID != nil || payload.Offset != 0 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		tasks, e := s.taskList(tx)
		if e != nil {
			return nil, e
		}
		if len(tasks) > 100 {
			return nil, wire.Fail(413, "limit-exceeded")
		}
		var pending int
		if e = tx.QueryRow("SELECT count(*) FROM operations WHERE state NOT IN ('reconciled','blocked') OR reserved_units>0").Scan(&pending); e != nil {
			return nil, e
		}
		verifier, e := s.verifierStatus()
		if e != nil {
			return nil, e
		}
		return struct {
			Authority         Authority       `json:"authority"`
			EvidenceEligible  bool            `json:"evidence_eligible"`
			NextAction        string          `json:"next_action"`
			Objective         Objective       `json:"objective"`
			PendingOperations int             `json:"pending_operations"`
			Tasks             []Task          `json:"tasks"`
			Verifier          *VerifierStatus `json:"verifier"`
		}{a, o.State == "validating" && s.validationConfigured() && !s.verifierFailed(), "inspect-task-or-run-controller-step", o, pending, tasks, verifier}, nil
	case "task":
		if payload.ID == nil || !source.ValidID(*payload.ID, 32) || payload.Offset != 0 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		return s.task(tx, *payload.ID)
	case "revision":
		if payload.ID == nil || payload.Offset != 0 {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		r, e := loadRevision(tx, *payload.ID, s.objective)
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
		return struct {
			Revision source.Revision `json:"revision"`
			Tree     source.Tree     `json:"tree"`
		}{r, tree}, nil
	case "blob":
		if payload.ID == nil || !s.blobVisible(tx, *payload.ID, p.ID) {
			return nil, wire.Fail(403, "scope-rejected")
		}
		b, e := loadBlob(tx, *payload.ID)
		if e != nil {
			return nil, e
		}
		if payload.Offset < 0 || payload.Offset > len(b) {
			return nil, wire.Fail(400, "invalid-envelope")
		}
		end := min(payload.Offset+32768, len(b))
		return struct {
			BlobID string `json:"blob_id"`
			Bytes  []byte `json:"bytes_b64"`
			Offset int    `json:"offset"`
			Total  int    `json:"total_bytes"`
		}{*payload.ID, b[payload.Offset:end], payload.Offset, len(b)}, nil
	}
	return nil, wire.Fail(400, "invalid-envelope")
}
