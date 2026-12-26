// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func checkpointContext(c wire.Command) json.RawMessage {
	p, err := wire.Payload[struct {
		Context json.RawMessage `json:"context"`
	}](c)
	if err != nil {
		var ok bool
		if p.Context, ok = checkpointSummary(c); !ok {
			return nil
		}
	}
	if len(p.Context) == 0 || string(p.Context) == "null" {
		return nil
	}
	normalized, err := wire.Normalize(p.Context)
	if err != nil {
		return nil
	}
	return normalized
}

type workflowInspectPayload struct {
	ID     *string `json:"id"`
	Kind   string  `json:"kind"`
	Offset int     `json:"offset"`
}

func workflowInspection(c wire.Command) (workflowInspectPayload, error) {
	return wire.Payload[workflowInspectPayload](c)
}

func readWorkflowObjective(ctx context.Context, tx pgx.Tx, state session, project, id, action string) (workflowObjective, error) {
	return readWorkflowObjectiveLock(ctx, tx, state, project, id, action, false)
}
func readWorkflowObjectiveLock(ctx context.Context, tx pgx.Tx, state session, project, id, action string, write bool) (workflowObjective, error) {
	var o workflowObjective
	var policyID string
	query := `SELECT o.version,o.state,o.deadline,o.charter_id,a.revision_id FROM codevium.objectives o LEFT JOIN codevium.acceptances a ON a.project_id=o.project_id AND a.id=o.accepted_id WHERE o.project_id=$1 AND o.id=$2`
	if write {
		query += ` FOR UPDATE OF o`
	} else {
		query += ` FOR SHARE OF o`
	}
	err := tx.QueryRow(ctx, query, project, id).Scan(&o.version, &o.state, &o.deadline, &policyID, &o.accepted)
	if errors.Is(err, pgx.ErrNoRows) {
		return o, fault(403, "scope-rejected")
	}
	if err != nil {
		return o, err
	}
	var body []byte
	err = tx.QueryRow(ctx, `SELECT CASE WHEN octet_length(body)<=65536 THEN body END FROM codevium.policies WHERE project_id=$1 AND id=$2`, project, policyID).Scan(&body)
	if err != nil || source.ID("policy", body) != policyID || source.DecodeCanonical(body, &o.grant) != nil || !validRevisionGrant(o.grant) || o.version < 1 || (o.accepted != nil && !source.ValidID(*o.accepted, 64)) {
		return o, fault(503, "recovering")
	}
	if !narrowedRevisionGrant(o.grant, state.grant) || !slices.Contains(o.grant.Actions, action) || !slices.Contains(state.actions, action) {
		return o, fault(403, "scope-rejected")
	}
	summary := action == "inspect" && !write && ((o.state == "complete" && o.accepted != nil) || (o.state == "validating" && o.accepted == nil))
	if o.state != "ready" && o.state != "running" && !summary {
		return o, fault(403, "scope-rejected")
	}
	return o, nil
}
func workflowUntil(state session, o workflowObjective, t workflowTask) time.Time {
	until := earlier(earlier(time.Unix(state.grant.Deadline, 0), o.deadline), state.validUntil)
	return earlier(earlier(until, time.Unix(o.grant.Deadline, 0)), time.Unix(t.Checkpoint.Grant.Deadline, 0))
}
func loadWorkflowTask(ctx context.Context, tx pgx.Tx, state session, project, objective, id, action string, o workflowObjective, write bool) (workflowTask, error) {
	t := workflowTask{ObjectiveID: objective, TaskID: id}
	var parent, checkpoint *string
	var kind string
	sql := `SELECT parent_id,kind,state,owner,owner_epoch,version,lease_until,source_revision,checkpoint_id,cancelled,attempts FROM codevium.tasks WHERE project_id=$1 AND objective_id=$2 AND id=$3 FOR SHARE`
	if write {
		sql = `SELECT parent_id,kind,state,owner,owner_epoch,version,lease_until,source_revision,checkpoint_id,cancelled,attempts FROM codevium.tasks WHERE project_id=$1 AND objective_id=$2 AND id=$3 FOR UPDATE`
	}
	err := tx.QueryRow(ctx, sql, project, objective, id).Scan(&parent, &kind, &t.State, &t.Owner, &t.OwnerEpoch, &t.Version, &t.lease, &t.SourceRevision, &checkpoint, &t.Cancelled, &t.Attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return t, fault(403, "scope-rejected")
	}
	if err != nil {
		return t, err
	}
	if parent != nil || (kind != "agent" && kind != "build" && kind != "validate") {
		return t, fault(403, "unsupported-task")
	}
	t.kind = kind
	if write && ((kind == "agent" && state.class != "agent") || (kind != "agent" && state.class != "runner")) {
		return t, fault(403, "scope-rejected")
	}
	if checkpoint == nil {
		return t, fault(503, "recovering")
	}
	t.CheckpointID = *checkpoint
	body, err := revisionBlob(ctx, tx, project, *checkpoint, wire.MaxCommand)
	if err != nil {
		return t, err
	}
	if source.DecodeCanonical(body, &t.Checkpoint) != nil {
		return t, fault(503, "recovering")
	}
	if t.lease != nil {
		t.LeaseUntilUnix = t.lease.Unix()
	}
	if !validWorkflowTask(t) {
		return t, fault(503, "recovering")
	}
	if kind != "agent" && (t.Checkpoint.Role != kind || t.SourceRevision == nil) {
		return t, fault(403, "scope-rejected")
	}
	if t.Cancelled || !narrowedRevisionGrant(t.Checkpoint.Grant, o.grant) || !narrowedRevisionGrant(t.Checkpoint.Grant, state.grant) || !slices.Contains(t.Checkpoint.Grant.Actions, action) {
		return t, fault(403, "scope-rejected")
	}
	return t, nil
}
func validWorkflowTask(t workflowTask) bool {
	if !source.ValidID(t.ObjectiveID, 32) || !source.ValidID(t.TaskID, 32) || t.Version < 1 || t.OwnerEpoch < 0 || t.Attempts < 0 || t.Attempts > 3 || !source.ValidID(t.CheckpointID, 64) || !validWorkflowCheckpoint(t.Checkpoint) || (t.SourceRevision != nil && !source.ValidID(*t.SourceRevision, 64)) {
		return false
	}
	body, err := source.Canonical(t.Checkpoint)
	if err != nil || source.ID("blob", body) != t.CheckpointID {
		return false
	}
	switch t.State {
	case "ready":
		return t.Owner == nil && t.OwnerEpoch == 0 && t.LeaseUntilUnix == 0 && t.Attempts == 0
	case "owned":
		return t.Owner != nil && source.ValidID(*t.Owner, 32) && t.OwnerEpoch > 0 && t.LeaseUntilUnix > 0 && t.Attempts > 0
	default:
		return false
	}
}
func mutateWorkflowTask(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command, _ time.Time) (workflowTask, workflowObjective, time.Time, error) {
	var t workflowTask
	var until time.Time
	o, err := readWorkflowObjective(ctx, tx, state, project, *c.ObjectiveID, c.Action)
	if err != nil {
		return t, o, until, err
	}
	t, err = loadWorkflowTask(ctx, tx, state, project, *c.ObjectiveID, *c.TaskID, c.Action, o, true)
	if err != nil {
		return t, o, until, err
	}
	if c.ExpectedVersion != t.Version {
		return t, o, until, fault(409, "stale-version")
	}
	if c.WorkerEpoch != t.OwnerEpoch {
		return t, o, until, fault(409, "stale-owner")
	}
	if !sameRevision(c.BaseRevision, t.SourceRevision) || (t.kind == "agent" && o.accepted != nil && !sameRevision(c.BaseRevision, o.accepted)) {
		return t, o, until, fault(409, "stale-base")
	}
	// Worker tasks consume the explicitly assigned immutable candidate revision,
	// which need not already be accepted. They cannot select another objective's
	// revision or turn a source proposal into governing acceptance.
	if t.kind != "agent" {
		if _, _, err = revisionRecord(ctx, tx, project, t.ObjectiveID, *t.SourceRevision); err != nil {
			return t, o, until, err
		}
	}
	until = workflowUntil(state, o, t)
	if c.Action == "claim" {
		var ready, active, limit int
		err = tx.QueryRow(ctx, `SELECT ready,active,active_limit FROM codevium.project_queue WHERE project_id=$1 FOR UPDATE`, project).Scan(&ready, &active, &limit)
		if err != nil {
			return t, o, until, err
		}
		if ready < 0 || active < 0 || limit < 1 || limit > 16 {
			return t, o, until, fault(503, "recovering")
		}
		now, e := workflowTime(ctx, tx, state, c)
		if e != nil {
			return t, o, until, e
		}
		if !until.After(now) {
			return t, o, until, fault(403, "scope-rejected")
		}
		if t.State == "owned" && (t.lease == nil || t.lease.After(now)) {
			return t, o, until, fault(409, "stale-owner")
		}
		if t.Attempts >= 3 {
			return t, o, until, fault(409, "attempts-exhausted")
		}
		if t.State == "ready" {
			if ready < 1 {
				return t, o, until, fault(503, "recovering")
			}
			if active >= limit {
				return t, o, until, fault(429, "active-limit")
			}
			tag, e := tx.Exec(ctx, `UPDATE codevium.queue_slots SET project_id=NULL,task_id=NULL WHERE project_id=$1 AND task_id=$2`, project, t.TaskID)
			if e != nil {
				return t, o, until, e
			}
			if tag.RowsAffected() != 1 {
				return t, o, until, fault(503, "recovering")
			}
			tag, e = tx.Exec(ctx, `UPDATE codevium.project_queue SET ready=ready-1,active=active+1,
                last_ticket=CASE WHEN $4 THEN nextval('codevium.dispatch_ticket') ELSE last_ticket END
                WHERE project_id=$1 AND ready=$2 AND active=$3 AND active<active_limit`, project, ready, active, t.kind != "agent")
			if e != nil {
				return t, o, until, e
			}
			if tag.RowsAffected() != 1 {
				return t, o, until, fault(503, "recovering")
			}
		} else if active < 1 {
			return t, o, until, fault(503, "recovering")
		}
		// Queue locks are now owned; no later queue wait may lengthen this lease.
		now, err = workflowTime(ctx, tx, state, c)
		if err != nil {
			return t, o, until, err
		}
		lease := earlier(now.Add(30*time.Second), until)
		if !lease.After(now) {
			return t, o, until, fault(403, "scope-rejected")
		}
		err = tx.QueryRow(ctx, `UPDATE codevium.tasks SET state='owned',owner=$4,owner_epoch=owner_epoch+1,version=version+1,attempts=attempts+1,lease_until=$5 WHERE project_id=$1 AND objective_id=$2 AND id=$3 AND version=$6 AND owner_epoch=$7 RETURNING version,owner_epoch,attempts,lease_until`, project, t.ObjectiveID, t.TaskID, state.actor, lease, t.Version, t.OwnerEpoch).Scan(&t.Version, &t.OwnerEpoch, &t.Attempts, &t.lease)
		if err != nil {
			return t, o, until, err
		}
		t.State = "owned"
		t.Owner = &state.actor
		t.LeaseUntilUnix = t.lease.Unix()
		// Final receipt must also precede the issued lease, not just authority expiry.
		return t, o, lease, nil
	}
	if t.State != "owned" || t.Owner == nil || *t.Owner != state.actor {
		return t, o, until, fault(409, "stale-owner")
	}
	if err = lockWorkflowUsage(ctx, tx, project); err != nil {
		return t, o, until, err
	}
	now, err := workflowTime(ctx, tx, state, c)
	if err != nil {
		return t, o, until, err
	}
	if t.lease == nil || !t.lease.After(now) {
		return t, o, until, fault(409, "stale-owner")
	}
	until = earlier(until, *t.lease)
	if !until.After(now) {
		return t, o, until, fault(403, "scope-rejected")
	}
	t.Checkpoint.Context = checkpointContext(c)
	body, err := source.Canonical(t.Checkpoint)
	if err != nil || len(body) > wire.MaxCommand {
		return t, o, until, fault(413, "limit-exceeded")
	}
	t.CheckpointID = source.ID("blob", body)
	added, err := storeWorkflowCheckpoint(ctx, tx, project, t.CheckpointID, body)
	if err != nil {
		return t, o, until, err
	}
	if err = chargeWorkflowBytes(ctx, tx, project, added); err != nil {
		return t, o, until, err
	}
	err = tx.QueryRow(ctx, `UPDATE codevium.tasks SET checkpoint_id=$4,version=version+1 WHERE project_id=$1 AND objective_id=$2 AND id=$3 AND version=$5 RETURNING version`, project, t.ObjectiveID, t.TaskID, t.CheckpointID, t.Version).Scan(&t.Version)
	return t, o, until, err
}

func (s *Server) inspectWorkflow(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) ([]byte, error) {
	if p, err := workflowInspection(c); err == nil && p.Kind == "composition" {
		return inspectPilotComposition(ctx, tx, state, project, c, *p.ID)
	}
	if _, err := workflowTime(ctx, tx, state, c); err != nil {
		return nil, err
	}
	o, err := readWorkflowObjective(ctx, tx, state, project, *c.ObjectiveID, c.Action)
	if err != nil {
		return nil, err
	}
	p, _ := workflowInspection(c)
	// Validation freezes the selected work. Permit only the objective
	// summary here. Composition reads use the verifier-specific route above.
	if o.state == "validating" && p.Kind != "objective" {
		return nil, fault(403, "scope-rejected")
	}
	if o.state == "complete" && p.Kind != "objective" && (p.Kind != "revision" || *p.ID != *o.accepted) {
		return nil, fault(403, "scope-rejected")
	}
	var data any
	versions := wire.Versions{Objective: o.version}
	until := earlier(earlier(o.deadline, time.Unix(o.grant.Deadline, 0)), time.Unix(state.grant.Deadline, 0))
	if o.state == "complete" {
		// The work deadline fences mutation. Current project authority
		// still governs reading the accepted revision after completion.
		until = state.validUntil
	}
	if p.Kind == "objective" {
		status := wire.ObjectiveStatus{Objective: *c.ObjectiveID, State: o.state, Version: o.version, AcceptedRevision: o.accepted}
		if status.Check(*c.ObjectiveID, o.version) != nil {
			return nil, fault(503, "recovering")
		}
		data = status
	} else if p.Kind == "history" || p.Kind == "delivery-status" {
		data, err = inspectProgress(ctx, tx, state, o, project, *c.ObjectiveID, p)
		if err != nil {
			return nil, err
		}
	} else if p.Kind == "task" || p.Kind == "task-summary" {
		task, e := loadWorkflowTask(ctx, tx, state, project, *c.ObjectiveID, *p.ID, c.Action, o, false)
		if e != nil {
			return nil, e
		}
		data = task
		if p.Kind == "task-summary" {
			data = summarizeTask(task)
		}
		versions.Task = task.Version
		until = workflowUntil(state, o, task)
	} else {
		releaseSource, ok := s.reserveRevision(ctx)
		if !ok {
			return nil, fault(503, "content-unavailable")
		}
		defer releaseSource()
		_, record, e := revisionRecord(ctx, tx, project, *c.ObjectiveID, *p.ID)
		if e != nil {
			return nil, e
		}
		_, tree, e := storedRevisionTree(ctx, tx, project, record.TreeID)
		if e != nil {
			return nil, e
		}
		for _, entry := range tree {
			if !revisionPathAllowed(state.grant.Paths, entry.Path) || !revisionPathAllowed(o.grant.Paths, entry.Path) {
				return nil, fault(403, "scope-rejected")
			}
		}
		if e = verifyRevisionTree(ctx, tx, project, tree); e != nil {
			return nil, e
		}
		data = struct {
			Revision source.Revision `json:"revision"`
			Tree     source.Tree     `json:"tree"`
		}{record, tree}
	}
	now, err := workflowTime(ctx, tx, state, c)
	if err != nil {
		return nil, err
	}
	if !until.After(now) {
		return nil, fault(403, "scope-rejected")
	}
	reply, err := wire.Reply(c, state.incarnation, versions, data)
	if err != nil {
		return nil, err
	}
	body, err := source.Canonical(reply)
	if err != nil || len(body) > wire.MaxResponse {
		return nil, fault(413, "limit-exceeded")
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, fault(503, "unavailable")
	}
	return body, nil
}
