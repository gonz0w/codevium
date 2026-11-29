// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
	"time"
)

const workerEnqueueAction = "worker:enqueue"

type workerEnqueuePayload struct {
	Checkpoint revisionCheckpoint `json:"checkpoint"`
	Kind       string             `json:"kind"`
}

func parseWorkerEnqueue(c wire.Command) (workerEnqueuePayload, error) {
	p, e := wire.Payload[workerEnqueuePayload](c)
	if e != nil || c.ObjectiveID == nil || c.TaskID == nil || c.BaseRevision == nil || c.ExpectedVersion < 1 || c.WorkerEpoch != 0 || (p.Kind != "build" && p.Kind != "validate") || !validWorkflowCheckpoint(p.Checkpoint) || p.Checkpoint.Role != p.Kind || p.Checkpoint.Candidate != nil || len(p.Checkpoint.Reads) != 0 {
		return p, fault(400, "invalid-envelope")
	}
	b, e := source.Canonical(p)
	typed, te := wire.Normalize(b)
	original, oe := wire.Normalize(c.Payload)
	if e != nil || te != nil || oe != nil || !bytes.Equal(typed, original) {
		return p, fault(400, "invalid-envelope")
	}
	return p, nil
}

func enqueueWorker(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command) (workflowTask, int64, time.Time, error) {
	var zero workflowTask
	var end time.Time
	p, e := parseWorkerEnqueue(c)
	if e != nil {
		return zero, 0, end, e
	}
	if state.class != "controller" || state.validUntil.IsZero() {
		return zero, 0, end, fault(403, "scope-rejected")
	}
	o, e := readWorkflowObjectiveLock(ctx, tx, state, project, *c.ObjectiveID, workerEnqueueAction, true)
	if e != nil {
		return zero, 0, end, e
	}
	if o.version != c.ExpectedVersion {
		return zero, 0, end, fault(409, "stale-version")
	}
	if !narrowedRevisionGrant(p.Checkpoint.Grant, o.grant) || !narrowedRevisionGrant(p.Checkpoint.Grant, state.grant) {
		return zero, 0, end, fault(403, "scope-rejected")
	}
	_, revision, e := revisionRecord(ctx, tx, project, *c.ObjectiveID, *c.BaseRevision)
	if e != nil {
		return zero, 0, end, e
	}
	_, tree, e := storedRevisionTree(ctx, tx, project, revision.TreeID)
	if e != nil {
		return zero, 0, end, e
	}
	for _, entry := range tree {
		if !revisionPathAllowed(p.Checkpoint.Grant.Paths, entry.Path) {
			return zero, 0, end, fault(403, "scope-rejected")
		}
	}
	if _, e = loadWorkerSource(ctx, tx, project, tree, 1<<20); e != nil {
		return zero, 0, end, e
	}
	body, _ := source.Canonical(p.Checkpoint)
	id := source.ID("blob", body)
	tag, e := tx.Exec(ctx, `INSERT INTO codevium.tasks(project_id,id,objective_id,kind,state,owner_epoch,version,source_revision) VALUES($1,$2,$3,$4,'ready',0,1,$5) ON CONFLICT DO NOTHING`, project, *c.TaskID, *c.ObjectiveID, p.Kind, *c.BaseRevision)
	if e != nil {
		return zero, 0, end, e
	}
	if tag.RowsAffected() != 1 {
		return zero, 0, end, fault(409, "task-conflict")
	}
	if e = lockWorkflowUsage(ctx, tx, project); e != nil {
		return zero, 0, end, e
	}
	added, e := storeWorkflowCheckpoint(ctx, tx, project, id, body)
	if e != nil {
		return zero, 0, end, e
	}
	tag, e = tx.Exec(ctx, `UPDATE codevium.tasks SET checkpoint_id=$3 WHERE project_id=$1 AND id=$2`, project, *c.TaskID, id)
	if e != nil {
		return zero, 0, end, e
	}
	if tag.RowsAffected() != 1 {
		return zero, 0, end, fault(503, "recovering")
	}
	if e = enqueueWorkflowSlot(ctx, tx, project, *c.TaskID); e != nil {
		return zero, 0, end, e
	}
	if e = chargeWorkflowBytes(ctx, tx, project, added); e != nil {
		return zero, 0, end, e
	}
	end = earlier(earlier(workflowUntil(state, o, workflowTask{Checkpoint: p.Checkpoint}), state.validUntil), o.deadline)
	if e = workerAllocationTime(ctx, tx, end); e != nil {
		return zero, 0, end, e
	}
	var version int64
	e = tx.QueryRow(ctx, `UPDATE codevium.objectives SET version=version+1 WHERE project_id=$1 AND id=$2 AND version=$3 AND $4::timestamptz>clock_timestamp() RETURNING version`, project, *c.ObjectiveID, o.version, end).Scan(&version)
	if e != nil || version != o.version+1 {
		return zero, 0, end, fault(409, "stale-version")
	}
	return workflowTask{ObjectiveID: *c.ObjectiveID, TaskID: *c.TaskID, State: "ready", Version: 1, SourceRevision: c.BaseRevision, CheckpointID: id, Checkpoint: p.Checkpoint}, version, end, nil
}
