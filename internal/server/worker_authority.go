// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
	"slices"
	"time"
)

// Current root-worker authority under existing shared authorization/task locks.
// It grants no host capacity or effect; callers recheck DB time after later waits.
func workerJobAuthority(ctx context.Context, tx pgx.Tx, state session, j worker.Job, p worker.Profile, action string, write bool) (time.Time, error) {
	if j.Check(p) != nil || state.class != "runner" || state.actor != j.OwnerID || !validRevisionGrant(state.grant) || !slices.Contains(state.actions, action) || !slices.Contains(state.grant.Actions, action) || state.validUntil.IsZero() {
		return time.Time{}, fault(403, "scope-rejected")
	}
	project := j.ProjectID
	o, e := readWorkflowObjective(ctx, tx, state, project, j.ObjectiveID, action)
	if e != nil {
		return time.Time{}, e
	}
	var kind, taskState, owner, revision, checkpoint, policy string
	var epoch int64
	var lease time.Time
	var cancelled bool
	query := `SELECT t.kind,t.state,t.owner,t.owner_epoch,t.lease_until,t.cancelled,t.source_revision,t.checkpoint_id,o.charter_id FROM codevium.tasks t JOIN codevium.objectives o ON o.project_id=t.project_id AND o.id=t.objective_id WHERE t.project_id=$1 AND t.objective_id=$2 AND t.id=$3 AND t.parent_id IS NULL`
	if write {
		query += ` FOR UPDATE OF t FOR SHARE OF o`
	} else {
		query += ` FOR SHARE OF t,o`
	}
	e = tx.QueryRow(ctx, query, project, j.ObjectiveID, j.TaskID).Scan(&kind, &taskState, &owner, &epoch, &lease, &cancelled, &revision, &checkpoint, &policy)
	if e != nil {
		return time.Time{}, fault(403, "scope-rejected")
	}
	// The job retains the original claim snapshot. Same-epoch heartbeats may
	// extend the authoritative lease without changing that immutable identity.
	if (kind != "build" && kind != "validate") || taskState != "owned" || owner != state.actor || epoch != j.Epoch || cancelled || revision != j.RevisionID || policy != j.PolicyID || lease.Unix() < j.LeaseUntilUnix {
		return time.Time{}, fault(409, "stale-owner")
	}
	cpBody, e := revisionBlob(ctx, tx, project, checkpoint, wire.MaxCommand)
	if e != nil {
		return time.Time{}, e
	}
	var cp revisionCheckpoint
	if source.DecodeCanonical(cpBody, &cp) != nil || !validWorkflowCheckpoint(cp) || cp.Role != kind || !narrowedRevisionGrant(cp.Grant, o.grant) || !narrowedRevisionGrant(cp.Grant, state.grant) || !slices.Contains(cp.Grant.Actions, action) {
		return time.Time{}, fault(403, "scope-rejected")
	}
	_, r, e := revisionRecord(ctx, tx, project, j.ObjectiveID, j.RevisionID)
	if e != nil || r.TreeID != j.TreeID {
		return time.Time{}, fault(403, "scope-rejected")
	}
	until := earlier(earlier(lease, o.deadline), state.validUntil)
	for _, d := range []int64{state.grant.Deadline, o.grant.Deadline, cp.Grant.Deadline} {
		until = earlier(until, time.Unix(d, 0))
	}
	return until, nil
}
