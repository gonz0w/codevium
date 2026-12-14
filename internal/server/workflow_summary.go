// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// Summary is an explicit part of the command digest. Never vary the bytes of
// an already committed receipt based on a later request header.
type summaryCheckpoint struct {
	Context json.RawMessage `json:"context"`
	Summary bool            `json:"summary"`
}
type taskSummary struct {
	Checkpoint string  `json:"checkpoint_id"`
	Lease      int64   `json:"lease_until_unix"`
	Owner      *string `json:"owner"`
	Epoch      int64   `json:"owner_epoch"`
	State      string  `json:"state"`
	Task       string  `json:"task_id"`
	Version    int64   `json:"version"`
}

func summarizeTask(task workflowTask) taskSummary {
	return taskSummary{task.CheckpointID, task.LeaseUntilUnix, task.Owner, task.OwnerEpoch, task.State, task.TaskID, task.Version}
}
func checkpointSummary(c wire.Command) (json.RawMessage, bool) {
	p, err := wire.Payload[summaryCheckpoint](c)
	return p.Context, err == nil && p.Summary
}
func validCheckpointSummary(r wire.Response) bool {
	var s taskSummary
	return source.DecodeCanonical(r.Data, &s) == nil && source.ValidID(s.Checkpoint, 64) && s.State == "owned" && s.Owner != nil && source.ValidID(*s.Owner, 32) && s.Epoch > 0 && s.Lease > 0 && source.ValidID(s.Task, 32) && s.Version == r.Versions.Task
}

type historyEntry struct {
	Change   string  `json:"change_id"`
	Parent   *string `json:"parent_id"`
	Revision string  `json:"revision_id"`
	Tree     string  `json:"tree_id"`
}
type deliveryStatus struct {
	Evidence   bool  `json:"evidence_recorded"`
	Operations int64 `json:"operations"`
	Reconciled int64 `json:"reconciled"`
}

// These project-wide metadata reads require full path scope in both grants.
// Each parent must independently belong to the authenticated objective.
// An assigned baseline from another objective never grants history access.
func inspectProgress(ctx context.Context, tx pgx.Tx, state session, o workflowObjective, project, objective string, p workflowInspectPayload) (any, error) {
	if !slices.Contains(state.grant.Paths, ".") || !slices.Contains(o.grant.Paths, ".") {
		return nil, fault(403, "scope-rejected")
	}
	if p.Kind == "history" {
		entries := make([]historyEntry, 0, 8)
		for id := p.ID; id != nil && len(entries) < 8; {
			_, r, err := revisionRecord(ctx, tx, project, objective, *id)
			if err != nil {
				return nil, err
			}
			entries = append(entries, historyEntry{r.ChangeID, r.ParentID, *id, r.TreeID})
			id = r.ParentID
		}
		return entries, nil
	}
	// Presence of evidence is not a validation verdict or proof of delivery.
	var s deliveryStatus
	err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM codevium.evidence e JOIN codevium.compositions c ON c.project_id=e.project_id AND c.id=e.composition_id
 WHERE c.project_id=$1 AND c.objective_id=$2),
 count(*),count(*) FILTER (WHERE op.state='reconciled')
 FROM codevium.operations op JOIN codevium.intent_batches b ON b.project_id=op.project_id AND b.id=op.batch_id
 JOIN codevium.plans plan ON plan.project_id=b.project_id AND plan.id=b.plan_id
 WHERE op.project_id=$1 AND plan.objective_id=$2`, project, objective).Scan(&s.Evidence, &s.Operations, &s.Reconciled)
	return s, err
}

func validInspectionID(kind, id, objective string) bool {
	switch kind {
	case "task", "task-summary":
		return source.ValidID(id, 32)
	case "objective", "delivery-status":
		return source.ValidID(id, 32) && id == objective
	case "revision", "history", "composition":
		return source.ValidID(id, 64)
	}
	return false
}
