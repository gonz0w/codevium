// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func createWorkflow(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command, now time.Time) (createdWorkflow, time.Time, error) {
	var empty createdWorkflow
	p, err := parseCreateWorkflow(c)
	if err != nil || !validRevisionGrant(state.grant) || !slices.IsSorted(state.actions) || len(slices.Compact(slices.Clone(state.actions))) != len(state.actions) {
		return empty, now, fault(503, "recovering")
	}
	policy := charter{Actions: slices.Clone(state.actions), Paths: slices.Clone(state.grant.Paths), Budget: p.Budget, Deadline: p.Deadline}
	cp := p.InitialTask.Checkpoint
	if !narrowedRevisionGrant(policy, state.grant) || !narrowedRevisionGrant(cp.Grant, policy) ||
		p.Deadline <= now.Unix() || cp.Grant.Deadline <= now.Unix() {
		return empty, now, fault(403, "scope-rejected")
	}
	policyBody, err := source.Canonical(policy)
	if err != nil || len(policyBody) > wire.MaxCommand {
		return empty, now, fault(413, "limit-exceeded")
	}
	cpBody, err := source.Canonical(cp)
	if err != nil || len(cpBody) > wire.MaxCommand {
		return empty, now, fault(413, "limit-exceeded")
	}
	policyID, checkpointID := source.ID("policy", policyBody), source.ID("blob", cpBody)
	tag, err := tx.Exec(ctx, `INSERT INTO codevium.policies(project_id,id,body) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, project, policyID, policyBody)
	if err != nil {
		return empty, now, err
	}
	charge := int64(0)
	if tag.RowsAffected() == 1 {
		charge += int64(len(policyBody))
	}
	var equal bool
	if err = tx.QueryRow(ctx, `SELECT body=$3 FROM codevium.policies WHERE project_id=$1 AND id=$2`, project, policyID, policyBody).Scan(&equal); err != nil || !equal {
		return empty, now, fault(503, "recovering")
	}
	tag, err = tx.Exec(ctx, `INSERT INTO codevium.objectives(project_id,id,version,state,charter_id,budget_limit,deadline) VALUES($1,$2,1,'ready',$3,$4,to_timestamp($5::double precision)) ON CONFLICT DO NOTHING`, project, *c.ObjectiveID, policyID, p.Budget, p.Deadline)
	if err != nil {
		return empty, now, err
	}
	if tag.RowsAffected() != 1 {
		return empty, now, fault(409, "objective-conflict")
	}
	// Own the new objective/task before taking usage or queue locks. The temporary
	// NULL checkpoint is never committed: filling it and the receipt is mandatory.
	tag, err = tx.Exec(ctx, `INSERT INTO codevium.tasks(project_id,id,objective_id,kind,state,owner_epoch,version) VALUES($1,$2,$3,'agent','ready',0,1) ON CONFLICT DO NOTHING`, project, p.InitialTask.ID, *c.ObjectiveID)
	if err != nil {
		return empty, now, err
	}
	if tag.RowsAffected() != 1 {
		return empty, now, fault(409, "task-conflict")
	}
	if err = lockWorkflowUsage(ctx, tx, project); err != nil {
		return empty, now, err
	}
	added, err := storeWorkflowCheckpoint(ctx, tx, project, checkpointID, cpBody)
	if err != nil {
		return empty, now, err
	}
	charge += added
	tag, err = tx.Exec(ctx, `UPDATE codevium.tasks SET checkpoint_id=$3 WHERE project_id=$1 AND id=$2`, project, p.InitialTask.ID, checkpointID)
	if err != nil || tag.RowsAffected() != 1 {
		if err != nil {
			return empty, now, err
		}
		return empty, now, fault(503, "recovering")
	}
	var ready int
	if err = tx.QueryRow(ctx, `SELECT ready FROM codevium.project_queue WHERE project_id=$1 FOR UPDATE`, project).Scan(&ready); err != nil {
		return empty, now, fault(503, "recovering")
	}
	if ready < 0 || ready >= 100 {
		return empty, now, fault(429, "queue-full")
	}
	var slot int
	err = tx.QueryRow(ctx, `SELECT slot FROM codevium.queue_slots WHERE project_id IS NULL ORDER BY slot LIMIT 1 FOR UPDATE SKIP LOCKED`).Scan(&slot)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, now, fault(429, "queue-full")
	}
	if err != nil {
		return empty, now, err
	}
	tag, err = tx.Exec(ctx, `UPDATE codevium.queue_slots SET project_id=$1,task_id=$2 WHERE slot=$3 AND project_id IS NULL AND task_id IS NULL`, project, p.InitialTask.ID, slot)
	if err != nil || tag.RowsAffected() != 1 {
		if err != nil {
			return empty, now, err
		}
		return empty, now, fault(503, "recovering")
	}
	tag, err = tx.Exec(ctx, `UPDATE codevium.project_queue SET ready=ready+1 WHERE project_id=$1 AND ready=$2 AND ready<100`, project, ready)
	if err != nil || tag.RowsAffected() != 1 {
		if err != nil {
			return empty, now, err
		}
		return empty, now, fault(503, "recovering")
	}
	if err = chargeWorkflowBytes(ctx, tx, project, charge); err != nil {
		return empty, now, err
	}
	until := earlier(time.Unix(policy.Deadline, 0), time.Unix(cp.Grant.Deadline, 0))
	return createdWorkflow{*c.ObjectiveID, p.InitialTask.ID, checkpointID}, until, nil
}

func lockWorkflowUsage(ctx context.Context, tx pgx.Tx, project string) error {
	var one int
	return tx.QueryRow(ctx, `SELECT 1 FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE`, project).Scan(&one)
}
func storeWorkflowCheckpoint(ctx context.Context, tx pgx.Tx, project, id string, body []byte) (int64, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO codevium.blobs(project_id,id,body,byte_length) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, project, id, body, len(body))
	if err != nil {
		return 0, err
	}
	var equal bool
	if err = tx.QueryRow(ctx, `SELECT body=$3 AND byte_length=$4 FROM codevium.blobs WHERE project_id=$1 AND id=$2`, project, id, body, len(body)).Scan(&equal); err != nil || !equal {
		return 0, fault(503, "recovering")
	}
	if tag.RowsAffected() == 1 {
		return int64(len(body)), nil
	}
	return 0, nil
}
func chargeWorkflowBytes(ctx context.Context, tx pgx.Tx, project string, amount int64) error {
	tag, err := tx.Exec(ctx, `UPDATE codevium.project_usage SET used_bytes=used_bytes+$2 WHERE project_id=$1 AND $2>=0 AND used_bytes+reserved_bytes+$2<=limit_bytes`, project, amount)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fault(429, "quota-exhausted")
	}
	return nil
}
