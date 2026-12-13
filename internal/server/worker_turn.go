// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/x509"
	"errors"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

// The private controller supplies only original, capability-matched assignments
// for the available slot. No guest or job identity is created by selection.
type workerOffer struct {
	project, jobID string
	claim          wire.Command
}

func (s *Server) prepareWorkerTurn(ctx context.Context, certs []*x509.Certificate, offers []workerOffer, p worker.Profile) (workerOffer, preparedWorkerDispatch, error) {
	if !s.worker {
		return workerOffer{}, preparedWorkerDispatch{}, worker.ErrUnavailable
	}
	if p.Check() != nil {
		return workerOffer{}, preparedWorkerDispatch{}, fault(400, "invalid-envelope")
	}
	if len(offers) == 1 {
		o := offers[0]
		packet, err := s.prepareWorkerDispatch(ctx, certs, o.project, o.jobID, o.claim, p)
		return o, packet, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	selected, task, err := s.claimWorkerTurn(ctx, certs, offers)
	if err != nil {
		return selected, preparedWorkerDispatch{}, err
	}
	packet, err := s.prepareClaimedWorker(ctx, certs, selected.project, selected.jobID, task, p)
	return selected, packet, err
}

var errNoWorkerTurn = errors.New("no unlocked matching worker task")

type queueTurn struct {
	project string
	ticket  int64
}

// Discover an ordering hint under runner RLS. Do not hold a connection while
// acquiring a fresh project transaction. No task bytes cross project scopes.
func (s *Server) workerOrder(ctx context.Context, certs []*x509.Certificate, projects []string) ([]queueTurn, error) {
	tx, state, err := s.authenticate(ctx, certs, "", "")
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if state.class != "runner" {
		return nil, fault(403, "scope-rejected")
	}
	rows, err := tx.Query(ctx, `SELECT q.project_id,q.last_ticket
        FROM codevium.project_queue q JOIN codevium.memberships m USING(project_id)
        WHERE q.project_id=ANY($1) AND q.ready>0 AND q.active<q.active_limit
          AND m.principal_id=$2 AND NOT m.revoked AND 'claim'=ANY(m.actions)
          AND 'worker:execute'=ANY(m.actions)
        ORDER BY q.last_ticket,q.project_id`, projects, state.actor)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (queueTurn, error) {
		var turn queueTurn
		err := row.Scan(&turn.project, &turn.ticket)
		return turn, err
	})
}

// Claim at most one ready task. A successful turn advances the project ticket
// atomically with the existing request, lease, epoch, slot and queue changes.
// An attempted claim always returns its original offer, even on an unknown
// COMMIT. Resolve that exact request before scheduling again.
func (s *Server) claimWorkerTurn(ctx context.Context, certs []*x509.Certificate, offers []workerOffer) (workerOffer, workflowTask, error) {
	var none workerOffer
	var empty workflowTask
	if !s.worker {
		return none, empty, worker.ErrUnavailable
	}
	if len(offers) == 0 || len(offers) > 400 {
		return none, empty, fault(400, "invalid-envelope")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	projects := []string{}
	tasks := map[string][]string{}
	byID := map[[2]string]workerOffer{}
	jobs := map[[2]string]bool{}
	keys := map[[2]string]bool{}
	for _, o := range offers {
		if !source.ValidID(o.project, 32) || !source.ValidID(o.jobID, 32) || !source.ValidID(o.claim.RequestID, 32) || o.claim.Action != "claim" || o.claim.TaskID == nil || !source.ValidID(*o.claim.TaskID, 32) || o.claim.WorkerEpoch != 0 || o.claim.BaseRevision == nil {
			return none, empty, fault(400, "invalid-envelope")
		}
		k := [2]string{o.project, *o.claim.TaskID}
		job, key := [2]string{o.project, o.jobID}, [2]string{o.project, o.claim.RequestID}
		if _, exists := byID[k]; exists || jobs[job] || keys[key] {
			return none, empty, fault(400, "invalid-envelope")
		}
		if len(tasks[o.project]) == 0 {
			projects = append(projects, o.project)
		}
		tasks[o.project] = append(tasks[o.project], k[1])
		byID[k] = o
		jobs[job], keys[key] = true, true
	}
	order, err := s.workerOrder(ctx, certs, projects)
	if err != nil {
		return none, empty, err
	}
	for _, turn := range order {
		project := turn.project
		tx, state, err := s.authenticate(ctx, certs, project, "claim")
		// The discovery hint can race a project revocation or an expiring
		// charter. Only a scope denial is local to that project.
		var denied *wire.Fault
		if errors.As(err, &denied) && denied.Status == 403 && denied.Category == "scope-rejected" {
			continue
		}
		if err != nil {
			return none, empty, err
		}
		if state.class != "runner" || !slices.Contains(state.actions, workerExecuteAction) {
			rollback(tx)
			continue
		}
		var task string
		// Read a hint only. The transaction must reserve this receipt before
		// it can take the same locks as a directed claim.
		err = tx.QueryRow(ctx, `SELECT id FROM codevium.tasks
            WHERE project_id=$1 AND id=ANY($2) AND state='ready'
              AND kind IN ('build','validate') AND parent_id IS NULL
              AND NOT cancelled AND block_reason IS NULL AND attempts=0
            ORDER BY id LIMIT 1`, project, tasks[project]).Scan(&task)
		if errors.Is(err, pgx.ErrNoRows) {
			rollback(tx)
			continue
		}
		if err != nil {
			rollback(tx)
			return none, empty, err
		}
		o := byID[[2]string{project, task}]
		claim, err := workflowEnvelope(o.claim)
		if err != nil {
			rollback(tx)
			return o, empty, err
		}
		body, _, replayed, err := s.workflowTransactionAtTurn(ctx, tx, state, project, claim, &turn)
		if errors.Is(err, errNoWorkerTurn) {
			continue
		}
		if err != nil {
			return o, empty, err
		}
		owned, err := workerDispatchClaim(body, claim, replayed)
		return o, owned, err
	}
	return none, empty, errNoWorkerTurn
}

// Keep the directed claim and enqueue lock order. A skipped lock or lost
// ticket race rolls back the pending receipt. No other project can be tried
// after an actual claim attempt or an ambiguous commit.
func (turn queueTurn) lock(ctx context.Context, tx pgx.Tx, c wire.Command) error {
	for _, step := range []struct {
		query string
		id    any
	}{
		{`SELECT 1 FROM codevium.objectives WHERE project_id=$1 AND id=$2 FOR SHARE SKIP LOCKED`, *c.ObjectiveID},
		{`SELECT 1 FROM codevium.tasks WHERE project_id=$1 AND id=$2 AND state='ready' AND NOT cancelled AND block_reason IS NULL AND attempts=0 FOR UPDATE SKIP LOCKED`, *c.TaskID},
		{`SELECT 1 FROM codevium.project_queue WHERE project_id=$1 AND last_ticket=$2 AND ready>0 AND active<active_limit FOR UPDATE SKIP LOCKED`, turn.ticket},
	} {
		var one int
		err := tx.QueryRow(ctx, step.query, turn.project, step.id).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNoWorkerTurn
		}
		if err != nil {
			return err
		}
	}
	return nil
}
