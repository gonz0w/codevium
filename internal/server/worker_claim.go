// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"time"

	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// Renew the existing root worker task, never a host allocation or its capacity
// debt. This runs under the heartbeat transaction's objective/task locks; the
// final lease UPDATE still checks fresh database time after all metadata waits.
func workerHeartbeatAuthority(ctx context.Context, tx pgx.Tx, state session, project string, c wire.Command, o workflowObjective, until, now time.Time) ([]string, time.Time, error) {
	t, err := loadWorkflowTask(ctx, tx, state, project, *c.ObjectiveID, *c.TaskID, "heartbeat", o, false)
	if err != nil {
		return nil, until, err
	}
	if state.class != "runner" || (t.kind != "build" && t.kind != "validate") || t.State != "owned" || t.Owner == nil || *t.Owner != state.actor || t.OwnerEpoch != c.WorkerEpoch || t.lease == nil || !t.lease.After(now) {
		return nil, until, fault(409, "stale-owner")
	}
	if t.Version != c.ExpectedVersion || !sameRevision(t.SourceRevision, c.BaseRevision) {
		return nil, until, fault(409, "stale-version")
	}
	if state.validUntil.IsZero() {
		return nil, until, fault(403, "scope-rejected")
	}
	until = earlier(earlier(until, workflowUntil(state, o, t)), state.validUntil)
	return t.Checkpoint.Grant.Paths, until, nil
}
