// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// The sequence comes from a trigger inside each committed ready -> owned
// transaction. Count opportunities, never sequence holes or completion order.
func opportunityGap(order []int) (int, error) {
	last := map[int]int{}
	largest := 0
	for i, p := range order {
		gap := i + 1 - last[p]
		if p < 1 || p > 200 || gap > 200 {
			return gap, fmt.Errorf("project %d waited %d opportunities at turn %d", p, gap, i+1)
		}
		largest = max(largest, gap)
		last[p] = i + 1
	}
	if len(last) != 200 {
		return largest, fmt.Errorf("only %d served projects", len(last))
	}
	return largest, nil
}

func TestSaturationOpportunityGap(t *testing.T) {
	var order []int
	for range 2 {
		for i := range 200 {
			order = append(order, i+1)
		}
	}
	if n, err := opportunityGap(order); err != nil || n != 200 {
		t.Fatal(n, err)
	}
	for _, tc := range [][]int{order[:199], append([]int{1}, order...), append(append([]int{}, order[:200]...), append([]int{2}, order[200:]...)...)} {
		if _, err := opportunityGap(tc); err == nil {
			t.Fatal("starvation accepted")
		}
	}
	for _, r := range []laneRequest{{N: -1}, {N: queueFirst, Runner: 4, Epoch: 1}, {N: queueFirst, Epoch: 0}, {N: queueFirst, Epoch: 3}, {N: 1, Epoch: 2}} {
		if r.validDispatch("/load/promote") {
			t.Fatal("invalid owner/epoch", r)
		}
	}
}

func (q *saturatedQueue) audit(t *testing.T, ctx context.Context, db *pgx.Conn, l *workerLane) {
	t.Helper()
	var free, balanced, turns, extra, claims int
	if err := db.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM codevium.queue_slots WHERE task_id IS NULL AND project_id IS NULL),
 (SELECT count(*) FROM codevium.project_queue JOIN fleet ON project=project_id WHERE ready=0 AND active=0 AND last_ticket>0),
 (SELECT count(*) FROM public.saturation_turns),
 (SELECT count(*) FROM codevium.requests WHERE request_id=$1),
 (SELECT count(*) FROM codevium.requests WHERE action='claim' AND request_id BETWEEN $2 AND $3)`, turnID(1700000+q.lost), slotClaimID(queueFirst, 0), turnID(1600000+projectOverflow)).Scan(&free, &balanced, &turns, &extra, &claims); err != nil || claims != queueSize+1 || free != 400 || balanced != 200 || turns != 400 || extra != 0 {
		t.Fatal("slots/projects/turns/premature receipts/claims", err, free, balanced, turns, extra, claims)
	}
	var tasks, enqueue, claim []string
	byTask := map[string]int{}
	for i, c := range q.commands {
		tasks = append(tasks, *c.TaskID)
		byTask[*c.TaskID] = i
		enqueue = append(enqueue, turnID(1500000+queueFirst+i))
		claim = append(claim, slotClaimID(queueFirst+i, q.slots[i]))
	}
	rows, err := db.Query(ctx, `SELECT u.ticket,u.task,u.project,u.runner,u.at_time,t.objective_id,t.source_revision,t.owner_epoch,t.version,t.attempts,
 en.response,cl.response,a.revision_id,a.evidence_id,e.artifact_id,o.id,o.receipt
 FROM public.saturation_turns u JOIN unnest($1::text[],$2::text[],$3::text[]) x(task_id,eid,cid) ON x.task_id=u.task
 JOIN codevium.tasks t ON t.project_id=u.project AND t.id=u.task AND t.state='complete' AND t.owner=u.runner AND NOT t.cancelled
 JOIN codevium.requests en ON en.project_id=u.project AND en.principal_id=$4 AND en.action='worker:enqueue' AND en.status=200 AND en.request_id=x.eid
 JOIN codevium.requests cl ON cl.project_id=u.project AND cl.principal_id=u.runner AND cl.action='claim' AND cl.status=200 AND cl.request_id=x.cid
 JOIN codevium.acceptances a ON a.project_id=t.project_id AND a.objective_id=t.objective_id
 JOIN codevium.evidence e ON e.project_id=a.project_id AND e.id=a.evidence_id
 JOIN codevium.intent_batches b ON b.project_id=a.project_id AND b.id=a.batch_id AND b.accepted_revision=a.revision_id AND b.operation_count=1
 JOIN codevium.operations o ON o.project_id=b.project_id AND o.batch_id=b.id AND o.task_id=u.task AND o.state='reconciled' AND o.attempts=1
 ORDER BY u.ticket`, tasks, enqueue, claim, turnID(60005))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var order []int
	owners := map[string]int{}
	seen := map[string]bool{}
	var maxWait, maxWall, maxCPU time.Duration
	controls := map[int64]int{}
	var calls, peak, sent, received int64
	collect := func(tr laneTransfer) {
		calls++
		sent += int64(tr.Sent)
		received += int64(tr.Received)
		if tr.Route == "upload" || tr.Route == "download" || tr.Route == "/load/build" {
			return
		}
		second := tr.At / int64(time.Second)
		controls[second]++
		peak = max(peak, int64(controls[second]))
	}
	for _, tr := range q.probes {
		collect(tr)
	}
	for rows.Next() {
		var ticket, epoch, version int64
		var tries int
		var id, project, owner, obj, rev, accepted, evidence, artifact, operation string
		var at time.Time
		var en, cl, receipt []byte
		if err = rows.Scan(&ticket, &id, &project, &owner, &at, &obj, &rev, &epoch, &version, &tries, &en, &cl, &accepted, &evidence, &artifact, &operation, &receipt); err != nil {
			t.Fatal(err)
		}
		i, ok := byTask[id]
		n := queueFirst + i
		want := int64(1)
		if n == q.lost {
			want = 2
		}
		c, r := q.commands[i], q.records[i]
		wait := at.Sub(time.Unix(0, q.admitted[i].At))
		if !ok || seen[id] || project != loadProject(n) || obj != *c.ObjectiveID || rev != *c.BaseRevision || epoch != want || version != want+2 || tries != int(want) || wait < 0 || wait > 400*time.Second || !dispatchReceipt(en, workerEnqueueAction, enqueue[i], id, obj, rev, "", l.config.Incarnation) || !dispatchReceipt(cl, "claim", claim[i], id, obj, rev, owner, l.config.Incarnation) {
			t.Fatal("committed claim mismatch", n, wait)
		}
		if accepted != r.Revision || evidence != r.Evidence || artifact != r.Blob || operation != r.Operation || !bytes.Equal(receipt, fixtureJSON(expectedVector(n))) {
			t.Fatal("delivery mismatch", n)
		}
		if len(r.Transfers) != 4+int(want) || r.Transfers[0].Received != 1<<20 || r.Transfers[1].Sent != artifactSize || r.Transfers[2].Received != artifactSize {
			t.Fatal("incomplete job transfers", n)
		}
		order = append(order, queueProject(n))
		seen[id] = true
		owners[owner]++
		maxWait = max(maxWait, wait)
		maxCPU = max(maxCPU, r.CPU)
		maxWall = max(maxWall, r.Wall)
		for _, tr := range append([]laneTransfer{q.admitted[i]}, r.Transfers...) {
			collect(tr)
		}
		t.Logf("saturation record %s", fixtureJSON(struct {
			N, Project, PID                                               int
			Ticket, Epoch                                                 int64
			Wait, Wall, CPU                                               time.Duration
			Runner, Task, Source, Revision, Evidence, Artifact, Operation string
		}{n, queueProject(n), r.PID, ticket, epoch, wait, r.Wall, r.CPU, owner, id, rev, accepted, evidence, artifact, operation}))
	}
	t.Logf("saturation HTTP %d calls, %d sent, %d received including rejection and readback", calls, sent, received)
	if calls != 6*queueSize+4+q.faultCalls || rows.Err() != nil || len(order) != 400 || len(owners) != 4 || peak > 64 {
		t.Fatal("incomplete saturation evidence", rows.Err(), len(order), owners, peak)
	}
	largest, err := opportunityGap(order)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	var response wire.Response
	var task workflowTask
	key := turnID(1600000 + q.lost)
	if err = db.QueryRow(ctx, "SELECT response FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND action='claim' AND status=200", loadProject(q.lost), turnID(60000), key).Scan(&raw); err != nil || !validWorkflowReceipt("claim", raw, 200, key) || source.DecodeCanonical(raw, &response) != nil || response.Incarnation != l.config.Incarnation || source.DecodeCanonical(response.Data, &task) != nil || task.TaskID != turnID(80000+q.lost) || task.ObjectiveID != *q.commands[q.lost-queueFirst].ObjectiveID || task.OwnerEpoch != 2 || task.Version != 3 || task.Attempts != 2 || task.Owner == nil || *task.Owner != turnID(60000) || !sameRevision(task.SourceRevision, q.commands[q.lost-queueFirst].BaseRevision) {
		t.Fatal("recovery receipt", err)
	}
	t.Logf("saturation verified 400 signed and observed deliveries, 401 claims, 400 free slots, 200 balanced projects, max opportunity gap %d, max wait %s wall %s CPU %s control peak %d/s owners %v", largest, maxWait, maxWall, maxCPU, peak, owners)
}
