// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// Issue one bounded login for the four private controller processes. Only the
// worker role is available. Never send the fixture owner's database credential.
func (l *workerLane) provision(ctx context.Context, db *pgx.Conn, api DatabaseConfig, nonce string) error {
	if api.User != "codevium_api" || api.Host != "127.0.0.1" || api.Port != db.Config().Port || !source.ValidID(nonce, 32) {
		return errors.New("unexpected scheduler target")
	}
	if _, e := db.Exec(ctx, `CREATE ROLE codevium_worker_login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
 GRANT codevium_worker TO codevium_worker_login WITH INHERIT FALSE, SET TRUE`); e != nil {
		return errors.New("worker role setup")
	}
	api.User = "codevium_worker_login"
	api.Password = rand.Text()
	var alter string
	if db.QueryRow(ctx, "SELECT format('ALTER ROLE codevium_worker_login PASSWORD %L VALID UNTIL %L',$1::text,(clock_timestamp()+interval '40 minutes')::text)", api.Password).Scan(&alter) != nil {
		return errors.New("worker credential setup")
	}
	if _, e := db.Exec(ctx, alter); e != nil {
		return errors.New("worker credential unavailable")
	}
	l.database, l.nonce = api, nonce
	return nil
}

// The build references the exact composed source, never the common parent.
// This is an immutable proposal. Only promotion creates accepted work.
func (b buildInput) candidate(n int) preparedRevisionPublication {
	deps, err := source.NewDependencies(b.base.Tree, b.tree, nil, b.composed.Members)
	if err != nil {
		panic(err)
	}
	r := source.Revision{ChangeID: turnID(1200000 + n), ParentID: &b.base.ID, TreeID: b.composed.TreeID, Dependencies: deps}
	raw := fixtureJSON(r)
	return preparedRevisionPublication{changeID: r.ChangeID, intent: "CV-T17 build input", revisionID: fixtureID("revision", raw), revisionBody: raw, treeID: r.TreeID, treeBody: fixtureJSON(b.tree), tree: b.tree, revision: r}
}

func buildOffer(n int, inc string, expiry int64) workerOffer {
	b := buildFixture(n)
	id, task := b.candidate(n).revisionID, turnID(80000+n)
	return workerOffer{project: loadProject(n), jobID: turnID(1300000 + n), claim: wire.Command{Schema: "codevium.commands/v1", Action: "claim", RequestID: turnID(1400000 + n), Incarnation: &inc, ObjectiveID: &b.composed.ObjectiveID, TaskID: &task, BaseRevision: &id, ExpectedVersion: 1, ExpiresUnix: expiry, Payload: []byte("{}")}}
}

func enqueueCommand(r laneRequest, s session) (wire.Command, error) {
	c := buildOffer(r.N, s.incarnation, s.now.Unix()+30).claim
	c.Action = workerEnqueueAction
	c.RequestID = turnID(1500000 + r.N)
	if r.N == fixedJob {
		c.ExpectedVersion = 4
	} // enqueue, failure and repair each advanced the objective
	cp := revisionCheckpoint{Schema: "codevium.checkpoint/v1", Role: "build", Grant: charter{Actions: []string{"claim", workerExecuteAction}, Paths: []string{"."}, Deadline: s.grant.Deadline, Budget: 1}, Context: []byte("{}"), Reads: []source.Read{}}
	c.Payload = fixtureJSON(workerEnqueuePayload{Checkpoint: cp, Kind: "build"})
	return workflowEnvelope(c)
}

// Never retry an ambiguous commit. Only a no-turn result guarantees that
// nothing was claimed, e.g. when another slot just advanced the same ticket.
func claimBuild(ctx context.Context, w *Server, leaf *x509.Certificate, n int, inc string) (int, int, error) {
	expiry := time.Now().Unix() + 30
	choices := []int{n}
	if n == hotJob || n == hotJob+4 {
		choices = []int{hotJob, hotJob + 4}
	}
	var offers []workerOffer
	for _, id := range choices {
		offers = append(offers, buildOffer(id, inc, expiry))
	}
	for attempt := 1; attempt <= 3; attempt++ {
		selected, task, e := w.claimWorkerTurn(ctx, []*x509.Certificate{leaf}, offers)
		if errors.Is(e, errNoWorkerTurn) && attempt < 3 {
			select {
			case <-ctx.Done():
				return n, attempt, ctx.Err()
			case <-time.After(time.Duration(attempt) * 10 * time.Millisecond):
			}
			continue
		}
		if e != nil {
			return n, attempt, e
		}
		for i, o := range offers {
			if selected.jobID == o.jobID && selected.project == o.project && task.TaskID == *o.claim.TaskID && task.Owner != nil && *task.Owner == turnID(60000+n%4) && task.OwnerEpoch == 1 && task.Attempts == 1 && task.Version == 2 && sameRevision(task.SourceRevision, o.claim.BaseRevision) {
				return choices[i], attempt, nil
			}
		}
		return n, attempt, errors.New("unexpected scheduler selection")
	}
	return n, 3, errNoWorkerTurn
}

func claimedSource(ctx context.Context, tx pgx.Tx, s session, req laneRequest, b buildInput) ([]byte, error) {
	n := req.N
	p, obj := loadProject(n), b.composed.ObjectiveID
	o, e := readWorkflowObjective(ctx, tx, s, p, obj, workerExecuteAction)
	if e != nil {
		return nil, e
	}
	task, e := loadWorkflowTask(ctx, tx, s, p, obj, turnID(80000+n), workerExecuteAction, o, false)
	if e != nil {
		return nil, e
	}
	candidate := b.candidate(n)
	if task.Owner == nil || *task.Owner != s.actor || task.OwnerEpoch != req.epoch() || task.Version != req.epoch()+1 || task.State != "owned" || task.lease == nil || !sameRevision(task.SourceRevision, &candidate.revisionID) {
		return nil, errStaleLoad
	}
	_, r, e := revisionRecord(ctx, tx, p, obj, candidate.revisionID)
	if e != nil {
		return nil, e
	}
	_, tree, e := storedRevisionTree(ctx, tx, p, r.TreeID)
	if e != nil {
		return nil, e
	}
	blobs, e := loadWorkerSource(ctx, tx, p, tree, 1<<20)
	if e != nil {
		return nil, e
	}
	var raw bytes.Buffer
	for _, file := range tree {
		if file.Blob == nil || !revisionPathAllowed(task.Checkpoint.Grant.Paths, file.Path) {
			return nil, errStaleLoad
		}
		raw.Write(blobs[*file.Blob])
	}
	if !bytes.Equal(raw.Bytes(), b.download()) {
		return nil, errors.New("claimed bytes differ from composed source")
	}
	if e = workerAllocationTime(ctx, tx, earlier(workflowUntil(s, o, task), *task.lease)); e != nil {
		return nil, e
	}
	return raw.Bytes(), nil
}

func dispatchReceipt(raw []byte, action, request, id, objective, revision, owner, incarnation string) bool {
	var response wire.Response
	var task workflowTask
	if !validWorkflowReceipt(action, raw, 200, request) || source.DecodeCanonical(raw, &response) != nil || source.DecodeCanonical(response.Data, &task) != nil || response.Incarnation != incarnation || task.ObjectiveID != objective || task.Cancelled || task.Checkpoint.Role != "build" || task.TaskID != id || !sameRevision(task.SourceRevision, &revision) {
		return false
	}
	if owner == "" {
		return task.Owner == nil && task.Version == 1
	}
	return task.Owner != nil && *task.Owner == owner && task.OwnerEpoch == 1 && task.Attempts == 1 && task.Version == 2
}

func auditDispatch(ctx context.Context, tx pgx.Tx, count int, incarnation string) error {
	var tasks, enqueues, claims []string
	for _, span := range [][2]int{{0, count}, {wrongJob, 2}, {hotJob, 5}, {capacityJob, 32}} {
		for n := span[0]; n < span[0]+span[1]; n++ {
			tasks = append(tasks, turnID(80000+n))
			enqueues = append(enqueues, turnID(1500000+n))
			claims = append(claims, turnID(1400000+n))
		}
	}
	rows, err := tx.Query(ctx, `SELECT t.id,t.owner,t.project_id,t.objective_id,t.source_revision,en.request_id,en.response,cl.request_id,cl.response
 FROM unnest($1::text[], $2::text[], $3::text[]) AS expected(task_id,en_id,cl_id)
 JOIN codevium.tasks t ON t.id=expected.task_id
 JOIN codevium.requests en ON en.project_id=t.project_id AND en.principal_id=$4 AND en.action='worker:enqueue' AND en.status=200 AND en.request_id=expected.en_id
 JOIN codevium.requests cl ON cl.project_id=t.project_id AND cl.principal_id=t.owner AND cl.action='claim' AND cl.status=200 AND cl.request_id=expected.cl_id
 JOIN codevium.revisions r ON r.project_id=t.project_id AND r.id=t.source_revision
 JOIN codevium.compositions c ON c.project_id=t.project_id AND c.objective_id=t.objective_id AND c.tree_id=r.tree_id
 WHERE t.kind='build' AND t.state='complete' AND t.attempts=1 AND t.owner_epoch=1 AND t.version=3 AND NOT t.cancelled`, tasks, enqueues, claims, turnID(60005))
	if err != nil {
		return err
	}
	defer rows.Close()
	completed, owners, projects := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var id, owner, project, objective, rev, en, cl string
		var ready, claimed []byte
		if err := rows.Scan(&id, &owner, &project, &objective, &rev, &en, &ready, &cl, &claimed); err != nil {
			return err
		}
		if completed[id] || !dispatchReceipt(ready, workerEnqueueAction, en, id, objective, rev, "", incarnation) || !dispatchReceipt(claimed, "claim", cl, id, objective, rev, owner, incarnation) {
			return fmt.Errorf("dispatch receipt mismatch %s", id)
		}
		completed[id], owners[owner], projects[project] = true, true, true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var slots, balanced int
	err = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM codevium.queue_slots WHERE project_id IS NULL AND task_id IS NULL),
 (SELECT count(*) FROM codevium.project_queue q JOIN fleet f ON f.project=q.project_id WHERE ready=0 AND active=10 AND last_ticket>0)`).Scan(&slots, &balanced)
	if err != nil {
		return err
	}
	if len(completed) != len(tasks) || len(owners) != 4 || len(projects) != balanced || slots != 400 {
		return fmt.Errorf("dispatch audit completed %d owners %d projects %d balanced %d free %d", len(completed), len(owners), len(projects), balanced, slots)
	}
	return nil
}

func TestGovernedQueueBinding(t *testing.T) {
	for _, n := range []int{0, wrongJob, fixedJob, hotJob, hotJob + 4} {
		b := buildFixture(n)
		req := laneRequest{N: n}
		s := session{incarnation: fixtureID("inc", []byte("test")), now: time.Now(), grant: charter{Deadline: time.Now().Unix() + 300}}
		c, err := enqueueCommand(req, s)
		if err != nil {
			t.Fatal(err)
		}
		o := buildOffer(n, s.incarnation, c.ExpiresUnix)
		if _, err = workflowEnvelope(o.claim); err != nil {
			t.Fatal(err)
		}
		if c.RequestID == o.claim.RequestID || !sameRevision(c.BaseRevision, o.claim.BaseRevision) || *c.BaseRevision == b.base.ID || *c.BaseRevision != b.candidate(n).revisionID || *c.TaskID != *o.claim.TaskID {
			t.Fatal("queue identity", n)
		}
	}
}

func TestGovernedReceiptBindsObjectiveAndIncarnation(t *testing.T) {
	f, c, _, task, _, _, _ := dispatchInput(t)
	c.Action = "claim"
	check := func(got workflowTask, inc string, want bool) {
		t.Helper()
		response, err := wire.Reply(c, inc, wire.Versions{Objective: 1, Task: got.Version}, got)
		raw := fixtureJSON(response)
		if err != nil || !validWorkflowReceipt(c.Action, raw, 200, c.RequestID) {
			t.Fatal("expected structurally valid receipt")
		}
		if dispatchReceipt(raw, c.Action, c.RequestID, task.TaskID, task.ObjectiveID, *task.SourceRevision, *task.Owner, f.state.incarnation) != want {
			t.Fatal("incorrect claim receipt binding")
		}
	}
	check(task, f.state.incarnation, true)
	check(task, fixtureID("inc", []byte("other")), false)
	other := task
	other.ObjectiveID = turnID(987654)
	check(other, f.state.incarnation, false)
}
