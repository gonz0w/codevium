// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func enqueueInput() (publicationFixture, wire.Command, workerEnqueuePayload, source.Tree, []byte) {
	f, c, old := workflowInput()
	f.state.actions = append(f.state.actions, workerEnqueueAction, workerExecuteAction, workerArtifactAction)
	slices.Sort(f.state.actions)
	f.state.grant.Actions = f.state.actions
	f.state.validUntil = f.now.Add(time.Minute)
	f.policy, _ = source.Canonical(charter{Actions: f.state.actions, Paths: []string{"."}, Budget: old.Budget, Deadline: old.Deadline})
	f.policyID = source.ID("policy", f.policy)
	cp := old.InitialTask.Checkpoint
	cp.Role = "build"
	cp.Grant.Actions = []string{"checkpoint", "claim", "heartbeat", workerArtifactAction, workerExecuteAction}
	p := workerEnqueuePayload{Checkpoint: cp, Kind: "build"}
	code := []byte("module example.invalid/first\n\ngo 1.27.2\n")
	blob := source.ID("blob", code)
	tree := source.Tree{{Blob: &blob, Kind: "file", Mode: 420, Path: "go.mod"}}
	f.manifest, _ = source.Canonical(tree)
	f.treeID = source.ID("tree", f.manifest)
	f.revision, _ = source.Canonical(source.Revision{ChangeID: strings.Repeat("e", 32), Dependencies: source.Dependencies{Reads: []source.Read{}, Writes: []string{"go.mod"}, Revisions: []string{}}, TreeID: f.treeID})
	f.revisionID = source.ID("revision", f.revision)
	c.Action = workerEnqueueAction
	c.TaskID = &old.InitialTask.ID
	c.BaseRevision = &f.revisionID
	c.ExpectedVersion = 1
	c.Payload, _ = source.Canonical(p)
	return f, c, p, tree, code
}
func enqueueSQL(f publicationFixture, c wire.Command, tree source.Tree, code []byte) []revisionSQL {
	steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now), {kind: "row", fragment: "FOR UPDATE OF o", values: []any{int64(1), "running", f.now.Add(40 * time.Second), f.policyID, (*string)(nil)}}, {kind: "row", fragment: "FROM codevium.policies", values: []any{f.policy}}, workerRevisionSQL(f), {kind: "row", fragment: "FROM codevium.trees", values: []any{f.manifest}}}
	steps = append(steps, workerBlobSQL(*tree[0].Blob, code)...)
	return append(steps, wfExec("INSERT INTO codevium.tasks"), revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfExec("INSERT INTO codevium.blobs"), revisionSQL{kind: "row", fragment: "FROM codevium.blobs", values: []any{true}}, wfExec("UPDATE codevium.tasks"), revisionSQL{kind: "row", fragment: "SELECT ready", values: []any{0}}, revisionSQL{kind: "row", fragment: "SELECT slot", values: []any{17}}, wfExec("UPDATE codevium.queue_slots"), wfExec("UPDATE codevium.project_queue"), wfExec("UPDATE codevium.project_usage"), wfClock(f.now), revisionSQL{kind: "row", fragment: "UPDATE codevium.objectives", values: []any{int64(2)}}, wfReceipt())
}
func TestWorkerEnqueueAtomicTaskQueueVersionAndReceipt(t *testing.T) {
	f, c, p, tree, code := enqueueInput()
	var err error
	c, err = workflowEnvelope(c)
	if err != nil {
		t.Fatal(err)
	}
	steps := enqueueSQL(f, c, tree, code)
	steps[8].check = func(a []any) {
		if a[1] != *c.TaskID || a[2] != *c.ObjectiveID || a[3] != "build" || a[4] != f.revisionID {
			t.Fatal("enqueue changed task/source identity")
		}
	}
	cp, _ := source.Canonical(p.Checkpoint)
	steps[17].check = func(a []any) {
		if a[1] != int64(len(cp)) {
			t.Fatal("checkpoint quota lost")
		}
	}
	tx := f.tx(t, steps)
	body, _, replay, err := newServer(nil, "staged").workflowTransaction(context.Background(), tx, f.state, f.project, c)
	tx.done()
	if err != nil || replay || tx.commits != 1 || !validCommandReceipt(c.Action, body, 200, c.RequestID) {
		t.Fatal("worker task enqueue failed", err)
	}
	var response wire.Response
	var task workflowTask
	_ = source.DecodeCanonical(body, &response)
	_ = source.DecodeCanonical(response.Data, &task)
	if response.Versions.Objective != 2 || response.Versions.Task != 1 || task.State != "ready" || task.CheckpointID != source.ID("blob", cp) || !sameRevision(task.SourceRevision, c.BaseRevision) {
		t.Fatal("enqueue response changed immutable checkpoint/source")
	}
	for _, when := range []time.Time{f.state.validUntil.Add(-time.Nanosecond), f.state.validUntil, f.state.validUntil.Add(time.Nanosecond)} {
		f.state.grant.Deadline = when.Add(time.Minute).Unix()
		replaySteps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0}, {kind: "row", fragment: "FROM codevium.requests", values: []any{c.Action, commandDigest(f.project, f.state.actor, c), body, 200}}, wfClock(when)}
		tx = f.tx(t, replaySteps)
		got, _, replay, err := newServer(nil, "replacement").workflowTransaction(context.Background(), tx, f.state, f.project, c)
		tx.done()
		if when.Before(f.state.validUntil) {
			if err != nil || !replay || !bytes.Equal(got, body) {
				t.Fatal("original enqueue replay lost", err)
			}
		} else if err == nil || got != nil {
			t.Fatal("expired controller chain replayed")
		}
		if tx.commits != 0 {
			t.Fatal("replay mutated queue")
		}
		q := f.tx(t, []revisionSQL{{kind: "row", fragment: "FROM codevium.requests", values: []any{c.Action, body, 200}}, wfClock(when)})
		got, _, err = newServer(nil, "replacement").receiptTransaction(context.Background(), q, f.state, f.project, c.RequestID)
		q.done()
		if (err == nil) != when.Before(f.state.validUntil) || (err != nil && got != nil) {
			t.Fatal("enqueue receipt query ignored current chain", err)
		}
	}
}
func TestWorkerEnqueueRejectsUnsafeEnvelopeAndControllerScope(t *testing.T) {
	for _, failure := range []string{"role", "kind", "candidate", "reads", "grant", "missing-context", "unknown", "missing-base", "epoch", "task", "version"} {
		t.Run(failure, func(t *testing.T) {
			_, c, p, _, _ := enqueueInput()
			switch failure {
			case "role":
				p.Checkpoint.Role = "validate"
			case "kind":
				p.Kind = "agent"
			case "candidate":
				x := strings.Repeat("1", 64)
				p.Checkpoint.Candidate = &x
			case "reads":
				p.Checkpoint.Reads = []source.Read{{Path: "go.mod", Version: strings.Repeat("2", 64)}}
			case "grant":
				p.Checkpoint.Grant.Paths = nil
			case "missing-context":
				p.Checkpoint.Context = nil
			case "missing-base":
				c.BaseRevision = nil
			case "epoch":
				c.WorkerEpoch = 1
			case "task":
				c.TaskID = nil
			case "version":
				c.ExpectedVersion = 0
			}
			c.Payload, _ = source.Canonical(p)
			if failure == "unknown" {
				c.Payload = bytes.Replace(c.Payload, []byte(`"kind":"build"`), []byte(`"kind":"build","profile":"candidate"`), 1)
			}
			if _, err := workflowEnvelope(c); err == nil {
				t.Fatal("unsafe enqueue envelope accepted")
			}
		})
	}
	f, c, _, _, _ := enqueueInput()
	f.state.class = "runner"
	tx := f.tx(t, nil)
	_, _, _, err := newServer(nil, "staged").workflowTransaction(context.Background(), tx, f.state, f.project, c)
	tx.done()
	revisionFault(t, err, "scope-rejected")
}
func TestWorkerEnqueueRollsBackConflictsCapacityExpiryAndCommitLoss(t *testing.T) {
	for _, failure := range []string{"version", "revision", "path", "task", "queue", "global", "quota", "expiry", "chain", "objective-update", "receipt", "commit"} {
		t.Run(failure, func(t *testing.T) {
			f, c, p, tree, code := enqueueInput()
			steps := enqueueSQL(f, c, tree, code)
			switch failure {
			case "version":
				steps[2].values[0] = int64(2)
				steps = steps[:4]
			case "revision":
				steps[4].err = pgx.ErrNoRows
				steps = steps[:5]
			case "path":
				p.Checkpoint.Grant.Paths = []string{"src"}
				c.Payload, _ = source.Canonical(p)
				steps = steps[:6]
			case "task":
				steps[8].affected = 0
				steps = steps[:9]
			case "queue":
				steps[13].values = []any{100}
				steps = steps[:14]
			case "global":
				steps[14].err = pgx.ErrNoRows
				steps = steps[:15]
			case "quota":
				steps[17].affected = 0
				steps = steps[:18]
			case "expiry":
				steps[18] = wfClock(time.Unix(p.Checkpoint.Grant.Deadline, 0))
				steps = steps[:19]
			case "chain":
				f.state.validUntil = f.now
				steps = steps[:2]
			case "objective-update":
				steps[19].err = pgx.ErrNoRows
				steps = steps[:20]
			case "receipt":
				steps[20].affected = 0
			}
			tx := f.tx(t, steps)
			if failure == "commit" {
				tx.commitErr = errors.New("commit acknowledgment lost")
			}
			body, _, _, err := newServer(nil, "staged").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			tx.done()
			if err == nil || body != nil || (failure != "commit" && tx.commits != 0) {
				t.Fatal("failed enqueue acknowledged effects", err)
			}
			if failure == "commit" {
				revisionFault(t, err, "unresolved-request")
			}
		})
	}
}
