// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
)

func dispatchInput(t *testing.T) (publicationFixture, wire.Command, workerEnqueuePayload, workflowTask, worker.Profile, source.Tree, []byte) {
	f, c, p, tree, body := enqueueInput()
	f.state.class = "runner"
	cp, _ := source.Canonical(p.Checkpoint)
	lease := f.now.Add(15 * time.Second)
	task := workflowTask{ObjectiveID: *c.ObjectiveID, TaskID: *c.TaskID, State: "owned", Owner: &f.state.actor, OwnerEpoch: 1, Version: 2, LeaseUntilUnix: lease.Unix(), SourceRevision: &f.revisionID, Checkpoint: p.Checkpoint, CheckpointID: source.ID("blob", cp), Attempts: 1, lease: &lease, kind: "build"}
	return f, c, p, task, custodyInput(t).p, tree, body
}
func dispatchSQL(f publicationFixture, task workflowTask, tree source.Tree, body []byte) []revisionSQL {
	objective := []revisionSQL{{kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(1), "running", f.now.Add(40 * time.Second), f.policyID, (*string)(nil)}}, {kind: "row", fragment: "FROM codevium.policies", values: []any{f.policy}}}
	cp, _ := source.Canonical(task.Checkpoint)
	cpID := source.ID("blob", cp)
	steps := append([]revisionSQL{}, objective...)
	steps = append(steps, revisionSQL{kind: "row", fragment: "FROM codevium.tasks WHERE", values: []any{(*string)(nil), "build", task.State, task.Owner, task.OwnerEpoch, task.Version, task.lease, task.SourceRevision, &cpID, false, task.Attempts}})
	steps = append(steps, blobSQL(cpID, cp)...)
	steps = append(steps, workerRevisionSQL(f))
	steps = append(steps, objective...)
	steps = append(steps, revisionSQL{kind: "row", fragment: "FROM codevium.tasks t", values: []any{"build", "owned", f.state.actor, task.OwnerEpoch, *task.lease, false, f.revisionID, cpID, f.policyID}})
	steps = append(steps, blobSQL(cpID, cp)...)
	steps = append(steps, workerRevisionSQL(f), revisionSQL{kind: "row", fragment: "FROM codevium.trees", values: []any{f.manifest}})
	steps = append(steps, blobSQL(*tree[0].Blob, body)...)
	return append(steps, wfClock(f.now))
}
func TestWorkerDispatchPreparesExactCurrentClaimSource(t *testing.T) {
	f, _, _, task, p, tree, body := dispatchInput(t)
	tx := f.tx(t, dispatchSQL(f, task, tree, body))
	packet, err := prepareWorkerDispatchTransaction(context.Background(), tx, f.state, f.project, task, strings.Repeat("9", 32), p)
	tx.done()
	if err != nil || packet.Job.Check(p) != nil || packet.Job.TreeID != f.treeID || packet.Job.RevisionID != f.revisionID || packet.Job.PolicyID != f.policyID || packet.Job.OwnerID != f.state.actor || packet.Job.Epoch != task.OwnerEpoch || packet.Job.LeaseUntilUnix != task.LeaseUntilUnix || string(packet.Blobs[*tree[0].Blob]) != string(body) || tx.commits != 0 {
		t.Fatal("prepared claim lost immutable/current identity", err)
	}
	for _, q := range tx.seen {
		if strings.HasPrefix(q, "INSERT") || strings.HasPrefix(q, "UPDATE") || strings.Contains(q, "FOR UPDATE") {
			t.Fatal("source preparation mutated durable work")
		}
	}
}
func TestWorkerDispatchRejectsStaleRevokedOverlargeAndExpiredPreparation(t *testing.T) {
	for _, failure := range []string{"version", "epoch", "checkpoint-action", "path", "source-size", "expiry", "wrong-actor"} {
		t.Run(failure, func(t *testing.T) {
			f, _, _, task, p, tree, body := dispatchInput(t)
			steps := dispatchSQL(f, task, tree, body)
			switch failure {
			case "version":
				steps[2].values[5] = int64(3)
				steps = steps[:5]
			case "epoch":
				steps[2].values[4] = int64(2)
				steps = steps[:5]
			case "checkpoint-action":
				task.Checkpoint.Grant.Actions = []string{"claim"}
				cp, _ := source.Canonical(task.Checkpoint)
				task.CheckpointID = source.ID("blob", cp)
				steps = dispatchSQL(f, task, tree, body)[:5]
			case "path":
				task.Checkpoint.Grant.Paths = []string{"src"}
				cp, _ := source.Canonical(task.Checkpoint)
				task.CheckpointID = source.ID("blob", cp)
				steps = dispatchSQL(f, task, tree, body)[:13]
			case "source-size":
				p.Limits.SourceBytes = int64(len(body) - 1)
				steps = steps[:14]
			case "expiry":
				steps[15] = wfClock(*task.lease)
			case "wrong-actor":
				f.state.actor = strings.Repeat("0", 32)
				steps = nil
			}
			tx := f.tx(t, steps)
			packet, err := prepareWorkerDispatchTransaction(context.Background(), tx, f.state, f.project, task, strings.Repeat("9", 32), p)
			tx.done()
			if err == nil || packet.Job.ID != "" || packet.Blobs != nil || tx.commits != 0 {
				t.Fatal("unsafe preparation acknowledged", err)
			}
		})
	}
}
func TestWorkerDispatchAndRecoveryUnavailableOnAPIInstance(t *testing.T) {
	s := newServer(nil, "staged")
	p := custodyInput(t).p
	if _, err := s.prepareWorkerDispatch(context.Background(), nil, "", "", wire.Command{}, p); err != worker.ErrUnavailable {
		t.Fatal("API prepared worker claim")
	}
	if _, err := s.observeWorker(context.Background(), nil, worker.Job{}, p, ""); err != worker.ErrUnavailable {
		t.Fatal("API inspected private worker allocation")
	}
}

func TestWorkerDispatchNeverReissuesFromHistoricalOrMismatchedClaim(t *testing.T) {
	f, c, _, task, _, _, _ := dispatchInput(t)
	c.Action = "claim"
	c.ExpectedVersion = 1
	c.WorkerEpoch = 0
	response, _ := wire.Reply(c, f.state.incarnation, wire.Versions{Objective: 1, Task: task.Version}, task)
	body, _ := source.Canonical(response)
	got, err := workerDispatchClaim(body, c, false)
	if err != nil || got.TaskID != task.TaskID {
		t.Fatal("fresh original claim rejected", err)
	}
	for _, failure := range []string{"replay", "corrupt", "key", "task", "objective", "epoch", "version", "source", "role"} {
		t.Run(failure, func(t *testing.T) {
			command := c
			raw := body
			changed := task
			switch failure {
			case "corrupt":
				raw = []byte(`{}`)
			case "key":
				command.RequestID = strings.Repeat("0", 32)
			case "task":
				id := strings.Repeat("0", 32)
				command.TaskID = &id
			case "objective":
				id := strings.Repeat("0", 32)
				command.ObjectiveID = &id
			case "epoch":
				command.WorkerEpoch = 1
			case "version":
				command.ExpectedVersion = 2
			case "source":
				id := strings.Repeat("0", 64)
				command.BaseRevision = &id
			case "role":
				changed.Checkpoint.Role = "implement"
				cp, _ := source.Canonical(changed.Checkpoint)
				changed.CheckpointID = source.ID("blob", cp)
				response, _ := wire.Reply(c, f.state.incarnation, wire.Versions{Objective: 1, Task: changed.Version}, changed)
				raw, _ = source.Canonical(response)
			}
			got, err := workerDispatchClaim(raw, command, failure == "replay")
			if err != worker.ErrUnknown || got.TaskID != "" {
				t.Fatal("historical/mismatched claim became dispatchable", err)
			}
		})
	}
}
func TestWorkerSourceRejectsMissingModuleCorruptionAndLogicalOversize(t *testing.T) {
	for _, failure := range []string{"module", "hash", "duplicate-size"} {
		t.Run(failure, func(t *testing.T) {
			f, _, _, tree, body := enqueueInput()
			maximum := int64(len(body))
			steps := blobSQL(*tree[0].Blob, body)
			switch failure {
			case "module":
				tree[0].Path = "other.go"
			case "hash":
				steps[1].values = []any{[]byte(strings.Repeat("x", len(body)))}
			case "duplicate-size":
				tree = append(tree, source.Entry{Path: "main.go", Kind: "file", Mode: 420, Blob: tree[0].Blob})
			}
			tx := f.tx(t, steps)
			blobs, err := loadWorkerSource(context.Background(), tx, f.project, tree, maximum)
			tx.done()
			if err == nil || blobs != nil {
				t.Fatal("invalid bounded source accepted")
			}
		})
	}
}
