// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func workflowInput() (publicationFixture, wire.Command, createWorkflowPayload) {
	f := publicationInput()
	f.state.actions = []string{"checkpoint", "claim", "create-objective", "heartbeat", "inspect", "publish-revision"}
	f.state.grant.Actions = f.state.actions
	cp := revisionCheckpoint{Schema: "codevium.checkpoint/v1", Role: "implement", Context: json.RawMessage(`{"step":"start"}`), Reads: []source.Read{}, Grant: charter{Actions: []string{"checkpoint", "claim", "heartbeat", "inspect", "publish-revision"}, Paths: []string{"."}, Budget: 50, Deadline: f.now.Unix() + 20}}
	p := createWorkflowPayload{Budget: 80, Deadline: f.now.Unix() + 40, InitialTask: initialWorkflowTask{ID: strings.Repeat("a", 32), Checkpoint: cp}}
	c := f.c
	c.Action = "create-objective"
	c.ExpectedVersion = 0
	c.Payload, _ = source.Canonical(p)
	return f, c, p
}
func wfExec(fragment string) revisionSQL {
	return revisionSQL{kind: "exec", fragment: fragment, affected: 1}
}
func wfClock(now time.Time) revisionSQL {
	return revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{now}}
}
func wfReceipt() revisionSQL { return wfExec("UPDATE codevium.requests") }
func workflowCreateSQL(f publicationFixture, c wire.Command, p createWorkflowPayload) []revisionSQL {
	policy := charter{Actions: f.state.actions, Paths: f.state.grant.Paths, Budget: p.Budget, Deadline: p.Deadline}
	policyBody, _ := source.Canonical(policy)
	cpBody, _ := source.Canonical(p.InitialTask.Checkpoint)
	return []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now),
		wfExec("INSERT INTO codevium.policies"), {kind: "row", fragment: "FROM codevium.policies", values: []any{true}},
		wfExec("INSERT INTO codevium.objectives"), wfExec("INSERT INTO codevium.tasks"), {kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}},
		wfExec("INSERT INTO codevium.blobs"), {kind: "row", fragment: "FROM codevium.blobs", values: []any{true}}, wfExec("UPDATE codevium.tasks"),
		{kind: "row", fragment: "SELECT ready", values: []any{0}}, {kind: "row", fragment: "SELECT slot", values: []any{17}}, wfExec("UPDATE codevium.queue_slots"), wfExec("UPDATE codevium.project_queue"),
		{kind: "exec", fragment: "UPDATE codevium.project_usage", affected: 1, check: func(a []any) {
			if a[1] != int64(len(policyBody)+len(cpBody)) {
				panic("creation lost immutable metadata quota")
			}
		}}, wfReceipt()}
}
func workflowTaskSQL(f publicationFixture, c wire.Command, p createWorkflowPayload, task workflowTask, write bool) []revisionSQL {
	policy := charter{Actions: f.state.actions, Paths: f.state.grant.Paths, Budget: p.Budget, Deadline: p.Deadline}
	policyBody, _ := source.Canonical(policy)
	policyID := revisionOracleID("policy", policyBody)
	cpBody, _ := source.Canonical(task.Checkpoint)
	cpID := revisionOracleID("blob", cpBody)
	fragment := "FOR SHARE"
	if write {
		fragment = "FOR UPDATE"
	}
	rows := []revisionSQL{{kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(1), "ready", time.Unix(p.Deadline, 0), policyID, (*string)(nil)}},
		{kind: "row", fragment: "FROM codevium.policies", values: []any{policyBody}},
		{kind: "row", fragment: fragment, values: []any{(*string)(nil), "agent", task.State, task.Owner, task.OwnerEpoch, task.Version, task.lease, task.SourceRevision, &cpID, task.Cancelled, task.Attempts}}}
	return append(rows, blobSQL(cpID, cpBody)...)
}
func initialWorkflowState(c wire.Command, p createWorkflowPayload) workflowTask {
	body, _ := source.Canonical(p.InitialTask.Checkpoint)
	return workflowTask{ObjectiveID: *c.ObjectiveID, TaskID: p.InitialTask.ID, State: "ready", Version: 1, Checkpoint: p.InitialTask.Checkpoint, CheckpointID: revisionOracleID("blob", body)}
}

func TestGoverningConflictRepairEnvelopeAndReceipt(t *testing.T) {
	f, c, _ := workflowInput()
	c.Action = "compose"
	c.ExpectedVersion = 1
	base := strings.Repeat("a", 64)
	c.BaseRevision = &base
	selection := governingSelection{
		Members:  []string{strings.Repeat("b", 64), strings.Repeat("c", 64)},
		Manifest: strings.Repeat("d", 64),
	}
	for _, optIn := range []bool{false, true} {
		selection.RepairConflict = optIn
		c.Payload, _ = source.Canonical(selection)
		if err := parseGoverning(c); err != nil {
			t.Fatalf("selection with opt-in=%t rejected: %v", optIn, err)
		}
	}
	selection.Members = selection.Members[:1]
	c.Payload, _ = source.Canonical(selection)
	if err := parseGoverning(c); err == nil {
		t.Fatal("single-member selection can request another conflict repair")
	}
	result := governingResult{Conflict: "overlapping-writes", Repair: strings.Repeat("e", 32)}
	valid := func(action string, result governingResult) bool {
		response, err := wire.Reply(c, f.state.incarnation, wire.Versions{Objective: 2, Task: 1}, result)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := source.Canonical(response)
		return validWorkflowReceipt(action, body, 200, c.RequestID)
	}
	if !valid("compose", result) || valid("publish-evidence", result) {
		t.Fatal("overlap repair receipt is valid only for compose")
	}
	result.Revision = base
	if valid("compose", result) {
		t.Fatal("overlap receipt incorrectly claims governing acceptance")
	}
}
func TestWorkflowAtomicCreationAndLostResponseRecovery(t *testing.T) {
	f, c, p := workflowInput()
	c, err := workflowEnvelope(c)
	if err != nil {
		t.Fatal(err)
	}
	tx := f.tx(t, workflowCreateSQL(f, c, p))
	body, _, replay, err := newServer(nil, "one").workflowTransaction(context.Background(), tx, f.state, f.project, c)
	if err != nil || replay || !validCommandReceipt(c.Action, body, 200, c.RequestID) || tx.commits != 1 {
		t.Fatal("atomic creation failed", err)
	}
	tx.done()
	var reply wire.Response
	_ = source.DecodeCanonical(body, &reply)
	var created createdWorkflow
	_ = source.DecodeCanonical(reply.Data, &created)
	expected := initialWorkflowState(c, p)
	if created.ObjectiveID != expected.ObjectiveID || created.TaskID != expected.TaskID || created.CheckpointID != expected.CheckpointID {
		t.Fatal("created identity differs from independent byte oracle")
	}
	// A different API instance resolves the exact durable receipt after the original
	// deadline/incarnation have passed; it never creates or queues the task again.
	old := c
	c.ExpiresUnix = 1
	inc := strings.Repeat("0", 64)
	c.Incarnation = &inc
	for _, changed := range []bool{false, true} {
		candidate := old
		if changed {
			candidate = c
		}
		steps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0}, {kind: "row", fragment: "FROM codevium.requests", values: []any{old.Action, commandDigest(f.project, f.state.actor, old), body, 200}}}
		if !changed {
			steps = append(steps, wfClock(f.now.Add(45*time.Second)))
		}
		tx = f.tx(t, steps)
		got, _, replay, e := newServer(nil, "replacement").workflowTransaction(context.Background(), tx, f.state, f.project, candidate)
		if changed {
			revisionFault(t, e, "body-conflict")
		} else if e != nil || !replay || !bytes.Equal(got, body) {
			t.Fatal("durable replay lost", e)
		}
		if tx.commits != 0 || tx.rollbacks != 1 {
			t.Fatal("replay mutated")
		}
		tx.done()
	}
}
func TestWorkflowCreationRollsBackAtCapacityConflictAndCommitBoundaries(t *testing.T) {
	for _, which := range []string{"objective-conflict", "task-conflict", "quota-exhausted", "queue-full", "global-full", "expired-authority", "commit-unknown"} {
		t.Run(which, func(t *testing.T) {
			f, c, p := workflowInput()
			steps := workflowCreateSQL(f, c, p)
			category := which
			switch which {
			case "objective-conflict":
				steps[4].affected = 0
				steps = steps[:5]
			case "task-conflict":
				steps[5].affected = 0
				steps = steps[:6]
			case "quota-exhausted":
				steps[14].affected = 0
				steps = steps[:15]
			case "queue-full":
				steps[10].values = []any{100}
				steps = steps[:11]
			case "global-full":
				steps[11].err = pgx.ErrNoRows
				steps = steps[:12]
				category = "queue-full"
			case "expired-authority":
				steps[15].affected = 0
			case "commit-unknown":
				category = "unresolved-request"
			}
			tx := f.tx(t, steps)
			if which == "commit-unknown" {
				tx.commitErr = errors.New("acknowledgment lost")
			}
			body, _, replay, err := newServer(nil, "one").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			revisionFault(t, err, category)
			if body != nil || replay || tx.rollbacks != 1 || (which != "commit-unknown" && tx.commits != 0) {
				t.Fatal("partial creation acknowledged")
			}
			tx.done()
		})
	}
}
func TestWorkflowCreationAuthorityAndEnvelope(t *testing.T) {
	for _, which := range []string{"agent", "wider-budget", "wider-path", "wider-actions", "past-checkpoint", "null-context", "candidate", "alias", "missing-task"} {
		t.Run(which, func(t *testing.T) {
			f, c, p := workflowInput()
			expectParse := false
			switch which {
			case "agent":
				f.state.class = "agent"
			case "wider-budget":
				p.InitialTask.Checkpoint.Grant.Budget = 81
			case "wider-path":
				f.state.grant.Paths = []string{"src"}
			case "wider-actions":
				p.InitialTask.Checkpoint.Grant.Actions = append(p.InitialTask.Checkpoint.Grant.Actions, "step")
			case "past-checkpoint":
				p.InitialTask.Checkpoint.Grant.Deadline = f.now.Unix()
			case "null-context":
				p.InitialTask.Checkpoint.Context = json.RawMessage(`null`)
				expectParse = true
			case "candidate":
				id := strings.Repeat("b", 64)
				p.InitialTask.Checkpoint.Candidate = &id
				expectParse = true
			case "missing-task":
				p.InitialTask.ID = ""
				expectParse = true
			case "alias":
				expectParse = true
			}
			c.Payload, _ = source.Canonical(p)
			if which == "alias" {
				c.Payload = bytes.Replace(c.Payload, []byte(`"budget"`), []byte(`"BUDGET"`), 1)
			}
			parsed, err := workflowEnvelope(c)
			if expectParse {
				if err == nil {
					t.Fatal("invalid contract accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			steps := []revisionSQL{}
			if which != "agent" {
				steps = []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
			}
			tx := f.tx(t, steps)
			_, _, _, err = newServer(nil, "one").workflowTransaction(context.Background(), tx, f.state, f.project, parsed)
			revisionFault(t, err, "scope-rejected")
			tx.done()
		})
	}
}
func TestWorkflowClaimCheckpointAndReplacementInspection(t *testing.T) {
	f, c, p := workflowInput()
	f.state.class = "agent"
	task := initialWorkflowState(c, p)
	c.Action = "claim"
	c.RequestID = strings.Repeat("7", 32)
	c.TaskID = &p.InitialTask.ID
	c.ExpectedVersion = 1
	c.Payload = json.RawMessage(`{}`)
	steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
	steps = append(steps, workflowTaskSQL(f, c, p, task, true)...)
	lease := time.Unix(p.InitialTask.Checkpoint.Grant.Deadline, 0)
	steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT ready,active,active_limit", values: []any{1, 0, 1}}, wfClock(f.now), wfExec("UPDATE codevium.queue_slots"), wfExec("UPDATE codevium.project_queue"), wfClock(f.now), revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(2), int64(1), 1, &lease}, check: func(a []any) {
		if a[4] != lease {
			panic("claim widened task deadline")
		}
	}}, wfReceipt())
	tx := f.tx(t, steps)
	body, _, _, err := newServer(nil, "first").workflowTransaction(context.Background(), tx, f.state, f.project, c)
	if err != nil {
		t.Fatal(err)
	}
	tx.done()
	var response wire.Response
	_ = source.DecodeCanonical(body, &response)
	_ = source.DecodeCanonical(response.Data, &task)
	task.lease = &lease
	if task.Version != 2 || task.OwnerEpoch != 1 || task.Attempts != 1 || task.CheckpointID != initialWorkflowState(c, p).CheckpointID {
		t.Fatal("claim changed checkpoint/causality")
	}
	c.Action = "checkpoint"
	c.ExpectedVersion = 2
	c.WorkerEpoch = 1
	c.RequestID = strings.Repeat("9", 32)
	c.Payload = json.RawMessage(`{"context":{"publication_request":"next","step":"ready"}}`)
	oldGrant, _ := source.Canonical(task.Checkpoint.Grant)
	steps = []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
	steps = append(steps, workflowTaskSQL(f, c, p, task, true)...)
	steps = append(steps, revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfClock(f.now), wfExec("INSERT INTO codevium.blobs"), revisionSQL{kind: "row", fragment: "FROM codevium.blobs", values: []any{true}}, wfExec("UPDATE codevium.project_usage"), revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(3)}}, wfReceipt())
	tx = f.tx(t, steps)
	body, _, _, err = newServer(nil, "first").workflowTransaction(context.Background(), tx, f.state, f.project, c)
	if err != nil {
		t.Fatal(err)
	}
	tx.done()
	_ = source.DecodeCanonical(body, &response)
	_ = source.DecodeCanonical(response.Data, &task)
	task.lease = &lease
	grant, _ := source.Canonical(task.Checkpoint.Grant)
	if !bytes.Equal(grant, oldGrant) || task.Version != 3 || task.LeaseUntilUnix != lease.Unix() {
		t.Fatal("checkpoint widened grant or renewed lease")
	}
	// Publish through the same staged application dispatcher using the claimed,
	// checkpointed task. The task's accepted base stays null; a proposal is not
	// an acceptance and cannot overwrite its resume state.
	f.c.TaskID, f.c.WorkerEpoch, f.c.ExpectedVersion = &task.TaskID, task.OwnerEpoch, task.Version
	f.c.RequestID = strings.Repeat("8", 32)
	policy := charter{Actions: f.state.actions, Paths: f.state.grant.Paths, Budget: p.Budget, Deadline: p.Deadline}
	f.policy, _ = source.Canonical(policy)
	f.policyID = revisionOracleID("policy", f.policy)
	prefix := f.prefix()
	cpBody, _ := source.Canonical(task.Checkpoint)
	cpID := revisionOracleID("blob", cpBody)
	authority := []revisionSQL{{kind: "row", fragment: "FROM codevium.tasks", values: []any{(*string)(nil), "agent", "owned", task.Owner, task.OwnerEpoch, task.Version, &lease, (*string)(nil), &cpID, false}}}
	authority = append(authority, blobSQL(cpID, cpBody)...)
	steps = append(prefix[:4], append(authority, prefix[4:]...)...)
	steps = append(steps, f.suffix()...)
	tx = f.tx(t, steps)
	published, _, _, err := newServer(nil, "first").workflowTransaction(context.Background(), tx, f.state, f.project, f.c)
	if err != nil || !validRevisionReceipt(published, 200, f.c.RequestID) {
		t.Fatal("claimed work could not publish", err)
	}
	tx.done()
	if task.SourceRevision != nil || task.Version != 3 {
		t.Fatal("proposal promoted task base")
	}
	c.Action = "inspect"
	c.RequestID = strings.Repeat("6", 32)
	c.TaskID = nil
	c.WorkerEpoch = 0
	c.ExpectedVersion = 0
	c.Payload, _ = source.Canonical(workflowInspectPayload{ID: &task.TaskID, Kind: "task"})
	steps = []revisionSQL{wfClock(f.now)}
	steps = append(steps, workflowTaskSQL(f, c, p, task, false)...)
	steps = append(steps, wfClock(f.now))
	tx = f.tx(t, steps)
	body, _, _, err = newServer(nil, "replacement").workflowTransaction(context.Background(), tx, f.state, f.project, c)
	if err != nil {
		t.Fatal(err)
	}
	tx.done()
	var recovered workflowTask
	_ = source.DecodeCanonical(body, &response)
	_ = source.DecodeCanonical(response.Data, &recovered)
	if recovered.CheckpointID != task.CheckpointID || !bytes.Equal(recovered.Checkpoint.Context, task.Checkpoint.Context) || recovered.Version != 3 || tx.commits != 1 {
		t.Fatal("replacement lost durable progress")
	}
}
func TestWorkflowPublicActivationRemainsHeld(t *testing.T) {
	_, c, _ := workflowInput()
	body, _ := source.Canonical(c)
	if _, err := parseWorkflowCommand(commandRequest(body)); err != nil {
		t.Fatal("staged contract unavailable", err)
	}
	_, err := parseCommand(commandRequest(body))
	revisionFault(t, err, "unsupported-action")
}

func TestWorkflowClaimFencesOwnersAndReservesCapacityOnce(t *testing.T) {
	for _, which := range []string{"replacement", "live-owner", "attempts-exhausted", "stale-version", "stale-epoch", "stale-base", "active-limit", "expired-after-queue-wait", "lost-active-reservation"} {
		t.Run(which, func(t *testing.T) {
			f, c, p := workflowInput()
			f.state.class = "agent"
			task := initialWorkflowState(c, p)
			c.Action = "claim"
			c.TaskID = &task.TaskID
			c.ExpectedVersion = 1
			c.Payload = json.RawMessage(`{}`)
			if which != "active-limit" && which != "expired-after-queue-wait" {
				owner := strings.Repeat("2", 32)
				past := f.now.Add(-time.Second)
				task.State = "owned"
				task.Owner = &owner
				task.OwnerEpoch = 1
				task.Attempts = 1
				task.lease = &past
				task.LeaseUntilUnix = past.Unix()
				c.WorkerEpoch = 1
			}
			if which == "live-owner" {
				live := f.now.Add(time.Second)
				task.lease = &live
				task.LeaseUntilUnix = live.Unix()
			}
			if which == "attempts-exhausted" {
				task.Attempts = 3
			}
			if which == "stale-version" {
				c.ExpectedVersion = 2
			}
			if which == "stale-epoch" {
				c.WorkerEpoch = 2
			}
			if which == "stale-base" {
				base := strings.Repeat("f", 64)
				c.BaseRevision = &base
			}
			if which == "expired-after-queue-wait" {
				c.ExpiresUnix = f.now.Unix() + 50
			}
			steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
			steps = append(steps, workflowTaskSQL(f, c, p, task, true)...)
			category := map[string]string{"live-owner": "stale-owner", "attempts-exhausted": "attempts-exhausted", "stale-version": "stale-version", "stale-epoch": "stale-owner", "stale-base": "stale-base", "active-limit": "active-limit", "expired-after-queue-wait": "scope-rejected", "lost-active-reservation": "recovering"}[which]
			if which != "stale-version" && which != "stale-epoch" && which != "stale-base" {
				ready, active := 0, 1
				if task.State == "ready" {
					ready = 1
				}
				if which == "lost-active-reservation" {
					active = 0
				}
				now := f.now
				if which == "expired-after-queue-wait" {
					now = time.Unix(p.InitialTask.Checkpoint.Grant.Deadline, 0)
				}
				steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT ready,active,active_limit", values: []any{ready, active, 1}}, wfClock(now))
			}
			if which == "replacement" {
				lease := time.Unix(p.InitialTask.Checkpoint.Grant.Deadline, 0)
				steps = append(steps, wfClock(f.now), revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(2), int64(2), 2, &lease}}, wfReceipt())
			}
			tx := f.tx(t, steps)
			body, _, _, err := newServer(nil, "replacement").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			if which == "replacement" {
				if err != nil || tx.commits != 1 {
					t.Fatal("replacement claim failed", err)
				}
				var reply wire.Response
				var got workflowTask
				_ = source.DecodeCanonical(body, &reply)
				_ = source.DecodeCanonical(reply.Data, &got)
				if got.Owner == nil || *got.Owner != f.state.actor || got.OwnerEpoch != 2 || got.Attempts != 2 || got.CheckpointID != task.CheckpointID {
					t.Fatal("replacement did not fence old owner/preserve durable checkpoint")
				}
				for _, sql := range tx.seen {
					if strings.Contains(sql, "UPDATE codevium.queue_slots") || strings.Contains(sql, "UPDATE codevium.project_queue") {
						t.Fatal("replacement consumed ready/active twice")
					}
				}
			} else {
				revisionFault(t, err, category)
				if body != nil || tx.commits != 0 {
					t.Fatal("denied claim acknowledged")
				}
			}
			tx.done()
		})
	}
}
func TestWorkflowCheckpointFencesStaleWorkAndWaitExpiry(t *testing.T) {
	for _, which := range []string{"wrong-owner", "stale-epoch", "stale-version", "stale-base", "expired-lease", "expiry-after-quota-wait", "quota-exhausted", "final-deadline"} {
		t.Run(which, func(t *testing.T) {
			f, c, p := workflowInput()
			f.state.class = "agent"
			task := initialWorkflowState(c, p)
			owner := f.state.actor
			lease := f.now.Add(10 * time.Second)
			task.State = "owned"
			task.Owner = &owner
			task.OwnerEpoch = 1
			task.Attempts = 1
			task.lease = &lease
			task.LeaseUntilUnix = lease.Unix()
			c.Action = "checkpoint"
			c.TaskID = &task.TaskID
			c.WorkerEpoch = 1
			c.ExpectedVersion = 1
			c.Payload = json.RawMessage(`{"context":{"done":"source"}}`)
			category := "stale-owner"
			switch which {
			case "wrong-owner":
				owner = strings.Repeat("3", 32)
			case "stale-epoch":
				c.WorkerEpoch = 2
			case "stale-version":
				c.ExpectedVersion = 2
				category = "stale-version"
			case "stale-base":
				base := strings.Repeat("f", 64)
				c.BaseRevision = &base
				category = "stale-base"
			case "expired-lease":
				lease = f.now
			case "expiry-after-quota-wait":
				category = "expired-request"
			case "quota-exhausted":
				category = "quota-exhausted"
			case "final-deadline":
				category = "expired-authority"
			}
			steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
			steps = append(steps, workflowTaskSQL(f, c, p, task, true)...)
			if which == "expired-lease" || which == "expiry-after-quota-wait" || which == "quota-exhausted" || which == "final-deadline" {
				now := f.now
				if which == "expiry-after-quota-wait" {
					now = time.Unix(c.ExpiresUnix, 0)
				}
				steps = append(steps, revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfClock(now))
			}
			if which == "quota-exhausted" || which == "final-deadline" {
				quota := wfExec("UPDATE codevium.project_usage")
				if which == "quota-exhausted" {
					quota.affected = 0
				}
				steps = append(steps, wfExec("INSERT INTO codevium.blobs"), revisionSQL{kind: "row", fragment: "FROM codevium.blobs", values: []any{true}}, quota)
				if which == "final-deadline" {
					receipt := wfReceipt()
					receipt.affected = 0
					steps = append(steps, revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(2)}}, receipt)
				}
			}
			tx := f.tx(t, steps)
			body, _, _, err := newServer(nil, "one").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			revisionFault(t, err, category)
			if body != nil || tx.commits != 0 || tx.rollbacks != 1 {
				t.Fatal("stale progress committed")
			}
			tx.done()
		})
	}
}
func TestWorkflowRevisionInspectionVerifiesActualContent(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "verified", true: "corrupt-blob"}[corrupt], func(t *testing.T) {
			f, c, p := workflowInput()
			c.Action = "inspect"
			c.Payload, _ = source.Canonical(workflowInspectPayload{ID: &f.revisionID, Kind: "revision"})
			policy := charter{Actions: f.state.actions, Paths: f.state.grant.Paths, Budget: p.Budget, Deadline: p.Deadline}
			policyBody, _ := source.Canonical(policy)
			steps := []revisionSQL{wfClock(f.now), {kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(1), "ready", time.Unix(p.Deadline, 0), revisionOracleID("policy", policyBody), (*string)(nil)}}, {kind: "row", fragment: "FROM codevium.policies", values: []any{policyBody}},
				{kind: "row", fragment: "FROM codevium.revisions r", values: []any{f.revision, strings.Repeat("e", 32), f.treeID, (*string)(nil)}}, {kind: "row", fragment: "FROM codevium.trees", values: []any{f.manifest}}}
			steps = append(steps, blobSQL(revisionOracleID("blob", []byte("source\n")), []byte("source\n"))...)
			if corrupt {
				steps[len(steps)-1].values = []any{[]byte("broken\n")}
			} else {
				steps = append(steps, wfClock(f.now))
			}
			tx := f.tx(t, steps)
			body, _, _, err := newServer(nil, "replacement").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			if corrupt {
				revisionFault(t, err, "recovering")
				if body != nil || tx.commits != 0 {
					t.Fatal("corrupt revision exposed")
				}
			} else if err != nil || tx.commits != 1 || !bytes.Contains(body, []byte(f.treeID)) {
				t.Fatal("verified revision unavailable", err)
			}
			tx.done()
		})
	}
}
func TestWorkflowReceiptsSurvivePublicRecoveryQuery(t *testing.T) {
	f, c, p := workflowInput()
	task := initialWorkflowState(c, p)
	owner := f.state.actor
	task.State = "owned"
	task.Owner = &owner
	task.OwnerEpoch = 1
	task.Version = 2
	task.Attempts = 1
	task.LeaseUntilUnix = f.now.Unix() + 20
	for _, action := range []string{"create-objective", "claim", "checkpoint"} {
		t.Run(action, func(t *testing.T) {
			var data any = task
			if action == "create-objective" {
				data = createdWorkflow{ObjectiveID: *c.ObjectiveID, TaskID: p.InitialTask.ID, CheckpointID: task.CheckpointID}
			}
			versions := wire.Versions{Objective: 1, Task: 2}
			if action == "create-objective" {
				versions.Task = 1
			}
			reply, _ := wire.Reply(c, f.state.incarnation, versions, data)
			response, _ := source.Canonical(reply)
			if !validCommandReceipt(action, response, 200, c.RequestID) {
				t.Fatal("typed durable result rejected")
			}
			tx := f.tx(t, []revisionSQL{{kind: "row", fragment: "FROM codevium.requests", values: []any{action, response, 200}}, wfClock(f.now)})
			body, _, err := newServer(nil, "replacement").receiptTransaction(context.Background(), tx, f.state, f.project, c.RequestID)
			var got receiptQuery
			if err != nil || source.DecodeCanonical(body, &got) != nil || got.State != "committed" || !bytes.Equal(got.Response, response) {
				t.Fatal("public receipt recovery lost", err)
			}
			tx.done()
		})
	}
}
func TestWorkflowNestedCreationFieldsStayExact(t *testing.T) {
	_, c, _ := workflowInput()
	body := bytes.Clone(c.Payload)
	for name, replace := range map[string][2]string{
		"task-id-alias":     {`"id":`, `"ID":`},
		"checkpoint-alias":  {`"checkpoint":`, `"CHECKPOINT":`},
		"grant-alias":       {`"grant":`, `"GRANT":`},
		"actions-alias":     {`"actions":`, `"ACTIONS":`},
		"missing-candidate": {`"candidate":null,`, ``},
		"missing-context":   {`"context":{"step":"start"},`, ``},
		"missing-reads":     {`"reads":[],`, ``},
		"duplicate-nested":  {`"candidate":null,`, `"candidate":null,"candidate":null,`},
	} {
		t.Run(name, func(t *testing.T) {
			c.Payload = bytes.Replace(body, []byte(replace[0]), []byte(replace[1]), 1)
			if bytes.Equal(c.Payload, body) {
				t.Fatal("negative case did not change input")
			}
			if _, err := workflowEnvelope(c); err == nil {
				t.Fatal("ambiguous nested contract accepted")
			}
		})
	}
}

func TestWorkflowStagedHeartbeatRetainsTheExistingEnvelope(t *testing.T) {
	c := heartbeatCommand()
	body, _ := source.Canonical(c)
	if _, err := parseWorkflowCommand(commandRequest(body)); err != nil {
		t.Fatal("staged heartbeat lost existing contract", err)
	}
	for _, change := range []func(*wire.Command){
		func(c *wire.Command) { c.TaskID = nil }, func(c *wire.Command) { c.WorkerEpoch = 0 }, func(c *wire.Command) { c.ExpectedVersion = 1 }, func(c *wire.Command) { c.ObjectiveID = c.TaskID }, func(c *wire.Command) { c.BaseRevision = c.Incarnation }, func(c *wire.Command) { c.Payload = json.RawMessage(`{"lease":60}`) },
	} {
		changed := c
		change(&changed)
		body, _ := source.Canonical(changed)
		if _, err := parseWorkflowCommand(commandRequest(body)); err == nil {
			t.Fatal("staged heartbeat widened the public contract")
		}
	}
}

func TestChangedReadRepairRequiresExplicitOptIn(t *testing.T) {
	f, c, _ := workflowInput()
	c.Action = "compose"
	c.ExpectedVersion = 1
	base := strings.Repeat("a", 64)
	c.BaseRevision = &base
	selection := governingSelection{Members: []string{strings.Repeat("b", 64), strings.Repeat("c", 64)}, Manifest: strings.Repeat("d", 64)}
	legacy, _ := source.Canonical(selection)
	if strings.Contains(string(legacy), "repair_") {
		t.Fatal("legacy selection bytes changed")
	}
	for _, overlap := range []bool{false, true} {
		for _, reads := range []bool{false, true} {
			selection.RepairConflict = overlap
			selection.RepairChangedReads = reads
			c.Payload, _ = source.Canonical(selection)
			err := parseGoverning(c)
			if (err == nil) != (overlap || !reads) {
				t.Fatalf("invalid option handling: overlap=%v reads=%v err=%v", overlap, reads, err)
			}
			reason := selection.repairReason(fmt.Errorf("%w: %w", source.ErrCompositionConflict, source.ErrChangedRead))
			if (reason == "changed-read") != (overlap && reads) {
				t.Fatalf("read repair authorized without both opt-ins: %q", reason)
			}
			if selection.repairReason(source.ErrCompositionConflict) != "" {
				t.Fatal("other conflict repaired")
			}
			if selection.repairReason(source.ErrChangedRead) != "" {
				t.Fatal("invalid error classification repaired")
			}
		}
	}
	// Explicit false values and a read opt-in without the existing repair
	// permission remain invalid, instead of silently changing request identity.
	for _, flags := range []string{
		`,"repair_conflict":true,"repair_changed_reads":false`,
		`,"repair_conflict":false,"repair_changed_reads":true`,
		`,"repair_changed_reads":true`,
		`,"repair_conflict":true,"repair_changed_reads":true,"extra":true`,
	} {
		c.Payload = append(bytes.Clone(legacy[:len(legacy)-1]), []byte(flags+"}")...)
		if parseGoverning(c) == nil {
			t.Fatalf("invalid explicit options accepted: %s", flags)
		}
	}
	selection.RepairConflict = true
	selection.RepairChangedReads = true
	c.Payload, _ = source.Canonical(selection)
	parsed, err := parseGoverningSelection(c)
	// The pointer-free selection contains a slice, so check its canonical bytes.
	encoded, _ := source.Canonical(parsed)
	if err != nil || !bytes.Equal(encoded, c.Payload) {
		t.Fatal("changed-read selection not retained", err)
	}
	selection.Members = selection.Members[:1]
	c.Payload, _ = source.Canonical(selection)
	if parseGoverning(c) == nil {
		t.Fatal("single repair can request another read repair")
	}
	result := governingResult{Conflict: "changed-read", Repair: strings.Repeat("e", 32)}
	response, _ := wire.Reply(c, f.state.incarnation, wire.Versions{Objective: 2, Task: 1}, result)
	body, _ := source.Canonical(response)
	if !validWorkflowReceipt("compose", body, 200, c.RequestID) || validWorkflowReceipt("publish-evidence", body, 200, c.RequestID) {
		t.Fatal("changed-read receipt replay classification invalid")
	}
	response.Data, _ = source.Canonical(governingResult{Conflict: "changed-read", Repair: result.Repair, Revision: base})
	body, _ = source.Canonical(response)
	if validWorkflowReceipt("compose", body, 200, c.RequestID) {
		t.Fatal("repair receipt claims acceptance")
	}
}

func TestObjectiveInspectionEnvelopeAndReadOnlySummary(t *testing.T) {
	for _, mode := range []string{"ready", "running", "complete", "expired", "foreign", "id-length", "offset", "fence", "base", "complete-task"} {
		t.Run(mode, func(t *testing.T) {
			f, c, p := workflowInput()
			c.Action = "inspect"
			c.TaskID = nil
			c.BaseRevision = nil
			c.ExpectedVersion = 0
			c.WorkerEpoch = 0
			id := *c.ObjectiveID
			payload := workflowInspectPayload{ID: &id, Kind: "objective"}
			switch mode {
			case "foreign":
				id = strings.Repeat("e", 32)
			case "id-length":
				id = strings.Repeat("e", 64)
			case "offset":
				payload.Offset = 1
			case "fence":
				c.WorkerEpoch = 1
			case "base":
				base := strings.Repeat("f", 64)
				c.BaseRevision = &base
			case "complete-task":
				payload.Kind = "task"
			}
			c.Payload, _ = source.Canonical(payload)
			invalid := mode == "foreign" || mode == "id-length" || mode == "offset" || mode == "fence" || mode == "base"
			if _, err := workflowEnvelope(c); (err != nil) != invalid {
				t.Fatal("envelope", err)
			}
			encoded, _ := source.Canonical(c)
			if _, err := parseWorkflowCommand(commandRequest(encoded)); (err != nil) != invalid {
				t.Fatal("local dispatcher envelope", err)
			}
			if invalid {
				return
			}
			state := "ready"
			var accepted *string
			deadline := time.Unix(p.Deadline, 0)
			if mode == "running" {
				state = "running"
			}
			if mode == "complete" || mode == "complete-task" {
				state = "complete"
				accepted = &f.revisionID
				deadline = f.now.Add(-time.Hour)
			}
			if mode == "expired" {
				deadline = f.now.Add(-time.Hour)
			}
			policy := charter{Actions: f.state.actions, Paths: f.state.grant.Paths, Budget: p.Budget, Deadline: p.Deadline}
			body, _ := source.Canonical(policy)
			steps := []revisionSQL{wfClock(f.now), {kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(3), state, deadline, revisionOracleID("policy", body), accepted}}, {kind: "row", fragment: "FROM codevium.policies", values: []any{body}}}
			if mode != "complete-task" {
				steps = append(steps, wfClock(f.now))
			}
			tx := f.tx(t, steps)
			reply, _, _, err := newServer(nil, "status").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			tx.done()
			if mode == "expired" || mode == "complete-task" {
				if err == nil || tx.commits != 0 {
					t.Fatal("unavailable objective exposed", err)
				}
				return
			}
			if err != nil || tx.commits != 1 {
				t.Fatal("status failed", err)
			}
			var response wire.Response
			var got wire.ObjectiveStatus
			if source.DecodeCanonical(reply, &response) != nil || source.DecodeCanonical(response.Data, &got) != nil ||
				response.Versions.Task != 0 || got.Check(*c.ObjectiveID, response.Versions.Objective) != nil || got.State != state {
				t.Fatal("invalid summary", string(reply))
			}
		})
	}
}
