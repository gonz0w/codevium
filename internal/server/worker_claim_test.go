// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func workerClaimInput(kind string) (publicationFixture, wire.Command, createWorkflowPayload, workflowTask) {
	f, c, p := workflowInput()
	f.state.class = "runner"
	f.state.validUntil = f.now.Add(time.Minute)
	p.InitialTask.Checkpoint.Role = kind
	task := initialWorkflowState(c, p)
	task.SourceRevision = &f.revisionID
	c.Action, c.TaskID, c.ExpectedVersion = "claim", &task.TaskID, 1
	c.BaseRevision = &f.revisionID
	c.Payload = json.RawMessage(`{}`)
	return f, c, p, task
}

func workerTaskSQL(f publicationFixture, c wire.Command, p createWorkflowPayload, task workflowTask, kind string, write bool) []revisionSQL {
	steps := workflowTaskSQL(f, c, p, task, write)
	steps[2].values[1] = kind
	return steps
}

func workerRevisionSQL(f publicationFixture) revisionSQL {
	return revisionSQL{kind: "row", fragment: "FROM codevium.revisions r", values: []any{f.revision, strings.Repeat("e", 32), f.treeID, (*string)(nil)}}
}

func TestWorkerClaimCheckpointUsesAssignedRevisionAndRunnerClass(t *testing.T) {
	for _, kind := range []string{"build", "validate"} {
		t.Run(kind, func(t *testing.T) {
			f, c, p, task := workerClaimInput(kind)
			steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
			steps = append(steps, workerTaskSQL(f, c, p, task, kind, true)...)
			lease := time.Unix(task.Checkpoint.Grant.Deadline, 0)
			steps = append(steps, workerRevisionSQL(f), revisionSQL{kind: "row", fragment: "SELECT ready,active,active_limit", values: []any{1, 0, 1}}, wfClock(f.now), wfExec("UPDATE codevium.queue_slots"), wfExec("UPDATE codevium.project_queue"), wfClock(f.now), revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(2), int64(1), 1, &lease}, check: func(a []any) {
				if a[3] != f.state.actor || a[4] != lease {
					t.Fatal("worker claim lost actor/deadline", a)
				}
			}}, wfReceipt())
			tx := f.tx(t, steps)
			body, _, _, err := newServer(nil, "staged").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			tx.done()
			if err != nil || !validCommandReceipt("claim", body, 200, c.RequestID) || tx.commits != 1 {
				t.Fatal("runner claim unavailable", err)
			}
			var reply wire.Response
			_ = source.DecodeCanonical(body, &reply)
			_ = source.DecodeCanonical(reply.Data, &task)
			task.lease = &lease
			if task.Owner == nil || *task.Owner != f.state.actor || task.OwnerEpoch != 1 || task.Version != 2 || !sameRevision(task.SourceRevision, &f.revisionID) {
				t.Fatal("worker claim changed source/epoch")
			}
			oldGrant, _ := source.Canonical(task.Checkpoint.Grant)
			c.Action, c.WorkerEpoch, c.ExpectedVersion = "checkpoint", 1, 2
			c.RequestID = strings.Repeat("8", 32)
			c.Payload = json.RawMessage(`{"context":{"job":"retained-original"}}`)
			steps = []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
			steps = append(steps, workerTaskSQL(f, c, p, task, kind, true)...)
			steps = append(steps, workerRevisionSQL(f), revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfClock(f.now), wfExec("INSERT INTO codevium.blobs"), revisionSQL{kind: "row", fragment: "FROM codevium.blobs", values: []any{true}}, wfExec("UPDATE codevium.project_usage"), revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(3)}}, wfReceipt())
			tx = f.tx(t, steps)
			body, _, _, err = newServer(nil, "staged").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			tx.done()
			if err != nil || tx.commits != 1 {
				t.Fatal("runner checkpoint unavailable", err)
			}
			_ = source.DecodeCanonical(body, &reply)
			_ = source.DecodeCanonical(reply.Data, &task)
			grant, _ := source.Canonical(task.Checkpoint.Grant)
			if !bytes.Equal(oldGrant, grant) || task.OwnerEpoch != 1 || task.Version != 3 || task.LeaseUntilUnix != lease.Unix() {
				t.Fatal("runner checkpoint widened authority")
			}
		})
	}
}

func TestWorkerClaimRejectsTaskClassRoleSourceAndStaleState(t *testing.T) {
	for _, failure := range []string{"agent-build", "runner-agent", "wrong-role", "no-source", "descendant", "stale-version", "stale-epoch", "stale-base", "no-chain"} {
		t.Run(failure, func(t *testing.T) {
			f, c, p, task := workerClaimInput("build")
			kind, category := "build", "scope-rejected"
			switch failure {
			case "agent-build":
				f.state.class = "agent"
			case "runner-agent":
				kind = "agent"
			case "wrong-role":
				task.Checkpoint.Role = "implement"
			case "no-source":
				task.SourceRevision = nil
			case "stale-version":
				c.ExpectedVersion = 2
				category = "stale-version"
			case "stale-epoch":
				c.WorkerEpoch = 1
				category = "stale-owner"
			case "stale-base":
				c.BaseRevision = nil
				category = "stale-base"
			case "no-chain":
				f.state.validUntil = time.Time{}
			case "descendant":
				category = "unsupported-task"
			}
			load := workerTaskSQL(f, c, p, task, kind, true)
			if failure == "descendant" {
				parent := strings.Repeat("f", 32)
				load[2].values[0] = &parent
			}
			if failure == "agent-build" || failure == "runner-agent" || failure == "descendant" {
				load = load[:3]
			}
			steps := append([]revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}, load...)
			if failure == "no-chain" {
				steps = steps[:2]
			}
			tx := f.tx(t, steps)
			body, _, _, err := newServer(nil, "staged").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			revisionFault(t, err, category)
			tx.done()
			if body != nil || tx.commits != 0 {
				t.Fatal("rejected worker claim committed")
			}
		})
	}
}

func TestWorkerHeartbeatRenewsOnlyCurrentRootAuthority(t *testing.T) {
	for _, failure := range []string{"", "expired", "wrong-owner", "wrong-role", "agent-task", "final-time", "commit"} {
		t.Run("case-"+failure, func(t *testing.T) {
			f, claim, p, task := workerClaimInput("build")
			oldLease, renewed := f.now.Add(5*time.Second), f.now.Add(15*time.Second)
			owner := f.state.actor
			task.State, task.Owner, task.OwnerEpoch, task.Version, task.Attempts = "owned", &owner, 1, 2, 1
			task.lease, task.LeaseUntilUnix = &oldLease, oldLease.Unix()
			kind := "build"
			if failure == "expired" {
				oldLease = f.now
			}
			if failure == "wrong-owner" {
				owner = strings.Repeat("f", 32)
			}
			if failure == "wrong-role" {
				task.Checkpoint.Role = "implement"
			}
			if failure == "agent-task" {
				kind = "agent"
			}
			c := heartbeatCommand()
			c.Incarnation = &f.state.incarnation
			c.TaskID = claim.TaskID
			c.ExpiresUnix = f.now.Unix() + 10
			steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now), {kind: "row", fragment: "FOR SHARE OF o", values: []any{task.ObjectiveID, time.Unix(p.Deadline, 0)}}, {kind: "row", fragment: "FOR UPDATE", values: []any{task.TaskID, task.Version, task.SourceRevision}}, wfClock(f.now)}
			steps = append(steps, workerTaskSQL(f, claim, p, task, kind, false)...)
			bad := failure == "expired" || failure == "wrong-owner" || failure == "agent-task" || failure == "wrong-role"
			if !bad {
				step := revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{renewed, task.Version}, check: func(a []any) {
					if a[2] != f.state.actor || a[3] != int64(1) || a[4] != time.Unix(task.Checkpoint.Grant.Deadline, 0) {
						t.Fatal("renewal widened authority", a)
					}
				}}
				if failure == "final-time" {
					step.values = nil
					step.err = pgx.ErrNoRows
					steps = append(steps, step, wfClock(time.Unix(c.ExpiresUnix, 0)))
				} else {
					steps = append(steps, step, wfReceipt())
				}
			}
			tx := f.tx(t, steps)
			if failure == "commit" {
				tx.commitErr = errors.New("lost commit acknowledgment")
			}
			body, _, _, err := newServer(nil, "staged").heartbeatTransaction(context.Background(), tx, f.state, f.project, c)
			tx.done()
			if bad {
				category := "stale-owner"
				if failure == "wrong-role" {
					category = "scope-rejected"
				}
				revisionFault(t, err, category)
			} else if failure == "final-time" {
				revisionFault(t, err, "expired-request")
			} else if failure == "commit" {
				revisionFault(t, err, "unresolved-request")
			} else if err != nil || !validCommandReceipt("heartbeat", body, 200, c.RequestID) || tx.commits != 1 {
				t.Fatal("worker renewal unavailable", err)
			}
			if failure != "" && body != nil {
				t.Fatal("uncertain renewal acknowledged")
			}
		})
	}
}

func TestWorkerCustodyAcceptsRenewedSameEpochWithoutChangingJob(t *testing.T) {
	v := custodyInput(t)
	v.a.Job.LeaseUntilUnix = v.f.now.Unix() - 1 // original snapshot may expire after a valid renewal
	original := v.a.Job.Digest()
	tx := v.f.tx(t, v.steps())
	body, _, _, err := newServer(nil, "staged").workerArtifactTransaction(context.Background(), tx, v.f.state, v.a, v.p, v.body)
	tx.done()
	if err != nil || tx.commits != 1 {
		t.Fatal("same-epoch renewal invalidated retained job", err)
	}
	custody, err := workerArtifactCustody(body, v.a.RequestID)
	if err != nil || custody.JobDigest != original {
		t.Fatal("renewal changed original job identity", err)
	}
}

func TestWorkerCustodyRejectsLeaseSnapshotBeyondCurrentAuthority(t *testing.T) {
	v := custodyInput(t)
	v.a.Job.LeaseUntilUnix = v.lease.Unix() + 1
	tx := v.f.tx(t, v.steps()[:4])
	body, _, _, err := newServer(nil, "staged").workerArtifactTransaction(context.Background(), tx, v.f.state, v.a, v.p, v.body)
	tx.done()
	revisionFault(t, err, "stale-owner")
	if body != nil || tx.commits != 0 {
		t.Fatal("future lease snapshot authorized custody")
	}
}

func TestWorkerClaimOriginalReplayUsesCurrentChainNotOldLease(t *testing.T) {
	for _, action := range []string{"claim", "checkpoint", "heartbeat"} {
		for _, boundary := range []string{"before", "at", "after"} {
			t.Run(action+"-chain-"+boundary, func(t *testing.T) {
				expiredChain := boundary != "before"
				f, c, _, task := workerClaimInput("build")
				owner := f.state.actor
				task.Owner, task.State, task.OwnerEpoch, task.Version, task.Attempts = &owner, "owned", 1, 2, 1
				task.LeaseUntilUnix = f.now.Unix() - 1
				c.Action, c.ExpiresUnix = action, f.now.Unix()-5
				var data any = task
				if action == "heartbeat" {
					data = heartbeatResult{TaskID: task.TaskID, OwnerEpoch: 1, LeaseUntilUnix: task.LeaseUntilUnix}
				}
				reply, _ := wire.Reply(c, f.state.incarnation, wire.Versions{Task: 2, Objective: 1}, data)
				response, _ := source.Canonical(reply)
				f.state.validUntil = f.now.Add(time.Second)
				if boundary == "at" {
					f.state.validUntil = f.now
				}
				if boundary == "after" {
					f.state.validUntil = f.now.Add(-time.Second)
				}
				steps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0}, {kind: "row", fragment: "FROM codevium.requests", values: []any{action, commandDigest(f.project, f.state.actor, c), response, 200}}, wfClock(f.now)}
				tx := f.tx(t, steps)
				body, _, replayed, err := newServer(nil, "replacement").workflowTransaction(context.Background(), tx, f.state, f.project, c)
				tx.done()
				if expiredChain {
					revisionFault(t, err, "scope-rejected")
					if body != nil || replayed {
						t.Fatal("expired chain exposed receipt")
					}
				} else if err != nil || !replayed || !bytes.Equal(body, response) {
					t.Fatal("old receipt not recovered", err)
				}
				if tx.commits != 0 {
					t.Fatal("replay mutated retained task")
				}
				query := f.tx(t, []revisionSQL{{kind: "row", fragment: "FROM codevium.requests", values: []any{action, response, 200}}, wfClock(f.now)})
				body, _, err = newServer(nil, "replacement").receiptTransaction(context.Background(), query, f.state, f.project, c.RequestID)
				query.done()
				if expiredChain {
					revisionFault(t, err, "scope-rejected")
					if body != nil {
						t.Fatal("query bypassed chain expiry")
					}
				} else if err != nil {
					t.Fatal("original query unavailable", err)
				}
			})
		}
	}
}
