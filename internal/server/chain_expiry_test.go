// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// Literal session times model the earliest verified chain deadline without
// creating credentials. Scripted SQL checks do not qualify PostgreSQL or mTLS.
func TestChainExpiryWorkflowTimeAndGrant(t *testing.T) {
	for _, class := range []string{"agent", "controller"} {
		for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			t.Run(fmt.Sprint(class, offset), func(t *testing.T) {
				f, c, p := workflowInput()
				f.state.class = class
				f.state.validUntil = f.now.Add(1500 * time.Millisecond)
				now := f.state.validUntil.Add(offset)
				tx := f.tx(t, []revisionSQL{wfClock(now)})
				_, err := workflowTime(context.Background(), tx, f.state, c)
				if offset < 0 {
					if err != nil {
						t.Fatal(err)
					}
				} else {
					revisionFault(t, err, "scope-rejected")
				}
				until := workflowUntil(f.state, workflowObjective{deadline: time.Unix(p.Deadline, 0), grant: p.InitialTask.Checkpoint.Grant}, initialWorkflowState(c, p))
				if !until.Equal(f.state.validUntil) {
					t.Fatal("chain deadline omitted or rounded", until)
				}
				tx.done()
			})
		}
	}
	f, c, _ := workflowInput()
	f.state.validUntil = time.Time{}
	tx := f.tx(t, []revisionSQL{wfClock(f.now)})
	_, err := workflowTime(context.Background(), tx, f.state, c)
	revisionFault(t, err, "scope-rejected")
	tx.done()
}

func TestChainExpiryHistoricalReplayAndReceipt(t *testing.T) {
	for _, route := range []string{"workflow", "revision", "content", "heartbeat", "receipt", "unknown"} {
		for _, which := range []string{"before", "at", "after", "missing"} {
			t.Run(route+"/"+which, func(t *testing.T) {
				f, c, _ := workflowInput()
				f.state.validUntil = f.now.Add(1500 * time.Millisecond)
				now := f.state.validUntil
				if which == "before" {
					now = now.Add(-time.Nanosecond)
				} else if which == "after" {
					now = now.Add(time.Nanosecond)
				} else if which == "missing" {
					f.state.validUntil = time.Time{}
					now = f.now
				}
				c.ExpiresUnix = 1
				old := strings.Repeat("0", 64)
				c.Incarnation = &old
				action := "create-objective"
				data, _ := source.Canonical(createdWorkflow{ObjectiveID: *c.ObjectiveID, TaskID: strings.Repeat("a", 32), CheckpointID: strings.Repeat("b", 64)})
				response, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: c.RequestID, Incarnation: old, Versions: wire.Versions{Objective: 1, Task: 1}, Data: data})
				digest := commandDigest(f.project, f.state.actor, c)
				u := upload{RequestID: c.RequestID, ExpiresUnix: 1, Incarnation: old, Length: 7}
				id := strings.Repeat("a", 64)
				switch route {
				case "revision":
					action = "publish-revision"
					c = f.c
					c.ExpiresUnix = 1
					c.Incarnation = &old
					response = assembledReceipt(action, c.RequestID)
					digest = revisionRequestDigest(f.project, f.state.actor, c)
				case "content":
					action = "content:write"
					response = assembledReceipt(action, c.RequestID)
					digest = uploadDigest(f.project, id, f.state.actor, u)
				case "heartbeat":
					action = "heartbeat"
					c = heartbeatCommand()
					c.ExpiresUnix = 1
					c.Incarnation = &old
					response = assembledReceipt(action, c.RequestID)
					digest = commandDigest(f.project, f.state.actor, c)
				}
				f.state.actions = append(f.state.actions, action)
				steps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0}, {kind: "row", fragment: "FROM codevium.requests", values: []any{action, digest, response, 200}}, wfClock(now)}
				if route == "receipt" || route == "unknown" {
					steps = []revisionSQL{{kind: "row", fragment: "FROM codevium.requests", values: []any{action, response, 200}}, wfClock(now)}
					if route == "unknown" {
						steps[0].err = pgx.ErrNoRows
					}
				}
				tx := f.tx(t, steps)
				s := newServer(nil, "unused")
				var body []byte
				var inc string
				var replay bool
				var err error
				switch route {
				case "workflow":
					body, inc, replay, err = s.workflowTransaction(context.Background(), tx, f.state, f.project, c)
				case "revision":
					body, inc, replay, err = s.revisionTransaction(context.Background(), tx, f.state, f.project, c)
				case "content":
					body, inc, replay, err = s.publicationTransaction(context.Background(), tx, f.state, f.project, id, u, nil)
				case "heartbeat":
					body, inc, replay, err = s.heartbeatTransaction(context.Background(), tx, f.state, f.project, c)
				default:
					body, inc, err = s.receiptTransaction(context.Background(), tx, f.state, f.project, c.RequestID)
				}
				wantCommit := 0
				if which == "before" {
					if err != nil || inc != f.state.incarnation {
						t.Fatal("current authority lost historical recovery", err)
					}
					if route == "receipt" || route == "unknown" {
						wantCommit = 1
						var q receiptQuery
						if source.DecodeCanonical(body, &q) != nil || q.State != map[bool]string{true: "unknown", false: "committed"}[route == "unknown"] {
							t.Fatal("receipt state changed")
						}
					} else if !replay || !bytes.Equal(body, response) {
						t.Fatal("historical bytes/replay changed")
					}
				} else {
					revisionFault(t, err, "scope-rejected")
					if body != nil || inc != "" || replay {
						t.Fatal("expired authority exposed receipt")
					}
				}
				if tx.commits != wantCommit || tx.rollbacks != 1 {
					t.Fatal("denial committed or leaked transaction")
				}
				tx.done()
			})
		}
	}
}

func chainFinal(t *testing.T, f publicationFixture, at time.Time, affected int64, args []any) {
	t.Helper()
	if len(args) != 6 || args[5] != f.state.validUntil {
		t.Fatal("final SQL omitted exact selected-chain deadline", args)
	}
	if !f.state.validUntil.After(at) && affected != 0 {
		t.Fatal("invalid test SQL outcome")
	}
}

func TestChainExpiryFinalMutationBounds(t *testing.T) {
	for _, action := range []string{"create", "revision", "content"} {
		for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
			t.Run(fmt.Sprint(action, offset), func(t *testing.T) {
				f, c, p := workflowInput()
				f.state.validUntil = f.now.Add(1500 * time.Millisecond)
				when := f.state.validUntil.Add(offset)
				affected := int64(0)
				if offset < 0 {
					affected = 1
				}
				var steps []revisionSQL
				var u upload
				var id string
				var data []byte
				switch action {
				case "create":
					steps = workflowCreateSQL(f, c, p)
				case "revision":
					f.c.Action = "publish-revision"
					steps = append(f.prefix(), f.suffix()...)
				case "content":
					f, u, id, data = contentExpiryInput()
					f.state.validUntil = f.now.Add(1500 * time.Millisecond)
					steps = contentExpirySteps(f, u, id, data, false)
				}
				last := len(steps) - 1
				steps[last].affected = affected
				steps[last].check = func(args []any) { chainFinal(t, f, when, affected, args) }
				tx := f.tx(t, steps)
				s := newServer(nil, "unused")
				var body []byte
				var err error
				switch action {
				case "create":
					body, _, _, err = s.workflowTransaction(context.Background(), tx, f.state, f.project, c)
				case "revision":
					body, _, _, err = s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
				case "content":
					body, _, _, err = s.publicationTransaction(context.Background(), tx, f.state, f.project, id, u, data)
				}
				if offset < 0 {
					if err != nil || body == nil || tx.commits != 1 {
						t.Fatal("valid mutation denied", err)
					}
				} else {
					revisionFault(t, err, "expired-authority")
					if body != nil || tx.commits != 0 {
						t.Fatal("late mutation acknowledged")
					}
				}
				if tx.rollbacks != 1 || s.reserved != 0 {
					t.Fatal("transaction or content reservation leaked")
				}
				tx.done()
				guard := tx.seen[len(tx.seen)-2]
				if offset < 0 {
					guard = tx.seen[len(tx.seen)-3]
				}
				if !strings.Contains(guard, "$6::timestamptz>clock_timestamp()") {
					t.Fatal("missing final database timestamp predicate", guard)
				}
			})
		}
	}
}

func TestChainExpiryClaimCapsLeaseAndCheckpointBound(t *testing.T) {
	for _, action := range []string{"claim", "checkpoint"} {
		t.Run(action, func(t *testing.T) {
			f, c, p := workflowInput()
			f.state.class = "agent"
			f.state.validUntil = f.now.Add(1500 * time.Millisecond)
			task := initialWorkflowState(c, p)
			c.Action = action
			c.TaskID = &task.TaskID
			c.ExpectedVersion = 1
			c.Payload = json.RawMessage(`{}`)
			if action == "checkpoint" {
				owner := f.state.actor
				lease := f.now.Add(10 * time.Second)
				task.State = "owned"
				task.Owner = &owner
				task.OwnerEpoch = 1
				task.Attempts = 1
				task.lease = &lease
				task.LeaseUntilUnix = lease.Unix()
				c.WorkerEpoch = 1
				c.Payload = json.RawMessage(`{"context":{"step":"done"}}`)
			}
			steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)}
			steps = append(steps, workflowTaskSQL(f, c, p, task, true)...)
			if action == "claim" {
				lease := f.state.validUntil
				steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT ready,active,active_limit", values: []any{1, 0, 1}}, wfClock(f.now), wfExec("UPDATE codevium.queue_slots"), wfExec("UPDATE codevium.project_queue"), wfClock(f.now), revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(2), int64(1), 1, &lease}, check: func(a []any) {
					if a[4] != lease {
						t.Fatal("issued lease outlives exact chain", a[4])
					}
				}})
			} else {
				steps = append(steps, revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfClock(f.now), wfExec("INSERT INTO codevium.blobs"), revisionSQL{kind: "row", fragment: "FROM codevium.blobs", values: []any{true}}, wfExec("UPDATE codevium.project_usage"), revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(2)}})
			}
			final := wfReceipt()
			final.check = func(a []any) { chainFinal(t, f, f.now, 1, a) }
			steps = append(steps, final)
			tx := f.tx(t, steps)
			_, _, _, err := newServer(nil, "unused").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			if err != nil || tx.commits != 1 || tx.rollbacks != 1 {
				t.Fatal(err)
			}
			tx.done()
		})
	}
}

func TestChainExpiryInspectAfterRead(t *testing.T) {
	for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			f, c, p := workflowInput()
			f.state.validUntil = f.now.Add(1500 * time.Millisecond)
			task := initialWorkflowState(c, p)
			c.Action = "inspect"
			c.Payload, _ = source.Canonical(workflowInspectPayload{ID: &task.TaskID, Kind: "task"})
			steps := []revisionSQL{wfClock(f.now)}
			steps = append(steps, workflowTaskSQL(f, c, p, task, false)...)
			steps = append(steps, wfClock(f.state.validUntil.Add(offset)))
			tx := f.tx(t, steps)
			body, _, _, err := newServer(nil, "unused").workflowTransaction(context.Background(), tx, f.state, f.project, c)
			if offset < 0 {
				if err != nil || body == nil || tx.commits != 1 {
					t.Fatal(err)
				}
			} else {
				revisionFault(t, err, "scope-rejected")
				if body != nil || tx.commits != 0 {
					t.Fatal("expired inspect exposed data")
				}
			}
			if tx.rollbacks != 1 {
				t.Fatal("transaction leaked")
			}
			tx.done()
		})
	}
}

func TestChainExpiryContentReadReleasesReservation(t *testing.T) {
	for _, which := range []string{"before", "at", "after", "missing", "clock-error", "commit-error", "corrupt"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			f.state.validUntil = f.now.Add(1500 * time.Millisecond)
			now := f.state.validUntil.Add(-time.Nanosecond)
			if which == "at" {
				now = f.state.validUntil
			} else if which == "after" {
				now = f.state.validUntil.Add(time.Nanosecond)
			} else if which == "missing" {
				f.state.validUntil = time.Time{}
			}
			data := []byte{0, 255, 'b', 'y', 't', 'e', 's'}
			id := revisionOracleID("blob", data)
			steps := []revisionSQL{{kind: "row", fragment: "SELECT byte_length FROM codevium.blobs", values: []any{int64(len(data))}}, {kind: "row", fragment: "SELECT body FROM codevium.blobs", values: []any{data}}}
			if which == "corrupt" {
				steps[1].values = []any{[]byte("corrupt")}
			} else {
				clock := wfClock(now)
				if which == "clock-error" {
					clock.err = context.DeadlineExceeded
				}
				steps = append(steps, clock)
			}
			tx := f.tx(t, steps)
			if which == "commit-error" {
				tx.commitErr = context.DeadlineExceeded
			}
			s := newServer(nil, "unused")
			body, inc, err := s.contentTransaction(context.Background(), tx, f.state, f.project, id)
			commits := 0
			if which == "before" {
				commits = 1
				if err != nil || inc != f.state.incarnation || !bytes.Equal(body, data) || s.reserved != int64(len(data))*8 {
					t.Fatal("valid content/reservation lost", err)
				}
				s.unreserve(int64(len(data)))
			} else {
				category := "scope-rejected"
				if which == "corrupt" {
					category = "recovering"
				} else if which == "clock-error" || which == "commit-error" {
					category = "unavailable"
				}
				revisionFault(t, err, category)
				if which == "commit-error" {
					commits = 1
				}
				if body != nil || inc != "" {
					t.Fatal("failed content read exposed bytes")
				}
			}
			if s.reserved != 0 || tx.commits != commits || tx.rollbacks != 1 {
				t.Fatal("failed read leaked reservation or transaction")
			}
			tx.done()
		})
	}
}

func chainHeartbeatInput() (publicationFixture, wire.Command, []revisionSQL) {
	f, c, p := workflowInput()
	f.state.class = "agent"
	f.state.validUntil = f.now.Add(1500 * time.Millisecond)
	task := initialWorkflowState(c, p)
	c = heartbeatCommand()
	c.Incarnation = &f.state.incarnation
	task.ObjectiveID = strings.Repeat("b", 32)
	task.TaskID = *c.TaskID
	owner := f.state.actor
	oldLease := f.now.Add(5 * time.Second)
	task.State = "owned"
	task.Owner = &owner
	task.OwnerEpoch = 1
	task.Version = 4
	task.Attempts = 1
	task.lease = &oldLease
	task.LeaseUntilUnix = oldLease.Unix()
	objective := task.ObjectiveID
	cAuthority := c
	cAuthority.ObjectiveID = &objective
	extra := workflowTaskSQL(f, cAuthority, p, task, false)
	// revisionTaskAuthority reads the existing ten-column causal task shape.
	extra[2].fragment = "FROM codevium.tasks"
	extra[2].values = extra[2].values[:10]
	steps := []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now), {kind: "row", fragment: "FOR SHARE OF o", values: []any{objective, f.now.Add(time.Minute)}}, {kind: "row", fragment: "FOR UPDATE", values: []any{*c.TaskID, int64(4), (*string)(nil)}}, wfClock(f.now)}
	steps = append(steps, extra...)
	lease := f.state.validUntil
	steps = append(steps, revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{lease, int64(4)}}, wfReceipt())
	return f, c, steps
}

func TestChainExpiryHeartbeatLeaseAndFinalReceipt(t *testing.T) {
	for _, which := range []string{"before", "at", "after", "lease-shorter", "missing", "after-task-wait", "renewal-denied", "commit-error"} {
		t.Run(which, func(t *testing.T) {
			f, c, steps := chainHeartbeatInput()
			last := len(steps) - 1
			category := "expired-authority"
			wantCommits := 0
			switch which {
			case "at", "after":
				steps[last].affected = 0
			case "missing":
				f.state.validUntil = time.Time{}
				steps = steps[:2]
				category = "scope-rejected"
			case "after-task-wait":
				steps[4] = wfClock(f.state.validUntil)
				steps = steps[:5]
				category = "scope-rejected"
			case "renewal-denied":
				steps[last-1].err = pgx.ErrNoRows
				steps = append(steps[:last], wfClock(f.state.validUntil))
				category = "scope-rejected"
			case "commit-error":
				category = "unresolved-request"
				wantCommits = 1
			case "before", "lease-shorter":
				wantCommits = 1
			}
			if which == "before" || which == "at" || which == "after" || which == "commit-error" || which == "lease-shorter" {
				lease := f.state.validUntil
				if which == "lease-shorter" {
					lease = f.now.Add(time.Second)
					steps[last-1].values = []any{lease, int64(4)}
				}
				steps[last-1].check = func(a []any) {
					if len(a) != 7 || a[4] != f.state.validUntil || a[5] != f.state.grant.Deadline || a[6] != c.ExpiresUnix {
						t.Fatal("heartbeat widened chain/owner/request bound")
					}
				}
				steps[last].check = func(a []any) {
					if len(a) != 6 || a[4] != c.ExpiresUnix || a[5] != lease {
						t.Fatal("receipt omitted exact issued lease/chain bound")
					}
				}
			}
			tx := f.tx(t, steps)
			if which == "commit-error" {
				tx.commitErr = context.DeadlineExceeded
			}
			body, inc, replay, err := newServer(nil, "unused").heartbeatTransaction(context.Background(), tx, f.state, f.project, c)
			if which == "before" || which == "lease-shorter" {
				if err != nil || replay || inc != f.state.incarnation || !validCommandReceipt("heartbeat", body, 200, c.RequestID) {
					t.Fatal("valid heartbeat changed", err)
				}
			} else {
				revisionFault(t, err, category)
				if body != nil || inc != "" || replay {
					t.Fatal("late heartbeat acknowledged")
				}
			}
			if tx.commits != wantCommits || tx.rollbacks != 1 {
				t.Fatal("heartbeat committed denial or leaked transaction")
			}
			tx.done()
			if which == "before" || which == "at" || which == "after" || which == "lease-shorter" || which == "commit-error" {
				var guard string
				for _, sql := range tx.seen {
					if strings.Contains(sql, "UPDATE codevium.requests") {
						guard = sql
					}
				}
				for _, predicate := range []string{"to_timestamp($5::double precision)>clock_timestamp()", "to_timestamp($5::double precision)<=clock_timestamp()+interval '60 seconds'", "$6::timestamptz>clock_timestamp()"} {
					if !strings.Contains(guard, predicate) {
						t.Fatal("unguarded heartbeat receipt", predicate)
					}
				}
			}
		})
	}
}

func TestChainExpiryNewMutationMissingLifetime(t *testing.T) {
	for _, action := range []string{"create", "revision", "content"} {
		t.Run(action, func(t *testing.T) {
			f, c, _ := workflowInput()
			f.state.validUntil = time.Time{}
			tx := f.tx(t, []revisionSQL{wfExec("INSERT INTO codevium.requests"), wfClock(f.now)})
			s := newServer(nil, "unused")
			var body []byte
			var err error
			switch action {
			case "create":
				body, _, _, err = s.workflowTransaction(context.Background(), tx, f.state, f.project, c)
			case "revision":
				body, _, _, err = s.revisionTransaction(context.Background(), tx, f.state, f.project, f.c)
			case "content":
				u := upload{RequestID: c.RequestID, ExpiresUnix: c.ExpiresUnix, Incarnation: f.state.incarnation}
				body, _, _, err = s.publicationTransaction(context.Background(), tx, f.state, f.project, strings.Repeat("a", 64), u, nil)
			}
			revisionFault(t, err, "scope-rejected")
			if body != nil || tx.commits != 0 || tx.rollbacks != 1 || s.reserved != 0 {
				t.Fatal("missing chain lifetime allowed mutation")
			}
			tx.done()
		})
	}
}

func TestChainExpiryRevisionInspectReleasesReservation(t *testing.T) {
	for _, offset := range []time.Duration{-time.Nanosecond, 0, time.Nanosecond} {
		t.Run(fmt.Sprint(offset), func(t *testing.T) {
			f, c, p := workflowInput()
			f.state.validUntil = f.now.Add(1500 * time.Millisecond)
			c.Action = "inspect"
			c.Payload, _ = source.Canonical(workflowInspectPayload{ID: &f.revisionID, Kind: "revision"})
			policy := charter{Actions: f.state.actions, Paths: f.state.grant.Paths, Budget: p.Budget, Deadline: p.Deadline}
			policyBody, _ := source.Canonical(policy)
			steps := []revisionSQL{wfClock(f.now), {kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(1), "ready", time.Unix(p.Deadline, 0), revisionOracleID("policy", policyBody), (*string)(nil)}}, {kind: "row", fragment: "FROM codevium.policies", values: []any{policyBody}}, {kind: "row", fragment: "FROM codevium.revisions r", values: []any{f.revision, strings.Repeat("e", 32), f.treeID, (*string)(nil)}}, {kind: "row", fragment: "FROM codevium.trees", values: []any{f.manifest}}}
			steps = append(steps, blobSQL(revisionOracleID("blob", []byte("source\n")), []byte("source\n"))...)
			steps = append(steps, wfClock(f.state.validUntil.Add(offset)))
			tx := f.tx(t, steps)
			s := newServer(nil, "unused")
			body, _, _, err := s.workflowTransaction(context.Background(), tx, f.state, f.project, c)
			if offset < 0 {
				if err != nil || body == nil || tx.commits != 1 {
					t.Fatal(err)
				}
			} else {
				revisionFault(t, err, "scope-rejected")
				if body != nil || tx.commits != 0 {
					t.Fatal("expired revision exposed")
				}
			}
			if s.reserved != 0 || tx.rollbacks != 1 {
				t.Fatal("inspection leaked reservation/transaction")
			}
			tx.done()
		})
	}
}

func TestMissingContentRequiresCurrentAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, category string
	}{
		{"before", "not-found"}, {"at", "scope-rejected"}, {"after", "scope-rejected"},
		{"charter", "scope-rejected"}, {"no-chain", "scope-rejected"}, {"clock-error", "unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := publicationInput()
			now := f.now.Add(time.Second)
			f.state.validUntil = now
			clock := wfClock(now)
			switch tc.name {
			case "before":
				f.state.validUntil = now.Add(time.Nanosecond)
			case "after":
				f.state.validUntil = now.Add(-time.Nanosecond)
			case "charter":
				f.state.validUntil = now.Add(time.Minute)
				f.state.grant.Deadline = now.Unix()
			case "no-chain":
				f.state.validUntil = time.Time{}
			case "clock-error":
				clock.err = context.DeadlineExceeded
			}
			tx := f.tx(t, []revisionSQL{
				{kind: "row", fragment: "SELECT byte_length FROM codevium.blobs", err: pgx.ErrNoRows},
				clock,
			})
			s := newServer(nil, "unused")
			body, inc, err := s.contentTransaction(context.Background(), tx, f.state, f.project, strings.Repeat("0", 64))
			revisionFault(t, err, tc.category)
			if body != nil || inc != "" || s.reserved != 0 || tx.commits != 0 || tx.rollbacks != 1 {
				t.Fatal("missing content exposed data or leaked resources")
			}
			tx.done()
		})
	}
}
