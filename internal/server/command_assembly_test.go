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
)

func assembledReceipt(action, key string) []byte {
	var data json.RawMessage
	versions := wire.Versions{}
	switch action {
	case "content:write":
		data = json.RawMessage(fmt.Sprintf(`{"id":%q,"byte_length":7}`, strings.Repeat("a", 64)))
	case "publish-revision":
		data = json.RawMessage(fmt.Sprintf(`{"change_id":%q,"revision_id":%q,"tree_id":%q}`, strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 64)))
	case "heartbeat":
		versions.Task = 4
		data = json.RawMessage(fmt.Sprintf(`{"task_id":%q,"owner_epoch":1,"lease_until_unix":1900000030}`, strings.Repeat("a", 32)))
	default:
		panic("unknown fixture action")
	}
	body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: key, Incarnation: strings.Repeat("0", 64), Versions: versions, Data: data})
	return body
}

// Independent action/result cross-product: a valid response envelope does not
// make one action's result acceptable under a different stored action.
func TestAssembledReceiptDispatchSeparatesAllActionResults(t *testing.T) {
	key := strings.Repeat("d", 32)
	actions := []string{"content:write", "publish-revision", "heartbeat"}
	for _, stored := range actions {
		for _, result := range actions {
			t.Run(stored+"/"+result, func(t *testing.T) {
				if got := validCommandReceipt(stored, assembledReceipt(result, key), 200, key); got != (stored == result) {
					t.Fatal("receipt action/result confusion", got)
				}
			})
		}
		body := assembledReceipt(stored, key)
		if validCommandReceipt(stored, body, 503, key) || validCommandReceipt(stored, body, 200, strings.Repeat("e", 32)) || validCommandReceipt("foreign", body, 200, key) {
			t.Fatal("lost status, request or action boundary", stored)
		}
	}
}

func TestAssembledHeartbeatRejectsCorruptCanonicalResult(t *testing.T) {
	key := strings.Repeat("d", 32)
	original := assembledReceipt("heartbeat", key)
	for name, body := range map[string][]byte{
		"bad-incarnation":      bytes.Replace(original, []byte(strings.Repeat("0", 64)), []byte("invalid"), 1),
		"missing-task-version": bytes.Replace(original, []byte(`"task":4`), []byte(`"task":0`), 1),
		"missing-task":         bytes.Replace(original, []byte(strings.Repeat("a", 32)), []byte("foreign"), 1),
		"zero-owner":           bytes.Replace(original, []byte(`"owner_epoch":1`), []byte(`"owner_epoch":0`), 1),
		"zero-lease":           bytes.Replace(original, []byte(`"lease_until_unix":1900000030`), []byte(`"lease_until_unix":0`), 1),
		"extra-result":         bytes.Replace(original, []byte(`"owner_epoch":1`), []byte(`"owner_epoch":1,"extra":true`), 1),
		"duplicate-result":     bytes.Replace(original, []byte(`"owner_epoch":1`), []byte(`"owner_epoch":1,"owner_epoch":1`), 1),
		"reordered-result":     bytes.Replace(original, []byte(`"owner_epoch":1,"lease_until_unix":1900000030`), []byte(`"lease_until_unix":1900000030,"owner_epoch":1`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(body, original) {
				t.Fatal("corruption fixture did not change the result")
			}
			if validCommandReceipt("heartbeat", body, 200, key) {
				t.Fatal("corrupt heartbeat result accepted")
			}
		})
	}
}

func TestAssembledHeartbeatReplayUsesFreshCharterAndHistoricalResponse(t *testing.T) {
	for _, which := range []string{"before", "at", "after", "clock-error", "changed-digest", "corrupt-result"} {
		t.Run(which, func(t *testing.T) {
			f := publicationInput()
			c := heartbeatCommand()
			c.ExpiresUnix = 1 // Exact replay must ignore historical mutation expiry.
			old := strings.Repeat("0", 64)
			c.Incarnation = &old
			f.state.actions = []string{"heartbeat"}
			f.state.grant.Actions = []string{"heartbeat"}
			response := assembledReceipt("heartbeat", c.RequestID)
			digest := commandDigest(f.project, f.state.actor, c)
			if which == "changed-digest" {
				digest = "different"
			} else if which == "corrupt-result" {
				response = assembledReceipt("content:write", c.RequestID)
			}
			steps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0},
				{kind: "row", fragment: "FROM codevium.requests", values: []any{"heartbeat", digest, response, 200}}}
			if which != "changed-digest" && which != "corrupt-result" {
				now := time.Unix(f.state.grant.Deadline, 0)
				if which == "before" {
					now = now.Add(-time.Nanosecond)
				} else if which == "after" {
					now = now.Add(time.Second)
				}
				clock := revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{now}}
				if which == "clock-error" {
					clock.err = context.DeadlineExceeded
				}
				steps = append(steps, clock)
			}
			tx := f.tx(t, steps)
			body, inc, replayed, err := newServer(nil, "unused").heartbeatTransaction(context.Background(), tx, f.state, f.project, c)
			if which == "before" {
				if err != nil || !replayed || inc != f.state.incarnation || !bytes.Equal(body, response) {
					t.Fatal("historical heartbeat replay changed", err)
				}
			} else {
				category := "scope-rejected"
				if which == "clock-error" {
					category = "unavailable"
				} else if which == "changed-digest" {
					category = "body-conflict"
				} else if which == "corrupt-result" {
					category = "recovering"
				}
				revisionFault(t, err, category)
				if body != nil || inc != "" || replayed {
					t.Fatal("denied heartbeat replay leaked response")
				}
			}
			if tx.commits != 0 || tx.rollbacks != 1 {
				t.Fatal("replay mutated or leaked transaction")
			}
			tx.done() // No task lookup/update or mutation expiry/incarnation check.
		})
	}
}

func TestAssembledHeartbeatMutationUsesSharedCharterDeadlineAndAtomicReceipt(t *testing.T) {
	for _, commitFailure := range []bool{false, true} {
		t.Run(fmt.Sprint(commitFailure), func(t *testing.T) {
			f := publicationInput()
			f.state.class = "agent"
			f.state.actions = []string{"heartbeat"}
			f.state.grant.Actions = []string{"heartbeat"}
			f.policy = []byte(`{"actions":["heartbeat"],"budget":100,"deadline":1900000050,"paths":["."]}`)
			f.policyID = revisionOracleID("policy", f.policy)
			c := heartbeatCommand()
			c.Incarnation = &f.state.incarnation
			lease := f.now.Add(20 * time.Second)
			steps := []revisionSQL{
				{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 1},
				{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{f.now}},
				{kind: "row", fragment: "FOR SHARE OF o", values: []any{strings.Repeat("e", 32), f.now.Add(time.Minute)}},
				{kind: "row", fragment: "FOR UPDATE", values: []any{*c.TaskID, int64(4), (*string)(nil)}},
				{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{f.now}},
				{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{lease, int64(4)}, check: func(args []any) {
					if len(args) != 7 || args[1] != *c.TaskID || args[2] != f.state.actor || args[3] != c.WorkerEpoch || args[5] != f.state.grant.Deadline || args[6] != c.ExpiresUnix {
						panic("heartbeat lost owner/request/current grant predicate")
					}
				}},
				{kind: "exec", fragment: "UPDATE codevium.requests", affected: 1},
			}
			cp := []byte(`{"candidate":null,"context":{},"grant":{"actions":["heartbeat"],"budget":100,"deadline":1900000010,"paths":["."]},"reads":[],"role":"source","schema":"codevium.checkpoint/v1"}`)
			cpID, owner := revisionOracleID("blob", cp), f.state.actor
			oldLease := f.now.Add(5 * time.Second)
			extra := []revisionSQL{
				{kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(1), "running", f.now.Add(time.Minute), f.policyID, (*string)(nil)}},
				{kind: "row", fragment: "FROM codevium.policies", values: []any{f.policy}},
				{kind: "row", fragment: "FROM codevium.tasks", values: []any{(*string)(nil), "agent", "owned", &owner, int64(1), int64(4), &oldLease, (*string)(nil), &cpID, false}},
			}
			extra = append(extra, blobSQL(cpID, cp)...)
			steps = append(steps[:5], append(extra, steps[5:]...)...)
			steps[len(steps)-2].check = func(args []any) {
				if args[4] != time.Unix(1900000010, 0) || args[5] != f.state.grant.Deadline {
					t.Fatal("heartbeat widened checkpoint deadline", args)
				}
			}
			tx := f.tx(t, steps)
			if commitFailure {
				tx.commitErr = errors.New("lost commit response")
			}
			body, inc, replayed, err := newServer(nil, "unused").heartbeatTransaction(context.Background(), tx, f.state, f.project, c)
			if commitFailure {
				revisionFault(t, err, "unresolved-request")
				if body != nil || inc != "" || replayed {
					t.Fatal("ambiguous commit acknowledged")
				}
			} else if err != nil || replayed || inc != f.state.incarnation || !validCommandReceipt("heartbeat", body, 200, c.RequestID) {
				t.Fatal("valid heartbeat changed", err)
			}
			if tx.commits != 1 || tx.rollbacks != 1 {
				t.Fatal("mutation finalization changed")
			}
			tx.done()
		})
	}
}

func TestAssembledReceiptQueryKeepsAllActionsAndCurrentScope(t *testing.T) {
	for _, action := range []string{"content:write", "publish-revision", "heartbeat"} {
		for _, allowed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/allowed=%t", action, allowed), func(t *testing.T) {
				f := publicationInput()
				if allowed {
					f.state.actions = []string{action}
				} else {
					f.state.actions = []string{"foreign"}
				}
				response := assembledReceipt(action, f.c.RequestID)
				steps := []revisionSQL{{kind: "row", fragment: "FROM codevium.requests", values: []any{action, response, 200}}}
				if allowed {
					steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{f.now}})
				}
				tx := f.tx(t, steps)
				body, inc, err := newServer(nil, "unused").receiptTransaction(context.Background(), tx, f.state, f.project, f.c.RequestID)
				if allowed {
					var result receiptQuery
					if err != nil || inc != f.state.incarnation || source.DecodeCanonical(body, &result) != nil || result.State != "committed" || !bytes.Equal(result.Response, response) || result.Status == nil || *result.Status != 200 {
						t.Fatal("stored action receipt lost", err)
					}
				} else {
					revisionFault(t, err, "scope-rejected")
					if body != nil || inc != "" {
						t.Fatal("receipt escaped originating action scope")
					}
				}
				if tx.commits != map[bool]int{false: 0, true: 1}[allowed] || tx.rollbacks != 1 {
					t.Fatal("receipt query finalization changed")
				}
				tx.done()
			})
		}
	}
}
