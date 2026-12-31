// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The seed published the same content in B. Only the request ID changes
// in its canonical reply. A replay of that seed cannot prove a new commit.
func newProjectReceipt(seed contentTarget, key string, reply uploadResult) bool {
	old := []byte(`"request_id":"` + seed.key + `"`)
	if key == seed.key || bytes.Count(seed.response, old) != 1 {
		return false
	}
	want := bytes.Replace(seed.response, old, []byte(`"request_id":"`+key+`"`), 1)
	return reply.err == nil && reply.status == http.StatusOK && reply.replayed == "false" &&
		reply.incarnation == seed.inc && bytes.Equal(reply.body, want)
}

func projectPair(seed contentTarget, key string, replies []uploadResult) bool {
	if len(replies) != 2 {
		return false
	}
	fresh, replay := replies[0], replies[1]
	if fresh.replayed == "true" {
		fresh, replay = replay, fresh
	}
	return newProjectReceipt(seed, key, fresh) && exactReplay(replay, seed.inc, fresh.body)
}

// Hold the request bodies until both APIs have authorized every PUT.
func simultaneousUploads(t *testing.T, ctx context.Context, clients [2]*http.Client, endpoints [2]string, targets ...contentTarget) []uploadResult {
	t.Helper()
	var group sync.WaitGroup
	defer group.Wait()
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	replies := stageUploads(t, ctx, &group, release, clients, endpoints, targets)
	resume()
	group.Wait()
	return replies
}

// stageUploads assigns positions 0 and 2 to the survivor, 1 and 3 to
// the replacement. Each must replay the original and reject changed bytes.
func mixedRetries(target contentTarget, replies []uploadResult) bool {
	return len(replies) == 4 && exactReplay(replies[0], target.inc, target.response) &&
		exactReplay(replies[1], target.inc, target.response) && bodyConflict(replies[2]) && bodyConflict(replies[3])
}

func checkProjectReceipts(t *testing.T, clients [2]*http.Client, endpoints [2]string, target contentTarget) {
	t.Helper()
	for i, client := range clients {
		if target.request(client, endpoints[i], receiptReadIndex) != "receipt" {
			t.Fatalf("endpoint %d missed project B commit during revocation", i)
		}
	}
}

func publishWhileBlocked(t *testing.T, ctx context.Context, tx pgx.Tx, clients [2]*http.Client, endpoints [2]string,
	actor string, b, blocked contentTarget, expected map[string][32]byte) time.Duration {
	t.Helper()
	// The four existing connections are occupied by project A. Use the
	// same principal on independent connections to the two live processes.
	target := b
	target.key, target.expiry = blocked.key, blocked.expiry
	start := time.Now()
	for i := range clients {
		clients[i] = singleConnection(t, clients[i])
	}
	replies := simultaneousUploads(t, ctx, clients, endpoints, target, target)
	elapsed := time.Since(start)
	if elapsed > time.Second || !projectPair(b, target.key, replies) {
		t.Fatalf("project B duplicate publication failed during revocation: statuses %d/%d after %s", replies[0].status, replies[1].status, elapsed)
	}
	target.response = replies[0].body
	checkProjectReceipts(t, clients, endpoints, target)

	// The holding transaction uses READ COMMITTED. Check the new row and
	// hash all other requests against the pre-release snapshot. The primary
	// key permits exactly one excluded row. Keep the other 33 hashes intact.
	var stored []byte
	err := tx.QueryRow(ctx, `SELECT response FROM codevium.requests
 WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND action='content:write' AND status=200`,
		target.project, actor, target.key).Scan(&stored)
	if err != nil || !bytes.Equal(stored, target.response) {
		t.Fatal("missing or mismatched project B receipt", err)
	}
	const requests = `SELECT to_jsonb(r)::text COLLATE "C" FROM codevium.requests r`
	others := snapshotHash(t, ctx, tx, requests+`
 WHERE (project_id,principal_id,request_id) <> ($1,$2,$3) ORDER BY 1`, target.project, actor, target.key)
	if others != expected["requests"] {
		t.Fatal("unexpected request changes during revocation")
	}
	expected["requests"] = snapshotHash(t, ctx, tx, requests+" ORDER BY 1")

	// Project A is attempting to publish these other bytes under the same
	// key. Supply their correct digest in B so a hash error cannot stand in
	// for a request conflict. Keep B's identity and the original deadline.
	changed := target
	changed.body, changed.id = blocked.body, oracleBlobID(blocked.body)
	if changed.id != blocked.id || changed.id == target.id {
		t.Fatal("invalid changed-body control")
	}
	retries := simultaneousUploads(t, ctx, clients, endpoints, target, target, changed, changed)
	if !mixedRetries(target, retries) {
		t.Fatalf("unexpected project B retry results: exact %d/%d changed %d/%d", retries[0].status, retries[1].status, retries[2].status, retries[3].status)
	}
	checkProjectReceipts(t, clients, endpoints, target)

	if !maps.Equal(expected, snapshotRows(t, ctx, tx)) {
		t.Fatal("project B mixed retries changed application state")
	}
	t.Logf("project B mixed retries during revocation: authorized %d, survivor/replacement exact 1/1, body conflicts 1/1, receipt reads 1/1, unchanged tables %d", len(retries), len(expected))
	return elapsed
}

func TestNewProjectReceiptRequiresFreshCommit(t *testing.T) {
	seed := contentTarget{inc: "current", key: "seed", response: []byte(`{"request_id":"seed","data":"original"}`)}
	good := uploadResult{status: 200, replayed: "false", incarnation: seed.inc, body: []byte(`{"request_id":"new","data":"original"}`)}
	if !newProjectReceipt(seed, "new", good) || newProjectReceipt(seed, "seed", good) {
		t.Fatal("unexpected fresh receipt decision")
	}
	for _, change := range []func(*uploadResult){
		func(r *uploadResult) { r.status = 403 },
		func(r *uploadResult) { r.replayed = "true" },
		func(r *uploadResult) { r.incarnation = "other" },
		func(r *uploadResult) { r.body = seed.response },
		func(r *uploadResult) { r.body = []byte(`{"request_id":"new","data":"other"}`) },
		func(r *uploadResult) { r.err = context.Canceled },
	} {
		bad := good
		change(&bad)
		if newProjectReceipt(seed, "new", bad) {
			t.Fatal("accepted invalid project B commit")
		}
	}
}

func TestProjectPairRequiresOneExactReplay(t *testing.T) {
	seed := contentTarget{inc: "current", key: "seed", response: []byte(`{"request_id":"seed"}`)}
	fresh := uploadResult{status: 200, replayed: "false", incarnation: seed.inc, body: []byte(`{"request_id":"new"}`)}
	replay := fresh
	replay.replayed = "true"
	for _, pair := range [][]uploadResult{{fresh, replay}, {replay, fresh}} {
		if !projectPair(seed, "new", pair) {
			t.Fatal("rejected valid pair")
		}
	}
	stale := replay
	stale.body = seed.response
	for _, pair := range [][]uploadResult{{fresh}, {fresh, fresh}, {replay, replay}, {fresh, stale}, {stale, fresh}} {
		if projectPair(seed, "new", pair) {
			t.Fatal("accepted missing, duplicate or mismatched response")
		}
	}
}

func TestMixedRetriesRequireBothDecisionsOnEachAPI(t *testing.T) {
	target := contentTarget{inc: "current", response: []byte("receipt")}
	replay := uploadResult{status: 200, replayed: "true", incarnation: target.inc, body: target.response}
	conflict := uploadResult{status: 409, body: []byte(`{"schema":"codevium.responses/v1","category":"body-conflict"}`)}
	good := []uploadResult{replay, replay, conflict, conflict}
	if !mixedRetries(target, good) || mixedRetries(target, good[:3]) {
		t.Fatal("invalid mixed retry count decision")
	}
	for i := range good {
		bad := slices.Clone(good)
		bad[i] = good[(i+2)%4]
		if mixedRetries(target, bad) {
			t.Fatalf("accepted wrong decision at %d", i)
		}
		bad[i] = good[i]
		bad[i].body = []byte("wrong")
		if mixedRetries(target, bad) {
			t.Fatalf("accepted wrong response at %d", i)
		}
	}
}
