// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"net/http/httptrace"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The server starts reading the body only after the first authorization
// transaction has released its locks. Hold the body at that boundary.
type pendingUpload struct {
	transport http.RoundTripper
	ready     chan struct{}
	release   <-chan struct{}
}

func (p pendingUpload) RoundTrip(r *http.Request) (*http.Response, error) {
	trace := &httptrace.ClientTrace{Got100Continue: func() {
		close(p.ready)
		select {
		case <-p.release:
		case <-r.Context().Done():
		}
	}}
	req := r.Clone(httptrace.WithClientTrace(r.Context(), trace))
	req.Header.Set("Expect", "100-continue")
	return p.transport.RoundTrip(req)
}

// Both API processes must be waiting on this transaction's membership
// update at the same time. An unrelated wait or a late request cannot count.
func waitForMembershipRequests(t *testing.T, ctx context.Context, tx pgx.Tx, want int) []int32 {
	t.Helper()
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var waiting []int32
		err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT DISTINCT pid FROM pg_stat_activity
 WHERE datname=current_database() AND application_name='codevium-api'
 AND usename='codevium_api' AND state='active' AND wait_event_type='Lock'
 AND query LIKE '%FROM codevium.memberships%FOR SHARE%'
 AND pg_backend_pid()=ANY(pg_blocking_pids(pid)) ORDER BY pid)`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if len(waiting) == want {
			return waiting
		}
		if len(waiting) > want {
			t.Fatal("unexpected membership waiters", waiting)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("not all requests waited on the pending membership change")
	return nil
}

func replayDecision(r uploadResult, a contentTarget, commit bool) bool {
	if commit {
		return scopeDenied(r)
	}
	return exactReplay(r, a.inc, a.response)
}

func exactReplay(r uploadResult, incarnation string, response []byte) bool {
	return r.err == nil && r.status == http.StatusOK && r.replayed == "true" &&
		r.incarnation == incarnation && bytes.Equal(r.body, response)
}

// Use never-published keys and distinct content so a denied fresh PUT
// cannot be mistaken for an expired replay or a deduplicated blob.
func freshUploads(t *testing.T, ctx context.Context, db *pgx.Conn, a contentTarget, actor string) [2]contentTarget {
	t.Helper()
	expires := databaseClock(t, ctx, db).Unix() + 40
	var fresh [2]contentTarget
	for i := range fresh {
		body := bytes.Repeat([]byte{byte(0x40 + i)}, 8192)
		x := contentTarget{project: a.project, inc: a.inc, key: turnID(1800005 + i), body: body, id: oracleBlobID(body), expiry: expires}
		var available bool
		err := db.QueryRow(ctx, `SELECT NOT EXISTS (SELECT FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3)
   AND NOT EXISTS (SELECT FROM codevium.blobs WHERE project_id=$1 AND id=$4)
   AND EXISTS (SELECT FROM codevium.project_usage WHERE project_id=$1 AND limit_bytes-used_bytes-reserved_bytes >= $5)`, x.project, actor, x.key, x.id, len(fresh)*len(body)).Scan(&available)
		if err != nil || !available {
			t.Fatal("fresh upload precondition failed", err)
		}
		fresh[i] = x
	}
	if fresh[0].key == fresh[1].key || fresh[0].id == fresh[1].id {
		t.Fatal("duplicate fresh upload")
	}
	return fresh
}

// Return only when every API has requested its body. The caller owns
// release and must unblock the transports before waiting on the group.
func stageUploads(t *testing.T, ctx context.Context, group *sync.WaitGroup, release <-chan struct{},
	clients [2]*http.Client, endpoints [2]string, targets []contentTarget) []uploadResult {
	t.Helper()
	ready := make([]chan struct{}, len(targets))
	replies := make([]uploadResult, len(targets))
	for i, target := range targets {
		endpoint := i % len(endpoints)
		address := endpoints[endpoint]
		ready[i] = make(chan struct{})
		base := clients[endpoint]
		if i >= len(endpoints) {
			// A second simultaneous PUT needs its own HTTP/1.1 connection.
			base = singleConnection(t, base)
		}
		client := *base
		client.Transport = pendingUpload{client.Transport, ready[i], release}
		group.Go(func() {
			replies[i] = sendUpload(&client, address, target.project, target.id, target.key, target.inc, target.expiry, target.body)
		})
	}
	deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for i, ch := range ready {
		select {
		case <-ch:
		case <-deadline.Done():
			t.Fatalf("probe %d did not authorize the body", i)
		}
	}
	return replies
}

func pendingRevocation(t *testing.T, ctx context.Context, db *pgx.Conn, clients [2]*http.Client, endpoints [2]string, actor string, a, b contentTarget, commit bool) {
	t.Helper()
	// Rollback must restore the pre-update state. For commit, the expected
	// initial snapshot includes the membership change. Only the independently
	// verified project B receipt may be added while project A waits.
	var expected map[string][32]byte
	targets := []contentTarget{a, a}
	if !commit {
		expected = replayState(t, ctx, db)
	} else {
		fresh := freshUploads(t, ctx, db, a, actor)
		targets = append(targets, fresh[:]...)
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(tx)
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	replies := stageUploads(t, ctx, &group, release, clients, endpoints, targets)
	tag, err := tx.Exec(ctx, "UPDATE codevium.memberships SET revoked=true,epoch=epoch+1 WHERE project_id=$1 AND principal_id=$2 AND NOT revoked", a.project, actor)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expected one membership revocation", err)
	}
	if commit {
		expected = snapshotRows(t, ctx, tx)
	}
	resume()
	var elapsed time.Duration
	blocked := waitForMembershipRequests(t, ctx, tx, len(targets))
	if commit {
		// Reuse one blocked request key in the other project, with B's
		// existing bytes. Neither the blob nor the charge may change.
		elapsed = publishWhileBlocked(t, ctx, tx, clients, endpoints, actor, b, targets[len(endpoints)], expected)
		if !slices.Equal(blocked, waitForMembershipRequests(t, ctx, tx, len(targets))) {
			t.Fatal("membership waiters changed during project B publication")
		}
		err = tx.Commit(ctx)
	} else {
		err = tx.Rollback(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for i, r := range replies {
		if !replayDecision(r, targets[i], commit) {
			t.Fatalf("wrong upload result after commit=%t probe %d status %d", commit, i, r.status)
		}
	}
	if !maps.Equal(expected, replayState(t, ctx, db)) {
		t.Fatal("unexpected row change across pending revocation")
	}
	fresh := targets[len(endpoints):]
	if len(fresh) > 0 {
		now := databaseClock(t, ctx, db).Unix()
		for _, target := range fresh {
			if now >= target.expiry {
				t.Fatal("fresh upload deadline elapsed")
			}
		}
		t.Logf("project B committed during revocation in %d us, authorized 2, fresh 1, replays 1, reads verified 2, same waiters %d, new receipts 1, charged bytes 0", elapsed.Microseconds(), len(blocked))
	}
	t.Logf("publication membership wait commit=%t, continued %d, blocked %d, verified %d, fresh %d, matched tables %d", commit, len(targets), len(blocked), len(replies), len(fresh), len(expected))
}

func TestReplayDecisionRequiresOriginalReplyAfterRollback(t *testing.T) {
	a := contentTarget{inc: "current", response: []byte("original")}
	good := uploadResult{status: 200, replayed: "true", incarnation: a.inc, body: a.response}
	if !replayDecision(good, a, false) || replayDecision(good, a, true) {
		t.Fatal("replay confused with denial")
	}
	for _, change := range []func(*uploadResult){
		func(r *uploadResult) { r.status = 403 },
		func(r *uploadResult) { r.replayed = "false" },
		func(r *uploadResult) { r.incarnation = "other" },
		func(r *uploadResult) { r.body = []byte("other") },
		func(r *uploadResult) { r.err = context.Canceled },
	} {
		bad := good
		change(&bad)
		if replayDecision(bad, a, false) {
			t.Fatal("accepted invalid replay")
		}
	}
}
