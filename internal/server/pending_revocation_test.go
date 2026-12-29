// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"net/http/httptrace"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The server starts reading the body only after the first authorization
// transaction has released its locks. Hold the body at that boundary.
type pendingReplay struct {
	transport http.RoundTripper
	ready     chan struct{}
	release   <-chan struct{}
}

func (p pendingReplay) RoundTrip(r *http.Request) (*http.Response, error) {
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
func waitForMembershipReplays(t *testing.T, ctx context.Context, tx pgx.Tx) {
	t.Helper()
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var waiting int
		err := tx.QueryRow(ctx, `SELECT count(DISTINCT pid) FROM pg_stat_activity
 WHERE datname=current_database() AND application_name='codevium-api'
 AND usename='codevium_api' AND state='active' AND wait_event_type='Lock'
 AND query LIKE '%FROM codevium.memberships%FOR SHARE%'
 AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			return
		}
		if waiting > 2 {
			t.Fatal("unexpected membership waiters", waiting)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("both replays did not wait on the pending membership change")
}

func replayDecision(r uploadResult, a contentTarget, commit bool) bool {
	if commit {
		return scopeDenied(r)
	}
	return r.err == nil && r.status == 200 && r.replayed == "true" && r.incarnation == a.inc && bytes.Equal(r.body, a.response)
}

func pendingRevocation(t *testing.T, ctx context.Context, db *pgx.Conn, clients [2]*http.Client, endpoints [2]string, actor string, a contentTarget, commit bool) {
	t.Helper()
	// Rollback must restore the pre-update state. For commit, the expected
	// state includes only the membership change, captured before releasing
	// either body to publication.
	var expected map[string][32]byte
	if !commit {
		expected = replayState(t, ctx, db)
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
	var ready [2]chan struct{}
	var replies [2]uploadResult
	for i, address := range endpoints {
		ready[i] = make(chan struct{})
		client := *clients[i]
		client.Transport = pendingReplay{client.Transport, ready[i], release}
		group.Go(func() {
			replies[i] = sendUpload(&client, address, a.project, a.id, a.key, a.inc, a.expiry, a.body)
		})
	}
	deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for i, ch := range ready {
		select {
		case <-ch:
		case <-deadline.Done():
			t.Fatalf("endpoint %d did not authorize the body", i)
		}
	}
	tag, err := tx.Exec(ctx, "UPDATE codevium.memberships SET revoked=true,epoch=epoch+1 WHERE project_id=$1 AND principal_id=$2 AND NOT revoked", a.project, actor)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expected one membership revocation", err)
	}
	if commit {
		expected = snapshotRows(t, ctx, tx)
	}
	resume()
	waitForMembershipReplays(t, ctx, tx)
	if commit {
		err = tx.Commit(ctx)
	} else {
		err = tx.Rollback(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for i, r := range replies {
		if !replayDecision(r, a, commit) {
			t.Fatalf("wrong replay result after commit=%t endpoint %d status %d", commit, i, r.status)
		}
	}
	if !maps.Equal(expected, replayState(t, ctx, db)) {
		t.Fatal("unexpected row change across pending revocation")
	}
	t.Logf("publication membership wait commit=%t, continued 2, blocked 2, verified 2, matched tables %d", commit, len(expected))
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
