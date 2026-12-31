// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// A deliberately wrong digest distinguishes authentication failure from
// reaching body verification or a later authority check during publication.
func clientLeafExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, endpoints [2]string, project, peer, inc string, expiry time.Time) {
	t.Helper()
	if endpoints[0] == endpoints[1] {
		t.Fatal("expected distinct API endpoints")
	}
	before := replayState(t, ctx, db)
	var clients [2]*http.Client
	probe := func(i int) uploadResult {
		return sendUpload(clients[i], endpoints[i], project, oracleBlobID([]byte("other")), strings.Repeat("b4", 16), inc, expiry.Unix()+30, []byte("probe"))
	}
	for i := range endpoints {
		clients[i] = singleConnection(t, base)
		if !exactUploadFault(probe(i), http.StatusBadRequest, "body-mismatch") {
			t.Fatalf("API %d did not reach digest verification", i)
		}
	}

	// Align to the parsed leaf's fixed NotAfter, never a later second.
	now := databaseClock(t, ctx, db)
	if pause := expiry.Sub(now) - 500*time.Millisecond; pause > 0 {
		time.Sleep(pause)
	}
	if deadline, _ := lockExpiryWindow(databaseClock(t, ctx, db)); deadline != expiry.Unix() {
		t.Fatal("leaf deadline outside lock window")
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(tx)
	tag, err := tx.Exec(ctx, "SELECT 1 FROM codevium.memberships WHERE project_id=$1 AND principal_id=$2 AND NOT revoked FOR UPDATE", project, peer)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expected one live membership", err)
	}
	var replies [2]uploadResult
	for i := range endpoints {
		group.Go(func() { replies[i] = probe(i) })
	}
	waiting := waitForMembershipUploads(t, ctx, tx, len(endpoints))
	holdAcrossDeadline(t, ctx, tx, waiting[0], expiry.Unix())
	if !slices.Equal(waiting, waitForMembershipUploads(t, ctx, tx, len(endpoints))) {
		t.Fatal("membership waiters changed across client expiry")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for i, reply := range replies {
		if !exactUploadFault(reply, http.StatusUnauthorized, "identity-rejected") {
			t.Fatalf("API %d returned %d after client expiry: %v", i, reply.status, reply.err)
		}
	}
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("application state changed during client expiry")
	}
	t.Logf("client leaf expiry during authentication: warm connections %d, body-mismatch 400 controls %d, same membership waiters across DB deadline %d, identity-rejected 401 replies %d, matched tables %d", len(clients), len(endpoints), len(waiting), len(replies), len(before))
}
