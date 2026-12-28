// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func replayState(t *testing.T, ctx context.Context, db *pgx.Conn) map[string][32]byte {
	t.Helper()
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(tx)
	return snapshotRows(t, ctx, tx)
}

func bodyConflict(r uploadResult) bool {
	var fault struct{ Schema, Category string }
	return r.err == nil && r.status == http.StatusConflict && r.replayed == "" && r.incarnation == "" &&
		json.Unmarshal(r.body, &fault) == nil && fault.Schema == "codevium.responses/v1" && fault.Category == "body-conflict"
}

// Only replay acknowledged requests after drain. The inactive restore
// supplies membership evidence, never a destination for mutations.
func verifyScheduledReplays(t *testing.T, ctx context.Context, db *pgx.Conn, client *http.Client, first, replacement string, target contentTarget, cut snapshotCut) {
	t.Helper()
	before := replayState(t, ctx, db)
	var started time.Time
	if err := db.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&started); err != nil {
		t.Fatal(err)
	}
	var expired, included int
	var exact, conflicts [2]int
	for n, ack := range target.acknowledgments {
		key := turnID(100000 + 500*n)
		if len(ack.body) == 0 || ack.expiry <= 0 {
			t.Fatalf("unacknowledged replay at write %d", n)
		}
		if ack.expiry <= started.Unix() {
			expired++
		}
		if cut.replies[key] != nil {
			included++
		}
		body := target.body
		if n >= firstNewWrite {
			body = scheduledBody(n)
		}
		changed := bytes.Clone(body)
		changed[0] ^= 0x80
		for i, endpoint := range []string{first, replacement} {
			// Supply the correct ID for the changed bytes, so rejection must
			// come from the existing request key rather than a hash mismatch.
			denied := sendUpload(client, endpoint, target.project, oracleBlobID(changed), key, target.inc, ack.expiry, changed)
			if !bodyConflict(denied) {
				t.Fatalf("missing body conflict at write %d endpoint %d status %d", n, i, denied.status)
			}
			conflicts[i]++
			replay := sendUpload(client, endpoint, target.project, oracleBlobID(body), key, target.inc, ack.expiry, body)
			if replay.err != nil || replay.status != 200 || replay.replayed != "true" || replay.incarnation != target.inc || !bytes.Equal(replay.body, ack.body) {
				t.Fatalf("replay mismatch at write %d endpoint %d", n, i)
			}
			exact[i]++
		}
	}
	if expired == 0 || expired == len(target.acknowledgments) || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("missing expiry coverage or changed application rows")
	}
	t.Logf("post-drain survivor/replacement exact %d/%d conflicts %d/%d, expired at start %d, snapshot keys %d, unchanged tables %d", exact[0], exact[1], conflicts[0], conflicts[1], expired, included, len(before))
}

func TestReplayConflictRequiresBodyConflict(t *testing.T) {
	good := uploadResult{status: 409, body: []byte(`{"schema":"codevium.responses/v1","category":"body-conflict"}`)}
	if !bodyConflict(good) {
		t.Fatal("conflict rejected")
	}
	for _, bad := range []uploadResult{
		{status: 409, body: []byte(`{"schema":"codevium.responses/v1","category":"expired-request"}`)},
		{status: 409, body: good.body, replayed: "true"},
		{status: 409, body: good.body, err: context.Canceled},
		{status: 403, body: good.body},
		{status: 409, body: []byte(`{"category":"body-conflict"}`)},
	} {
		if bodyConflict(bad) {
			t.Fatal("unrelated failure accepted")
		}
	}
}
