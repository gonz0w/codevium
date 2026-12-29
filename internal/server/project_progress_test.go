// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"net/http"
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

func publishWhileBlocked(t *testing.T, ctx context.Context, tx pgx.Tx, clients [2]*http.Client, endpoints [2]string,
	actor string, b, blocked contentTarget, expected map[string][32]byte) time.Duration {
	t.Helper()
	// The four existing connections are occupied by project A. Use the
	// same principal on independent connections to the two live processes.
	writer := singleConnection(t, clients[0])
	reader := singleConnection(t, clients[1])
	start := time.Now()
	reply := sendUpload(writer, endpoints[0], b.project, b.id, blocked.key, b.inc, blocked.expiry, b.body)
	elapsed := time.Since(start)
	if elapsed > time.Second || !newProjectReceipt(b, blocked.key, reply) {
		t.Fatalf("project B publication failed during revocation: status %d after %s", reply.status, elapsed)
	}
	b.key, b.response = blocked.key, reply.body
	if b.request(reader, endpoints[1], receiptReadIndex) != "receipt" {
		t.Fatal("replacement did not observe project B commit during revocation")
	}

	// The holding transaction uses READ COMMITTED. Check the new row and
	// hash all other requests against the pre-release snapshot. The primary
	// key permits exactly one excluded row. Keep the other 33 hashes intact.
	var stored []byte
	err := tx.QueryRow(ctx, `SELECT response FROM codevium.requests
 WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND action='content:write' AND status=200`,
		b.project, actor, b.key).Scan(&stored)
	if err != nil || !bytes.Equal(stored, reply.body) {
		t.Fatal("missing or mismatched project B receipt", err)
	}
	const requests = `SELECT to_jsonb(r)::text COLLATE "C" FROM codevium.requests r`
	others := snapshotHash(t, ctx, tx, requests+`
 WHERE (project_id,principal_id,request_id) <> ($1,$2,$3) ORDER BY 1`, b.project, actor, b.key)
	if others != expected["requests"] {
		t.Fatal("unexpected request changes during revocation")
	}
	expected["requests"] = snapshotHash(t, ctx, tx, requests+" ORDER BY 1")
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
