// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func seedReceiptHistory(t *testing.T, ctx context.Context, db *pgx.Conn, client *http.Client, address, project, inc string) contentTarget {
	t.Helper()
	body := []byte("historical receipt across client rotation")
	x := contentTarget{project: project, inc: inc, body: body, id: oracleBlobID(body),
		key: strings.Repeat("b5", 16), expiry: databaseClock(t, ctx, db).Unix() + 5}
	r := uploadRequest(t, client, address, project, x.id, x.key, inc, x.expiry, body, 200)
	if r.replayed != "false" || r.incarnation != inc || !bytes.Contains(r.body, []byte(x.id)) || !bytes.Contains(r.body, []byte(x.key)) {
		t.Fatal("expected a fresh upload receipt")
	}
	x.response = r.body
	return x
}

func receiptRead(client *http.Client, address, project, key string) uploadResult {
	r, err := client.Get(address + "/v1/projects/" + project + "/receipts/" + key)
	if err != nil {
		return uploadResult{err: err}
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	return uploadResult{body, r.StatusCode, r.Header.Get("Codevium-Replayed"), r.Header.Get("Codevium-Incarnation"), err}
}

// Each API gets three dedicated connections. Prove that the old request
// deadline permits replay and that both lookup results are distinguishable
// before the selected certificate expires.
func receiptWaitExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, endpoints [2]string, x contentTarget, role string, expiry time.Time) {
	t.Helper()
	if endpoints[0] == endpoints[1] || databaseClock(t, ctx, db).Unix() <= x.expiry {
		t.Fatal("expected two APIs and an expired original request")
	}
	before := replayState(t, ctx, db)
	unknown := strings.Repeat("b6", 16)
	var probes []func() uploadResult
	for _, address := range endpoints {
		put := singleConnection(t, base)
		replay := func() uploadResult {
			return sendUpload(put, address, x.project, x.id, x.key, x.inc, x.expiry, x.body)
		}
		if !exactReplay(replay(), x.inc, x.response) {
			t.Fatal("historical replay control failed")
		}
		probes = append(probes, replay)
		for _, key := range []string{x.key, unknown} {
			client := singleConnection(t, base)
			read := func() uploadResult { return receiptRead(client, address, x.project, key) }
			r := read()
			want := `{"schema":"codevium.receipt-query/v1","request_id":"` + key + `","state":"unknown","response":null,"status":null}`
			if key == x.key {
				want = `{"schema":"codevium.receipt-query/v1","request_id":"` + key + `","state":"committed","response":` + string(x.response) + `,"status":200}`
			}
			if r.err != nil || r.status != 200 || r.incarnation != x.inc || r.replayed != "" || string(r.body) != want {
				t.Fatal("receipt lookup control failed", r.status, r.err)
			}
			probes = append(probes, read)
		}
	}
	alignClientExpiry(t, ctx, db, role, expiry)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(tx)
	// Ordinary receipt SELECTs do not wait on row locks. This table lock
	// is confined to the disposable database and leaves authentication free.
	if _, err := tx.Exec(ctx, "LOCK TABLE codevium.requests IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	results := make([]uploadResult, len(probes))
	for i, probe := range probes {
		group.Go(func() { results[i] = probe() })
	}
	waiting := receiptWaiters(t, ctx, tx)
	holdAcrossDeadline(t, ctx, tx, waiting[0], expiry.Unix())
	if !slices.Equal(waiting, receiptWaiters(t, ctx, tx)) {
		t.Fatal("receipt waiters changed across expiry")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for i, r := range results {
		if !scopeDenied(r) {
			t.Fatalf("receipt probe %d returned %d after expiry: %v", i, r.status, r.err)
		}
	}
	// Charter expiry would produce the same denial as chain expiry.
	var live bool
	err = db.QueryRow(ctx, `SELECT to_timestamp((convert_from(p.body,'UTF8')::jsonb->>'deadline')::bigint) > clock_timestamp()
 FROM codevium.project_authority a JOIN codevium.policies p
 ON p.project_id=a.project_id AND p.id=a.charter_id WHERE a.project_id=$1`, x.project).Scan(&live)
	if err != nil || !live {
		t.Fatal("charter must outlive receipt replies", err)
	}
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("receipt wait changed application state")
	}
	t.Logf("client %s expiry during receipt wait: warm connections %d, historical replays 2, committed lookups 2, unknown lookups 2, same waiters across DB deadline %d, scope-rejected 403 replies %d, charter live, matched tables %d", role, len(probes), len(waiting), len(results), len(before))
}

// Keep the two replay reservations and four read-only lookups separate
// when comparing backend identities on both sides of the deadline.
func receiptWaiters(t *testing.T, ctx context.Context, tx pgx.Tx) []int32 {
	t.Helper()
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var writes, reads []int32
		err := tx.QueryRow(ctx, `SELECT
 array_agg(pid ORDER BY pid) FILTER (WHERE starts_with(query,'INSERT INTO codevium.requests(')),
 array_agg(pid ORDER BY pid) FILTER (WHERE starts_with(query,'SELECT action,response,status FROM codevium.requests WHERE '))
 FROM pg_stat_activity WHERE datname=current_database() AND application_name='codevium-api'
 AND usename='codevium_api' AND state='active' AND wait_event_type='Lock'
 AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`).Scan(&writes, &reads)
		if err != nil || len(writes) > 2 || len(reads) > 4 {
			t.Fatal("unexpected receipt waiters", writes, reads, err)
		}
		if len(writes) == 2 && len(reads) == 4 {
			return append(writes, reads...)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("missing replay or lookup waiters on receipt lock")
	return nil
}
