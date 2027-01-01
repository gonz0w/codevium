// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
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

func waitRead(client *http.Client, url string) uploadResult {
	r, err := client.Get(url)
	if err != nil {
		return uploadResult{err: err}
	}
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	if r.StatusCode != http.StatusOK && len(r.Header.Values("ETag")) != 0 {
		err = fmt.Errorf("unexpected ETag on status %d", r.StatusCode)
	}
	return uploadResult{body, r.StatusCode, r.Header.Get("Codevium-Replayed"), r.Header.Get("Codevium-Incarnation"), err}
}

// Each API gets three dedicated connections. Prove that the old request
// deadline permits replay and that both lookup results are distinguishable
// before the selected certificate or project charter expires.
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
			read := func() uploadResult { return waitRead(client, address+"/v1/projects/"+x.project+"/receipts/"+key) }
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
	wait := lookupWait{
		lock: "LOCK TABLE codevium.requests IN ACCESS EXCLUSIVE MODE",
		pair: "INSERT INTO codevium.requests(",
		four: "SELECT action,response,status FROM codevium.requests WHERE ",
	}
	n := wait.denyAfterExpiry(t, ctx, db, role, expiry, probes)
	subject, control := lookupExpiryControl(t, ctx, db, base, endpoints, x, role, expiry)
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("receipt wait changed application state")
	}
	t.Logf("%s expiry during receipt wait: warm connections %d, historical replays 2, committed lookups 2, unknown lookups 2, same waiters across DB deadline %d, scope-rejected 403 replies %d, %s, matched tables %d", subject, len(probes), n, n, control, len(before))
}

func contentWaitExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, endpoints [2]string, x contentTarget, role string, expiry time.Time) {
	t.Helper()
	if endpoints[0] == endpoints[1] {
		t.Fatal("expected distinct API endpoints")
	}
	before := replayState(t, ctx, db)
	var probes []func() uploadResult
	for _, address := range endpoints {
		path := address + "/v1/projects/" + x.project + "/content/"
		for _, url := range []string{path + x.id, path + strings.Repeat("0", 64), address + "/v1/projects"} {
			client := singleConnection(t, base)
			read := func() uploadResult { return waitRead(client, url) }
			r := read()
			switch url {
			case path + x.id:
				if r.err != nil || r.status != 200 || r.incarnation != x.inc || !bytes.Equal(r.body, x.body) {
					t.Fatal("content control failed", r.status, r.err)
				}
			case address + "/v1/projects":
				var page projectPage
				want := projectEntry{ID: x.project, Name: "project-" + x.project[:1], SourceProfile: source.ServerSourceProfile}
				if r.err != nil || r.status != 200 || r.incarnation != x.inc || source.DecodeCanonical(r.body, &page) != nil ||
					page.Schema != "codevium.projects/v1" || page.NextCursor != nil || !slices.Equal(page.Projects, []projectEntry{want}) {
					t.Fatal("discovery control failed", r.status, r.err)
				}
			default:
				if !exactUploadFault(r, 404, "not-found") {
					t.Fatal("missing content control failed", r.status, r.err)
				}
			}
			probes = append(probes, read)
		}
	}
	wait := lookupWait{
		lock: "LOCK TABLE codevium.blobs, codevium.projects IN ACCESS EXCLUSIVE MODE",
		pair: "SELECT p.id,p.name,p.source_profile,policy.id,policy.body FROM codevium.projects ",
		four: "SELECT byte_length FROM codevium.blobs WHERE ",
	}
	n := wait.denyAfterExpiry(t, ctx, db, role, expiry, probes)
	subject, control := lookupExpiryControl(t, ctx, db, base, endpoints, x, role, expiry)
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("content wait changed application state")
	}
	t.Logf("%s expiry during read wait: warm connections %d, content 200 controls 2, missing 404 controls 2, discovery 200 controls 2, same waiters across DB deadline %d, scope-rejected 403 replies %d, %s, matched tables %d", subject, len(probes), n, n, control, len(before))
}

// Each API issues one query of the first kind and two of the second.
// Compare ordered PID sets by statement so a different wait cannot count.
type lookupWait struct {
	lock, pair, four string
}

func (w lookupWait) denyAfterExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, role string, expiry time.Time, probes []func() uploadResult) int {
	t.Helper()
	if len(probes) != 6 {
		t.Fatal("expected three probes on each API")
	}
	alignAuthorityExpiry(t, ctx, db, role, expiry)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(tx)
	// Ordinary SELECTs do not wait on row locks. This table lock
	// is confined to the disposable database and leaves authentication free.
	if _, err := tx.Exec(ctx, w.lock); err != nil {
		t.Fatal(err)
	}
	results := make([]uploadResult, len(probes))
	for i, probe := range probes {
		group.Go(func() { results[i] = probe() })
	}
	waiting := w.waiters(t, ctx, tx)
	holdAcrossDeadline(t, ctx, tx, waiting[0], expiry.Unix())
	if !slices.Equal(waiting, w.waiters(t, ctx, tx)) {
		t.Fatal("lookup waiters changed across expiry")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for i, r := range results {
		if !scopeDenied(r) {
			t.Fatalf("lookup probe %d returned %d after expiry: %v", i, r.status, r.err)
		}
	}
	return len(results)
}

// A scope denial alone cannot distinguish an expired chain from an expired
// charter. Check the actual selected policy and the other authority separately.
func lookupExpiryControl(t *testing.T, ctx context.Context, db *pgx.Conn, client *http.Client, endpoints [2]string, x contentTarget, role string, expiry time.Time) (string, string) {
	t.Helper()
	var deadline int64
	err := db.QueryRow(ctx, `SELECT (convert_from(p.body,'UTF8')::jsonb->>'deadline')::bigint
 FROM codevium.project_authority a JOIN codevium.policies p
 ON p.project_id=a.project_id AND p.id=a.charter_id WHERE a.project_id=$1`, x.project).Scan(&deadline)
	if err != nil {
		t.Fatal(err)
	}
	now := databaseClock(t, ctx, db).Unix()
	if role != "charter" {
		if deadline <= now {
			t.Fatal("charter must outlive lookup replies")
		}
		return "client " + role, "charter live"
	}
	if deadline != expiry.Unix() || deadline > now {
		t.Fatal("wrong project charter deadline")
	}
	// Fresh discovery after expiry still authenticates this peer, but must
	// filter its only project before pagination on each API.
	for _, address := range endpoints {
		r := waitRead(client, address+"/v1/projects")
		var page projectPage
		if r.err != nil || r.status != http.StatusOK || r.incarnation != x.inc || r.replayed != "" ||
			source.DecodeCanonical(r.body, &page) != nil || page.Schema != "codevium.projects/v1" ||
			page.Projects == nil || len(page.Projects) != 0 || page.NextCursor != nil {
			t.Fatal("expected authenticated empty discovery after charter expiry", r.status, r.err)
		}
	}
	return "project charter", "authenticated empty pages 2"
}

func (w lookupWait) waiters(t *testing.T, ctx context.Context, tx pgx.Tx) []int32 {
	t.Helper()
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var pair, four []int32
		err := tx.QueryRow(ctx, `SELECT
 array_agg(pid ORDER BY pid) FILTER (WHERE starts_with(query,$1)),
 array_agg(pid ORDER BY pid) FILTER (WHERE starts_with(query,$2))
 FROM pg_stat_activity WHERE datname=current_database() AND application_name='codevium-api'
 AND usename='codevium_api' AND state='active' AND wait_event_type='Lock'
 AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`, w.pair, w.four).Scan(&pair, &four)
		if err != nil || len(pair) > 2 || len(four) > 4 {
			t.Fatal("unexpected lookup waiters", pair, four, err)
		}
		if len(pair) == 2 && len(four) == 4 {
			return append(pair, four...)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("missing lookup waiters on fixture lock")
	return nil
}
