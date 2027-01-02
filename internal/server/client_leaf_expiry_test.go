// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Give each issuer trial a private client trust path. The server and
// PostgreSQL keep their original, long-lived TLS credentials.
func issuerExpiryChain(t *testing.T, peer, role string) (tls.Certificate, *x509.Certificate, *x509.Certificate, time.Time) {
	t.Helper()
	now := time.Now()
	rootUntil, intermediateUntil := now.Add(time.Hour), now.Add(time.Hour)
	switch role {
	case "intermediate":
		intermediateUntil = now.Add(3 * time.Second)
	case "root":
		rootUntil = now.Add(3 * time.Second)
	default:
		t.Fatal("unknown issuer", role)
	}
	root, rootKey := issueTestCA(t, "client root", rootUntil, nil, nil)
	issuer, key := issueTestCA(t, "client intermediate", intermediateUntil, root, rootKey)
	pair, client, _, _ := leaf(t, issuer, key, peer, "")
	pair.Certificate = append(pair.Certificate, issuer.Raw)
	target, other := issuer, root
	if role == "root" {
		target, other = root, issuer
	}
	// Neither the leaf nor the other issuer may expire during the probe.
	margin := target.NotAfter.Add(time.Minute)
	if !other.NotAfter.After(margin) || !client.NotAfter.After(margin) {
		t.Fatal("overlapping certificate deadlines")
	}
	return pair, client, root, target.NotAfter
}

func TestIssuerExpiryChain(t *testing.T) {
	for _, role := range []string{"intermediate", "root"} {
		t.Run(role, func(t *testing.T) {
			pair, client, root, expiry := issuerExpiryChain(t, strings.Repeat("2", 32), role)
			if len(pair.Certificate) != 2 || !slices.Equal(pair.Certificate[0], client.Raw) {
				t.Fatal("expected the client leaf and one intermediate")
			}
			issuer, err := x509.ParseCertificate(pair.Certificate[1])
			if err != nil {
				t.Fatal(err)
			}
			target, other := issuer, root
			if role == "root" {
				target, other = root, issuer
			}
			after := expiry.Add(time.Minute)
			if !expiry.Equal(target.NotAfter) || !other.NotAfter.After(after) || !client.NotAfter.After(after) {
				t.Fatal("trial must isolate exactly one issuer deadline")
			}
			opts := x509.VerifyOptions{
				Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(),
				CurrentTime: expiry.Add(-time.Second),
				KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			}
			opts.Roots.AddCert(root)
			opts.Intermediates.AddCert(issuer)
			if _, err := client.Verify(opts); err != nil {
				t.Fatal(err)
			}
			opts.CurrentTime = after
			if _, err := client.Verify(opts); err == nil {
				t.Fatal("expired issuer accepted")
			}
		})
	}
}

func alignAuthorityExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, role string, expiry time.Time) {
	t.Helper()
	// Use the selected authority deadline, never a later second.
	now := databaseClock(t, ctx, db)
	if pause := expiry.Sub(now) - 500*time.Millisecond; pause > 0 {
		time.Sleep(pause)
	}
	if deadline, _ := lockExpiryWindow(databaseClock(t, ctx, db)); deadline != expiry.Unix() {
		t.Fatal(role, "deadline outside lock window")
	}
}

// A deliberately wrong digest distinguishes authentication failure from
// reaching body verification or a later authority check during publication.
func clientChainExpiry(t *testing.T, ctx context.Context, db *pgx.Conn, base *http.Client, endpoints [2]string, project, peer, inc, role string, expiry time.Time, quotaWait bool) {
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

	lock := "SELECT 1 FROM codevium.memberships WHERE project_id=$1 AND principal_id=$2 AND NOT revoked FOR UPDATE"
	args := []any{project, peer}
	waitForUploads := waitForMembershipRequests
	status, category := http.StatusUnauthorized, "identity-rejected"
	var requestDeadline int64
	if quotaWait {
		// Both valid PUTs must pass the second authentication and reserve
		// distinct request keys before either can take the quota row.
		targets := freshUploads(t, ctx, db, contentTarget{project: project, inc: inc}, peer)
		requestDeadline = min(targets[0].expiry, targets[1].expiry)
		probe = func(i int) uploadResult {
			x := targets[i]
			return sendUpload(clients[i], endpoints[i], project, x.id, x.key, inc, x.expiry, x.body)
		}
		lock = "SELECT 1 FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE"
		args = []any{project}
		waitForUploads = waitForQuotaUploads
		status, category = http.StatusConflict, "expired-authority"
	}

	alignAuthorityExpiry(t, ctx, db, role, expiry)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(tx)
	tag, err := tx.Exec(ctx, lock, args...)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expected one locked row", err)
	}
	var replies [2]uploadResult
	for i := range endpoints {
		group.Go(func() { replies[i] = probe(i) })
	}
	waiting := waitForUploads(t, ctx, tx, len(endpoints))
	holdAcrossDeadline(t, ctx, tx, waiting[0], expiry.Unix())
	if !slices.Equal(waiting, waitForUploads(t, ctx, tx, len(endpoints))) {
		t.Fatal("upload waiters changed across client expiry")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for i, reply := range replies {
		if !exactUploadFault(reply, status, category) {
			t.Fatalf("API %d returned %d after client expiry: %v", i, reply.status, reply.err)
		}
	}
	if len(before) != 34 || !maps.Equal(before, replayState(t, ctx, db)) {
		t.Fatal("application state changed during client expiry")
	}
	if quotaWait {
		// All three deadlines share the same 409 category at receipt
		// completion. Rule out request and charter expiry independently.
		var live bool
		err := db.QueryRow(ctx, `SELECT to_timestamp($2::bigint) > clock_timestamp()
 AND to_timestamp((convert_from(p.body,'UTF8')::jsonb->>'deadline')::bigint) > clock_timestamp()
 FROM codevium.project_authority a JOIN codevium.policies p
 ON p.project_id=a.project_id AND p.id=a.charter_id WHERE a.project_id=$1`, project, requestDeadline).Scan(&live)
		if err != nil || !live {
			t.Fatal("request and charter must outlive both replies", err)
		}
		t.Logf("client %s expiry during publication: warm connections %d, fresh uploads %d, same quota waiters across DB deadline %d, expired-authority 409 replies %d, matched tables %d", role, len(clients), len(endpoints), len(waiting), len(replies), len(before))
		return
	}
	t.Logf("client %s expiry during authentication: warm connections %d, body-mismatch 400 controls %d, same membership waiters across DB deadline %d, identity-rejected 401 replies %d, matched tables %d", role, len(clients), len(endpoints), len(waiting), len(replies), len(before))
}

// PostgreSQL can queue the second FOR UPDATE behind the first tuple
// waiter. Count only the fixture's direct waiters and their immediate
// dependents on the same quota statement. Keep the direct waiter first
// for holdAcrossDeadline's independent blocker check.
func waitForQuotaUploads(t *testing.T, ctx context.Context, tx pgx.Tx, want int) []int32 {
	t.Helper()
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		if _, err := tx.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var waiting []int32
		err := tx.QueryRow(ctx, `WITH quota AS MATERIALIZED (
 SELECT pid, pg_blocking_pids(pid) AS blockers FROM pg_stat_activity
 WHERE datname=current_database() AND application_name='codevium-api'
 AND usename='codevium_api' AND state='active' AND wait_event_type='Lock'
 AND query='SELECT limit_bytes,used_bytes,reserved_bytes FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE'
), direct AS (SELECT pid FROM quota WHERE pg_backend_pid()=ANY(blockers))
SELECT ARRAY(SELECT pid FROM quota
 WHERE pg_backend_pid()=ANY(blockers) OR blockers && ARRAY(SELECT pid FROM direct)
 ORDER BY (pg_backend_pid()=ANY(blockers)) DESC, pid)`).Scan(&waiting)
		if err != nil || len(waiting) > want {
			t.Fatal("unexpected quota waiters", waiting, err)
		}
		if len(waiting) == want {
			return waiting
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("not all uploads waited on the quota row")
	return nil
}
