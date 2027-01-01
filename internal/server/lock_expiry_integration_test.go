// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

// The fixture holds one project row. Other API sessions can be waiting on
// unrelated locks, including each other during a duplicate publication.
func waitForAPIBlock(t *testing.T, ctx context.Context, hold pgx.Tx) int32 {
	t.Helper()
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		// A transaction can retain the backend list from before a reconnect.
		if _, err := hold.Exec(ctx, "SELECT pg_stat_clear_snapshot()"); err != nil {
			t.Fatal(err)
		}
		var pid int32
		err := hold.QueryRow(ctx, `SELECT coalesce(min(pid),0) FROM pg_stat_activity
			WHERE application_name='codevium-api' AND wait_event_type='Lock'
			AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`).Scan(&pid)
		if err != nil {
			t.Fatal(err)
		}
		if pid != 0 {
			return pid
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no API backend waited on the fixture transaction")
	return 0
}

func databaseClock(t *testing.T, ctx context.Context, admin *pgx.Conn) time.Time {
	t.Helper()
	var now time.Time
	if err := admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	return now
}

// lockExpiryWindow schedules an integer-second request deadline without
// exceeding the API's unchanged one-second PostgreSQL lock_timeout. Return a
// deadline only when it is 250..500ms away on the database clock; otherwise wait
// toward that window and sample the database again. No host clock grants authority.
func lockExpiryWindow(now time.Time) (int64, time.Duration) {
	remaining := time.Second - time.Duration(now.Nanosecond())
	if remaining > 500*time.Millisecond {
		return 0, remaining - 500*time.Millisecond
	}
	if remaining < 250*time.Millisecond {
		return 0, remaining + 500*time.Millisecond
	}
	return now.Unix() + 1, 0
}

func nextLockDeadline(t *testing.T, ctx context.Context, admin *pgx.Conn) int64 {
	t.Helper()
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		expiry, pause := lockExpiryWindow(databaseClock(t, ctx, admin))
		if pause == 0 {
			return expiry
		}
		time.Sleep(pause)
	}
	t.Fatal("could not align expiry within SQL lock budget")
	return 0
}

// Observe the same backend on both sides of the database deadline. A request
// arriving already expired or failing on lock_timeout must not pass this test.
func holdAcrossDeadline(t *testing.T, ctx context.Context, hold pgx.Tx, pid int32, expiry int64) {
	t.Helper()
	now := databaseClock(t, ctx, hold.Conn())
	if now.Unix() >= expiry {
		t.Fatal("waiter not observed before expiry")
	}
	for until := time.Now().Add(650 * time.Millisecond); time.Now().Before(until); {
		time.Sleep(min(500*time.Millisecond, time.Unix(expiry, 0).Sub(now)))
		now = databaseClock(t, ctx, hold.Conn())
		if now.Unix() >= expiry {
			var blocked bool
			if err := hold.QueryRow(ctx, "SELECT pg_backend_pid()=ANY(pg_blocking_pids($1))", pid).Scan(&blocked); err != nil || !blocked {
				t.Fatalf("API did not remain blocked across expiry: %v", err)
			}
			return
		}
	}
	t.Fatal("database deadline did not cross within lock budget")
}

func setExpiringCharter(t *testing.T, ctx context.Context, admin *pgx.Conn, project string, grant charter, deadline int64) {
	t.Helper()
	grant.Deadline = deadline
	raw, err := source.Canonical(grant)
	if err != nil {
		t.Fatal(err)
	}
	policy := source.ID("policy", raw)
	if _, err = admin.Exec(ctx, "INSERT INTO codevium.policies VALUES($1,$2,$3)", project, policy, raw); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, "UPDATE codevium.project_authority SET charter_id=$1,version=version+1,policy_epoch=policy_epoch+1 WHERE project_id=$2", policy, project); err != nil {
		t.Fatal(err)
	}
}

// Run after principal rotation. The last short charter stays expired for the
// subsequent discovery, content and historical receipt checks.
func publicationExpiryContracts(t *testing.T, ctx context.Context, admin *pgx.Conn, client *http.Client, first, second, a, b, actor, inc string, grant charter) {
	t.Helper()
	for _, tc := range []struct {
		name, key, category      string
		status                   int
		expireCharter, blockAuth bool
	}{
		{"request during quota wait", "b1", "expired-authority", 409, false, false},
		{"charter during quota wait", "b2", "expired-authority", 409, true, false},
		{"charter during authentication", "b3", "scope-rejected", 403, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := strings.Repeat(tc.key, 16)
			body := []byte(tc.name)
			id := oracleBlobID(body)
			var used, reserved int64
			if err := admin.QueryRow(ctx, "SELECT used_bytes,reserved_bytes FROM codevium.project_usage WHERE project_id=$1", a).Scan(&used, &reserved); err != nil {
				t.Fatal(err)
			}
			deadline := nextLockDeadline(t, ctx, admin)
			expiry := deadline
			if tc.expireCharter {
				expiry += 30
				setExpiringCharter(t, ctx, admin, a, grant, deadline)
			}
			lock := "SELECT project_id FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE"
			if tc.blockAuth {
				lock = "SELECT project_id FROM codevium.project_authority WHERE project_id=$1 FOR UPDATE"
				// A bad digest distinguishes denial at authentication from the
				// second authentication after the server has processed the body.
				id = oracleBlobID([]byte("different bytes"))
				control := uploadRequest(t, client, first, a, id, key, inc, expiry, body, 400)
				if !bytes.Contains(control.body, []byte("body-mismatch")) {
					t.Fatal("authorized control did not reach body verification")
				}
			}
			hold, err := admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer rollback(hold)
			if _, err = hold.Exec(ctx, lock, a); err != nil {
				t.Fatal(err)
			}
			pending := make(chan uploadResult, 1)
			start := time.Now()
			go func() { pending <- sendUpload(client, first, a, id, key, inc, expiry, body) }()
			pid := waitForAPIBlock(t, ctx, hold)
			other := []byte("independent: " + tc.name)
			before := time.Now()
			uploadRequest(t, client, second, b, oracleBlobID(other), key, inc, deadline+30, other, 200)
			elapsed := time.Since(before)
			if elapsed > time.Second {
				t.Fatal("independent publication exceeded one second")
			}
			holdAcrossDeadline(t, ctx, hold, pid, deadline)
			if err = hold.Commit(ctx); err != nil || time.Since(start) >= time.Second {
				t.Fatalf("fixture missed lock release budget: %v", err)
			}
			result := <-pending
			var denial struct {
				Category string `json:"category"`
			}
			if result.err != nil || result.status != tc.status || json.Unmarshal(result.body, &denial) != nil || denial.Category != tc.category {
				t.Fatalf("expected %d %s, got %d %s (%v)", tc.status, tc.category, result.status, result.body, result.err)
			}
			var clean, committed bool
			err = admin.QueryRow(ctx, `SELECT used_bytes=$2 AND reserved_bytes=$3
					AND NOT EXISTS (SELECT FROM codevium.requests WHERE project_id=$1 AND principal_id=$4 AND request_id=$5)
					AND NOT EXISTS (SELECT FROM codevium.blobs WHERE project_id=$1 AND id IN ($6,$10)),
					EXISTS (SELECT FROM codevium.requests WHERE project_id=$7 AND principal_id=$4 AND request_id=$5 AND status=200)
					AND EXISTS (SELECT FROM codevium.blobs WHERE project_id=$7 AND id=$8 AND body=$9)
				FROM codevium.project_usage WHERE project_id=$1`, a, used, reserved, actor, key, id, b, oracleBlobID(other), other, oracleBlobID(body)).Scan(&clean, &committed)
			if err != nil || !clean || !committed {
				t.Fatalf("rollback=%t independent commit=%t error=%v", clean, committed, err)
			}
			t.Logf("blocked across DB deadline: %d %s, no receipt, blob or quota change; project B committed in %s", result.status, denial.Category, elapsed)
		})
	}
}
