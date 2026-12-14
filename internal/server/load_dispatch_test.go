// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Outside timed throughput, make the first 256 warm identities on one API
// simultaneously eligible. A brief fixture lock prevents the first wave
// completing before the rest arrive. Both passes use exactly the same reads.
func readWave(t *testing.T, ctx context.Context, db *pgx.Conn, clients []loadIdentity, address string, bounded bool) {
	t.Helper()
	hold, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(hold)
	if _, err = hold.Exec(ctx, "SELECT singleton FROM codevium_anchor.runtime WHERE singleton FOR UPDATE"); err != nil {
		t.Fatal(err)
	}
	const n = 256
	outcomes := make(chan string, n)
	start := make(chan struct{})
	count := 0
	for _, c := range clients {
		if c.address != address {
			continue
		}
		group.Go(func() {
			<-start
			outcomes <- c.target.request(c.client, address, 8)
		})
		count++
		if count == n {
			break
		}
	}
	close(start)
	waitForAPIBlock(t, ctx, hold)
	time.Sleep(200 * time.Millisecond)
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	close(outcomes)
	var ok, rejected int
	for outcome := range outcomes {
		switch outcome {
		case "receipt":
			ok++
		case "read/429":
			rejected++
		default:
			t.Fatal("unexpected wave outcome", outcome)
		}
	}
	t.Logf("warm read wave bounded=%t verified=%d HTTP429=%d", bounded, ok, rejected)
	if ok+rejected != n || bounded && rejected != 0 || !bounded && (ok < 128 || rejected == 0) {
		t.Fatal("expected aggregate overload only without bounded dispatch")
	}
}

// One lane owns each probe. Mark entry into the identity's real transport,
// after the client queue. The pre-transport interval includes request setup.
type sendProbe struct {
	base http.RoundTripper
	sent time.Time
}

func (p *sendProbe) RoundTrip(r *http.Request) (*http.Response, error) {
	p.sent = time.Now()
	return p.base.RoundTrip(r)
}

type databaseSample struct {
	samples, busy, locked int
	maxTick, maxSQL       time.Duration
}

// Sample the fixture connection independently of client dispatch. Counts
// are snapshots of both API pools together, never a measure of pgx wait time.
func observeLoad(t *testing.T, ctx context.Context, db *pgx.Conn, start time.Time, windows []databaseSample, done <-chan struct{}) {
	t.Helper()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case at := <-ticker.C:
			i := int(at.Sub(start) / (30 * time.Second))
			if i >= len(windows) {
				return
			}
			var busy, locked int
			before := time.Now()
			err := db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE xact_start IS NOT NULL),
				count(*) FILTER (WHERE wait_event_type='Lock')
				FROM pg_stat_activity WHERE application_name='codevium-api'`).Scan(&busy, &locked)
			if err != nil {
				t.Error("load observer", err)
				return
			}
			w := &windows[i]
			w.samples++
			w.busy = max(w.busy, busy)
			w.locked = max(w.locked, locked)
			w.maxTick = max(w.maxTick, before.Sub(at))
			w.maxSQL = max(w.maxSQL, time.Since(before))
		}
	}
}

func logLoad(t *testing.T, first int, results []arrivalResult, waits []time.Duration, db databaseSample) {
	t.Helper()
	var preSend, response time.Duration
	var delayed int
	for i, r := range results {
		wait := waits[i]
		preSend = max(preSend, wait)
		response = max(response, r.latency-r.lag-wait)
		if wait >= time.Millisecond {
			delayed++
		}
	}
	t.Logf("diagnostics at %s: pre-send >=1ms %d max %s transport-through-validation max %s, DB samples %d peak transactions %d locked %d tick lag %s query max %s",
		scheduledOffset(first), delayed, preSend, response, db.samples, db.busy, db.locked, db.maxTick, db.maxSQL)
	if db.samples == 0 {
		t.Error("missing database sample")
	}
}
