// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const arrivalCount = 60000

// Phase one 30-second burst into each five-minute cycle. Short preflights
// use the first 90 seconds of exactly the same schedule.
func scheduledOffset(i int) time.Duration {
	base := time.Duration(i/cycleArrivals) * 300 * time.Second
	i %= cycleArrivals
	switch {
	case i < 15000:
		return base + time.Duration(i)*2*time.Millisecond
	case i < 45000:
		return base + 30*time.Second + time.Duration(i-15000)*time.Millisecond
	default:
		return base + 60*time.Second + time.Duration(i-45000)*2*time.Millisecond
	}
}
func TestResilienceOpenSchedule(t *testing.T) {
	for i := range arrivalCount {
		want := 2 * time.Millisecond
		if i >= 15000 && i < 45000 {
			want = time.Millisecond
		}
		if scheduledOffset(i+1)-scheduledOffset(i) != want {
			t.Fatal("unexpected scheduled interval", i)
		}
	}
	if scheduledOffset(0) != 0 || scheduledOffset(arrivalCount) != 90*time.Second {
		t.Fatal("arrival count or duration")
	}
}

type writeAck struct {
	expiry  int64
	address string
	body    []byte
}

type contentTarget struct {
	project, id, key, inc string
	body, response        []byte
	expiry                int64
	acknowledgments       []writeAck
}

func (x contentTarget) request(client *http.Client, address string, i int) string {
	route := (i / 4) % 3
	if i%500 == 0 {
		key := turnID(100000 + i)
		// Only the short resilience fixture records per-key replies.
		// Preserve the sustained workload and the first two client probes.
		if x.acknowledgments != nil && i/500 >= firstNewWrite {
			x.body = scheduledBody(i / 500)
			x.id = oracleBlobID(x.body)
		}
		expiry := time.Now().Unix() + 40
		r := sendUpload(client, address, x.project, x.id, key, x.inc, expiry, x.body)
		if r.err != nil || r.status != 200 || r.replayed != "false" || r.incarnation != x.inc || !bytes.Contains(r.body, []byte(key)) || !bytes.Contains(r.body, []byte(x.id)) {
			return fmt.Sprintf("write/%d", r.status)
		}
		if x.acknowledgments != nil {
			x.acknowledgments[i/500] = writeAck{address: address, body: r.body, expiry: expiry}
		}
		return "write"
	}
	if route == 0 {
		r := sendUpload(client, address, x.project, x.id, x.key, x.inc, x.expiry, x.body)
		if connectionLost(r.err) && (r.status == 0 || r.status == 200 && r.replayed == "true" && r.incarnation == x.inc) {
			return "connection-loss"
		}
		if r.err != nil && r.status == 0 {
			return replayTransportFailure(r.err)
		}
		if r.err != nil || r.status != 200 || r.replayed != "true" || r.incarnation != x.inc || !bytes.Equal(r.body, x.response) {
			return fmt.Sprintf("replay/%d", r.status)
		}
		return "replay"
	}
	path := "/content/" + x.id
	if route == 2 {
		path = "/receipts/" + x.key
	}
	r, err := client.Get(address + "/v1/projects/" + x.project + path)
	if connectionLost(err) {
		return "connection-loss"
	}
	if err != nil {
		return "transport"
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	if connectionLost(err) && r.StatusCode == 200 && r.Header.Get("Codevium-Incarnation") == x.inc {
		return "connection-loss"
	}
	if err != nil || r.StatusCode != 200 || r.Header.Get("Codevium-Incarnation") != x.inc {
		return fmt.Sprintf("read/%d", r.StatusCode)
	}
	if route == 1 {
		if !bytes.Equal(raw, x.body) {
			return "invalid-content"
		}
		return "content"
	}
	var receipt receiptQuery
	if json.Unmarshal(raw, &receipt) != nil || receipt.RequestID != x.key || receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || !bytes.Equal(receipt.Response, x.response) {
		return "invalid-receipt"
	}
	return "receipt"
}

// Retain error types only. A URL error can include project and content IDs.
func replayTransportFailure(err error) string {
	for errors.Unwrap(err) != nil {
		err = errors.Unwrap(err)
	}
	return fmt.Sprintf("replay/0/%T", err)
}

func TestReplayTransportFailure(t *testing.T) {
	if got := replayTransportFailure(fmt.Errorf("private path: %w", context.DeadlineExceeded)); got != fmt.Sprintf("replay/0/%T", context.DeadlineExceeded) || connectionLost(context.DeadlineExceeded) {
		t.Fatal("missing or unsafe replay diagnostic")
	}
}

type arrivalResult struct {
	latency, lag time.Duration
	outcome      string
}

func checkWindow(t *testing.T, results []arrivalResult, first int) {
	t.Helper()
	counts := map[string]int{}
	latencies := make([]time.Duration, len(results))
	var backlog, lag time.Duration
	end := scheduledOffset(first + len(results))
	var within int
	for i, result := range results {
		counts[result.outcome]++
		latencies[i] = result.latency
		lag = max(lag, result.lag)
		completed := scheduledOffset(first+i) + result.latency
		if completed <= end {
			within++
		}
		backlog = max(backlog, completed-end)
	}
	slices.Sort(latencies)
	p95, p99 := latencies[len(results)*95/100-1], latencies[len(results)*99/100-1]
	t.Logf("HTTP at %s: %d scheduled, %d completed within window, outcomes %v, p95 %s p99 %s max lag %s drain %s", scheduledOffset(first), len(results), within, counts, p95, p99, lag, backlog)
	if counts["receipt"]+counts["content"]+counts["replay"]+counts["write"] != len(results) {
		t.Error("response or arrival mismatch")
	}
	if len(results) == 15000 && (within < 450*30 || p95 > 250*time.Millisecond || p99 > time.Second) {
		t.Error("steady HTTP component budget exceeded")
	}
	if backlog > 60*time.Second {
		t.Error("HTTP backlog exceeded one minute")
	}
}

func qualifyLocalRestore(t *testing.T, ctx context.Context, db *pgx.Conn, cfg *pgx.ConnConfig, owner contractOwner, api DatabaseConfig, client *http.Client, cert *x509.Certificate, first, second, a, b, actor, inc string, intent clientLossIntent, process *exec.Cmd, startAPI func(int) (string, *exec.Cmd)) int64 {
	t.Helper()
	client.Transport.(*http.Transport).MaxIdleConnsPerHost = 16
	var targets []contentTarget
	for i, p := range []string{a, b} {
		body := bytes.Repeat([]byte{byte(i + 1)}, 8192)
		x := contentTarget{project: p, id: oracleBlobID(body), key: strings.Repeat("4", 32), inc: inc, body: body, expiry: time.Now().Unix() + 45}
		x.response = uploadRequest(t, client, first, p, x.id, x.key, inc, x.expiry, body, 200).body
		targets = append(targets, x)
	}
	// Both write lanes target project A. Each key owns one slot until drain.
	targets[0].acknowledgments = make([]writeAck, arrivalCount/500)
	// After the seeds, the first client-loss probe adds exactly one
	// project A blob. Both subsequent probes target project B.
	projectA := intent
	baseUsage := projectA.usage(t, ctx, db) + 8192
	results := make([]arrivalResult, arrivalCount)
	start := time.Now()
	ctx, stop := context.WithCancel(ctx)
	var group sync.WaitGroup
	defer func() { stop(); group.Wait() }()
	// Bounded sender lanes, one in flight per lane. A late response delays the
	// next request on that lane, but never resets its scheduled start or drops it.
	survivor := make([]bool, arrivalCount)
	var attempts [32]int
	var routes [32]laneHandoff
	var ready atomic.Value
	ready.Store("")
	for lane := range routes {
		group.Go(func() {
			target := targets[(lane/2)%2]
			for i := lane; i < arrivalCount; i += 32 {
				at := start.Add(scheduledOffset(i))
				if ctx.Err() != nil {
					return
				}
				time.Sleep(time.Until(at))
				lag := time.Since(at)
				outcome := routes[lane].send(start, i, first, second, ready.Load().(string), func(address string) string {
					attempts[lane]++
					survivor[i] = address == first
					outcome := target.request(client, address, liveOperation(i))
					if strings.HasPrefix(outcome, "replay/0/") {
						role := "original"
						if address == first {
							role = "survivor"
						} else if address != second {
							role = "replacement"
						}
						return fmt.Sprintf("%s/%s/%d", outcome, role, i)
					}
					return outcome
				})
				results[i] = arrivalResult{time.Since(at), lag, outcome}
			}
		})
	}
	time.Sleep(time.Until(start.Add(10 * time.Second)))
	probeStart := time.Since(start)
	peak := qualifyClientLoss(t, ctx, db, intent, second, actor, false)
	probeEnd := time.Since(start)
	time.Sleep(time.Until(start.Add(20 * time.Second)))
	intent.Project = b
	waitStart := time.Since(start)
	peak += qualifyClientLoss(t, ctx, db, intent, second, actor, true)
	waitEnd := time.Since(start)
	time.Sleep(time.Until(start.Add(35 * time.Second)))
	restored := restoreDuringLoad(t, ctx, db, cfg, owner, api, cert, actor, a, start)
	time.Sleep(time.Until(start.Add(65 * time.Second)))
	intent.Endpoint = second
	killed, recovered, replacement := qualifyAPILoss(t, ctx, db, intent, actor, process, startAPI, client, targets)
	ready.Store(replacement)
	group.Wait()
	logSteadyTiming(t, results)
	verifyHandoffs(t, routes[:], attempts[:], killed.Sub(start), recovered.Sub(start))
	var overlap, waitOverlap, apiOverlap int
	for i, result := range results {
		completed := scheduledOffset(i) + result.latency
		if survivor[i] && i >= 45000 && scheduledOffset(i) >= killed.Sub(start) && completed <= recovered.Sub(start) {
			apiOverlap++
		}
		if completed >= waitStart && completed <= waitEnd {
			waitOverlap++
		}
		if completed >= probeStart && completed <= probeEnd {
			overlap++
		}
	}
	if overlap == 0 || waitOverlap == 0 || waitEnd >= 30*time.Second {
		t.Fatal("client loss did not overlap steady traffic")
	}
	if apiOverlap == 0 || recovered.Sub(start) >= 90*time.Second {
		t.Fatal("no traffic during API recovery")
	}
	t.Logf("survivor completions during API recovery: %d", apiOverlap)
	verifyScheduledReplays(t, ctx, db, client, first, replacement, targets[0], restored)
	verifyScheduledWrites(t, client, first, second, replacement, targets[0])
	verifySnapshotCut(t, restored, results, targets[0].acknowledgments)
	verifySnapshotContent(t, restored, baseUsage, projectA.usage(t, ctx, db), client, first, replacement, targets[0])
	verifyLiveRevocation(t, ctx, db, client, first, replacement, actor, targets[0], targets[1])
	t.Logf("scheduled completions during quota wait probe: %d", waitOverlap)
	t.Logf("scheduled completions during client loss: %d", overlap)
	checkWindow(t, results[:15000], 0)
	checkWindow(t, results[15000:45000], 15000)
	checkWindow(t, results[45000:], 45000)
	var live int
	if err := db.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE principal_id=$1 AND status=200", actor).Scan(&live); err != nil || live != 126 || live <= restored.total {
		t.Fatal("snapshot cut or final durable write count", restored.total, live, err)
	}
	if !t.Failed() {
		t.Logf("all 60000 scheduled responses verified, snapshot receipts %d, final receipts %d", restored.total, live)
	}
	return peak
}
