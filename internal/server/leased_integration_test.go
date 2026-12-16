// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/gob"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresLeasedPreflightAPI(t *testing.T) { runPostgresContract(t, leasedPreflight) }
func TestPostgresLeasedSustainedAPI(t *testing.T) { runPostgresContract(t, leasedSustained) }

func runLeasedWindow(t *testing.T, ctx context.Context, db *pgx.Conn, ca *x509.Certificate, key *ecdsa.PrivateKey, inc, first, second string, total int, combined bool, api DatabaseConfig, nonce string) tls.Certificate {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	var group sync.WaitGroup

	// Open all children before taking leases. Only an absolute shared start
	// instant crosses process boundaries. Each child then uses its monotonic clock.
	type child struct {
		cmd     *exec.Cmd
		send    *gob.Encoder
		receive *gob.Decoder
	}
	var children [agentProcesses]child
	defer func() {
		cancel()
		group.Wait()
		for _, c := range children {
			if c.cmd != nil && c.cmd.ProcessState == nil {
				_ = c.cmd.Wait()
			}
		}
	}()
	for i := range children {
		cmd := exec.CommandContext(ctx, self, "-test.run=^TestLeasedAgentProcess$", "-test.timeout=2000s")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"CODEVIUM_LOAD_SHARD=owned", "GOMAXPROCS=2", "GOMEMLIMIT=72MiB"}
		in, e := cmd.StdinPipe()
		if e != nil {
			t.Fatal(e)
		}
		out, e := cmd.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}

		children[i] = child{cmd, gob.NewEncoder(in), gob.NewDecoder(out)}
	}
	var lane *workerLane
	if combined {
		lane = &workerLane{}
		if err := lane.provision(ctx, db, api, nonce); err != nil {
			t.Fatal(err)
		}
	}
	configs := seedLeased(t, ctx, db, ca, key, inc, first, second, total, lane)
	for i, c := range children {
		if err = c.send.Encode(configs[i]); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range children {
		var pid int
		if err = c.receive.Decode(&pid); err != nil || pid != c.cmd.Process.Pid {
			t.Fatal("agent setup", i, pid, err)
		}
	}
	start := time.Now().Add(time.Second)
	if combined {
		group.Go(func() { lane.sustain(t, ctx, start, int(leasedOffset(total)/time.Second)) })
	}
	reports := make([]agentReport, agentProcesses)
	for i, c := range children {
		if err = c.send.Encode(start.UnixNano()); err != nil {
			t.Fatal(err)
		}
		group.Go(func() {
			err := c.receive.Decode(&reports[i])
			if err != nil {
				cancel()
			}
			if wait := c.cmd.Wait(); err != nil || wait != nil {
				t.Error("agent failed", i, err, wait)
			}
		})
	}
	windows := make([]databaseSample, int(leasedOffset(total)/(30*time.Second)))
	done := make(chan struct{})
	var observation sync.WaitGroup
	observation.Go(func() {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-time.After(time.Until(start)):
		}
		observeLoad(t, ctx, db, start, windows, done)
	})
	group.Wait()
	close(done)
	observation.Wait()
	if t.Failed() {
		t.FailNow()
	}
	pids := make([]int, agentProcesses)
	for i, c := range children {
		pids[i] = c.cmd.Process.Pid
	}
	checkLeasedTraffic(t, reports, pids, total)
	for i, w := range windows {
		t.Logf("database at %s samples %d peak transactions %d locked %d tick lag %s query max %s", time.Duration(i)*30*time.Second, w.samples, w.busy, w.locked, w.maxTick, w.maxSQL)
		if w.samples == 0 {
			t.Error("missing database sample", i)
		}
	}
	// Keep the traffic report even if a subsequent census fails. Bound the
	// scan of the entire run on the private observer only. Never change the
	// statement timeout of a client, sampler, or pooled server connection.
	auditStart := time.Now()
	auditCtx, stopAudit := context.WithTimeout(ctx, 75*time.Second)
	defer stopAudit()
	tx, err := db.BeginTx(auditCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal("start audit", err)
	}
	defer rollback(tx)
	if combined {
		if _, err = tx.Exec(auditCtx, "SET LOCAL statement_timeout='60s'"); err != nil {
			t.Fatal(err)
		}
	}
	checkLeasedSQL(t, auditCtx, tx, total)
	if combined {
		lane.audit(t, auditCtx, tx, int(leasedOffset(total)/time.Second))
	}
	if err = tx.Commit(auditCtx); err != nil {
		t.Fatal("end audit", err)
	}
	t.Logf("post-window read-only audit elapsed %s", time.Since(auditStart))
	cred := configs[0].Clients[0]
	pair, err := tls.X509KeyPair(cred.Cert, cred.Key)
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func checkLeasedTraffic(t *testing.T, reports []agentReport, pids []int, total int) {
	t.Helper()
	results := make([]agentObservation, total)
	shards := make([]int, total)
	var peak int64
	seen := map[int]bool{}
	for i, r := range reports {
		if r.PID <= 0 || r.PID != pids[i] || seen[r.PID] || r.Peak <= 0 {
			t.Fatal("invalid agent process", i)
		}
		seen[r.PID] = true
		peak += r.Peak
		t.Logf("agent process %d pid %d identities 250 attempts %d peak RSS bytes %d", i, r.PID, len(r.Observations), r.Peak)
		for _, sample := range r.Observations {
			j := sample.Index
			if j < 0 || j >= total || shards[j] != 0 || sample.Lag < 0 || sample.Duration < sample.Lag {
				t.Fatal("invalid or duplicate observation", j)
			}
			results[j] = sample
			shards[j] = i + 1
		}
	}
	if len(seen) != agentProcesses || peak > 1<<30 {
		t.Error("client process budget", peak)
	}
	var count, verified, hot [9]int
	failures := map[string]int{}
	leasedSchedule(total, func(id int, c scheduledCall) {
		if shards[c.index] != 1+id%agentProcesses {
			t.Fatal("wrong or missing agent", c.index)
		}
		count[c.kind]++
		if id < 100 {
			hot[c.kind]++
		}
		code := results[c.index].Code
		if code != 200 {
			failures[fmt.Sprintf("%s/%d", routeNames[c.kind], code)]++
		} else {
			verified[c.kind]++
		}
	})
	logLeasedPressure(t, results)
	for i := 0; i < total; {
		n := 15000
		if i%cycleArrivals == 15000 {
			n = 30000
		}
		end := leasedOffset(i + n)
		elapsed := make([]time.Duration, n)
		var lag, drain, active time.Duration
		within, failed := 0, 0
		for j, r := range results[i : i+n] {
			elapsed[j] = r.Duration
			lag = max(lag, r.Lag)
			active = max(active, r.Duration-r.Lag)
			finish := leasedOffset(i+j) + r.Duration
			if r.Code != 200 {
				failed++
			} else if finish <= end {
				within++
			}
			drain = max(drain, finish-end)
		}
		slices.Sort(elapsed)
		p95, p99 := elapsed[n*95/100-1], elapsed[n*99/100-1]
		t.Logf("active max at %s duration %s", leasedOffset(i), active)
		t.Logf("leased at %s scheduled %d within %d failures %d p95 %s p99 %s lag %s drain %s", leasedOffset(i), n, within, failed, p95, p99, lag, drain)
		if failed != 0 || drain > time.Minute || n == 15000 && (within < 13500 || p95 > 250*time.Millisecond || p99 > time.Second) {
			t.Error("leased window missed budget", leasedOffset(i))
		}
		i += n
	}
	t.Logf("leased routes %v scheduled %v verified %v errors %v", routeNames, count, verified, failures)
	t.Logf("hot checkpoints %d uploads %d publications %d", hot[opCheckpoint], hot[opUpload], hot[opPublish])
	seconds := int(leasedOffset(total) / time.Second)
	pubs := (total - seconds*200) / 12
	if count != [9]int{seconds * 200, 2 * pubs, pubs, 2 * pubs, pubs, 2 * pubs, 2 * pubs, pubs, pubs} || verified != count || hot[opCheckpoint] != pubs || hot[opUpload] != pubs || hot[opPublish]*2 != pubs {
		t.Error("leased mix or responses")
	}
	if !t.Failed() {
		t.Logf("verified %d leased arrivals across 8 processes, 2000 owners and 200 projects, aggregate agent peak RSS bytes %d", total, peak)
	}
}
