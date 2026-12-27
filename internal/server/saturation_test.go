// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func TestPostgresSaturationAPI(t *testing.T) { runPostgresContract(t, workerSaturation) }

type saturatedQueue struct {
	faultCalls   int64
	slots        [queueSize]int
	commands     []wire.Command
	admitted     [queueSize]laneTransfer
	probes       []laneTransfer
	firstReceipt []byte
	records      [queueSize]governedRecord
	lost         int
}

func (q *saturatedQueue) fill(t *testing.T, ctx context.Context, l *workerLane, db *pgx.Conn) {
	t.Helper()
	if _, err := db.Exec(ctx, `CREATE TABLE public.saturation_turns (ticket bigint PRIMARY KEY,project text,task text UNIQUE,runner text,at_time timestamptz);
 GRANT INSERT ON public.saturation_turns TO codevium_worker;
 CREATE FUNCTION public.record_turn() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 INSERT INTO public.saturation_turns SELECT last_ticket,NEW.project_id,NEW.id,NEW.owner,clock_timestamp() FROM codevium.project_queue WHERE project_id=NEW.project_id;
 RETURN NEW; END$$;
 CREATE TRIGGER record_turn AFTER UPDATE OF state ON codevium.tasks FOR EACH ROW WHEN (OLD.state='ready' AND NEW.state='owned') EXECUTE FUNCTION public.record_turn()`); err != nil {
		t.Fatal(err)
	}
	submit := func(n int) ([]byte, laneTransfer, error) {
		req := laneRequest{N: n, Incarnation: l.config.Incarnation}
		return laneCall(l.submitter, l.config.Endpoints[n%2], "/load/enqueue", fixtureJSON(req), 65536)
	}
	overflow := func(n int) {
		raw, call, e := submit(n)
		q.probes = append(q.probes, call)
		if e == nil || call.Code != http.StatusTooManyRequests || !bytes.Equal(raw, []byte("queue-full\n")) {
			t.Fatalf("overflow %d HTTP %d %v", n, call.Code, e)
		}
		var effects int
		if err := db.QueryRow(ctx, `SELECT (SELECT count(*) FROM codevium.requests WHERE request_id=$1)+(SELECT count(*) FROM codevium.tasks WHERE id=$2)+(SELECT count(*) FROM codevium.objectives WHERE id=$3)`, turnID(1500000+n), turnID(80000+n), turnID(70000+n)).Scan(&effects); err != nil || effects != 0 {
			t.Fatal("overflow left effects", effects, err)
		}
		t.Logf("overflow %d rejected HTTP %d queue-full zero effects", n, call.Code)
	}
	for i := range queueSize {
		if i == 100 {
			overflow(projectOverflow)
		}
		n := queueFirst + i
		o := buildOffer(n, l.config.Incarnation, 1)
		raw, call, e := submit(n)
		if e != nil || !dispatchReceipt(raw, workerEnqueueAction, turnID(1500000+n), *o.claim.TaskID, *o.claim.ObjectiveID, *o.claim.BaseRevision, "", l.config.Incarnation) {
			t.Fatal("enqueue", n, e)
		}
		if i == 0 {
			q.firstReceipt = raw
		}
		q.admitted[i] = call
		q.commands = append(q.commands, o.claim)
	}
	overflow(globalOverflow)
	var ready, projects, hot, slots int
	if err := db.QueryRow(ctx, `SELECT sum(ready),count(*),max(ready),(SELECT count(*) FROM codevium.queue_slots WHERE project_id IS NOT NULL) FROM codevium.project_queue WHERE ready>0`).Scan(&ready, &projects, &hot, &slots); err != nil || ready != queueSize || projects != 200 || hot != 100 || slots != queueSize {
		t.Fatal("admitted queue", err, ready, projects, hot, slots)
	}
	t.Logf("saturated %d jobs across %d projects, busiest %d, occupied slots %d", ready, projects, hot, slots)
}

func (q *saturatedQueue) replaceAPI(t *testing.T, ctx context.Context, l *workerLane, db *pgx.Conn, process *exec.Cmd, startAPI func(int) (string, *exec.Cmd)) {
	t.Helper()
	var backlog, owned int
	if err := db.QueryRow(ctx, `SELECT sum(ready),sum(active) FROM codevium.project_queue WHERE project_id IN (SELECT project FROM fleet)`).Scan(&backlog, &owned); err != nil || backlog <= 0 || owned < 2 {
		t.Fatal("API interruption needs live builds", backlog, owned, err)
	}
	start := time.Now()
	if err := killContractAPI(process); err != nil {
		t.Fatal(err)
	}
	_ = process.Wait()
	replacement, _ := startAPI(3)
	key := turnID(1500000 + queueFirst)
	raw, call, e := laneCall(l.submitter, replacement, "/v1/projects/"+loadProject(queueFirst)+"/receipts/"+key, nil, 65536)
	q.probes = append(q.probes, call)
	var receipt receiptQuery
	elapsed := time.Since(start)
	if e != nil || call.Code != 200 || json.Unmarshal(raw, &receipt) != nil || receipt.RequestID != key || receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || !bytes.Equal(receipt.Response, q.firstReceipt) || elapsed > 30*time.Second {
		t.Fatal("API lost committed enqueue", e, call.Code, elapsed)
	}
	l.config.Endpoints[0] = replacement
	t.Logf("API recovered original receipt in %s with %d ready and %d active", elapsed, backlog, owned)
}

func runSaturation(t *testing.T, ctx context.Context, db *pgx.Conn, ca *x509.Certificate, key *ecdsa.PrivateKey, inc, first, second string, api DatabaseConfig, nonce string, process *exec.Cmd, startAPI func(int) (string, *exec.Cmd), loss bool) {
	t.Helper()
	lane := &workerLane{saturation: true}
	if err := lane.provision(ctx, db, api, nonce); err != nil {
		t.Fatal(err)
	}
	seedLeased(t, ctx, db, ca, key, inc, first, second, arrivalCount, lane)
	for _, stop := range lane.stop {
		stop()
	}
	q := &saturatedQueue{}
	if loss {
		prepareCompilerLoss(t)
		q.deadlineProbe(t, lane.runners[1])
	}
	q.fill(t, ctx, lane, db)
	var workers [4]*batchWorker
	for i, cfg := range lane.runners {
		workers[i] = startBatchWorker(t, ctx, cfg, q.commands)
	}
	// Kill the sole claimant in this process after its transaction has returned,
	// either before compilation or after observing its live compiler.
	victim := workers[0]
	if err := victim.send.Encode(batchCommand{Pause: !loss, Interrupt: loss}); err != nil {
		t.Fatal(err)
	}
	paused, err := victim.receive(ctx)
	if err != nil || paused.Idle || paused.Request.N < queueFirst {
		t.Fatal("pause claim", err)
	}
	q.lost = paused.Request.N
	start := time.Now()
	var rss int64
	if loss {
		if len(paused.Build.Transfers) != 1 || paused.Build.Transfers[0].Received != 1<<20 {
			t.Fatal("missing interrupted source download")
		}
		q.recordProbe(paused.Build.Transfers[0])
		start, rss = interruptCompiler(t, victim)
	} else {
		rss = victim.retire(t, true)
	}
	workers[0] = startBatchWorker(t, ctx, lane.runners[0], q.commands)
	if workers[0].pid == victim.pid {
		t.Fatal("no replacement process")
	}
	if err = workers[0].send.Encode(batchCommand{Recover: q.lost, Early: true}); err != nil {
		t.Fatal(err)
	}
	if early, err := workers[0].receive(ctx); err != nil || early.Request.N != q.lost {
		t.Fatal("early replacement claim", err)
	}
	t.Logf("worker %d lost after durable claim %d, replacement %d denied before expiry", victim.pid, q.lost, workers[0].pid)
	// Issue a first wave of sixteen slots. Thereafter cap dispatch demand so
	// worker control calls stay within budget, including one-project tail work.
	drain, cancel := context.WithDeadline(ctx, time.Unix(0, q.admitted[0].At).Add(400*time.Second))
	defer cancel()
	pending, done, idle := queueSize-1, 0, 0
	recovered := false
	firstWave := true
	crashed := false
	var peakActive int
	for done < queueSize {
		if err = drain.Err(); err != nil {
			t.Fatal("queue drain", err, done)
		}
		wave := time.Now()
		var counts [4]int
		reclaim := false
		if !recovered {
			if err = db.QueryRow(drain, `SELECT lease_until<=clock_timestamp() FROM codevium.tasks WHERE project_id=$1 AND id=$2 AND state='owned' AND owner_epoch=1`, loadProject(q.lost), turnID(80000+q.lost)).Scan(&reclaim); err != nil {
				t.Fatal("lost claimant", err)
			}
			if reclaim {
				if err = workers[0].send.Encode(batchCommand{Recover: q.lost}); err != nil {
					t.Fatal(err)
				}
				counts[0]++
			}
		}
		sent := 0
		for j := range 16 {
			i := j % 4
			if sent >= pending || counts[i] >= 4 {
				continue
			}
			if err = workers[i].send.Encode(batchCommand{Runner: i, Slot: counts[i]}); err != nil {
				t.Fatal(err)
			}
			sent++
			counts[i]++
		}
		if firstWave {
			until := time.Now().Add(time.Second)
			for {
				var active int
				if err = db.QueryRow(drain, "SELECT count(*) FROM public.saturation_turns").Scan(&active); err != nil {
					t.Fatal(err)
				}
				if active >= 17 || time.Now().After(until) {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			q.replaceAPI(t, drain, lane, db, process, startAPI)
			firstWave = false
		}
		var results []batchEvent
		for i, w := range workers {
			for range counts[i] {
				ev, e := w.receive(drain)
				if e != nil {
					t.Fatal(e)
				}
				if ev.Idle {
					idle++
					continue
				}
				n := ev.Request.N
				if ev.Request.Runner != i || n < queueFirst || n >= projectOverflow || q.records[n-queueFirst].PID != 0 {
					t.Fatal("wrong or duplicate delivery", i, n)
				}
				if n == q.lost {
					if !reclaim || i != 0 || ev.Request.Epoch != 2 || recovered {
						t.Fatal("unfenced recovery")
					}
					recovered = true
				} else {
					q.slots[n-queueFirst] = ev.Slot
					pending--
				}
				q.records[n-queueFirst].laneBuild = ev.Build
				results = append(results, ev)
			}
		}
		peakActive = max(peakActive, len(results))
		if loss && !crashed && done >= 32 {
			db = q.crashDatabase(t, drain, db, lane)
			crashed = true
		}
		// Bound artifact reads even when all winners use the same API.
		reads := make(chan struct{}, 4)
		var group sync.WaitGroup
		for _, ev := range results {
			reads <- struct{}{}
			group.Go(func() {
				defer func() { <-reads }()
				n := ev.Request.N
				r := governedRecord{laneBuild: ev.Build, Values: expectedVector(n)}
				r = lane.finish(drain, ev.Request, r)
				r.Wall = time.Since(wave)
				if len(r.Transfers) > 0 {
					r.Lag = time.Unix(0, r.Transfers[0].At).Sub(time.Unix(0, q.admitted[n-queueFirst].At))
				}
				q.records[n-queueFirst] = r
			})
		}
		group.Wait()
		for _, ev := range results {
			n := ev.Request.N
			r := q.records[n-queueFirst]
			if r.Failure != "" || r.Wall > 10*time.Second || r.CPU <= 0 || r.CPU > 12*time.Second || r.Lag < 0 || r.Lag > 400*time.Second || r.Revision == "" {
				t.Fatal("job", n, r.Failure, r.Wall, r.CPU, r.Lag)
			}
			if n == q.lost {
				elapsed := time.Since(start)
				if elapsed > 60*time.Second || done == 0 {
					t.Fatal("replacement bound or no concurrent progress", elapsed, done)
				}
				t.Logf("replacement completed epoch 2 in %s after %d other deliveries, stale promotion rejected", elapsed, done)
			}
			done++
		}
		if len(results) == 0 && pending > 0 {
			t.Fatal("stalled with ready work", pending)
		}
		if done < queueSize {
			time.Sleep(max(10*time.Millisecond, time.Duration(len(results))*140*time.Millisecond-time.Since(wave)))
		}
	}
	elapsed := time.Since(time.Unix(0, q.admitted[0].At))
	if crashed != loss || !recovered || pending != 0 || elapsed > 400*time.Second || peakActive < 4 {
		t.Fatal("incomplete drain", recovered, pending, elapsed, peakActive)
	}
	for _, w := range workers {
		rss += w.retire(t, false)
	}
	if rss > 1<<30 {
		t.Fatal("worker RSS", rss)
	}
	t.Logf("drain %s from first enqueue, largest batch %d, empty selections %d, worker RSS sum %d", elapsed, peakActive, idle, rss)
	q.audit(t, ctx, db, lane)
}

func TestSaturationShape(t *testing.T) {
	var counts [200]int
	for n := queueFirst; n < projectOverflow; n++ {
		counts[queueProject(n)-1]++
	}
	if counts[0] != 100 || slices.Min(counts[:]) != 1 || slices.Max(counts[:]) != 100 || queueProject(projectOverflow) != 1 || queueProject(globalOverflow) != 200 {
		t.Fatal(fmt.Sprint(counts))
	}
}
