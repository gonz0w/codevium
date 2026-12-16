// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/gob"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/jackc/pgx/v5"
)

type workerLane struct {
	saturation bool
	runners    [4]laneConfig
	stop       [4]func()
	database   DatabaseConfig
	nonce      string
	submitter  *http.Client
	hotReady   [2]chan struct{}
	config     agentConfig
	signing    ed25519.PrivateKey
	verifier   *http.Client
	policy     string
	controller [4]struct {
		pid   int
		send  *gob.Encoder
		slots chan struct{}
	}
	results [capacityJob + 32]chan laneBuild
}

type governedRecord struct {
	laneBuild
	laneReply
	Values            [8]int
	Prior, Base, Tree string
	Members           []string
	Wall, Lag         time.Duration
}

func (l *workerLane) setup(t *testing.T, ctx context.Context, db *pgx.Conn, ca *x509.Certificate, key *ecdsa.PrivateKey, cfg agentConfig) {
	t.Helper()
	l.config = cfg
	l.policy = fixtureID("policy", cfg.Grant)
	public, secret, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	l.signing = secret
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	cache := t.TempDir()
	// Precompile only the trusted fixture's standard library outside capacity.
	warm := buildFixture(2999)
	if _, _, e := compileFixture(ctx, warm, warm.download(), cache); e != nil {
		t.Fatal(e)
	}
	for i := range l.hotReady {
		l.hotReady[i] = make(chan struct{})
	}
	for i := range 6 {
		actor := turnID(60000 + i)
		_, cert, pem, priv := labLeaf(t, ca, key, actor, "", 40*time.Minute)
		config := laneConfig{Root: ca.Raw, Cert: pem, Key: priv, Endpoints: cfg.Endpoints, Incarnation: cfg.Incarnation, Cache: cache}
		class, actions := "runner", []string{"claim", "content:read", "content:write", workerExecuteAction}
		var controllerCharter []byte
		if i == 5 {
			class = "controller"
			actions = []string{workerEnqueueAction}
			controllerCharter = cfg.Grant
		}
		var pub []byte
		if i == 4 {
			class = "verifier"
			actions = []string{"content:read", "publish-evidence"}
			pub = public
		}
		if _, e = db.Exec(ctx, `INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after,evidence_key,controller_charter)
 VALUES($1,$2,$3,$4,1,false,$5,$6,$7)`, actor, class, security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter, pub, controllerCharter); e != nil {
			t.Fatal(e)
		}
		if _, e = db.Exec(ctx, "INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) SELECT project,$1,1,false,$2 FROM fleet", actor, actions); e != nil {
			t.Fatal(e)
		}
		if i == 4 {
			if _, e = db.Exec(ctx, "INSERT INTO codevium.project_keys SELECT project,$1,1,false,$2,$3 FROM fleet", actor, cert.Raw, pub); e != nil {
				t.Fatal(e)
			}
			l.verifier, e = config.client()
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(l.verifier.CloseIdleConnections)
			continue
		}
		if i == 5 {
			l.submitter, e = config.client()
			if e != nil {
				t.Fatal(e)
			}
			t.Cleanup(l.submitter.CloseIdleConnections)
			break
		}
		config.Database, config.Nonce = l.database, l.nonce
		if l.saturation {
			l.runners[i] = config
		}
		child := &l.controller[i]
		child.slots = make(chan struct{}, 4)
		for n := i; n < len(l.results); n += 4 {
			l.results[n] = make(chan laneBuild, 1)
		}
		cmd := exec.CommandContext(ctx, self, "-test.run=^TestGovernedControllerProcess$", "-test.timeout=2120s")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"CODEVIUM_LOAD_CONTROLLER=owned", "GOMAXPROCS=4", "TMPDIR=" + cmd.Dir, "CODEVIUM_TEST_GO_BINARY=" + os.Getenv("CODEVIUM_TEST_GO_BINARY")}
		input, e := cmd.StdinPipe()
		if e != nil {
			t.Fatal(e)
		}
		output, e := cmd.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		l.stop[i] = sync.OnceFunc(func() { _ = input.Close(); _ = cmd.Wait() })
		t.Cleanup(l.stop[i])
		child.send = gob.NewEncoder(input)
		dec := gob.NewDecoder(output)
		if e = child.send.Encode(config); e != nil {
			t.Fatal(e)
		}
		if e = dec.Decode(&child.pid); e != nil || child.pid != cmd.Process.Pid {
			t.Fatal("controller setup", e)
		}
		t.Logf("controller %d pid %d slots 4", i, child.pid)
		go func() {
			for {
				var result laneBuild
				if dec.Decode(&result) != nil {
					return
				}
				if result.N < 0 || result.N >= len(l.results) || result.N%4 != i || result.PID != child.pid {
					return
				}
				l.results[result.N] <- result
			}
		}()
	}
	failed := l.run(ctx, wrongJob, time.Now(), "")
	l.log(t, failed)
	if failed.Failure != "" || failed.Evidence == "" || failed.Revision != "" {
		t.Fatal("negative control", failed.Failure)
	}
	repaired := l.run(ctx, fixedJob, time.Now(), failed.Evidence)
	l.log(t, repaired)
	if repaired.Failure != "" || repaired.Revision == "" || repaired.Base != failed.Base || repaired.Tree == failed.Tree {
		t.Fatal("repair", repaired.Failure)
	}
	t.Log("wrong value failed check3, linked repair accepted, 16 concurrent promotions yielded one winner and 15 stale responses")
	start := time.Now()
	l.window(t, ctx, capacityJob, 32, start, 400*time.Millisecond)
	elapsed := time.Since(start)
	t.Logf("capacity 32 completions in %s rate %.3f/s", elapsed, 32/elapsed.Seconds())
	if elapsed > 25600*time.Millisecond || t.Failed() {
		t.Fatal("capacity gate failed")
	}
	l.window(t, ctx, hotJob, 5, time.Now(), 0)
	if t.Failed() {
		t.Fatal("hot execution gate failed")
	}
	t.Log("four simultaneous hot-project builds and one quiet-project build verified")
}

func (l *workerLane) run(parent context.Context, n int, at time.Time, prior string) (r governedRecord) {
	r.N = n
	r.Prior = prior
	r.Values = expectedVector(n)
	defer func() { r.Wall = time.Since(at) }()
	fail := func(err any) governedRecord { r.Failure = fmt.Sprint(err); return r }
	ctx, cancel := context.WithDeadline(parent, at.Add(10*time.Second))
	defer cancel()
	c := &l.controller[n%4]
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	r.Lag = time.Since(at)
	req := laneRequest{N: n, Incarnation: l.config.Incarnation, Prior: prior}
	receipt, submission, e := laneCall(l.submitter, l.config.Endpoints[n%2], "/load/enqueue", fixtureJSON(req), 65536)
	r.Transfers = append(r.Transfers, submission)
	if e != nil {
		return fail(e)
	}
	if !validWorkflowReceipt(workerEnqueueAction, receipt, 200, turnID(1500000+n)) {
		return fail("invalid enqueue receipt")
	}
	// The two slots of the same controller get both offers, hot first.
	// Let the database decide the order only once both are durable.
	if n == hotJob || n == hotJob+4 {
		index := (n - hotJob) / 4
		close(l.hotReady[index])
		select {
		case <-l.hotReady[1-index]:
		case <-ctx.Done():
			return fail(ctx.Err())
		}
	}
	if e := c.send.Encode(req); e != nil {
		return fail(e)
	}
	select {
	case r.laneBuild = <-l.results[n]:
		r.Transfers = append([]laneTransfer{submission}, r.Transfers...)
		if len(r.Transfers) > 1 {
			r.Lag = time.Unix(0, r.Transfers[1].At).Sub(at)
		}
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	if r.Failure != "" {
		return
	}
	return l.finish(ctx, req, r)
}

// The saturation lane supplies the actual scheduler winner and epoch.
func (l *workerLane) finish(ctx context.Context, req laneRequest, r governedRecord) governedRecord {
	n := req.N
	fail := func(err any) governedRecord { r.Failure = fmt.Sprint(err); return r }
	addr := l.config.Endpoints[1-n%2]
	data, transfer, e := laneCall(l.verifier, addr, "/v1/projects/"+loadProject(n)+"/content/"+r.Blob, nil, artifactSize)
	transfer.Route = "download"
	r.Transfers = append(r.Transfers, transfer)
	if e != nil {
		return fail(e)
	}
	if fixtureID("blob", data) != r.Blob {
		return fail("artifact digest")
	}
	exe, e := unpackService(data, r.Digest)
	if e != nil {
		return fail(e)
	}
	failed, cpu, e := observeService(ctx, exe, n)
	r.CPU += cpu
	if e != nil {
		return fail(e)
	}
	if (n == wrongJob && !slices.Equal(failed, []string{"check3"})) || n != wrongJob && len(failed) > 0 {
		return fail(fmt.Sprint("unexpected check failures ", failed))
	}
	b := buildFixture(n)
	if r.Source != validation.Raw(b.download()) {
		return fail("source mismatch")
	}
	r.Base, r.Tree, r.Members = b.base.ID, b.composed.TreeID, b.composed.Members
	m, e := laneManifest(req, b, l.signing.Public().(ed25519.PublicKey))
	if e != nil {
		return fail(e)
	}
	cid := fixtureID("composition", fixtureJSON(b.composed))
	pred := validation.Expected(m, b.composed, cid, r.Blob, validation.Raw(data), l.policy, 1, 1, 1, time.Now().Unix())
	pred.Passed, pred.Failures = len(failed) == 0, failed
	req.Proof, e = validation.Sign(pred, l.signing)
	if e != nil {
		return fail(e)
	}
	if req.Epoch == 2 {
		stale := req
		stale.Epoch = 1
		_, tr, _ := laneCall(l.verifier, addr, "/load/promote", fixtureJSON(stale), 4096)
		r.Transfers = append(r.Transfers, tr)
		if tr.Code != 409 {
			return fail("stale epoch result accepted")
		}
	}
	// Race the same version and signed composition on both independent APIs.
	count := 1
	if n == fixedJob {
		count = 16
	}
	var group sync.WaitGroup
	replies := make([][]byte, count)
	attempts := make([]laneTransfer, count)
	errs := make([]error, count)
	gate := make(chan struct{})
	for i := range count {
		group.Go(func() {
			<-gate
			replies[i], attempts[i], errs[i] = laneCall(l.verifier, l.config.Endpoints[(n+i)%2], "/load/promote", fixtureJSON(req), 4096)
		})
	}
	close(gate)
	group.Wait()
	r.Transfers = append(r.Transfers, attempts...)
	wins := 0
	for i, a := range attempts {
		if a.Code == 409 && count == 16 {
			continue
		}
		if errs[i] != nil {
			return fail(errs[i])
		}
		if e = source.DecodeCanonical(replies[i], &r.laneReply); e != nil {
			return fail(e)
		}
		wins++
	}
	if wins != 1 || r.Evidence != fixtureID("evidence", fixtureJSON(req.Proof)) || r.Job.Composition != cid || r.Job.Manifest != m.ID() {
		return fail("promotion mismatch")
	}
	if n == wrongJob {
		return r
	}
	if !source.ValidID(r.Revision, 64) || !source.ValidID(r.Operation, 32) {
		return fail("missing promotion")
	}
	failed, cpu, e = observeService(ctx, exe, n)
	r.CPU += cpu
	if e != nil || len(failed) != 0 {
		return fail(fmt.Sprintf("delivery: %v %v", e, failed))
	}
	observe := laneRequest{N: n, Runner: req.Runner, Epoch: req.Epoch, Incarnation: req.Incarnation, Receipt: r.Operation}
	_, transfer, e = laneCall(l.verifier, addr, "/load/observe", fixtureJSON(observe), 4096)
	r.Transfers = append(r.Transfers, transfer)
	if e != nil {
		return fail(e)
	}
	return r
}

func (l *workerLane) log(t *testing.T, r governedRecord) {
	t.Logf("governed record %s", fixtureJSON(r))
	if r.Failure != "" || r.ClaimAttempts < 1 || r.ClaimAttempts > 3 || r.ClaimTime <= 0 || r.Lag < 0 || r.Wall > 10*time.Second || r.Lag > time.Second || r.CPU <= 0 || r.CPU > 12*time.Second {
		t.Error("job failed or outside budget", r.N, r.Failure, r.Wall, r.CPU, r.Lag)
	}
}

func (l *workerLane) window(t *testing.T, ctx context.Context, first, count int, start time.Time, step time.Duration) {
	var group sync.WaitGroup
	records := make([]governedRecord, count)
	defer group.Wait()
	for i := range count {
		at := start.Add(time.Duration(i) * step)
		select {
		case <-ctx.Done():
			t.Error(ctx.Err())
			return
		case <-time.After(time.Until(at)):
		}
		group.Go(func() { records[i] = l.run(ctx, first+i, at, "") })
	}
	group.Wait()
	var sent, received, requests int
	var peaks [4]int64
	var wall, cpu, latencies []time.Duration
	calls := map[int64]int{}
	peak := 0
	for _, r := range records {
		l.log(t, r)
		peaks[r.N%4] = max(peaks[r.N%4], r.Peak)
		wall = append(wall, r.Wall)
		cpu = append(cpu, r.CPU)
		if len(r.Transfers) != 6 || r.Transfers[0].Route != "/load/enqueue" || r.Transfers[1].Received != 1<<20 || r.Transfers[2].Sent != artifactSize || r.Transfers[3].Received != artifactSize {
			t.Error("invalid traffic", r.N)
		}
		for _, s := range r.Transfers {
			second := (s.At - start.UnixNano()) / int64(time.Second)
			calls[second]++
			peak = max(peak, calls[second])
			sent += s.Sent
			received += s.Received
			requests++
			latencies = append(latencies, s.Elapsed)
			if s.Code != 200 {
				t.Error("unexpected response", r.N, s)
			}
		}
	}
	slices.Sort(latencies)
	var rss int64
	for _, peak := range peaks {
		rss += peak
	}
	if slices.Min(peaks[:]) <= 0 || rss > 1<<30 {
		t.Error("worker process budget", peaks)
	}
	t.Logf("controller RSS high water bytes %v sum %d", peaks, rss)
	if peak > 64 || len(latencies) == 0 {
		t.Error("controller request rate or missing samples", peak)
		return
	}
	t.Logf("governed first %d jobs %d calls %d peak/s %d sent %d received %d HTTP p95 %s p99 %s max wall %s max build and services CPU %s", first, count, requests, peak, sent, received, latencies[len(latencies)*95/100], latencies[len(latencies)*99/100], slices.Max(wall), slices.Max(cpu))
}

func (l *workerLane) sustain(t *testing.T, ctx context.Context, start time.Time, count int) {
	l.window(t, ctx, 0, count, start, time.Second)
}

func (l *workerLane) audit(t *testing.T, ctx context.Context, db pgx.Tx, count int) {
	var accepted, observed, artifacts, projects, proofs, uploads, closed, queues int
	err := db.QueryRow(ctx, `SELECT count(*),count(o.receipt),count(DISTINCT e.artifact_id),count(DISTINCT a.project_id)
 FROM codevium.acceptances a JOIN codevium.evidence e ON e.project_id=a.project_id AND e.id=a.evidence_id
 JOIN codevium.intent_batches b ON b.project_id=a.project_id AND b.id=a.batch_id AND b.accepted_revision=a.revision_id AND b.operation_count=1
 JOIN codevium.operations o ON o.project_id=b.project_id AND o.batch_id=b.id AND o.state='reconciled' AND o.attempts=1
 JOIN codevium.blobs v ON v.project_id=a.project_id AND v.id=e.artifact_id AND v.byte_length=4194304`).Scan(&accepted, &observed, &artifacts, &projects)
	if err != nil {
		t.Fatal(err)
	}
	err = db.QueryRow(ctx, `SELECT (SELECT count(*) FROM codevium.evidence),
 (SELECT count(*) FROM codevium.requests WHERE principal_id IN (SELECT id FROM codevium.principals WHERE class='runner') AND status=200 AND action='content:write' AND response IS NOT NULL),
 (SELECT count(*) FROM codevium.tasks WHERE kind='build' AND state='complete'),
 (SELECT count(*) FROM codevium.project_queue q JOIN fleet f ON f.project=q.project_id WHERE active=10)`).Scan(&proofs, &uploads, &closed, &queues)
	if err != nil {
		t.Fatal(err)
	}
	want := count + 38
	if err := auditDispatch(ctx, db, count, l.config.Incarnation); err != nil {
		t.Fatal("worker queue census", err)
	}
	t.Logf("verified %d durable enqueue and claim pairs, 400 free slots, balanced project tickets", want+1)
	t.Log("SQL accepted observed artifacts projects evidence uploads closed balanced", accepted, observed, artifacts, projects, proofs, uploads, closed, queues)
	if accepted != want || observed != want || artifacts != want || projects < min(200, count) || proofs != want+1 || uploads != proofs || closed != proofs || queues != 200 {
		t.Error("durable delivery mismatch")
	}
	if !t.Failed() {
		t.Logf("verified %d governed deliveries across 4 controllers and 16 slots", count)
	}
}
