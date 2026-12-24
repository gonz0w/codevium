// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

func TestPostgresLoadRecoveryAPI(t *testing.T) { runPostgresContract(t, workerLoadRecovery) }

// The parent lab alone has access to Podman. Bind destructive testing to
// the recorded immutable container, its label and the dedicated data volume.
func ownedCrashTarget(t *testing.T, ctx context.Context) string {
	t.Helper()
	var owner struct {
		Name, Token, Volume, Directory string
		ID                             string `json:"container_id"`
	}
	raw, e := os.ReadFile("owner.json")
	if e != nil || json.Unmarshal(raw, &owner) != nil || !source.ValidID(owner.ID, 64) || !source.ValidID(owner.Token, 16) ||
		owner.Name != "codevium-b02-"+owner.Token || owner.Directory != "/var/tmp/"+owner.Name || owner.Volume != owner.Name+"-data" ||
		os.Getenv("CODEVIUM_TEST_SERVER_LAB") != "owned-linux-arm64" {
		t.Fatal("invalid crash target")
	}
	var list []struct {
		ID     string `json:"Id"`
		Name   string
		Config struct{ Labels map[string]string }
		State  struct{ Running bool }
		Mounts []struct{ Name, Destination string }
	}
	raw, e = exec.CommandContext(ctx, "podman", "container", "inspect", owner.ID).Output()
	if e != nil || json.Unmarshal(raw, &list) != nil || len(list) != 1 || list[0].ID != owner.ID || list[0].Name != owner.Name || !list[0].State.Running || list[0].Config.Labels["io.codevium.b02.owner"] != owner.Token {
		t.Fatal("unconfirmed crash target")
	}
	for _, m := range list[0].Mounts {
		if m.Name == owner.Volume && m.Destination == "/var/lib/postgresql" {
			return owner.ID
		}
	}
	t.Fatal("unconfirmed database volume")
	return ""
}

func dbCommand(t *testing.T, ctx context.Context, args ...string) string {
	t.Helper()
	command := "podman"
	if args[0] == "system-restart" {
		command = "systemd-run"
		args = []string{"--user", "--scope", "--quiet", "podman", "start", args[1]}
	}
	out, e := exec.CommandContext(ctx, command, args...).Output()
	if e != nil {
		t.Fatal("database fixture command", args[0], e)
	}
	return strings.TrimSpace(string(out))
}

type committedState struct {
	Count         int
	Hash          string
	Active, Ready int
}

func readCommittedState(t *testing.T, ctx context.Context, db *pgx.Conn) committedState {
	t.Helper()
	var s committedState
	err := db.QueryRow(ctx, `SELECT count(*),encode(sha256(convert_to(string_agg(to_jsonb(r)::text,E'\n' ORDER BY project_id,principal_id,request_id),'UTF8')),'hex'),
 (SELECT sum(active) FROM codevium.project_queue),(SELECT sum(ready) FROM codevium.project_queue)
 FROM codevium.requests r WHERE status=200`).Scan(&s.Count, &s.Hash, &s.Active, &s.Ready)
	if err != nil || s.Count < queueSize || !source.ValidID(s.Hash, 64) || s.Active < 2 || s.Ready == 0 {
		t.Fatal("expected active queue and committed requests", s, err)
	}
	return s
}

// Stop the primary with a real API transaction blocked on quota and a
// partially drained backlog. Keep reading an acknowledged receipt across
// the outage, then check the full committed request set before resuming.
func (q *saturatedQueue) crashDatabase(t *testing.T, ctx context.Context, db *pgx.Conn, l *workerLane) *pgx.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	id := ownedCrashTarget(t, ctx)
	cfg := db.Config()
	before := readCommittedState(t, ctx, db)
	var boot time.Time
	if err := db.QueryRow(ctx, "SELECT pg_postmaster_start_time()").Scan(&boot); err != nil {
		t.Fatal(err)
	}
	// A new cgroup starts with the container. Preserve the first peak too.
	peak, e := strconv.ParseInt(dbCommand(t, ctx, "exec", id, "cat", "/sys/fs/cgroup/memory.peak"), 10, 64)
	events := dbCommand(t, ctx, "exec", id, "cat", "/sys/fs/cgroup/memory.events")
	if e != nil || peak <= 0 || peak > 8<<30 || !strings.Contains("\n"+events+"\n", "\noom_kill 0\n") {
		t.Fatal("pre-crash database memory", peak, e)
	}
	runner := l.runners[1]
	client, e := runner.client()
	if e != nil {
		t.Fatal(e)
	}
	defer client.CloseIdleConnections()
	project, key := loadProject(49), turnID(1800002)
	body := bytes.Repeat([]byte{0x6b}, artifactSize)
	blob := fixtureID("blob", body)
	expires := time.Now().Unix() + 55
	locker, e := pgx.ConnectConfig(ctx, cfg)
	if e != nil {
		t.Fatal("lock connection unavailable")
	}
	defer locker.Close(context.Background())
	lock, e := locker.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer rollback(lock)
	var one int
	if e = lock.QueryRow(ctx, "SELECT 1 FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE", project).Scan(&one); e != nil {
		t.Fatal(e)
	}

	// Receipt reads are safe to repeat. Every attempt is included in the
	// rate/call census, even during the interval of complete unavailability.
	lookup := func(endpoint string) bool {
		raw, tr, err := laneCall(l.submitter, endpoint, "/v1/projects/"+loadProject(queueFirst)+"/receipts/"+turnID(1500000+queueFirst), nil, 65536)
		q.recordProbe(tr)
		if tr.Code == http.StatusServiceUnavailable {
			return false
		}
		var receipt receiptQuery
		if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.State != "committed" || receipt.RequestID != turnID(1500000+queueFirst) || receipt.Status == nil || *receipt.Status != 200 || !bytes.Equal(receipt.Response, q.firstReceipt) {
			t.Fatal("receipt changed during outage", err, tr.Code)
		}
		return true
	}
	for _, addr := range l.config.Endpoints {
		if !lookup(addr) {
			t.Fatal("no baseline receipt")
		}
	}
	upload := func() uploadResult {
		return sendUpload(client, l.config.Endpoints[1], project, blob, key, runner.Incarnation, expires, body)
	}
	stopReads := q.readAcrossLoss(t, ctx, l)
	defer stopReads()
	pending := make(chan uploadResult, 1)
	began := time.Now()
	go func() { pending <- upload() }()
	for {
		var blocked bool
		if e = db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='codevium_api'
 AND $1::int=ANY(pg_blocking_pids(pid)) AND state='active' AND query LIKE '%project_usage%')`, int32(locker.PgConn().PID())).Scan(&blocked); e != nil {
			t.Fatal(e)
		}
		if blocked {
			break
		}
		if time.Since(began) > 2*time.Second {
			t.Fatal("upload never blocked")
		}
		time.Sleep(3 * time.Millisecond)
	}
	start := time.Now()
	dbCommand(t, ctx, "kill", "--signal", "KILL", id)
	if dbCommand(t, ctx, "container", "inspect", "--format", "{{.State.ExitCode}}", id) != "137" || db.Ping(ctx) == nil {
		t.Fatal("database loss unconfirmed")
	}
	reply := <-pending
	q.recordProbe(laneTransfer{"upload", began.UnixNano(), time.Since(began), len(body), len(reply.body), reply.status})
	if reply.err != nil || reply.status != http.StatusServiceUnavailable {
		t.Fatal("unexpected interrupted upload", reply.err, reply.status)
	}
	for _, addr := range l.config.Endpoints {
		if lookup(addr) {
			t.Fatal("receipt served with database offline")
		}
	}
	// Run the database monitor outside the test service. Otherwise
	// KillMode=control-group can retire it before the host samples the
	// post-restart memory counters. The owned container keeps its timer.
	dbCommand(t, ctx, "system-restart", id)
	var fresh *pgx.Conn
	for ctx.Err() == nil {
		fresh, e = pgx.ConnectConfig(ctx, cfg)
		if e == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if fresh == nil {
		t.Fatal("database never reconnected")
	}
	t.Cleanup(func() { _ = fresh.Close(context.Background()) })
	var restart time.Time
	if e = fresh.QueryRow(ctx, "SELECT pg_postmaster_start_time()").Scan(&restart); e != nil || !restart.After(boot) || ownedCrashTarget(t, ctx) != id {
		t.Fatal("no fresh postmaster", e)
	}
	if after := readCommittedState(t, ctx, fresh); after != before {
		t.Fatal("committed state changed", before, after)
	}
	for _, addr := range l.config.Endpoints {
		for !lookup(addr) {
			if ctx.Err() != nil {
				t.Fatal("receipt deadline")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	// Unknown on the wire alone is insufficient. The original transaction
	// died with the old postmaster. Check both request and blob absence.
	var effects int
	if e = fresh.QueryRow(ctx, `SELECT (SELECT count(*) FROM codevium.requests WHERE request_id=$1)+(SELECT count(*) FROM codevium.blobs WHERE project_id=$2 AND id=$3)`, key, project, blob).Scan(&effects); e != nil || effects != 0 {
		t.Fatal("interrupted effects", effects, e)
	}
	state, e := resolveFixtureUpload(runner, l.config.Endpoints[0], project, key, body, q.recordProbe)
	if e != nil || state != "unknown" {
		t.Fatal("expected unknown receipt", state, e)
	}
	began = time.Now()
	replay := upload()
	q.recordProbe(laneTransfer{"upload", began.UnixNano(), time.Since(began), len(body), len(replay.body), replay.status})
	if replay.err != nil || replay.status != 200 || replay.replayed != "false" || replay.incarnation != runner.Incarnation {
		t.Fatal("same-key upload failed", replay.err, replay.status)
	}
	state, e = resolveFixtureUpload(runner, l.config.Endpoints[0], project, key, body, q.recordProbe)
	if e != nil || state != "committed" || ctx.Err() != nil {
		t.Fatal("no recovered write", state, e)
	}
	if _, e = fresh.Exec(ctx, fleetSQL); e != nil {
		t.Fatal("rebuild observer project list", e)
	}
	t.Logf("PostgreSQL SIGKILL active %d ready %d committed %d digest %s pre-crash peak %d oom_kill 0, interrupted PUT 503 both APIs 503, rollback verified same-key committed RTO ms %d", before.Active, before.Ready, before.Count, before.Hash, peak, time.Since(start).Milliseconds())
	return fresh
}

func (q *saturatedQueue) recordProbe(tr laneTransfer) {
	q.probes = append(q.probes, tr)
	q.faultCalls++
}

// Interleave a separate 10 Hz stream of authenticated receipt reads with
// the blocked mutation, crash and restart. Join before inspecting samples.
func (q *saturatedQueue) readAcrossLoss(t *testing.T, ctx context.Context, l *workerLane) func() {
	t.Helper()
	ctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	var probes []laneTransfer
	var invalid bool
	go func() {
		defer close(done)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		key := turnID(1500000 + queueFirst)
		route := "/v1/projects/" + loadProject(queueFirst) + "/receipts/" + key
		for i := 0; ; i++ {
			raw, tr, err := laneCall(l.submitter, l.config.Endpoints[i%2], route, nil, 65536)
			probes = append(probes, tr)
			var receipt receiptQuery
			if tr.Code != http.StatusServiceUnavailable && (err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.State != "committed" || receipt.RequestID != key || receipt.Status == nil || *receipt.Status != 200 || !bytes.Equal(receipt.Response, q.firstReceipt)) {
				invalid = true
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	return sync.OnceFunc(func() {
		stop()
		<-done
		ok, offline := 0, 0
		for _, tr := range probes {
			q.recordProbe(tr)
			if tr.Code == http.StatusOK {
				ok++
			} else if tr.Code == http.StatusServiceUnavailable {
				offline++
			}
		}
		if invalid || ok == 0 || offline == 0 || ok+offline != len(probes) {
			t.Error("unexpected recovery read stream", ok, offline, len(probes))
		}
		t.Logf("recovery receipt stream exact %d unavailable %d total %d", ok, offline, len(probes))
	})
}
