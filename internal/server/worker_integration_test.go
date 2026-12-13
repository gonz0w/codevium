// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

// Requires the owned, disposable contract cluster. PostgreSQL, RLS, mTLS,
// lost COMMIT and API replacement are real. No guest or monitor is executed.
func TestPostgresWorkerRecoveryAPI(t *testing.T) {
	runPostgresContract(t, workerRecovery)
}

// Only the isolated install fixture grants these actions. Project C is
// intentionally inaccessible to the other agent. No runtime route is added.
func installWorkerFixture(reg *securityRegistry, project, runner string) {
	actions := []string{"checkpoint", "claim", "content:read", "heartbeat", workerArtifactAction, workerEnqueueAction, workerExecuteAction}
	for i := range reg.Principals {
		p := &reg.Principals[i]
		if p.PrincipalID == runner {
			p.Class = "runner"
		}
		if p.ControllerCharter != nil {
			all := slices.Concat(p.ControllerCharter.ProjectActions, actions)
			slices.Sort(all)
			p.ControllerCharter.ProjectActions = slices.Compact(all)
		}
	}
	for i := range reg.Projects {
		if reg.Projects[i].ID == project {
			reg.Projects[i].Charter.Actions = actions
		}
	}
	for i := range reg.Memberships {
		m := &reg.Memberships[i]
		if m.ProjectID == project {
			m.Actions = []string{workerEnqueueAction}
			if m.PrincipalID == runner {
				m.Actions = []string{"checkpoint", "claim", "content:read", "heartbeat", workerArtifactAction, workerExecuteAction}
			}
		}
	}
}

// Reuse only the literal inputs and guest frame codec from the supervisor
// fixture. No scripted transaction or authority decision participates.
type contractSupervisor struct {
	*supervisorFixture
	db *pgx.Conn
}

func (s contractSupervisor) Start(ctx context.Context, j worker.Job, p worker.Profile, l worker.Launch) (worker.Guest, error) {
	var state string
	if s.active != 0 || j != s.b.job || p.ID() != j.ProfileID || s.db.QueryRow(ctx, "SELECT state FROM codevium.worker_allocations WHERE project_id=$1 AND id=$2", j.ProjectID, j.ID).Scan(&state) != nil || state != l.Phase+"-starting" {
		s.t.Fatal("guest handoff without a committed original start intent")
	}
	s.deadline, _ = ctx.Deadline()
	s.active++
	s.events = append(s.events, "start "+l.Phase)
	return &supervisorGuest{f: s.supervisorFixture, name: l.Name, phase: l.Phase, ctx: ctx}, nil
}

func (s contractSupervisor) Complete(context.Context, worker.Job, worker.Profile, worker.Result) error {
	s.t.Fatal("unacknowledged finish released simulated physical custody")
	return worker.ErrUnknown
}

func workerRecoveryContract(t *testing.T, ctx context.Context, db *pgx.Conn, sql func(string, ...any), cfg DatabaseConfig, pgCert, pgKey []byte, nonce, inc string, controller, runner tls.Certificate, leaf *x509.Certificate, other tls.Certificate, second string, original *exec.Cmd, startAPI func(int) (string, *exec.Cmd)) {
	t.Helper()
	const project = "cccccccccccccccccccccccccccccccc"
	f := supervisorFiles(t, "first-go-service")
	// Opaque custody data only. The output of #97 must never execute on this host.
	artifact, err := security.ReadPrivate("artifact", 6<<20)
	digest := sha256.Sum256(artifact)
	if err != nil || len(artifact) != 5800106 || hex.EncodeToString(digest[:]) != "4ed94a9abe4a435b149beb4147b3b80188b788f699713918dc8526f2225e63d5" {
		t.Fatal("expected measured Go 1.27.5 artifact")
	}
	f.v.body = artifact
	f.v.a.BlobID = source.ID("blob", artifact)
	f.v.p.Limits.ArtifactBytes = 6 << 20
	p, h := f.v.p, f.b.host
	cfg.User = "codevium_worker_login"
	cfg.Password = rand.Text()
	var passwordSQL string
	if db.QueryRow(ctx, "SELECT format('ALTER ROLE codevium_worker_login PASSWORD %L VALID UNTIL %L',$1::text,(clock_timestamp()+interval '10 minutes')::text)", cfg.Password).Scan(&passwordSQL) != nil {
		t.Fatal("fixture credential unavailable")
	}
	sql("CREATE ROLE codevium_worker_login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; GRANT codevium_worker TO codevium_worker_login WITH INHERIT FALSE, SET TRUE")
	sql(passwordSQL)
	// Seed an immutable source revision and one fixture-only facility. Enqueue,
	// claim, execution, history, receipts and accounting use application code.
	sql("INSERT INTO codevium.worker_facilities(id,profile_id) VALUES($1,$2)", h.Facility, p.ID())
	task, objective, jobID := f.b.job.TaskID, f.b.job.ObjectiveID, strings.Repeat("d", 32)
	tree, _ := source.Canonical(f.tree)
	for id, body := range f.blobs {
		sql("INSERT INTO codevium.blobs VALUES($1,$2,$3,$4)", project, id, body, len(body))
	}
	sql("INSERT INTO codevium.trees VALUES($1,$2,$3)", project, f.v.f.treeID, tree)
	for _, entry := range f.tree {
		sql("INSERT INTO codevium.tree_entries VALUES($1,$2,$3,$4,$5,$6)", project, f.v.f.treeID, entry.Path, entry.Kind, entry.Mode, entry.Blob)
	}
	sql("INSERT INTO codevium.objectives(project_id,id,version,state,charter_id,budget_limit,deadline) SELECT project_id,$2,1,'running',charter_id,100,clock_timestamp()+interval '5 minutes' FROM codevium.project_authority WHERE project_id=$1", project, objective)
	sql("INSERT INTO codevium.changes VALUES($1,$2,$3,'worker fixture')", project, strings.Repeat("e", 32), objective)
	sql("INSERT INTO codevium.revisions VALUES($1,$2,$3,$4,NULL,$5)", project, f.v.f.revisionID, strings.Repeat("e", 32), f.v.f.treeID, f.v.f.revision)
	port, drop, observed := commitBridgeTarget(t, ctx, cfg, pgCert, pgKey, "INSERT INTO codevium.requests(project_id,principal_id,action,request_id,body_digest,response,status)")
	bridged := cfg
	bridged.Port = port
	w, err := OpenWorker(ctx, bridged, nonce)
	if err != nil {
		t.Fatal("open worker", err)
	}
	defer w.Close()
	certs := []*x509.Certificate{leaf}
	ctrl, err := x509.ParseCertificate(controller.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	cp := revisionCheckpoint{Schema: "codevium.checkpoint/v1", Role: "build", Context: json.RawMessage(`{}`), Grant: charter{Actions: []string{"checkpoint", "claim", "heartbeat", workerArtifactAction, workerExecuteAction}, Paths: []string{"."}, Budget: 1, Deadline: time.Now().Unix() + 120}, Reads: []source.Read{}}
	payload, _ := source.Canonical(workerEnqueuePayload{Checkpoint: cp, Kind: "build"})
	command := wire.Command{Schema: "codevium.commands/v1", Action: workerEnqueueAction, RequestID: strings.Repeat("a", 32), Incarnation: &inc, ObjectiveID: &objective, TaskID: &task, BaseRevision: &f.v.f.revisionID, ExpectedVersion: 1, ExpiresUnix: time.Now().Unix() + 45, Payload: payload}
	if _, _, replay, err := w.workflowCommand(ctx, []*x509.Certificate{ctrl}, project, command, internalWorker); err != nil || replay {
		t.Fatal("enqueue", err)
	}
	command.Action = "claim"
	command.RequestID = strings.Repeat("b", 32)
	command.Payload = json.RawMessage(`{}`)
	packet, err := w.prepareWorkerDispatch(ctx, certs, project, jobID, command, p)
	if err != nil {
		t.Fatal("claim and prepare", err)
	}
	j := packet.Job
	f.b.job = j
	f.b.profile = p
	f.v.a.Job = j
	if j.TreeID != f.v.f.treeID || j.RevisionID != f.v.f.revisionID || j.Epoch != 1 {
		t.Fatal("prepared source differs")
	}
	if _, err := w.prepareWorkerDispatch(ctx, certs, project, jobID, command, p); !errors.Is(err, worker.ErrUnknown) {
		t.Fatal("replayed claim dispatched again", err)
	}
	// This fixture is restricted to Linux and Darwin. Check that the actual
	// FreeBSD constructor refuses a valid job here before any allocation.
	unavailable, empty, cause := w.runPreparedFreeBSDWorker(ctx, certs, packet, p, h, f.oracle())
	if !errors.Is(cause, worker.ErrUnavailable) || unavailable.Outcome != "unknown" || unavailable.JobDigest != j.Digest() || empty.Allocation != nil || len(f.events) != 0 {
		t.Fatal("unsupported host selected a native effect")
	}
	drop.Store(true)
	result, snap, err := w.runPreparedWorker(ctx, certs, packet, p, h, contractSupervisor{f, db}, f.oracle())
	if !errors.Is(err, worker.ErrUnknown) || result.Outcome != "unknown" || !snap.AllocationAcknowledgmentUnknown || len(snap.Retirements) != 2 || snap.OriginalArtifactRequest == nil || !slices.Equal(f.events, []string{"start build", "retire build", "start test", "external oracle", "retire test"}) {
		t.Fatal("expected lost finish and retained original work", err, result.Outcome, f.events)
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("backend COMMIT not observed")
	}
	w.Close()
	var charged int64
	if err := db.QueryRow(ctx, "SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1", project).Scan(&charged); err != nil || charged < int64(len(artifact)) {
		t.Fatal("artifact not charged", err)
	}
	if err := killContractAPI(original); err != nil {
		t.Fatal(err)
	}
	_ = original.Wait()
	replacement, _ := startAPI(3)
	fresh, err := OpenWorker(ctx, cfg, nonce)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	got, err := fresh.observeWorker(ctx, certs, j, p, h.Facility)
	if err != nil || got.Allocation.State != "complete" || got.Allocation.ArtifactRequest != h.ArtifactRequest || got.Allocation.Result.Outcome != "passed" || len(got.History) != 6 {
		t.Fatal("original allocation not recovered", err)
	}
	for _, address := range []string{second, replacement} {
		c, err := serverclient.New(address, cfg.RootCA, runner)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		r, err := c.WorkerResult(ctx, project, jobID, j.Digest(), p.ID())
		if err != nil || r.ArtifactRequestID != h.ArtifactRequest || r.Observation != got.Allocation.Result {
			t.Fatal("result receipt differs", err)
		}
		a, err := c.WorkerArtifact(ctx, project, r.ArtifactRequestID, j.Digest(), p.ID())
		if err != nil || a.ReceiptID != r.Observation.ArtifactReceipt || !bytes.Equal(a.Bytes, artifact) {
			t.Fatal("custody readback differs", err)
		}
		if _, err = c.WorkerResult(ctx, project, jobID, strings.Repeat("0", 64), p.ID()); err == nil {
			t.Fatal("wrong job digest accepted")
		}
	}
	denied, err := serverclient.New(replacement, cfg.RootCA, other)
	if err != nil {
		t.Fatal(err)
	}
	defer denied.Close()
	if _, err = denied.WorkerResult(ctx, project, jobID, j.Digest(), p.ID()); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatal("expected denial of foreign result", err)
	}
	// A stale runner may neither reuse the prior job nor read a new project.
	stale := j
	stale.Epoch++
	if invalid, err := fresh.observeWorker(ctx, certs, stale, p, h.Facility); err == nil || invalid.Allocation.Job.ID != "" {
		t.Fatal("stale epoch recovered as current")
	}
	var clean bool
	err = db.QueryRow(ctx, `SELECT (SELECT used_bytes=$5 AND reserved_bytes=0 FROM codevium.project_usage WHERE project_id=$1) AND
        (SELECT count(*)=1 FROM codevium.worker_allocations WHERE project_id=$1) AND
        (SELECT count(*)=6 FROM codevium.worker_transitions WHERE project_id=$1) AND
        (SELECT count(*)=2 FROM codevium.requests WHERE project_id=$1 AND action IN ('worker:artifact','worker:execute')) AND
        (SELECT count(*)=1 FROM codevium.blobs WHERE project_id=$1 AND id=$2) AND
        (SELECT active=0 AND ready=0 FROM codevium.project_queue WHERE project_id=$1) AND
        (SELECT project_id IS NULL AND allocation_id IS NULL FROM codevium.worker_facilities WHERE id=$3) AND
        (SELECT state='complete' AND owner_epoch=1 FROM codevium.tasks WHERE project_id=$1 AND id=$4)`, project, f.v.a.BlobID, h.Facility, task, charged).Scan(&clean)
	if err != nil || !clean {
		t.Fatal("duplicate effects or leaked SQL capacity", err)
	}
	t.Log("one original job, six transitions, lost finish COMMIT reply, fresh worker pool and replacement API recovered 5800106 identical bytes over mTLS; intercepted guest and oracle only")
}
