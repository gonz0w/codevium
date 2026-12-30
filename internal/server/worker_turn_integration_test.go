// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func TestWorkerTurnRequiresDistinctReadyIdentities(t *testing.T) {
	s := &Server{worker: true}
	fixture := dispatchFixture{Incarnation: strings.Repeat("1", 64), Expiry: time.Now().Unix() + 45}
	a, b := fixture.offers()[0], fixture.offers()[1]
	for name, change := range map[string]func(*workerOffer){
		"duplicate key":    func(o *workerOffer) { o.claim.RequestID = a.claim.RequestID },
		"duplicate task":   func(o *workerOffer) { o.claim.TaskID = a.claim.TaskID },
		"duplicate job":    func(o *workerOffer) { o.jobID = a.jobID },
		"expired owner":    func(o *workerOffer) { o.claim.WorkerEpoch = 1 },
		"missing revision": func(o *workerOffer) { o.claim.BaseRevision = nil },
		"foreign command":  func(o *workerOffer) { o.claim.Action = "checkpoint" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := b
			change(&changed)
			selected, _, err := s.claimWorkerTurn(context.Background(), nil, []workerOffer{a, changed})
			var denied *wire.Fault
			if !errors.As(err, &denied) || denied.Status != 400 || selected.project != "" {
				t.Fatal("ambiguous assignment reached authentication", err)
			}
		})
	}
	if _, _, err := s.claimWorkerTurn(context.Background(), nil, make([]workerOffer, 401)); err == nil {
		t.Fatal("over-capacity batch accepted")
	}
}

func TestPostgresResilienceAPI(t *testing.T) { runPostgresContract(t, resilienceRecovery) }

func turnID(n int) string { return fmt.Sprintf("%032x", n) }

type dispatchFixture struct {
	Database           DatabaseConfig
	Certificate        []byte
	Incarnation, Nonce string
	Expiry             int64
	PauseAfterClaim    bool
}

func (d dispatchFixture) offers() []workerOffer {
	var out []workerOffer
	f := publicationInput()
	for i := 1; i <= 200; i++ {
		n := 1
		if i <= 10 {
			n = 16
		}
		for j := 1; j <= n; j++ {
			task := turnID(j)
			out = append(out, workerOffer{turnID(i), turnID(i*100 + j + 100000), wire.Command{Schema: "codevium.commands/v1", Action: "claim", ObjectiveID: f.c.ObjectiveID, TaskID: &task, BaseRevision: &f.revisionID, RequestID: turnID(i*100 + j), ExpectedVersion: 1, Incarnation: &d.Incarnation, ExpiresUnix: d.Expiry, Payload: json.RawMessage("{}")}})
		}
	}
	return out
}

// Only the owned Linux parent starts these child test processes. The private
// connection config goes through stdin, never the command line or test log.
func TestPostgresDispatcherChild(t *testing.T) {
	if os.Getenv("CODEVIUM_TEST_DISPATCH_CHILD") != "1" || os.Getenv("CODEVIUM_TEST_SERVER_LAB") != "owned-linux-arm64" {
		t.Skip("owned lab child only")
	}
	var input dispatchFixture
	var owner contractOwner
	raw, err := os.ReadFile("owner.json")
	if err != nil || json.Unmarshal(raw, &owner) != nil || json.NewDecoder(os.Stdin).Decode(&input) != nil || input.Database.Host != "127.0.0.1" || input.Database.Port != owner.Port || input.Database.Database != "codevium" {
		t.Fatal("invalid dispatch fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	w, err := OpenWorker(ctx, input.Database, input.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	leaf, err := x509.ParseCertificate(input.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	offers := input.offers()
	if input.PauseAfterClaim {
		o, task, err := w.claimWorkerTurn(ctx, []*x509.Certificate{leaf}, []workerOffer{offers[80], offers[96]})
		if err != nil || o.project != turnID(6) || task.OwnerEpoch != 1 || task.TaskID != turnID(1) {
			t.Fatal("claim before client loss failed")
		}
		// Signal only the boundary. The parent must recover the receipt independently.
		fmt.Fprintln(os.Stdout, "owned")
		<-ctx.Done()
		t.Fatal("client loss was not injected")
	}

	count := 0
	for {
		o, task, err := w.claimWorkerTurn(ctx, []*x509.Certificate{leaf}, offers)
		if errors.Is(err, errNoWorkerTurn) {
			break
		}
		if err != nil || task.OwnerEpoch != 1 || task.Attempts != 1 || task.TaskID != *o.claim.TaskID {
			t.Fatal("dispatch failed", err)
		}
		count++
	}
	if count == 0 {
		t.Fatal("idle worker")
	}
	t.Logf("committed %d claims", count)
}

func qualifyWorkerTurns(t *testing.T, ctx context.Context, db *pgx.Conn, cfg DatabaseConfig, nonce, inc string, ca *x509.Certificate, key *ecdsa.PrivateKey, pgCert, pgKey []byte) {
	t.Helper()
	sql := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, q, args...); err != nil {
			t.Fatalf("dispatcher fixture: %T %v", err, err)
		}
	}
	cfg.User = "codevium_worker_login"
	cfg.Password = rand.Text()
	var alter string
	if db.QueryRow(ctx, "SELECT format('ALTER ROLE codevium_worker_login PASSWORD %L VALID UNTIL %L',$1::text,(clock_timestamp()+interval '10 minutes')::text)", cfg.Password).Scan(&alter) != nil {
		t.Fatal("worker credential setup")
	}
	sql("CREATE ROLE codevium_worker_login LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; GRANT codevium_worker TO codevium_worker_login WITH INHERIT FALSE, SET TRUE")
	if _, err := db.Exec(ctx, alter); err != nil {
		t.Fatal("worker credential unavailable")
	}
	var runners []*x509.Certificate
	for i := range 4 {
		actor := turnID(1001 + i)
		_, cert, _, _ := leaf(t, ca, key, actor, "")
		runners = append(runners, cert)
		sql("INSERT INTO codevium.principals(id,class,cert_sha256,certificate,credential_epoch,revoked,not_after) VALUES($1,'runner',$2,$3,1,false,$4)", actor, security.Fingerprint(cert.Raw), cert.Raw, cert.NotAfter)
	}
	// SQL seeds immutable inputs and queue depth, never claims or completions.
	f := publicationInput()
	grant := charter{Actions: []string{"claim", workerExecuteAction}, Paths: []string{"."}, Deadline: time.Now().Unix() + 300, Budget: 100}
	policy, _ := source.Canonical(grant)
	cp, _ := source.Canonical(revisionCheckpoint{Schema: "codevium.checkpoint/v1", Role: "build", Context: json.RawMessage("{}"), Grant: grant, Reads: []source.Read{}})
	sql(`CREATE TEMP TABLE fleet AS SELECT lpad(to_hex(i),32,'0') AS project, CASE WHEN i<=10 THEN 16 ELSE 1 END AS depth FROM generate_series(1,200) i;
 INSERT INTO codevium.projects SELECT project,project,'codevium.server-source/v1' FROM fleet;
 INSERT INTO codevium.project_queue(project_id,ready,active_limit) SELECT project,depth,16 FROM fleet;
 INSERT INTO codevium.project_usage(project_id,limit_bytes,used_bytes) SELECT project,536870912,0 FROM fleet`)
	sql("INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) SELECT project,id,1,false,$1 FROM fleet CROSS JOIN codevium.principals WHERE class='runner'", grant.Actions)
	sql("INSERT INTO codevium.policies SELECT project,$1,$2 FROM fleet", source.ID("policy", policy), policy)
	sql("INSERT INTO codevium.project_authority(project_id,version,policy_epoch,charter_id) SELECT project,1,1,$1 FROM fleet", source.ID("policy", policy))
	sql("INSERT INTO codevium.objectives(project_id,id,version,state,charter_id,budget_limit,deadline) SELECT project,$1,1,'running',$2,100,to_timestamp($3) FROM fleet", *f.c.ObjectiveID, source.ID("policy", policy), grant.Deadline)
	sql("INSERT INTO codevium.changes SELECT project,$1,$2,'queue fixture' FROM fleet", strings.Repeat("e", 32), *f.c.ObjectiveID)
	for id, b := range f.blobs {
		sql("INSERT INTO codevium.blobs SELECT project,$1,$2,$3 FROM fleet", id, b, len(b))
		sql("INSERT INTO codevium.trees SELECT project,$1,$2 FROM fleet", f.treeID, f.manifest)
		sql("INSERT INTO codevium.tree_entries SELECT project,$1,'file0000.go','file',420,$2 FROM fleet", f.treeID, id)
	}
	sql("INSERT INTO codevium.blobs SELECT project,$1,$2,$3 FROM fleet", source.ID("blob", cp), cp, len(cp))
	sql("UPDATE codevium.project_usage u SET used_bytes=(SELECT sum(byte_length) FROM codevium.blobs b WHERE b.project_id=u.project_id) WHERE project_id IN (SELECT project FROM fleet)")
	sql("INSERT INTO codevium.revisions SELECT project,$1,$2,$3,NULL,$4 FROM fleet", f.revisionID, strings.Repeat("e", 32), f.treeID, f.revision)
	sql(`INSERT INTO codevium.tasks(project_id,id,objective_id,kind,state,owner_epoch,version,source_revision,checkpoint_id,attempts)
 SELECT project,lpad(to_hex(j),32,'0'),$1,'build','ready',0,1,$2,$3,0 FROM fleet CROSS JOIN LATERAL generate_series(1,depth) j`, *f.c.ObjectiveID, f.revisionID, source.ID("blob", cp))
	// Lab-only observation records actual committed ticket order. Sequence gaps
	// from aborted transactions are not successful dispatch opportunities.
	sql(`UPDATE codevium.queue_slots s SET project_id=t.project_id,task_id=t.id FROM
 (SELECT project_id,id,row_number() OVER(ORDER BY project_id,id)-1 AS slot FROM codevium.tasks) t WHERE t.slot=s.slot;
 CREATE TABLE public.turns(ticket bigint PRIMARY KEY,project text);
 GRANT INSERT ON public.turns TO codevium_worker;
 CREATE FUNCTION public.observe_turn() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN
 INSERT INTO public.turns VALUES(NEW.last_ticket,NEW.project_id); RETURN NEW; END$$;
 CREATE TRIGGER observe AFTER UPDATE OF last_ticket ON codevium.project_queue FOR EACH ROW EXECUTE FUNCTION public.observe_turn()`)
	fixture := dispatchFixture{Database: cfg, Nonce: nonce, Incarnation: inc, Expiry: time.Now().Unix() + 45}
	w, err := OpenWorker(ctx, cfg, nonce)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	offers := fixture.offers()
	sql("UPDATE codevium.memberships SET actions=ARRAY['claim'],epoch=2 WHERE project_id=$1 AND principal_id=$2", turnID(1), turnID(1001))
	if _, _, err = w.claimWorkerTurn(ctx, runners[:1], offers[:2]); !errors.Is(err, errNoWorkerTurn) {
		t.Fatal("missing execute grant admitted", err)
	}
	sql("UPDATE codevium.memberships SET actions=$3,epoch=3 WHERE project_id=$1 AND principal_id=$2", turnID(1), turnID(1001), grant.Actions)
	stale := offers[0]
	stale.claim.ExpectedVersion++
	if selected, _, err := w.claimWorkerTurn(ctx, runners[:1], []workerOffer{stale, offers[16]}); err == nil || selected.project != stale.project {
		t.Fatal("stale version fell through to a second assignment", err)
	}
	var unchanged bool
	if err := db.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM codevium.requests) AND NOT EXISTS(SELECT FROM public.turns) AND (SELECT sum(ready)=350 FROM codevium.project_queue)").Scan(&unchanged); err != nil || !unchanged {
		t.Fatal("rejected turn left effects", err)
	}
	hold, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(hold)
	sql("SELECT project_id FROM codevium.project_queue WHERE project_id=$1 FOR UPDATE", turnID(1))
	sql("SELECT id FROM codevium.tasks WHERE project_id=$1 AND id=$2 FOR UPDATE", turnID(2), turnID(1))
	// An enqueue holds the objective before taking the queue lock. Its
	// objective must be skipped without retaining a queue or receipt lock.
	sql("SELECT id FROM codevium.objectives WHERE project_id=$1 FOR UPDATE", turnID(4))
	before := time.Now()
	selected, _, err := w.claimWorkerTurn(ctx, runners[:1], []workerOffer{offers[0], offers[16], offers[48], offers[64]})
	delay := time.Since(before)
	if err != nil || selected.project != turnID(5) || delay >= time.Second {
		t.Fatal("locked work prevented an independent turn", err, delay)
	}
	if err = hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	lostPeak := qualifyClaimLoss(t, ctx, db, fixture, runners[0], pgCert, pgKey)
	var children []*exec.Cmd
	var logs [4]bytes.Buffer
	childCtx, cancel := context.WithTimeout(ctx, 23*time.Second)
	defer cancel()
	for i, cert := range runners {
		fixture.Certificate = cert.Raw
		raw, err := json.Marshal(fixture)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestPostgresDispatcherChild$", "-test.v")
		cmd.Env = append(os.Environ(), "CODEVIUM_TEST_DISPATCH_CHILD=1")
		cmd.Stdin = bytes.NewReader(raw)
		cmd.Stdout = &logs[i]
		cmd.Stderr = &logs[i]
		if err := cmd.Start(); err != nil {
			t.Error(err)
			break
		}
		children = append(children, cmd)
	}
	peak := lostPeak
	for i, cmd := range children {
		if err := cmd.Wait(); err != nil {
			t.Errorf("worker %d failed: %v %s", i, err, logs[i].String())
			continue
		}
		usage := cmd.ProcessState.SysUsage().(*syscall.Rusage)
		peak += usage.Maxrss * 1024
	}
	if t.Failed() || len(children) != 4 || peak <= 0 || peak > 1<<30 {
		t.Fatal("worker run or RSS invalid")
	}
	var tasks, receipts, owners, slots, projects, turns, maxGap int
	var order string
	err = db.QueryRow(ctx, `WITH ordered AS (SELECT project,row_number() OVER(ORDER BY ticket) AS n FROM public.turns),
 gaps AS (SELECT n-lag(n,1,0::bigint) OVER(PARTITION BY project ORDER BY n) AS gap FROM ordered)
 SELECT (SELECT count(*) FROM codevium.tasks WHERE owner_epoch=1 AND attempts=1 AND version=2 AND state='owned'),
 (SELECT count(*) FROM codevium.requests WHERE status=200 AND action='claim'),
 (SELECT count(DISTINCT owner) FROM codevium.tasks),
 (SELECT count(*) FROM codevium.queue_slots WHERE project_id IS NULL),
 (SELECT count(*) FROM codevium.project_queue q JOIN fleet f ON f.project=q.project_id WHERE ready=0 AND active=depth),
 (SELECT count(*) FROM ordered),(SELECT max(gap) FROM gaps),
 (SELECT string_agg(right(project,2),'' ORDER BY ticket) FROM public.turns)`).Scan(&tasks, &receipts, &owners, &slots, &projects, &turns, &maxGap, &order)
	// All fixture IDs are 1..200. Preserve every turn, including failed runs.
	t.Logf("dispatch projects in ticket order %s", order)
	if err != nil || tasks != 350 || receipts != 350 || owners != 4 || slots != 400 || projects != 200 || turns != 350 || maxGap > 200 {
		t.Fatal("worker fairness/accounting", err, tasks, receipts, owners, slots, projects, turns, maxGap)
	}
	sql("DROP TRIGGER observe ON codevium.project_queue; DROP FUNCTION public.observe_turn(); DROP TABLE public.turns")
	t.Logf("four workers verified 350 claims, 200 projects, max opportunity gap %d, locked queue, task and objective skipped in %s, worker peak RSS sum %d bytes", maxGap, delay, peak)
}
