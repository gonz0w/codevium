// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

// Consume two existing turns before the fleet starts. The first probe already
// claimed project 5. Leave the remaining work to the four competing workers.
func qualifyClaimLoss(t *testing.T, ctx context.Context, db *pgx.Conn, f dispatchFixture, leaf *x509.Certificate, pgCert, pgKey []byte) int64 {
	t.Helper()
	offers := f.offers()
	certs := []*x509.Certificate{leaf}
	cfg := f.Database
	port, armed, observed := commitBridgeTarget(t, ctx, cfg, pgCert, pgKey, "UPDATE codevium.requests SET response=")
	cfg.Port = port
	w, err := OpenWorker(ctx, cfg, f.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	armed.Store(true)
	want := offers[32] // project 3, task 1
	got, task, err := w.claimWorkerTurn(ctx, certs, []workerOffer{want, offers[48]})
	lostAt := time.Now()
	w.Close()
	var fault *wire.Fault
	if !errors.As(err, &fault) || fault.Status != 503 || fault.Category != "unresolved-request" ||
		!reflect.DeepEqual(got, want) || !reflect.DeepEqual(task, workflowTask{}) {
		t.Fatal("ambiguous turn lost the original offer or returned dispatchable work", err)
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("missing backend claim COMMIT")
	}
	reconcileTurn(t, ctx, db, f, certs, got, 2)
	t.Logf("claim COMMIT lost: project 3 original receipt recovered, replay dispatch fenced in %s", time.Since(lostAt))

	f.Certificate, f.PauseAfterClaim = leaf.Raw, true
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	childCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestPostgresDispatcherChild$")
	cmd.Env = append(os.Environ(), "CODEVIUM_TEST_DISPATCH_CHILD=1")
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var signal [6]byte
	_, readErr := io.ReadFull(out, signal[:])
	killAt := time.Now()
	killErr := cmd.Process.Kill()
	waitErr := cmd.Wait()
	if readErr != nil || string(signal[:]) != "owned\n" || killErr != nil || waitErr == nil || childCtx.Err() != nil ||
		cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("claimant did not die at the pre-dispatch boundary", readErr, killErr, waitErr)
	}
	peak := cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss * 1024
	if peak <= 0 {
		t.Fatal("missing claimant RSS")
	}
	reconcileTurn(t, ctx, db, f, certs, offers[80], 3)
	t.Logf("claimant killed before dispatch: project 6 original receipt recovered, replay dispatch fenced in %s", time.Since(killAt))
	return peak
}

func reconcileTurn(t *testing.T, ctx context.Context, db *pgx.Conn, f dispatchFixture, certs []*x509.Certificate, o workerOffer, turns int) {
	t.Helper()
	// No other worker is active. Count every receipt and ticket so a fallback
	// to a second project cannot disappear in the final queue totals.
	type snapshot struct {
		body   string
		lease  time.Time
		ticket int64
	}
	read := func() snapshot {
		t.Helper()
		var row snapshot
		var body []byte
		err := db.QueryRow(ctx, `SELECT r.response,t.lease_until,q.last_ticket
 FROM codevium.tasks t JOIN codevium.project_queue q USING(project_id)
 JOIN codevium.requests r ON r.project_id=t.project_id AND r.principal_id=t.owner
 JOIN public.turns v ON v.ticket=q.last_ticket AND v.project=t.project_id
 WHERE t.project_id=$1 AND t.id=$2 AND t.owner=$3 AND r.request_id=$4
 AND r.action='claim' AND r.status=200 AND t.state='owned' AND t.attempts=1
 AND t.owner_epoch=1 AND t.version=2 AND t.lease_until>clock_timestamp()
 AND q.active=1 AND q.ready=15 AND (SELECT count(*) FROM public.turns)=$5
 AND (SELECT count(*) FROM codevium.requests)=$5
 AND (SELECT count(*) FROM codevium.queue_slots WHERE project_id IS NULL)=50+$5
 AND NOT EXISTS(SELECT FROM codevium.queue_slots WHERE project_id=$1 AND task_id=$2)`,
			o.project, *o.claim.TaskID, turnID(1001), o.claim.RequestID, turns).Scan(&body, &row.lease, &row.ticket)
		if err != nil {
			t.Fatal("claim accounting differs", err)
		}
		row.body = string(body)
		return row
	}
	before := read()
	fresh, err := OpenWorker(ctx, f.Database, f.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	raw, current, err := fresh.receipt(ctx, certs, o.project, o.claim.RequestID)
	var receipt receiptQuery
	if err != nil || current != f.Incarnation || source.DecodeCanonical(raw, &receipt) != nil ||
		receipt.RequestID != o.claim.RequestID || receipt.State != "committed" || receipt.Status == nil ||
		*receipt.Status != 200 || string(receipt.Response) != before.body {
		t.Fatal("original claim receipt unavailable before replay", err)
	}
	body, inc, replay, err := fresh.workflowCommand(ctx, certs, o.project, o.claim, internalWorker)
	var reply wire.Response
	var task workflowTask
	if err != nil || !replay || inc != f.Incarnation || string(body) != before.body ||
		source.DecodeCanonical(body, &reply) != nil || reply.RequestID != o.claim.RequestID || reply.Incarnation != inc ||
		source.DecodeCanonical(reply.Data, &task) != nil || task.Owner == nil || *task.Owner != turnID(1001) ||
		task.TaskID != *o.claim.TaskID || task.ObjectiveID != *o.claim.ObjectiveID || !sameRevision(task.SourceRevision, o.claim.BaseRevision) ||
		task.OwnerEpoch != 1 || task.Attempts != 1 || task.Version != 2 || task.LeaseUntilUnix != before.lease.Unix() {
		t.Fatal("fresh worker failed to resolve the exact claim", err)
	}
	if _, err := workerDispatchClaim(body, o.claim, replay); !errors.Is(err, worker.ErrUnknown) {
		t.Fatal("replay authorized dispatch")
	}
	changed := o.claim
	changed.ExpectedVersion++
	_, _, _, err = fresh.workflowCommand(ctx, certs, o.project, changed, internalWorker)
	var conflict *wire.Fault
	if !errors.As(err, &conflict) || conflict.Status != 409 || conflict.Category != "body-conflict" || read() != before {
		t.Fatal("claim replay changed a durable effect or accepted another body", err)
	}
}
