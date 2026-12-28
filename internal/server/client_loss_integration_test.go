// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http/httptrace"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/jackc/pgx/v5"
)

// The parent retains the original intent. Only the private stdin pipe carries
// the disposable identity to the child. Never write it to the contract log.
type clientLossIntent struct {
	Root, Certificate, Key                  []byte
	Endpoint, Project, Request, Incarnation string
	Expires                                 int64
	Body                                    []byte
}

func (p clientLossIntent) connect(t *testing.T, endpoint string) *serverclient.Client {
	t.Helper()
	pair, err := tls.X509KeyPair(p.Certificate, p.Key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := serverclient.New(endpoint, p.Root, pair)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPostgresUploadChild(t *testing.T) {
	if os.Getenv("CODEVIUM_TEST_UPLOAD_CHILD") != "1" || os.Getenv("CODEVIUM_TEST_SERVER_LAB") != "owned-linux-arm64" {
		t.Skip("owned upload subprocess only")
	}
	var p clientLossIntent
	if err := json.NewDecoder(io.LimitReader(os.Stdin, 64<<10)).Decode(&p); err != nil {
		t.Fatal(err)
	}
	c := p.connect(t, p.Endpoint)
	defer c.Close()
	// HTTP/1.1 calls this hook on the transport read loop before it decodes
	// the reply. PutBlob must never return to the caller in this process.
	ctx := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotFirstResponseByte: func() {
		_, _ = os.Stdout.WriteString("reply\n")
		time.Sleep(10 * time.Second)
	}})
	_, _ = c.PutBlob(ctx, p.Project, p.Request, p.Incarnation, p.Expires, p.Body)
	t.Fatal("upload returned before client death")
}

func qualifyClientLoss(t *testing.T, ctx context.Context, db *pgx.Conn, p clientLossIntent, peer, actor string, precommit bool) int64 {
	t.Helper()
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p.Request, p.Expires = turnID(1800002), start.Unix()+40
	p.Body = bytes.Repeat([]byte{0x37}, 8192)
	if precommit {
		p.Request = turnID(1800003)
		p.Body = bytes.Repeat([]byte{0x38}, 8192)
	}
	id := oracleBlobID(p.Body)
	// Through both probes, scheduled PUTs reference only the original seed.
	before := p.usage(t, ctx, db)
	var hold pgx.Tx
	if precommit {
		hold = p.lockQuota(t, ctx, db)
		defer rollback(hold)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPostgresUploadChild$")
	cmd.Env = append(os.Environ(), "CODEVIUM_TEST_UPLOAD_CHILD=1")
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	var xid string
	if precommit {
		xid = blockedUploadXID(t, ctx, hold)
	} else {
		var signal [6]byte
		if _, err = io.ReadFull(out, signal[:]); err != nil || string(signal[:]) != "reply\n" {
			t.Fatal("missing first reply byte", err)
		}
	}
	killErr := cmd.Process.Kill()
	waitErr := cmd.Wait()
	if killErr != nil || waitErr == nil || ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("upload client did not die at the selected boundary", killErr, waitErr)
	}
	peak := contractRSSBytes(cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss, runtime.GOOS)
	if peak <= 0 {
		t.Fatal("missing upload client RSS")
	}
	c := p.connect(t, peer)
	defer c.Close()
	if precommit {
		confirmUploadRollback(t, ctx, hold, xid, p, actor, id, before)
	}
	p.verifyRecovery(t, ctx, db, c, actor, before, precommit)
	if precommit {
		t.Logf("client killed at quota wait: transaction retired, zero effects, peer unknown, original key committed once, peak RSS %d bytes, elapsed %d us", peak, time.Since(start).Microseconds())
	} else {
		t.Logf("client killed at first reply byte: peer receipt before replay, one 8192-byte charge, peak RSS %d bytes, elapsed %d us", peak, time.Since(start).Microseconds())
	}
	return peak
}

// An unknown receipt alone cannot distinguish an uncommitted reservation
// from rollback. Keep the quota row locked until the observed writer's XID
// retires, whether by cancellation or the existing database lock timeout.
func confirmUploadRollback(t *testing.T, ctx context.Context, hold pgx.Tx, xid string, p clientLossIntent, actor, id string, before int64) {
	t.Helper()
	for {
		var active bool
		err := hold.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks
   WHERE locktype='transactionid' AND transactionid::text=$1 AND mode='ExclusiveLock' AND granted)`, xid).Scan(&active)
		if err != nil {
			t.Fatal(err)
		}
		if !active {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	var receipts, blobs int
	var used int64
	err := hold.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3),
  (SELECT count(*) FROM codevium.blobs WHERE project_id=$1 AND id=$4),
  used_bytes FROM codevium.project_usage WHERE project_id=$1`, p.Project, actor, p.Request, id).Scan(&receipts, &blobs, &used)
	if err != nil || receipts != 0 || blobs != 0 || used != before {
		t.Fatal("aborted PUT left durable effects", receipts, blobs, used, err)
	}
	if err = hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
}

func (p clientLossIntent) usage(t *testing.T, ctx context.Context, db *pgx.Conn) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(ctx, "SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1", p.Project).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func blockedUploadXID(t *testing.T, ctx context.Context, hold pgx.Tx) string {
	t.Helper()
	// Only this probe creates a new request on project B. All scheduled
	// writes use project A, and replay returns before the quota lock.
	pid := waitForAPIBlock(t, ctx, hold)
	var xid string
	err := hold.QueryRow(ctx, `SELECT backend_xid::text FROM pg_stat_activity
 WHERE pid=$1 AND usename='codevium_api' AND query LIKE '%project_usage%FOR UPDATE%'
 AND pg_backend_pid()=ANY(pg_blocking_pids(pid))
 AND EXISTS(SELECT 1 FROM pg_locks WHERE transactionid=backend_xid AND mode='ExclusiveLock' AND granted)`, pid).Scan(&xid)
	if err != nil || xid == "" {
		t.Fatal("missing blocked upload transaction", err)
	}
	return xid
}

// Only callers with independent proof of rollback may resume an unknown PUT.
func (p clientLossIntent) verifyRecovery(t *testing.T, ctx context.Context, db *pgx.Conn, c *serverclient.Client, actor string, before int64, precommit bool) {
	t.Helper()
	var retry serverclient.UploadResult
	var err error
	id := oracleBlobID(p.Body)
	if precommit {
		unknown, current, err := c.Receipt(ctx, p.Project, p.Request)
		if err != nil || current != p.Incarnation || unknown.State != "unknown" {
			t.Fatal("peer found aborted upload", err)
		}
		retry, err = c.PutBlob(ctx, p.Project, p.Request, p.Incarnation, p.Expires, p.Body)
		if err != nil || retry.Replayed || retry.CurrentIncarnation != current {
			t.Fatal("retained PUT did not commit once", err)
		}
	}
	receipt, inc, err := c.Receipt(ctx, p.Project, p.Request)
	if err != nil || inc != p.Incarnation || receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || receipt.Response == nil || receipt.Response.Incarnation != inc {
		t.Fatal("missing original PUT receipt on peer", err)
	}
	if precommit && !reflect.DeepEqual(retry.Response, *receipt.Response) {
		t.Fatal("retry receipt mismatch")
	}
	body, current, err := c.Blob(ctx, p.Project, id)
	if err != nil || current != inc || !bytes.Equal(body, p.Body) || p.usage(t, ctx, db) != before+int64(len(p.Body)) {
		t.Fatal("missing original bytes or charge", err)
	}
	replay, err := c.PutBlob(ctx, p.Project, p.Request, p.Incarnation, p.Expires, p.Body)
	if err != nil || replay.CurrentIncarnation != inc || !replay.Replayed || !reflect.DeepEqual(replay.Response, *receipt.Response) {
		t.Fatal("peer replay changed original response", err)
	}
	var count int
	err = db.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND status=200", p.Project, actor, p.Request).Scan(&count)
	if err != nil || count != 1 || p.usage(t, ctx, db) != before+int64(len(p.Body)) || ctx.Err() != nil {
		t.Fatal("client loss replay accounting", err)
	}
}

func (p clientLossIntent) lockQuota(t *testing.T, ctx context.Context, db *pgx.Conn) pgx.Tx {
	t.Helper()
	hold, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}

	var locked string
	if err = hold.QueryRow(ctx, "SELECT project_id FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE", p.Project).Scan(&locked); err != nil || locked != p.Project {
		rollback(hold)
		t.Fatal("quota lock", err)
	}
	return hold
}
