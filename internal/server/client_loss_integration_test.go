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

func qualifyClientLoss(t *testing.T, ctx context.Context, db *pgx.Conn, p clientLossIntent, peer, actor string) int64 {
	t.Helper()
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p.Request, p.Expires = turnID(1800002), start.Unix()+40
	p.Body = bytes.Repeat([]byte{0x37}, 8192)
	id := oracleBlobID(p.Body)
	// Scheduled PUTs only reference content seeded before the load window.
	usage := func() int64 {
		var n int64
		if err := db.QueryRow(ctx, "SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1", p.Project).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := usage()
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
	var signal [6]byte
	_, readErr := io.ReadFull(out, signal[:])
	killErr := cmd.Process.Kill()
	waitErr := cmd.Wait()
	if readErr != nil || string(signal[:]) != "reply\n" || killErr != nil || waitErr == nil || ctx.Err() != nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatal("client did not die during response delivery", readErr, killErr, waitErr)
	}
	peak := contractRSSBytes(cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss, runtime.GOOS)
	if peak <= 0 {
		t.Fatal("missing upload client RSS")
	}
	c := p.connect(t, peer)
	defer c.Close()
	receipt, inc, err := c.Receipt(ctx, p.Project, p.Request)
	if err != nil || inc != p.Incarnation || receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || receipt.Response == nil || receipt.Response.Incarnation != inc {
		t.Fatal("missing original PUT receipt on peer", err)
	}
	body, current, err := c.Blob(ctx, p.Project, id)
	if err != nil || current != inc || !bytes.Equal(body, p.Body) || usage() != before+int64(len(p.Body)) {
		t.Fatal("missing original bytes or charge", err)
	}
	replay, err := c.PutBlob(ctx, p.Project, p.Request, p.Incarnation, p.Expires, p.Body)
	if err != nil || replay.CurrentIncarnation != inc || !replay.Replayed || !reflect.DeepEqual(replay.Response, *receipt.Response) {
		t.Fatal("peer replay changed original response", err)
	}
	var count int
	err = db.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND status=200", p.Project, actor, p.Request).Scan(&count)
	if err != nil || count != 1 || usage() != before+int64(len(p.Body)) || ctx.Err() != nil {
		t.Fatal("client loss replay accounting", err)
	}
	t.Logf("client killed at first reply byte: peer receipt before replay, one 8192-byte charge, peak RSS %d bytes, elapsed %d us", peak, time.Since(start).Microseconds())
	return peak
}
