// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/x509"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/wire"
)

const (
	queueFirst      = 3000
	queueSize       = 400
	projectOverflow = queueFirst + queueSize
	globalOverflow  = projectOverflow + 1
)

// One project fills its own cap, nine others supply the competing backlog.
// Every one of the remaining 190 projects has exactly one ready job.
func queueProject(n int) int {
	switch {
	case n == globalOverflow:
		return 200
	case n == projectOverflow || n < queueFirst+100:
		return 1
	case n < queueFirst+299:
		return 2 + n - queueFirst - 100
	default:
		return 2 + (n-queueFirst-299)%9
	}
}

func (r laneRequest) validDispatch(path string) bool {
	if r.N < queueFirst {
		return r.N >= 0 && r.N < capacityJob+32 && r.Epoch == 0 && r.Runner == 0
	}
	if path == "/load/enqueue" {
		return r.N <= globalOverflow && r.Runner == 0 && r.Epoch == 0
	}
	return r.N < projectOverflow && r.Runner >= 0 && r.Runner < 4 && (r.Epoch == 1 || r.Epoch == 2)
}
func (r laneRequest) runner() string {
	if r.N < queueFirst {
		return turnID(60000 + r.N%4)
	}
	return turnID(60000 + r.Runner)
}
func (r laneRequest) epoch() int64 {
	if r.N < queueFirst {
		return 1
	}
	return r.Epoch
}

// A request is scoped to a principal, not to a process-local slot. Keep
// simultaneous turns distinct without making a replay dispatchable.
func slotClaimID(n, slot int) string { return turnID(1400000 + n + slot*10000) }

type batchCommand struct {
	Slot      int
	Runner    int
	Pause     bool
	Interrupt bool
	Recover   int
	Early     bool
}
type batchEvent struct {
	Slot    int
	Build   laneBuild
	Request laneRequest
	Idle    bool
}

// Each child sees the same unsorted offers. Only the database chooses a
// winner. No successful or ambiguous claim is ever resubmitted here.
func batchClaim(ctx context.Context, w *Server, leaf *x509.Certificate, cmds []wire.Command, job batchCommand) (int, error) {
	certs := []*x509.Certificate{leaf}
	expires := time.Now().Unix() + 30
	if job.Recover != 0 {
		n := job.Recover
		c := cmds[n-queueFirst]
		c.WorkerEpoch, c.ExpectedVersion, c.RequestID, c.ExpiresUnix = 1, 2, turnID(1600000+n), expires
		if job.Early {
			c.RequestID = turnID(1700000 + n)
		}
		body, _, replay, err := w.workflowCommand(ctx, certs, loadProject(n), c, internalWorker)
		if job.Early {
			var denied *wire.Fault
			if !errors.As(err, &denied) || denied.Status != 409 || denied.Category != "stale-owner" {
				return 0, errors.New("premature reclaim was not fenced")
			}
			return n, nil
		}
		if err != nil {
			return 0, err
		}
		task, err := workerDispatchClaim(body, c, replay)
		if err != nil || task.Owner == nil || *task.Owner != turnID(60000+job.Runner) || task.Attempts != 2 || task.OwnerEpoch != 2 || task.Version != 3 {
			return 0, errors.New("replacement claim identity")
		}
		return n, nil
	}
	offers := make([]workerOffer, len(cmds))
	for i, c := range cmds {
		n := queueFirst + i
		c.ExpiresUnix = expires
		c.RequestID = slotClaimID(n, job.Slot)
		offers[i] = workerOffer{project: loadProject(n), jobID: turnID(1300000 + n), claim: c}
	}
	choice, task, err := w.claimWorkerTurn(ctx, certs, offers)
	if err != nil {
		return 0, err
	}
	for i, o := range offers {
		if choice.jobID == o.jobID && task.TaskID == *o.claim.TaskID && task.Owner != nil && *task.Owner == turnID(60000+job.Runner) && task.Attempts == 1 && task.OwnerEpoch == 1 && task.Version == 2 && sameRevision(task.SourceRevision, o.claim.BaseRevision) {
			return queueFirst + i, nil
		}
	}
	return 0, errors.New("unexpected queue claim")
}

func runBatchController(t *testing.T, dec *gob.Decoder, enc *gob.Encoder, c *http.Client, cfg laneConfig, w *Server, leaf *x509.Certificate) {
	var cmds []wire.Command
	if dec.Decode(&cmds) != nil || len(cmds) != queueSize {
		t.Fatal("no queue")
	}
	var group sync.WaitGroup
	// Four controllers share the surviving 32 MiB content budget. Admit
	// one 4 MiB upload per process while claims and compilers stay parallel.
	uploads := make(chan struct{}, 1)
	slots := make(chan struct{}, 4)
	for {
		var job batchCommand
		if err := dec.Decode(&job); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		slots <- struct{}{}
		group.Go(func() {
			defer func() { <-slots }()
			start := time.Now()
			n, err := batchClaim(t.Context(), w, leaf, cmds, job)
			req := laneRequest{N: n, Runner: job.Runner, Epoch: 1, Incarnation: cfg.Incarnation}
			if job.Recover != 0 {
				req.Epoch = 2
			}
			result := batchEvent{Slot: job.Slot, Request: req, Build: laneBuild{N: n, PID: os.Getpid(), ClaimAttempts: 1, ClaimTime: time.Since(start)}}
			switch {
			case errors.Is(err, errNoWorkerTurn) && job.Recover == 0:
				result.Idle = true
			case err != nil:
				result.Build.Failure = err.Error()
			case !job.Pause && !job.Early:
				var ack func() error
				if job.Interrupt {
					ack = func() error { return enc.Encode(result) }
				}
				if e := result.Build.execute(c, cfg, req, uploads, ack); e != nil {
					result.Build.Failure = e.Error()
				}
			}
			if enc.Encode(result) != nil {
				t.Error("controller reply")
			}
		})
	}
	group.Wait()
}

type batchWorker struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	send *gob.Encoder
	out  chan batchEvent
	pid  int
}

// The compiler and services inherit neither database access nor private keys.
func startBatchWorker(t *testing.T, ctx context.Context, cfg laneConfig, cmds []wire.Command) *batchWorker {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, self, "-test.run=^TestGovernedControllerProcess$", "-test.timeout=580s")
	cmd.Dir = t.TempDir()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Env = []string{"CODEVIUM_LOAD_CONTROLLER=owned", "GOMAXPROCS=4", "GOMEMLIMIT=148MiB", "TMPDIR=" + cmd.Dir, "CODEVIUM_TEST_GO_BINARY=" + os.Getenv("CODEVIUM_TEST_GO_BINARY")}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w := &batchWorker{cmd: cmd, in: in, send: gob.NewEncoder(in), out: make(chan batchEvent, 4)}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			_ = cmd.Wait()
		}
	})
	dec := gob.NewDecoder(out)
	cfg.Batch = true
	cfg.Endpoints[0] = cfg.Endpoints[1] // keep traffic on the surviving API while the first restarts
	if w.send.Encode(cfg) != nil || dec.Decode(&w.pid) != nil || w.pid != cmd.Process.Pid || w.send.Encode(cmds) != nil {
		t.Fatal("controller startup")
	}
	go func() {
		defer close(w.out)
		for {
			var r batchEvent
			if dec.Decode(&r) != nil {
				return
			}
			w.out <- r
		}
	}()
	return w
}

func (w *batchWorker) receive(ctx context.Context) (batchEvent, error) {
	select {
	case <-ctx.Done():
		return batchEvent{}, ctx.Err()
	case r, ok := <-w.out:
		if !ok || r.Build.PID != w.pid || r.Build.Failure != "" {
			return r, fmt.Errorf("worker %d job %d failed %s", w.pid, r.Build.N, r.Build.Failure)
		}
		return r, nil
	}
}

func (w *batchWorker) retire(t *testing.T, killed bool) int64 {
	t.Helper()
	if killed {
		if err := w.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.in.Close()
	for range w.out {
		t.Error("outstanding job on retirement")
	}
	err := w.cmd.Wait()
	if killed {
		if err == nil || w.cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatal("worker was not killed")
		}
	} else if err != nil {
		t.Fatal("worker exit", err)
	}
	usage := w.cmd.ProcessState.SysUsage().(*syscall.Rusage)
	if usage.Maxrss <= 0 {
		t.Fatal("missing worker RSS")
	}
	t.Logf("worker pid %d killed %t RSS %d bytes CPU %s", w.pid, killed, usage.Maxrss*1024, w.cmd.ProcessState.UserTime()+w.cmd.ProcessState.SystemTime())
	return usage.Maxrss * 1024
}

func TestSaturationClaimReservationKeys(t *testing.T) {
	seen := map[string]bool{}
	for i := range queueSize {
		for slot := range 4 {
			key := slotClaimID(queueFirst+i, slot)
			if seen[key] || key == turnID(1600000+queueFirst+i) {
				t.Fatal("shared claim receipt", i, slot)
			}
			seen[key] = true
		}
	}
}
