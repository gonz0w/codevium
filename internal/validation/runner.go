// SPDX-License-Identifier: BSD-3-Clause
package validation

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

var ErrCleanupDebt = errors.New("fixture process cleanup debt")

const MaxArtifact = 16 << 20
const MaxOutput = 1 << 20

type boundedOutput struct {
	mu     sync.Mutex
	n      int
	cancel context.CancelFunc
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.n += len(p)
	if b.n > MaxOutput {
		b.cancel()
		return 0, errors.New("fixture output limit")
	}
	return len(p), nil
}
func groupCommand(ctx context.Context, binary string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if supervisedGroup(ctx) != 0 {
		cmd.SysProcAttr = nil // All descendants inherit the live supervisor's group.
	}
	cmd.Cancel = func() error {
		group := cmd.Process.Pid
		if supervisedGroup(ctx) != 0 {
			group = supervisedGroup(ctx)
		}
		err := syscall.Kill(-group, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd
}
func absent(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if err := syscall.Kill(-cmd.Process.Pid, 0); errors.Is(err, syscall.ESRCH) {
			return nil
		}
		if !time.Now().Before(deadline) {
			return ErrCleanupDebt
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Run owns a bounded process group for the compiler and service. The caller's
// watchdog must cancel ctx when its controller pipe closes. A nil result means
// both groups were waited and independently checked absent.
func Run(ctx context.Context, m Manifest, tree source.Tree, blobs map[string][]byte, scratch, cache string) (artifact []byte, failures []string, err error) {
	artifact, failures, _, err = RunMeasured(ctx, m, tree, blobs, scratch, cache)
	return
}

// RunMeasured additionally returns actual compiler wait accounting. A killed
// signer cannot publish a receipt; callers must treat that interval as unmeasured.
func RunMeasured(ctx context.Context, m Manifest, tree source.Tree, blobs map[string][]byte, scratch, cache string) (artifact []byte, failures []string, usage BuildUsage, err error) {
	return runMeasured(ctx, m, tree, blobs, scratch, cache, false)
}

func runMeasured(ctx context.Context, m Manifest, tree source.Tree, blobs map[string][]byte, scratch, cache string, reviewed bool) (artifact []byte, failures []string, usage BuildUsage, err error) {
	if err = m.Check(); err != nil {
		return
	}
	if m.Profile == GoHTTPProfile && !reviewed {
		err = errors.New("general Go source requires an external verifier")
		return
	}
	tool, e := PinTool(m.Tool.Binary)
	if e != nil || !reflect.DeepEqual(tool, m.Tool) {
		err = errors.New("tool identity changed")
		return
	}
	id, e := source.ObjectID("tree", tree)
	if e != nil || (m.Profile != GoHTTPProfile && !slicesContains(m.Trees, id)) {
		err = errors.New("tree not allowlisted")
		return
	}
	if err = source.Populate(scratch, tree, blobs); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if err = os.Mkdir(filepath.Join(scratch, "tmp"), 0700); err != nil {
		return
	}
	env := append([]string{}, m.Environment...)
	env = append(env, "PATH="+filepath.Dir(m.Tool.Binary), "GOROOT="+filepath.Dir(filepath.Dir(m.Tool.Binary)), "GOCACHE="+cache, "GOMODCACHE="+filepath.Join(scratch, "mod-cache"), "GOTMPDIR="+filepath.Join(scratch, "tmp"), "HOME="+scratch, "TMPDIR="+filepath.Join(scratch, "tmp"))
	output := &boundedOutput{cancel: cancel}
	compiler := groupCommand(ctx, m.Tool.Binary, m.Tool.Argv...)
	compiler.Env = env
	compiler.Dir = scratch
	compiler.Stdout = output
	compiler.Stderr = output
	started := time.Now()
	err = compiler.Run()
	usage = measuredWait(compiler, started)
	if err != nil {
		if debt := commandAbsent(ctx, compiler); debt != nil {
			err = debt
		}
		return
	}
	if err = commandAbsent(ctx, compiler); err != nil {
		return
	}
	file := filepath.Join(scratch, "service")
	info, e := os.Lstat(file)
	if e != nil {
		err = e
		return
	}
	if !info.Mode().IsRegular() || info.Size() > MaxArtifact {
		err = errors.New("artifact byte/type limit")
		return
	}
	artifact, err = os.ReadFile(file)
	if err != nil {
		return
	}
	child := groupCommand(ctx, file)
	child.Env = []string{}
	child.Dir = scratch
	child.Stderr = output
	var stdout io.ReadCloser
	stdout, err = child.StdoutPipe()
	if err != nil {
		return
	}
	var stdin io.WriteCloser
	stdin, err = child.StdinPipe()
	if err != nil {
		return
	}
	defer stdin.Close()
	if err = child.Start(); err != nil {
		return
	}
	defer func() {
		_ = killCommand(ctx, child)
		_ = child.Wait()
		if debt := commandAbsent(ctx, child); debt != nil {
			err = debt
		}
	}()
	line := make(chan string, 1)
	go func() {
		reader := bufio.NewReader(io.LimitReader(stdout, MaxOutput+1))
		value, _ := reader.ReadString('\n')
		_, _ = output.Write([]byte(value))
		line <- strings.TrimSpace(value)
		_, _ = io.Copy(output, reader)
	}()
	var address string
	select {
	case address = <-line:
	case <-ctx.Done():
		err = ctx.Err()
		return
	case <-time.After(5 * time.Second):
		err = errors.New("service startup timeout")
		return
	}
	addr, e := netip.ParseAddrPort(address)
	if e != nil || !addr.Addr().IsLoopback() {
		err = errors.New("invalid service endpoint")
		return
	}
	if m.Profile == WorkloadProfile {
		failures, err = WorkloadOracle(ctx, "http://"+address, tree)
	} else if m.Profile == GoHTTPProfile {
		failures, err = goHTTPOracle(ctx, "http://"+address, m.HTTPChecks)
	} else if m.Profile == FirstServiceProfile {
		failures, err = firstServiceOracle(ctx, "http://"+address)
	} else {
		failures, err = Oracle(ctx, "http://"+address, tree)
	}
	return
}
func slicesContains(values []string, s string) bool {
	for _, v := range values {
		if v == s {
			return true
		}
	}
	return false
}
