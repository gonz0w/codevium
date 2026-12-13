// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
)

const GuestGo = "/usr/local/go/bin/go"

// NativeGuest is the fixed, unprivileged executor INSIDE an admitted guest.
// No host facility or new guest execution authority is supplied here.
type NativeGuest struct {
	profilePath, root, self string
	invoke                  func(*exec.Cmd) error
	start                   func(*exec.Cmd) error
	service                 *exec.Cmd
	serviceCancel           context.CancelFunc
}

func LoadProfile(path string) (Profile, error) {
	var p Profile
	b, e := security.ReadPrivate(path, 1<<20)
	if e != nil {
		return p, e
	}
	if source.DecodeCanonical(b, &p) != nil || p.Check() != nil {
		return p, errors.New("invalid private installed worker profile")
	}
	return p, nil
}
func NewNativeGuest(profilePath, root string, p Profile) (*NativeGuest, error) {
	if runtime.GOOS != "freebsd" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 {
		return nil, ErrUnavailable
	}
	if p.Check() != nil || security.Private(root, true) != nil {
		return nil, ErrUnavailable
	}
	self, e := os.Executable()
	if e != nil {
		return nil, e
	}
	if executableHash(self) != p.AgentSHA256 || executableHash(GuestGo) != p.GoSHA256 {
		return nil, errors.New("installed agent/tool bytes differ")
	}
	return &NativeGuest{profilePath: profilePath, root: root, self: self, invoke: func(c *exec.Cmd) error { return c.Run() }, start: func(c *exec.Cmd) error { return c.Start() }}, nil
}
func executableHash(path string) string {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return ""
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() > 64<<20 {
		return ""
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (64<<20)+1))
	if e != nil || n != i.Size() {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
func (n *NativeGuest) directory(j Job, phase string) (string, error) {
	if n.invoke == nil {
		return "", ErrUnavailable
	}
	dir := filepath.Join(n.root, j.ID+"-"+strconv.FormatInt(j.Epoch, 10)+"-"+phase)
	if e := os.Mkdir(dir, 0700); e != nil {
		return "", errors.New("fresh guest workspace required; retain existing output")
	}
	return dir, nil
}

type cappedLog struct {
	mu         sync.Mutex
	n, maximum int64
	cancel     context.CancelFunc
}

func (l *cappedLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.n += int64(len(b))
	if l.n > l.maximum {
		l.cancel()
		return 0, errors.New("guest log limit")
	}
	return len(b), nil
}
func (n *NativeGuest) command(ctx context.Context, p Profile, phase, dir string) (*exec.Cmd, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	c := exec.CommandContext(ctx, n.self, "--child", phase, "--profile", n.profilePath, "--workspace", dir, "--expected-profile", p.ID())
	c.Dir = dir
	c.Env = []string{"LANG=C", "LC_ALL=C"}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error {
		if c.Process == nil {
			return os.ErrProcessDone
		}
		return syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
	}
	c.WaitDelay = time.Second
	output := &cappedLog{maximum: p.Limits.LogBytes, cancel: cancel}
	c.Stdout = output
	c.Stderr = output
	return c, cancel
}
func (n *NativeGuest) Build(ctx context.Context, p Profile, j Job, tree source.Tree, blobs map[string][]byte) ([]byte, error) {
	if sourceInput(j, p, tree, blobs) != nil {
		return nil, errors.New("invalid guest build input")
	}
	dir, e := n.directory(j, "build")
	if e != nil {
		return nil, e
	}
	src := filepath.Join(dir, "source")
	if e = os.Mkdir(src, 0700); e != nil {
		return nil, e
	}
	if e = source.PopulateServer(src, tree, blobs); e != nil {
		return nil, e
	}
	for _, name := range []string{"home", "tmp", "cache", "modules"} {
		if e = os.Mkdir(filepath.Join(dir, name), 0700); e != nil {
			return nil, e
		}
	}
	c, cancel := n.command(ctx, p, "build", dir)
	defer cancel()
	if e = n.invoke(c); e != nil {
		return nil, errors.New("guest compiler failed; retain workspace")
	}
	f, e := os.OpenFile(filepath.Join(dir, "artifact"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Size() < 1 || i.Size() > p.Limits.ArtifactBytes {
		return nil, errors.New("guest artifact type/length")
	}
	b, e := io.ReadAll(io.LimitReader(f, p.Limits.ArtifactBytes+1))
	if e != nil || int64(len(b)) != i.Size() {
		return nil, errors.New("guest artifact incomplete")
	}
	return b, nil
}
func (n *NativeGuest) StartService(ctx context.Context, p Profile, j Job, artifact []byte) error {
	if j.Check(p) != nil || len(artifact) < 1 || int64(len(artifact)) > p.Limits.ArtifactBytes || n.service != nil || n.start == nil {
		return errors.New("invalid guest service")
	}
	dir, e := n.directory(j, "test")
	if e != nil {
		return e
	}
	f, e := os.OpenFile(filepath.Join(dir, "artifact"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0700)
	if e != nil {
		return e
	}
	nwritten, writeErr := f.Write(artifact)
	if writeErr == nil && nwritten != len(artifact) {
		writeErr = io.ErrShortWrite
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return errors.New("test artifact write failed; retain workspace")
	}
	c, cancel := n.command(ctx, p, "test", dir)
	// StartService intentionally has no fixture fallback or candidate-selected argv.
	if e = n.start(c); e != nil {
		cancel()
		return e
	}
	n.service = c
	n.serviceCancel = cancel
	return nil
}
func (n *NativeGuest) Close() {
	if n.service != nil {
		n.serviceCancel()
		_ = n.service.Wait()
		n.service = nil
	}
}

// ExecGuestChild is called only by the guest executable's private re-exec path.
// It sets bounded CPU/output/descriptors and clears all inherited environment
// before replacing itself with the pinned Go compiler or exact test artifact.
func ExecGuestChild(phase, profilePath, workspace, expectedProfile string) error {
	if runtime.GOOS != "freebsd" || runtime.GOARCH != "amd64" || os.Geteuid() == 0 {
		return ErrUnavailable
	}
	if phase != "build" && phase != "test" {
		return errors.New("unsupported guest child phase")
	}
	p, e := LoadProfile(profilePath)
	if e != nil {
		return e
	}
	if p.ID() != expectedProfile {
		return errors.New("guest child profile changed")
	}
	if security.Private(workspace, true) != nil {
		return errors.New("private guest workspace required")
	}
	cpu := p.Limits.BuildCPUSeconds
	if phase == "test" {
		cpu = p.Limits.TestSeconds
	}
	for _, limit := range []struct {
		kind  int
		value uint64
	}{{syscall.RLIMIT_CPU, uint64(cpu)}, {syscall.RLIMIT_FSIZE, uint64(p.Limits.ArtifactBytes)}, {syscall.RLIMIT_CORE, 0}, {syscall.RLIMIT_NOFILE, 256}} {
		if e = syscall.Setrlimit(limit.kind, guestRlimit(limit.value)); e != nil {
			return e
		}
	}
	plan, e := guestChildPlan(p, phase, workspace)
	if e != nil {
		return e
	}
	if phase == "build" && executableHash(GuestGo) != p.GoSHA256 {
		return errors.New("guest compiler identity changed")
	}
	if e = os.Chdir(plan.directory); e != nil {
		return e
	}
	return syscall.Exec(plan.binary, plan.args, plan.environment)
}

type childPlan struct {
	binary, directory string
	args, environment []string
}

func guestChildPlan(p Profile, phase, workspace string) (childPlan, error) {
	if p.Check() != nil || !safePath(workspace) {
		return childPlan{}, errors.New("invalid fixed guest process inputs")
	}
	if phase == "build" {
		env := []string{"CGO_ENABLED=0", "GOENV=off", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GOVCS=off", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "GOFLAGS=-mod=readonly", "GOMAXPROCS=" + strconv.Itoa(p.Limits.CPUs), "PATH=/usr/local/go/bin", "HOME=" + filepath.Join(workspace, "home"), "TMPDIR=" + filepath.Join(workspace, "tmp"), "GOCACHE=" + filepath.Join(workspace, "cache"), "GOMODCACHE=" + filepath.Join(workspace, "modules")}
		return childPlan{GuestGo, filepath.Join(workspace, "source"), []string{"go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", filepath.Join(workspace, "artifact"), "."}, env}, nil
	}
	if phase != "test" {
		return childPlan{}, errors.New("unsupported guest child phase")
	}
	return childPlan{filepath.Join(workspace, "artifact"), workspace, []string{"service"}, []string{"CODEVIUM_LISTEN=0.0.0.0:8080", "HOME=" + workspace}}, nil
}
