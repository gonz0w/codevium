// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/gonz0w/codevium/internal/source"
)

const supervisorSocket = "/var/run/codevium/worker.sock"
const supervisorRoot = "/var/db/codevium/worker"
const supervisorClass = "codevium_vm"

// CLOCK_MONOTONIC has the same origin for both processes on this host. No DB
// timestamp or wall-clock deadline is serialized, and IPC latency is charged.
func supervisorMono() (int64, error) {
	var t syscall.Timespec
	_, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 4, uintptr(unsafe.Pointer(&t)), 0)
	if e != 0 {
		return 0, e
	}
	return t.Sec*1e9 + t.Nsec, nil
}
func supervisorPeer(c *net.UnixConn) (uint32, error) {
	// releng/15.1 xucred is 88 bytes on amd64 (including union alignment).
	var credential [88]byte
	n := uint32(unsafe.Sizeof(credential))
	raw, e := c.SyscallConn()
	if e != nil {
		return 0, e
	}
	var call syscall.Errno
	e = raw.Control(func(fd uintptr) {
		_, _, call = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 1, uintptr(unsafe.Pointer(&credential[0])), uintptr(unsafe.Pointer(&n)), 0)
	})
	if e != nil || call != 0 || n != uint32(unsafe.Sizeof(credential)) || binary.LittleEndian.Uint32(credential[0:4]) != 0 {
		return 0, ErrUnavailable
	}
	return binary.LittleEndian.Uint32(credential[4:8]), nil
}
func OpenFreeBSDSupervisor(ctx context.Context, j Job, p Profile, facility string) (*SupervisorClient, error) {
	if j.Check(p) != nil || !source.ValidID(facility, 64) || os.Getuid() == 0 || os.Geteuid() == 0 {
		return nil, ErrUnavailable
	}
	// Socket identity/parent permissions and kernel peer credentials are checked.
	parent, e := os.Lstat(filepath.Dir(supervisorSocket))
	if e != nil || parent.Mode()&os.ModeSymlink != 0 || parent.Mode().Perm()&0022 != 0 {
		return nil, ErrUnavailable
	}
	st, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return nil, ErrUnavailable
	}
	info, e := os.Lstat(supervisorSocket)
	if e != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0007 != 0 {
		return nil, ErrUnavailable
	}
	st, ok = info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return nil, ErrUnavailable
	}
	conn, e := (&net.Dialer{}).DialContext(ctx, "unix", supervisorSocket)
	if e != nil {
		return nil, e
	}
	u, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, ErrUnavailable
	}
	uid, e := supervisorPeer(u)
	if e != nil || uid != 0 {
		_ = u.Close()
		return nil, ErrUnavailable
	}
	return &SupervisorClient{conn: u, job: j, profile: p, facility: facility}, nil
}
func loadSupervisorPolicy() (supervisorPolicy, error) {
	var p supervisorPolicy
	root, e := os.OpenRoot(supervisorRoot)
	if e != nil {
		return p, e
	}
	defer root.Close()
	info, e := root.Stat(".")
	if e != nil || !protectedBhyveInfo(info, 0, true) {
		return p, ErrUnavailable
	}
	f, e := root.OpenFile("policy.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return p, e
	}
	defer f.Close()
	info, e = f.Stat()
	if e != nil || !protectedBhyveInfo(info, 0, false) || info.Size() < 1 || info.Size() > 16384 {
		return p, ErrUnavailable
	}
	b, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil || source.DecodeCanonical(b, &p) != nil || p.check() != nil {
		return p, ErrUnavailable
	}
	return p, nil
}

// InspectFreeBSDSupervisorJournal is an explicit read-only root recovery entry.
// It never opens/replaces the retained socket, adopts live processes, acquires
// the reaper, signals, executes commands, writes a journal or releases capacity.
func InspectFreeBSDSupervisorJournal(ctx context.Context) (SupervisorObservation, error) {
	var out SupervisorObservation
	out.Uncertain = true
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || time.Until(deadline) > 5*time.Second || os.Getuid() != 0 || os.Geteuid() != 0 {
		return out, ErrUnavailable
	}
	p, e := loadSupervisorPolicy()
	if e != nil {
		return out, e
	}
	root, e := os.OpenRoot(supervisorRoot)
	if e != nil {
		return out, e
	}
	defer root.Close()
	f, e := root.OpenFile("slot.jsonl", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return out, ErrUnknown
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !protectedBhyveInfo(info, 0, false) || info.Size() < 1 || info.Size() > 12*8193 {
		return out, ErrUnknown
	}
	out, e = supervisorOriginalJournal(f, p.Profile, p.Facility)
	if ctx.Err() != nil {
		out.Uncertain = true
		return out, ErrUnknown
	}
	return out, e
}

// ServeFreeBSDSupervisor serves an already accepted local socket. No listener,
// UID, policy, service registration or activation is created here. The future
// qualified service entry must invoke this in a dedicated root process, with no
// DB/provider/signing credentials. The DB worker cannot invoke a child mode as
// root: this executable must never be setuid or made available through sudo.
func ServeFreeBSDSupervisor(ctx context.Context, conn *net.UnixConn) error {
	started := time.Now()
	defer conn.Close()
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrUnavailable
	}
	p, e := loadSupervisorPolicy()
	if e != nil {
		return e
	}
	uid, e := supervisorPeer(conn)
	if e != nil || uid != p.WorkerUID {
		return ErrUnavailable
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var first supervisorRequest
	if supervisorRead(conn, &first) != nil || (first.Op != "inputs" && first.Op != "inspect") || first.BodyBytes != 0 || first.ResponseLimit != 0 || first.Generation != "" || first.Phase != "" || first.Result != (Result{}) || first.Schema != supervisorSchema || first.Job.Check(p.Profile) != nil || first.Facility != p.Facility || first.ProfileID != p.Profile.ID() {
		return ErrUnavailable
	}
	if first.Op == "inspect" {
		// This read-only path does not open inputs, acquire a reaper, create a journal,
		// run a control command, signal anything or establish present VM containment.
		root, e := os.OpenRoot(supervisorRoot)
		if e != nil {
			return e
		}
		defer root.Close()
		f, e := root.OpenFile("slot.jsonl", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return ErrUnknown
		}
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !protectedBhyveInfo(info, 0, false) || info.Size() > 12*8193 {
			return ErrUnknown
		}
		observation, e := supervisorJournal(f, first.Job, p.Facility)
		if e != nil {
			return e
		}
		return supervisorHeader(conn, supervisorReply{Schema: supervisorSchema, Status: "ok", Generation: observation.Generation, InputSet: observation.InputSet, Snapshot: &observation})
	}
	bounded, stop, e := supervisorJobContext(ctx, p.Profile, started, first.EndNS)
	if e != nil {
		return e
	}
	defer stop()
	work, workStop, e := supervisorLocalContext(bounded, started.Add(time.Duration(workSeconds(p.Profile.Limits))*time.Second))
	if e != nil {
		return e
	}
	defer workStop()
	preflight, preflightStop, e := supervisorContext(work, first.EndNS)
	if e != nil {
		return e
	}
	defer preflightStop()
	host, e := openSupervisorHost(preflight, p, first.Job)
	if e != nil {
		return e
	}
	var generation [16]byte
	if _, e = rand.Read(generation[:]); e != nil {
		host.Close()
		return e
	}
	inputSet, _ := source.ObjectID("worker-supervisor-inputs", struct{ Job, Profile, Facility, Generation string }{first.Job.Digest(), p.Profile.ID(), p.Facility, hex.EncodeToString(generation[:])})
	s := supervisorSession{host: host, profile: p.Profile, record: supervisorRecord{Schema: supervisorSchema, Facility: p.Facility, Generation: hex.EncodeToString(generation[:]), InputSet: inputSet, State: "new", Job: first.Job, Proofs: []Retirement{}}}
	host.generation = s.record.Generation
	host.hardEnd, _ = bounded.Deadline()
	return s.serveFirst(bounded, conn, &first)
}

type freeBSDSupervisorHost struct {
	policy        supervisorPolicy
	job           Job
	root          *os.Root
	lock, journal *os.File
	inputs        *BhyveInputs
	tools         map[string]retainedBhyveFile
	active        *freeBSDVM
	used          map[string]bool
	generation    string
	observations  []supervisorRetirementObservation
	hardEnd       time.Time
	dev           *os.Root
	devInfo       os.FileInfo
	devFS         syscall.Fsid
}

func openSupervisorHost(ctx context.Context, p supervisorPolicy, j Job) (*freeBSDSupervisorHost, error) {
	if p.check() != nil || j.Check(p.Profile) != nil || os.Geteuid() != 0 {
		return nil, ErrUnavailable
	}
	h := &freeBSDSupervisorHost{policy: p, job: j, tools: map[string]retainedBhyveFile{}, used: map[string]bool{}}
	good := false
	defer func() {
		if !good {
			h.Close()
		}
	}()
	var e error
	h.root, e = os.OpenRoot(supervisorRoot)
	if e != nil {
		return nil, e
	}
	h.lock, e = h.root.OpenFile(".", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	info, e := h.lock.Stat()
	if e != nil || !protectedBhyveInfo(info, 0, true) {
		return nil, ErrUnavailable
	}
	if e = syscall.Flock(int(h.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return nil, ErrUnknown
	}
	// A prior journal, even complete, is retained. No restart/alternate job can
	// erase it, reuse its inputs, resurrect a permit or guess process ownership.
	if _, e = h.root.Lstat("slot.jsonl"); !os.IsNotExist(e) {
		return nil, ErrUnknown
	}
	h.inputs, e = OpenBhyveInputs(ctx, supervisorRoot+"/inputs", 0, j, p.Profile)
	if e != nil {
		return nil, e
	}
	for name, digest := range p.ToolSHA256 {
		f, e := h.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return nil, e
		}
		info, e := f.Stat()
		if e != nil || !protectedBhyveInfo(info, 0, false) || info.Mode().Perm()&0100 == 0 || info.Size() < 1 || info.Size() > 32<<20 {
			_ = f.Close()
			return nil, ErrUnavailable
		}
		r := retainedBhyveFile{file: f, info: info, name: name, hash: digest}
		h.tools[name] = r
		if !r.matchesHash(ctx) {
			return nil, ErrUnavailable
		}
	}
	h.dev, e = os.OpenRoot("/dev")
	if e != nil {
		return nil, e
	}
	h.devInfo, e = h.dev.Stat(".")
	if e != nil {
		return nil, e
	}
	var fs syscall.Statfs_t
	if e = syscall.Statfs("/dev", &fs); e != nil {
		return nil, e
	}
	h.devFS = fs.Fsid
	if !h.devViewStable() {
		return nil, ErrUnavailable
	}
	if e = reaperControl(2, nil); e != nil {
		return nil, e
	}
	// Broker overhead is bounded separately from the job login class. This is
	// virtual address space, not evidence of an aggregate physical-memory cap.
	if e = syscall.Setrlimit(syscall.RLIMIT_AS, guestRlimit(uint64(p.BrokerVMBytes))); e != nil {
		return nil, e
	}
	if e = syscall.Setrlimit(syscall.RLIMIT_CORE, guestRlimit(0)); e != nil {
		return nil, e
	}
	if e = h.Check(ctx, j, p.Profile); e != nil {
		return nil, e
	}
	// Creation and directory sync precede the first durable reserved/start record.
	h.journal, e = h.root.OpenFile("slot.jsonl", os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, ErrUnknown
	}
	if e = h.lock.Sync(); e != nil {
		return nil, ErrUnknown
	}
	if e = h.Record(supervisorRecord{Schema: supervisorSchema, Facility: p.Facility, Job: j, State: "opened", Proofs: []Retirement{}}); e != nil {
		return nil, ErrUnknown
	}
	good = true
	return h, nil
}
func (h *freeBSDSupervisorHost) Record(r supervisorRecord) error {
	if h.journal == nil || r.Job != h.job || r.Facility != h.policy.Facility {
		return ErrUnknown
	}
	r.NativeObservations = append([]supervisorRetirementObservation(nil), h.observations...)
	b, e := source.Canonical(r)
	if e != nil || len(b) > 8192 {
		return ErrUnknown
	}
	info, e := h.journal.Stat()
	if e != nil || info.Size() > 12*8192 {
		return ErrUnknown
	}
	n, e := h.journal.Write(append(b, '\n'))
	if e != nil || n != len(b)+1 {
		return ErrUnknown
	}
	return h.journal.Sync()
}
func (h *freeBSDSupervisorHost) Close() {
	// Retained journal/data are never deleted. Close is not retirement proof.
	if h.dev != nil {
		_ = h.dev.Close()
	}
	if h.inputs != nil {
		h.inputs.Close()
	}
	for _, r := range h.tools {
		_ = r.file.Close()
	}
	if h.journal != nil {
		_ = h.journal.Close()
	}
	if h.lock != nil {
		_ = h.lock.Close()
	}
	if h.root != nil {
		_ = h.root.Close()
	}
}

type supervisorOutput struct {
	body  bytes.Buffer
	limit int64
}

func (b *supervisorOutput) Write(p []byte) (int, error) {
	if int64(len(p)) > b.limit-int64(b.body.Len()) {
		return 0, ErrUnknown
	}
	return b.body.Write(p)
}
func (h *freeBSDSupervisorHost) control(ctx context.Context, name string, args ...string) ([]byte, error) {
	r, ok := h.tools[name]
	if !ok || !r.matchesHash(ctx) {
		return nil, ErrUnavailable
	}
	cmd := exec.CommandContext(ctx, "/dev/fd/3", args...)
	cmd.ExtraFiles = []*os.File{r.file}
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.Dir = supervisorRoot
	out := &supervisorOutput{limit: 64 << 10}
	cmd.Stdout = out
	cmd.Stderr = &supervisorOutput{limit: 4096}
	cmd.WaitDelay = time.Second
	if e := cmd.Run(); e != nil {
		return nil, e
	}
	return out.body.Bytes(), nil
}
func (h *freeBSDSupervisorHost) Check(ctx context.Context, j Job, p Profile) error {
	if j != h.job || p.ID() != h.policy.Profile.ID() || ctx.Err() != nil {
		return ErrUnavailable
	}
	release, e := syscall.Sysctl("kern.osrelease")
	if e != nil || release != h.policy.Release {
		return ErrUnavailable
	}
	version, e := syscall.Sysctl("kern.version")
	sum := sha256.Sum256([]byte(version))
	if e != nil || hex.EncodeToString(sum[:]) != h.policy.KernelVersionSHA256 {
		return ErrUnavailable
	}
	for _, r := range h.tools {
		if !r.matchesHash(ctx) {
			return ErrUnavailable
		}
	}
	for _, phase := range []string{"build", "test"} {
		f, e := h.Files(ctx, phase)
		if e != nil {
			return e
		}
		if !h.used[phase] {
			l, e := BhyveLaunch(j, p, phase, f)
			if e != nil || l.RevalidateInputs(ctx, j, p) != nil {
				return ErrUnavailable
			}
		}
	}
	checks := []struct {
		name, tool string
		args       []string
	}{{"rctl", "rctl", []string{"-n", "loginclass:" + supervisorClass}}, {"pf-main", "pfctl", []string{"-sr"}}, {"pf-anchor", "pfctl", []string{"-a", "codevium", "-sr"}}, {"tap", "ifconfig", []string{h.policy.Tap}}}
	for _, check := range checks {
		b, e := h.control(ctx, check.tool, check.args...)
		sum := sha256.Sum256(b)
		if e != nil || hex.EncodeToString(sum[:]) != h.policy.SnapshotSHA256[check.name] {
			return ErrUnavailable
		}
	}
	b, e := h.control(ctx, "pfctl", "-si")
	if e != nil || !bytes.HasPrefix(b, []byte("Status: Enabled")) {
		return ErrUnavailable
	}
	// Exact approved RCTL snapshot must include these aggregate rules. A snapshot
	// hash alone cannot silently omit the controls required by the fixed policy.
	b, e = h.control(ctx, "rctl", "-n", "loginclass:"+supervisorClass)
	if e != nil {
		return e
	}
	for _, rule := range []string{fmt.Sprintf("loginclass:%s:vmemoryuse:deny=%d/loginclass", supervisorClass, h.policy.AggregateVMBytes), fmt.Sprintf("loginclass:%s:cputime:sigkill=%d/loginclass", supervisorClass, h.policy.CPUSeconds)} {
		if !slicesContainsLine(string(b), rule) {
			return ErrUnavailable
		}
	}
	b, e = h.control(ctx, "zfs", "get", "-Hp", "-o", "property,value", "quota,reservation,used,available", h.policy.Dataset)
	if e != nil {
		return e
	}
	values := map[string]int64{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 2 {
			return ErrUnavailable
		}
		n, e := strconv.ParseInt(fields[1], 10, 64)
		if e != nil {
			return e
		}
		if _, duplicate := values[fields[0]]; duplicate || n < 0 {
			return ErrUnavailable
		}
		switch fields[0] {
		case "quota", "reservation", "used", "available":
		default:
			return ErrUnavailable
		}
		values[fields[0]] = n
	}
	if len(values) != 4 || values["quota"] != h.policy.DiskQuotaBytes || values["reservation"] < h.policy.DiskQuotaBytes || values["used"] > h.policy.DiskQuotaBytes-h.policy.DiskReserveBytes || values["available"] < h.policy.DiskReserveBytes {
		return ErrUnavailable
	}
	b, e = h.control(ctx, "zfs", "get", "-Hp", "-o", "value", "mountpoint", h.policy.Dataset)
	mount := strings.TrimSpace(string(b))
	if e != nil || !filepath.IsAbs(mount) || filepath.Clean(mount) != mount || mount == "/" || !(supervisorRoot == mount || strings.HasPrefix(supervisorRoot, mount+"/")) {
		return ErrUnavailable
	}
	mi, e := os.Stat(mount)
	if e != nil {
		return e
	}
	ri, e := h.root.Stat(".")
	if e != nil {
		return e
	}
	ms, mok := mi.Sys().(*syscall.Stat_t)
	rs, rok := ri.Sys().(*syscall.Stat_t)
	if !mok || !rok || ms.Dev != rs.Dev {
		return ErrUnavailable
	}
	// All retained inputs and tools must actually consume this same dataset.
	inputRoot, e := h.inputs.root.Stat(".")
	if e != nil {
		return e
	}
	is, ok := inputRoot.Sys().(*syscall.Stat_t)
	if !ok || is.Dev != rs.Dev {
		return ErrUnavailable
	}
	toolBytes := int64(0)
	for _, r := range h.tools {
		info, e := r.file.Stat()
		if e != nil {
			return e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Dev != rs.Dev {
			return ErrUnavailable
		}
		toolBytes += info.Size()
	}
	for _, r := range h.inputs.files {
		info, e := r.file.Stat()
		if e != nil {
			return e
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Dev != rs.Dev {
			return ErrUnavailable
		}
	}
	if h.policy.storageUsage(values["used"], values["available"], toolBytes) != nil {
		return ErrUnavailable
	}
	// Available already excludes prepared disks and retained data: demand cleanup
	// headroom, not the complete job input budget a second time. The quota binds
	// total usage; exact ZFS overhead/fragmentation/snapshot fit remains unqualified.
	// No process scan, guest inspection, VM creation or configuration mutation.
	return ctx.Err()
}
func slicesContainsLine(text, line string) bool {
	for _, s := range strings.Split(strings.TrimSpace(text), "\n") {
		if s == line {
			return true
		}
	}
	return false
}
func (h *freeBSDSupervisorHost) Files(ctx context.Context, phase string) (BhyveFiles, error) {
	tap := ""
	if phase == "test" {
		tap = h.policy.Tap
	}
	return h.inputs.Files(ctx, phase, tap)
}

// One dedicated reaper process owns all its children. Fixed short control
// commands are waited before retirement; no unrelated host process is signalled.
func reaperControl(op uintptr, data unsafe.Pointer) error {
	_, _, e := syscall.Syscall6(syscall.SYS_PROCCTL, 0, uintptr(os.Getpid()), op, uintptr(data), 0, 0)
	if e != 0 {
		return e
	}
	return nil
}
func reaperEmpty() bool {
	var status struct {
		Flags, Children, Descendants uint32
		Reaper, PID                  int32
		Pad                          [15]uint32
	}
	if reaperControl(4, unsafe.Pointer(&status)) != nil {
		return false
	}
	return status.Flags&1 != 0 && status.Children == 0 && status.Descendants == 0
}
func reaperKill() error {
	var k struct {
		Sig     int32
		Flags   uint32
		Subtree int32
		Killed  uint32
		Failed  int32
		Pad     [15]uint32
	}
	k.Sig = int32(syscall.SIGKILL)
	return reaperControl(6, unsafe.Pointer(&k))
}

type monitorBootstrap struct {
	Job                   Job
	ProfileID, Phase, Tap string
	CPUMask               uint64
	EndNS                 int64
}
type freeBSDVM struct {
	mu                 sync.Mutex
	host               *freeBSDSupervisorHost
	phase, name        string
	end                int64
	cmd                *exec.Cmd
	in, out            *os.File
	done               chan struct{}
	stderr             *supervisorOutput
	device             os.FileInfo
	deviceMu           sync.Mutex
	retired, exchanged bool
	proof              Retirement
	observation        supervisorRetirementObservation
	stopErr            error
	stopOnce           sync.Once
	cancelWatch        context.CancelFunc
}

func (g *freeBSDVM) Name() string { return g.name }
func (h *freeBSDSupervisorHost) devViewStable() bool {
	if h.dev == nil || h.devInfo == nil {
		return false
	}
	path, e := os.Lstat("/dev")
	if e != nil || !os.SameFile(path, h.devInfo) {
		return false
	}
	held, e := h.dev.Stat(".")
	if e != nil || !os.SameFile(path, held) {
		return false
	}
	var fs syscall.Statfs_t
	if syscall.Statfs("/dev", &fs) != nil || fs.Fsid != h.devFS {
		return false
	}
	var typ []byte
	for _, c := range fs.Fstypename {
		if c == 0 {
			break
		}
		typ = append(typ, byte(c))
	}
	return string(typ) == "devfs"
}
func (h *freeBSDSupervisorHost) vmAbsent(ctx context.Context, name string) bool {
	if ctx.Err() != nil || !h.devViewStable() {
		return false
	}
	parent, e := h.dev.Lstat("vmm")
	if e == nil {
		st, ok := parent.Sys().(*syscall.Stat_t)
		view, viewOK := h.devInfo.Sys().(*syscall.Stat_t)
		if !ok || !viewOK || st.Dev != view.Dev {
			return false
		}
	} else if !os.IsNotExist(e) {
		return false
	}
	if _, e := h.dev.Lstat("vmm/" + name); !os.IsNotExist(e) {
		return false
	}
	dir, e := h.dev.Open("vmm.io")
	if os.IsNotExist(e) {
		return true
	}
	if e != nil {
		return false
	}
	defer dir.Close()
	info, e := dir.Stat()
	if e != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	view, viewOK := h.devInfo.Sys().(*syscall.Stat_t)
	if !ok || !viewOK || st.Dev != view.Dev {
		return false
	}
	for count := 0; count < 4096; count += 64 {
		if ctx.Err() != nil {
			return false
		}
		entries, e := dir.ReadDir(64)
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), name+".") {
				return false
			}
		}
		if e == io.EOF {
			return true
		}
		if e != nil {
			return false
		}
	}
	return false
}

func (h *freeBSDSupervisorHost) Start(ctx context.Context, j Job, p Profile, phase string) (Guest, error) {
	if h.active != nil || h.Check(ctx, j, p) != nil || !reaperEmpty() {
		return nil, ErrUnavailable
	}
	f, e := h.Files(ctx, phase)
	if e != nil {
		return nil, e
	}
	l, e := BhyveLaunch(j, p, phase, f)
	if e != nil || l.RevalidateInputs(ctx, j, p) != nil || !h.vmAbsent(ctx, l.Name) {
		return nil, ErrUnknown
	}
	end, e := supervisorEnd(ctx)
	if e != nil {
		return nil, e
	}
	g := &freeBSDVM{host: h, phase: phase, name: l.Name, end: end, done: make(chan struct{}), stderr: &supervisorOutput{limit: p.Limits.LogBytes}}
	h.active = g
	diskIndex := 2
	if phase == "test" {
		diskIndex = 3
	}
	disk, e := h.inputs.root.OpenFile(h.inputs.files[diskIndex].name, os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return g, e
	}
	defer disk.Close()
	info, e := disk.Stat()
	if e != nil || !os.SameFile(info, h.inputs.files[diskIndex].info) || !protectedBhyveInfo(info, 0, false) {
		return g, ErrUnavailable
	}
	boot, e := os.CreateTemp(supervisorRoot, ".bootstrap-")
	if e != nil {
		return g, e
	}
	// The bootstrap is an unlinked root-only anonymous descriptor; it carries no
	// credentials. Only literal metadata and an original monotonic deadline.
	defer boot.Close()
	if e = os.Remove(boot.Name()); e != nil {
		return g, e
	}
	if e = supervisorHeader(boot, monitorBootstrap{j, p.ID(), phase, f.Tap, h.policy.CPUMask, end}); e != nil {
		return g, e
	}
	if _, e = boot.Seek(0, 0); e != nil {
		return g, e
	}
	inRead, inWrite, e := os.Pipe()
	if e != nil {
		return g, e
	}
	g.in = inWrite
	outRead, outWrite, e := os.Pipe()
	if e != nil {
		_ = inRead.Close()
		return g, e
	}
	g.out = outRead
	cmd := exec.Command("/dev/fd/6", "--monitor-child")
	cmd.ExtraFiles = []*os.File{h.inputs.files[0].file, h.inputs.files[1].file, disk, h.tools["self"].file, boot}
	cmd.Stdin = inRead
	cmd.Stdout = outWrite
	cmd.Stderr = g.stderr
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.Dir = supervisorRoot
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	g.cmd = cmd
	h.used[phase] = true
	e = cmd.Start()
	_ = inRead.Close()
	_ = outWrite.Close()
	if e != nil {
		return g, e
	}
	go func() { _ = cmd.Wait(); close(g.done) }()
	// The original authority deadline survives Start's caller returning/cancelling.
	// EOF on the control connection separately causes source-owned retirement.
	watch, cancel := context.WithCancel(context.Background())
	g.cancelWatch = cancel
	go func() {
		anchor := time.Now()
		n, e := supervisorMono()
		left := time.Until(anchor.Add(time.Duration(end - n)))
		if e != nil {
			left = 0
		}
		timer := time.NewTimer(left)
		defer timer.Stop()
		select {
		case <-timer.C:
			cleanup, cancel := cleanupContext(context.Background(), h.hardEnd, time.Duration(p.Limits.CleanupSeconds)*time.Second)
			defer cancel()
			_ = g.stop(cleanup)
		case <-watch.Done():
		}
	}()
	// Retain the created device identity before acknowledging a successful start.
	for ctx.Err() == nil {
		if info, e = os.Lstat("/dev/vmm/" + g.name); e == nil {
			st, ok := info.Sys().(*syscall.Stat_t)
			if info.Mode()&os.ModeCharDevice == 0 || !ok || st.Uid != 0 || info.Mode().Perm() != 0600 {
				return g, ErrUnknown
			}
			g.deviceMu.Lock()
			g.device = info
			g.deviceMu.Unlock()
			return g, nil
		}
		select {
		case <-g.done:
			return g, ErrUnknown
		case <-ctx.Done():
			return g, ErrUnknown
		case <-time.After(10 * time.Millisecond):
		}
	}
	return g, ErrUnknown
}
func (g *freeBSDVM) Exchange(ctx context.Context, body []byte, limit int64) ([]byte, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.retired || g.exchanged || g.in == nil || g.out == nil || limit < 1 || limit > supervisorPhaseLimit(g.host.policy.Profile, g.phase) {
		return nil, ErrUnknown
	}
	g.exchanged = true
	end, stop, e := supervisorContext(ctx, g.end)
	if e != nil {
		return nil, e
	}
	defer stop()
	deadline, _ := end.Deadline()
	if e = g.in.SetWriteDeadline(deadline); e != nil {
		return nil, e
	}
	if e = g.out.SetReadDeadline(deadline); e != nil {
		return nil, e
	}
	interrupt := context.AfterFunc(end, func() { _ = g.in.SetWriteDeadline(time.Now()); _ = g.out.SetReadDeadline(time.Now()) })
	defer interrupt()
	n, e := g.in.Write(body)
	if e != nil || n != len(body) {
		return nil, ErrUnknown
	}
	// Keep stdin open through the external oracle. Bound malformed replies
	// before reading/allocating a header or artifact, including narrower callers.
	return supervisorGuestResponse(g.out, g.host.job, g.host.policy.Profile, g.phase, limit)
}
func (g *freeBSDVM) stop(ctx context.Context) error {
	g.stopOnce.Do(func() {
		if ctx.Err() != nil {
			g.stopErr = ErrUnknown
			return
		}
		if g.cancelWatch != nil {
			g.cancelWatch()
		}
		if g.in != nil {
			_ = g.in.Close()
		}
		if g.out != nil {
			_ = g.out.Close()
		}
		// This dedicated reaper owns the complete descendant tree; a recycled PID or
		// process-group number is never used as authority. Its failure retains UNKNOWN.
		if e := reaperKill(); e != nil {
			g.stopErr = ErrUnknown
			return
		}
		if g.cmd != nil && g.cmd.Process != nil {
			select {
			case <-g.done:
			case <-ctx.Done():
				g.stopErr = ErrUnknown
				return
			}
		}
		// Reap adopted descendants, then separately destroy/observe the kernel VM.
		for {
			var status syscall.WaitStatus
			pid, e := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
			if e == syscall.ECHILD || pid == 0 {
				break
			}
			if e != nil {
				g.stopErr = ErrUnknown
				return
			}
		}
		g.deviceMu.Lock()
		captured := g.device
		g.deviceMu.Unlock()
		// An attempted start without its original VM identity is UNKNOWN even if
		// the generated name is presently absent. Never manufacture no-effect proof.
		if g.cmd == nil || g.cmd.Process == nil || captured == nil || !g.host.devViewStable() {
			g.stopErr = ErrUnknown
			return
		}
		if !g.host.vmAbsent(ctx, g.name) {
			info, e := os.Lstat("/dev/vmm/" + g.name)
			g.deviceMu.Lock()
			device := g.device
			g.deviceMu.Unlock()
			if e != nil || device == nil || !os.SameFile(device, info) {
				g.stopErr = ErrUnknown
				return
			}
			if _, e = g.host.control(ctx, "bhyvectl", "--vm="+g.name, "--destroy"); e != nil {
				g.stopErr = ErrUnknown
				return
			}
		}
		if !g.host.vmAbsent(ctx, g.name) || !reaperEmpty() {
			g.stopErr = ErrUnknown
			return
		}
		var reaper struct {
			Flags, Children, Descendants uint32
			Reaper, PID                  int32
			Pad                          [15]uint32
		}
		if reaperControl(4, unsafe.Pointer(&reaper)) != nil || reaper.Flags&1 == 0 || reaper.Children != 0 || reaper.Descendants != 0 {
			g.stopErr = ErrUnknown
			return
		}
		observation := supervisorRetirementObservation{JobDigest: g.host.job.Digest(), ProfileID: g.host.policy.Profile.ID(), Facility: g.host.policy.Facility, Generation: g.host.generation, QualificationID: g.host.policy.QualificationID, Name: g.name, Phase: g.phase, ExitStatus: -1, ReaperFlags: reaper.Flags, ReaperChildren: reaper.Children, ReaperDescendants: reaper.Descendants, VMDevicesAbsent: true}
		if g.cmd != nil && g.cmd.Process != nil {
			observation.PID = g.cmd.Process.Pid
			if g.cmd.ProcessState != nil {
				observation.ExitStatus = g.cmd.ProcessState.ExitCode()
			}
		}
		g.deviceMu.Lock()
		device := g.device
		g.deviceMu.Unlock()
		if device != nil {
			if st, ok := device.Sys().(*syscall.Stat_t); ok {
				observation.DeviceDev = uint64(st.Dev)
				observation.DeviceInode = st.Ino
			}
		}
		view, _ := g.host.devInfo.Sys().(*syscall.Stat_t)
		if view == nil {
			g.stopErr = ErrUnknown
			return
		}
		observation.DeviceViewDev = uint64(view.Dev)
		observation.DeviceViewInode = view.Ino
		if observation.check() != nil {
			g.stopErr = ErrUnknown
			return
		}
		id, _ := source.ObjectID("worker-retirement", observation)
		g.observation = observation
		g.proof = Retirement{Name: g.name, Phase: g.phase, JobDigest: g.host.job.Digest(), ProfileID: g.host.policy.Profile.ID(), ObservationID: id}
	})
	return g.stopErr
}
func (h *freeBSDSupervisorHost) Retire(ctx context.Context, j Job, p Profile, guest Guest) (Retirement, error) {
	g, ok := guest.(*freeBSDVM)
	if !ok || g.host != h || h.active != g || j != h.job || p.ID() != h.policy.Profile.ID() {
		return Retirement{}, ErrUnknown
	}
	e := g.stop(ctx)
	g.mu.Lock()
	g.retired = true
	g.mu.Unlock()
	if e != nil || g.proof.ObservationID == "" {
		return Retirement{}, ErrUnknown
	}
	h.observations = append(h.observations, g.observation)
	h.active = nil
	return g.proof, nil
}

// ExecSupervisorMonitor is the private fixed child bootstrap. It has no path,
// command or configuration arguments and reads only inherited root descriptors.
// It must only be called for the literal --monitor-child entry in the separately
// qualified supervisor executable, never from the DB worker or public CLI.
func ExecSupervisorMonitor() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrUnavailable
	}
	p, e := loadSupervisorPolicy()
	if e != nil {
		return e
	}
	b := os.NewFile(7, "bootstrap")
	defer b.Close()
	var in monitorBootstrap
	if supervisorRead(b, &in) != nil || in.Job.Check(p.Profile) != nil || in.ProfileID != p.Profile.ID() || in.CPUMask != p.CPUMask || in.Phase != "build" && in.Phase != "test" || in.Phase == "build" && in.Tap != "" || in.Phase == "test" && in.Tap != p.Tap {
		return ErrUnavailable
	}
	n, e := supervisorMono()
	if e != nil || in.EndNS <= n {
		return ErrUnavailable
	}
	phaseCtx, phaseCancel, e := supervisorContext(context.Background(), in.EndNS)
	if e != nil {
		return e
	}
	defer phaseCancel()
	for fd, digest := range map[uintptr]string{3: p.Profile.MonitorSHA256, 4: p.Profile.FirmwareSHA256, 5: map[string]string{"build": p.Profile.BuildImageSHA256, "test": p.Profile.TestImageSHA256}[in.Phase]} {
		f := os.NewFile(fd, "retained")
		defer f.Close()
		info, e := f.Stat()
		if e != nil || !protectedBhyveInfo(info, 0, false) {
			return ErrUnavailable
		}
		r := retainedBhyveFile{file: f, info: info, hash: digest}
		if !r.matchesHash(phaseCtx) {
			return ErrUnavailable
		}
		runtime.KeepAlive(f)
	}
	// Join the preinstalled aggregate job class BEFORE executing the monitor.
	class, _ := syscall.BytePtrFromString(supervisorClass)
	_, _, err := syscall.Syscall(syscall.SYS_SETLOGINCLASS, uintptr(unsafe.Pointer(class)), 0, 0)
	if err != 0 {
		return err
	}
	// CPU_LEVEL_WHICH=3, CPU_WHICH_PID=2; exact source ABI is compile-only here.
	var mask [16]uint64
	mask[0] = p.CPUMask
	_, _, err = syscall.Syscall6(syscall.SYS_CPUSET_SETAFFINITY, 3, 2, ^uintptr(0), uintptr(unsafe.Sizeof(mask)), uintptr(unsafe.Pointer(&mask)), 0)
	if err != 0 {
		return err
	}
	if e = syscall.Setrlimit(syscall.RLIMIT_CORE, guestRlimit(0)); e != nil {
		return e
	}
	l, e := BhyveLaunch(in.Job, p.Profile, in.Phase, BhyveFiles{Monitor: "/dev/fd/3", Firmware: "/dev/fd/4", Disk: "/dev/fd/5", Tap: in.Tap})
	if e != nil {
		return e
	}
	// No secret-bearing environment, ambient descriptors, shell or caller argv.
	_ = syscall.Close(6)
	_ = syscall.Close(7)
	if n, e := supervisorMono(); e != nil || n >= in.EndNS {
		return ErrUnavailable
	}
	return syscall.Exec("/dev/fd/3", append([]string{"bhyve"}, l.Args...), l.Environment)
}

// RunFreeBSDSupervisor is the finite first-job service entry, not an installer.
// Invocation is a separately authorized activation: it binds the fixed local
// socket in an already prepared root-owned directory, never creates accounts,
// directories, network interfaces, policies, credentials or a second namespace.
// Existing sockets are retained/refused, including after uncertain shutdown.
func RunFreeBSDSupervisor(ctx context.Context) error {
	deadline, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || time.Until(deadline) > 2400*time.Second {
		return ErrUnavailable
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrUnavailable
	}
	p, e := loadSupervisorPolicy()
	if e != nil {
		return e
	}
	dir, e := os.Lstat(filepath.Dir(supervisorSocket))
	if e != nil || !dir.IsDir() || dir.Mode()&os.ModeSymlink != 0 || dir.Mode().Perm() != 0750 {
		return ErrUnavailable
	}
	st, ok := dir.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Gid != p.WorkerGID {
		return ErrUnavailable
	}
	if _, e = os.Lstat(supervisorSocket); !os.IsNotExist(e) {
		return ErrUnknown
	}
	oldMask := syscall.Umask(0077)
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: supervisorSocket, Net: "unix"})
	syscall.Umask(oldMask)
	if e != nil {
		return e
	}
	listener.SetUnlinkOnClose(false)
	defer listener.Close()
	info, e := os.Lstat(supervisorSocket)
	if e != nil || info.Mode()&os.ModeSocket == 0 {
		return ErrUnknown
	}
	if e = os.Lchown(supervisorSocket, 0, int(p.WorkerGID)); e != nil {
		return e
	}
	if e = os.Chmod(supervisorSocket, 0660); e != nil {
		return e
	}
	if e = listener.SetDeadline(deadline); e != nil {
		return e
	}
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	// A bounded number of unauthorized connection attempts cannot acquire a job.
	for attempts := 0; attempts < 16; attempts++ {
		conn, e := listener.AcceptUnix()
		if e != nil {
			return e
		}
		uid, e := supervisorPeer(conn)
		if e != nil || uid != p.WorkerUID {
			_ = conn.Close()
			continue
		}
		// Same dedicated process owns only this original session and fixed children.
		return ServeFreeBSDSupervisor(ctx, conn)
	}
	return ErrUnavailable
}
