// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
)

// All profiles, process output and custody observations below are synthetic.
// No test starts a process, listener, VM, provider, signer or database.
func fixture(t *testing.T) (Profile, Job, source.Tree, map[string][]byte) {
	t.Helper()
	p := Profile{AgentSHA256: strings.Repeat("a", 64), BuildImageSHA256: hostFixtureHash("build.disk"), FirmwareSHA256: hostFixtureHash("firmware"), GoSHA256: strings.Repeat("d", 64), MonitorSHA256: hostFixtureHash("monitor"), OracleAddress: "10.0.0.2:8080", Platform: "freebsd/amd64", Schema: ProfileSchema, TestImageSHA256: hostFixtureHash("test.disk"), Limits: Limits{ArtifactBytes: 4096, BootSeconds: 2, BuildCPUSeconds: 12, BuildSeconds: 10, CPUs: 1, CleanupSeconds: 2, DiskBytes: 1 << 20, LogBytes: 1024, MemoryMiB: 64, SourceBytes: 1 << 20, TestSeconds: 2, TransferSeconds: 2}}
	base := t.TempDir()
	src := filepath.Join(base, "source")
	if os.Mkdir(src, 0700) != nil || os.Mkdir(filepath.Join(src, "docs"), 0755) != nil {
		t.Fatal("fixture setup")
	}
	for _, name := range []string{"go.mod", "main.go", "docs/brief.md", "docs/research.md", "docs/decision.md", "docs/acceptance.md"} {
		body, e := os.ReadFile(filepath.Join("../../examples/first-go-service", name))
		if e != nil {
			t.Fatal(e)
		}
		if os.WriteFile(filepath.Join(src, name), body, 0644) != nil {
			t.Fatal("fixture write")
		}
	}

	prepared, e := serverclient.PrepareRevision(serverclient.Preparation{ChangeID: strings.Repeat("a", 32), Intent: "Go service build/test source", SourceDirectory: src, OutputDirectory: filepath.Join(base, "prepared")})
	if e != nil {
		t.Fatal(e)
	}
	tree, blobs, e := source.SnapshotServer(src)
	if e != nil {
		t.Fatal(e)
	}
	j := Job{Epoch: 1, ID: strings.Repeat("1", 32), LeaseUntilUnix: 1900000000, ObjectiveID: strings.Repeat("2", 32), OracleID: source.ID("oracle", []byte(OracleIDText)), OwnerID: strings.Repeat("3", 32), PolicyID: strings.Repeat("4", 64), ProfileID: p.ID(), ProjectID: strings.Repeat("5", 32), RevisionID: prepared.RevisionID, Schema: JobSchema, TaskID: strings.Repeat("6", 32), TreeID: prepared.Payload.TreeID}
	if j.Check(p) != nil {
		t.Fatal("invalid unit profile")
	}
	return p, j, tree, blobs
}

type intercept struct {
	t              *testing.T
	p              Profile
	j              Job
	events         []string
	active         int
	held, finished bool
	bad            string
	starts         int
	processes      int
	inputs         *BhyveInputs
}

func (b *intercept) Reserve(ctx context.Context, j Job, p Profile) (Reservation, error) {
	b.events = append(b.events, "reserve")
	if b.held || b.active != 0 {
		return nil, ErrUnknown
	}
	if j.Digest() != b.j.Digest() || p.ID() != b.p.ID() {
		return nil, ErrUnavailable
	}
	return b, nil
}
func (b *intercept) Check(ctx context.Context, j Job) error {
	b.events = append(b.events, "check")
	if j.Epoch != b.j.Epoch || b.bad == "revoked" {
		return ErrUnavailable
	}
	if b.bad == "change-after-check" && b.inputs != nil && b.starts == 0 {
		if err := os.WriteFile(filepath.Join(b.inputs.path, "build.disk"), []byte("changed after authority check"), 0600); err != nil {
			b.t.Fatal(err)
		}
	}
	return ctx.Err()
}
func (b *intercept) Files(ctx context.Context, phase string) (BhyveFiles, error) {
	b.events = append(b.events, "files:"+phase)
	if b.inputs == nil {
		_, b.inputs = hostInputsFixture(b.t, b.p, b.j)
	}
	tap := ""
	if phase == "test" {
		tap = "tap7"
	}
	if (b.bad == "second-root" || b.bad == "closed-original") && phase == "test" {
		if b.bad == "closed-original" {
			b.inputs.Close()
		}
		_, other := hostInputsFixture(b.t, b.p, b.j)
		return other.Files(ctx, phase, tap)
	}
	f, err := b.inputs.Files(ctx, phase, tap)
	if b.bad == "same-disk" {
		f.Disk = filepath.Join(b.inputs.path, "build.disk")
	}
	if b.bad == "unpinned-input" {
		f.inputs = nil
	}
	return f, err
}
func (b *intercept) Start(ctx context.Context, l Launch) (Guest, error) {
	b.events = append(b.events, "start:"+l.Phase)
	b.starts++
	if b.active != 0 {
		b.t.Fatal("two concurrent guests")
	}
	b.active++
	if b.bad == "start-unknown" {
		return nil, ErrUnknown
	}
	return &interceptGuest{b, l}, nil
}
func (b *intercept) Retire(ctx context.Context, g Guest) (Retirement, error) {
	phase := "build"
	if strings.HasSuffix(g.Name(), "-test") {
		phase = "test"
	}
	b.events = append(b.events, "retire:"+phase)
	if b.bad == "retire-"+phase {
		return Retirement{}, ErrUnknown
	}
	b.active--
	proof := Retirement{g.Name(), phase, b.j.Digest(), b.p.ID(), strings.Repeat("7", 64)}
	if b.bad == "wrong-proof" {
		proof.JobDigest = strings.Repeat("8", 64)
	}
	return proof, nil
}
func (b *intercept) StoreArtifact(ctx context.Context, j Job, blob, digest string, artifact []byte) (ArtifactCustody, error) {
	b.events = append(b.events, "store:artifact")
	if b.active != 0 {
		b.t.Fatal("artifact custody while build guest active")
	}
	if ctx.Err() != nil {
		return ArtifactCustody{}, ctx.Err()
	}
	actual := sha256.Sum256(artifact)
	if source.ID("blob", artifact) != blob || hex.EncodeToString(actual[:]) != digest {
		b.t.Fatal("artifact bytes lost before durable handoff")
	}
	// The intercepted boundary actually writes/fsyncs/readbacks the supplied bytes.
	// This is a temporary test store, not admitted production custody.
	path := filepath.Join(b.t.TempDir(), "artifact")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		b.t.Fatal(e)
	}
	_, e = f.Write(artifact)
	if e != nil || f.Sync() != nil || f.Close() != nil {
		b.t.Fatal("artifact persistence")
	}
	readback, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(readback, artifact) {
		b.t.Fatal("artifact readback")
	}
	receipt := ArtifactCustody{blob, digest, j.Digest(), b.p.ID(), strings.Repeat("9", 64)}
	if b.bad == "custody-unknown" {
		return ArtifactCustody{}, ErrUnknown
	}
	if b.bad == "custody-wrong-job" {
		receipt.JobDigest = strings.Repeat("8", 64)
	}
	return receipt, nil
}
func (b *intercept) Finish(ctx context.Context, r Result) error {
	b.events = append(b.events, "finish")
	b.finished = true
	if b.active != 0 {
		b.t.Fatal("capacity released with active guest")
	}
	if b.bad == "finish-unknown" {
		return ErrUnknown
	}
	b.held = false
	return nil
}
func (b *intercept) Hold(ctx context.Context, r Result) error {
	b.events = append(b.events, "hold")
	b.held = true
	return nil
}

type interceptGuest struct {
	b *intercept
	l Launch
}

func (g *interceptGuest) Name() string { return g.l.Name }
func (g *interceptGuest) Exchange(ctx context.Context, input []byte, maximum int64) ([]byte, error) {
	b := g.b
	b.events = append(b.events, "exchange:"+g.l.Phase)
	if b.bad == "transfer" {
		return nil, ErrUnknown
	}
	root := b.t.TempDir()
	native := &NativeGuest{profilePath: "/installed/profile.json", root: root, self: "/pinned/guest-agent"}
	native.invoke = func(c *exec.Cmd) error {
		b.processes++
		if c.Path != "/pinned/guest-agent" || !reflect.DeepEqual(c.Env, []string{"LANG=C", "LC_ALL=C"}) || !strings.Contains(strings.Join(c.Args, " "), "--expected-profile "+b.p.ID()) {
			b.t.Fatal("unsafe guest process invocation", c.Args, c.Env)
		}
		return os.WriteFile(filepath.Join(c.Dir, "artifact"), []byte("intercepted artifact; not an executable"), 0600)
	}
	native.start = func(c *exec.Cmd) error { b.processes++; return nil }
	defer native.Close()
	var output bytes.Buffer
	if e := ServeGuest(ctx, b.p, bytes.NewReader(input), &output, native); e != nil {
		return nil, e
	}
	raw := output.Bytes()
	if b.bad == "output-corrupt" {
		raw = append([]byte{}, raw[:len(raw)-1]...)
	}
	if int64(len(raw)) > maximum {
		b.t.Fatal("boundary failed output cap")
	}
	return raw, nil
}

type oracleIntercept struct{ b *intercept }

func (o oracleIntercept) Check(ctx context.Context, j Job, p Profile, artifact string) (Observation, error) {
	o.b.events = append(o.b.events, "oracle:outside")
	if o.b.active != 1 {
		o.b.t.Fatal("oracle without one test guest")
	}
	if o.b.bad == "oracle-unavailable" {
		return Observation{}, ErrUnknown
	}
	return Observation{artifact, j.Digest(), j.OracleID, p.ID(), o.b.bad != "oracle-failed"}, nil
}

func TestWorkerSourcePreparationToBuildRetireTestExternalOracle(t *testing.T) {
	p, j, tree, blobs := fixture(t)
	b := &intercept{t: t, p: p, j: j}
	result, e := Run(context.Background(), b, oracleIntercept{b}, j, p, tree, blobs)
	if e != nil || result.Outcome != "passed" || result.ArtifactBlob != source.ID("blob", []byte("intercepted artifact; not an executable")) || b.active != 0 || b.held || !b.finished || b.starts != 2 || b.processes != 2 || result.ArtifactReceipt != strings.Repeat("9", 64) {
		t.Fatal(result, b.events, e)
	}
	ordered := []string{}
	for _, event := range b.events {
		if strings.HasPrefix(event, "start:") || strings.HasPrefix(event, "retire:") || strings.HasPrefix(event, "oracle:") || event == "finish" || event == "store:artifact" {
			ordered = append(ordered, event)
		}
	}
	if !reflect.DeepEqual(ordered, []string{"start:build", "retire:build", "store:artifact", "start:test", "oracle:outside", "retire:test", "finish"}) {
		t.Fatal("wrong isolation/capacity ordering", ordered)
	}
}
func TestWorkerUncertaintyHoldsOriginalCapacityAndNeverRetries(t *testing.T) {
	for _, failure := range []string{"start-unknown", "retire-build", "retire-test", "wrong-proof", "transfer", "output-corrupt", "same-disk", "oracle-unavailable", "revoked", "custody-unknown", "custody-wrong-job", "finish-unknown", "unpinned-input", "second-root", "closed-original", "change-after-check"} {
		t.Run(failure, func(t *testing.T) {
			p, j, tree, blobs := fixture(t)
			b := &intercept{t: t, p: p, j: j, bad: failure}
			result, e := Run(context.Background(), b, oracleIntercept{b}, j, p, tree, blobs)
			if !errors.Is(e, ErrUnknown) || result.Outcome != "unknown" {
				t.Fatal("uncertainty became success", result, e)
			}
			if failure == "finish-unknown" {
				if !b.finished || b.events[len(b.events)-1] != "finish" {
					t.Fatal("uncertain finish was overwritten/retried", b.events)
				}
				return
			}
			if !b.held || b.finished {
				t.Fatal("unknown capacity released", b.events)
			}
			if (failure == "change-after-check" || failure == "unpinned-input") && b.starts != 0 {
				t.Fatal("invalid input reached first start", b.events)
			}
			if (failure == "second-root" || failure == "closed-original") && b.starts != 1 {
				t.Fatal("phase custody substitution reached test start", b.events)
			}
			before := b.starts
			if _, e := b.Reserve(context.Background(), j, p); !errors.Is(e, ErrUnknown) || b.starts != before {
				t.Fatal("retained capacity reused")
			}
			if failure == "retire-build" || failure == "wrong-proof" || failure == "start-unknown" || failure == "transfer" || failure == "output-corrupt" || failure == "second-root" || failure == "closed-original" || failure == "change-after-check" || strings.HasPrefix(failure, "custody-") {
				if b.starts > 1 {
					t.Fatal("test guest started before resolved build", b.events)
				}
			}
		})
	}
}
func TestWorkerIndependentFailureIsNotAcceptanceOrUnknownCleanup(t *testing.T) {
	p, j, tree, blobs := fixture(t)
	b := &intercept{t: t, p: p, j: j, bad: "oracle-failed"}
	r, e := Run(context.Background(), b, oracleIntercept{b}, j, p, tree, blobs)
	if e != nil || r.Outcome != "failed" || !b.finished || b.held || b.active != 0 {
		t.Fatal(r, b.events, e)
	}
}
func TestWorkerUnavailableOrInvalidInputHasNoFacilityEffects(t *testing.T) {
	p, j, tree, blobs := fixture(t)
	if _, e := Run(context.Background(), nil, nil, j, p, tree, blobs); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	for _, change := range []func(*Profile, *Job){func(p *Profile, j *Job) { p.Limits.MemoryMiB = 0 }, func(p *Profile, j *Job) { p.Limits.DiskBytes = 65 << 30 }, func(p *Profile, j *Job) { p.Limits.BuildSeconds = 11 }, func(p *Profile, j *Job) { p.OracleAddress = "127.0.0.1:8080" }, func(p *Profile, j *Job) { j.ProfileID = strings.Repeat("0", 64) }, func(p *Profile, j *Job) { j.TreeID = strings.Repeat("0", 64) }} {
		pp, jj := p, j
		change(&pp, &jj)
		b := &intercept{t: t, p: pp, j: jj}
		if _, e := Run(context.Background(), b, oracleIntercept{b}, jj, pp, tree, blobs); e == nil || len(b.events) != 0 {
			t.Fatal("invalid job touched facility", e, b.events)
		}
	}
}
func TestWorkerBhyveCommandsHaveNoBuildNetworkSharesOrAmbientEnvironment(t *testing.T) {
	p, j, _, _ := fixture(t)
	for _, phase := range []string{"build", "test"} {
		f := BhyveFiles{Monitor: "/pinned/bhyve", Firmware: "/pinned/firmware", Disk: "/owned/" + phase + ".img"}
		if phase == "test" {
			f.Tap = "tap7"
		}
		l, e := BhyveLaunch(j, p, phase, f)
		if e != nil {
			t.Fatal(e)
		}
		joined := strings.Join(l.Args, " ")
		for _, bad := range []string{"9p", "virtio-fs", "-G", "-D", "/Users/", "/home/"} {
			if strings.Contains(joined, bad) {
				t.Fatal("unapproved device/share/debug/destruction option", joined)
			}
		}
		if strings.Contains(joined, "virtio-net") != (phase == "test") || !reflect.DeepEqual(l.Environment, []string{"LANG=C", "LC_ALL=C"}) {
			t.Fatal(l)
		}
	}
	for _, bad := range []BhyveFiles{{Monitor: "/pinned/bhyve", Firmware: "/fw", Disk: "/owned/disk,extra"}, {Monitor: "/pinned/bhyve", Firmware: "/fw", Disk: "/disk", Tap: "tap7"}} {
		if _, e := BhyveLaunch(j, p, "build", bad); e == nil {
			t.Fatal("unsafe bhyve command accepted")
		}
	}
}
func TestWorkerGuestChildPlanIsFixedOfflineAndCannotSelectHostCredentials(t *testing.T) {
	p, _, _, _ := fixture(t)
	plan, e := guestChildPlan(p, "build", "/guest/job")
	if e != nil {
		t.Fatal(e)
	}
	if plan.binary != GuestGo || !reflect.DeepEqual(plan.args, []string{"go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", "/guest/job/artifact", "."}) {
		t.Fatal(plan)
	}
	env := strings.Join(plan.environment, "\n")
	for _, required := range []string{"GOPROXY=off", "GOSUMDB=off", "GOVCS=off", "CGO_ENABLED=0", "GOTOOLCHAIN=local", "HOME=/guest/job/home"} {
		if !strings.Contains(env, required) {
			t.Fatal(env)
		}
	}
	service, e := guestChildPlan(p, "test", "/guest/job")
	if e != nil || service.binary != "/guest/job/artifact" || len(service.environment) != 2 || len(service.args) != 1 {
		t.Fatal(service, e)
	}
	if _, e = guestChildPlan(p, "shell", "/guest/job"); e == nil {
		t.Fatal("arbitrary execution phase")
	}
}

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestWorkerHTTPOracleObservesFixedAddressAndRejectsFalseHealth(t *testing.T) {
	p, j, _, _ := fixture(t)
	for _, bad := range []string{"", "health", "large", "redirect"} {
		t.Run(bad, func(t *testing.T) {
			calls := 0
			o := NewHTTPOracle()
			defer o.Close()
			o.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Host != p.OracleAddress {
					t.Fatal("guest selected oracle target")
				}
				status, body := 200, "healthy\n"
				if r.URL.Path == "/missing" {
					status, body = 404, ""
				}
				if r.Method == "POST" {
					status, body = 405, ""
				}
				if bad == "health" {
					body = "passed"
				}
				if bad == "large" {
					body = strings.Repeat("x", 4097)
				}
				if bad == "redirect" {
					status = 302
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
			})
			obs, e := o.Check(context.Background(), j, p, strings.Repeat("a", 64))
			if bad == "" && (e != nil || !obs.Passed || calls != 3) {
				t.Fatal(obs, e, calls)
			}
			if bad != "" && e == nil && obs.Passed {
				t.Fatal("candidate health assertion accepted")
			}
		})
	}
}
func TestWorkerCodecBoundsAndGuestCannotReportAcceptance(t *testing.T) {
	p, j, tree, blobs := fixture(t)
	raw, e := packet(j, p, "build", tree, blobs, nil)
	if e != nil {
		t.Fatal(e)
	}
	h, _, _, e := readRequest(bytes.NewReader(raw), p)
	if e != nil || h.Job.Digest() != j.Digest() {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{raw[:2], append([]byte{255, 255, 255, 255}, raw[4:]...), raw[:len(raw)-1]} {
		if _, _, _, e = readRequest(bytes.NewReader(bad), p); e == nil {
			t.Fatal("truncated/oversized input accepted")
		}
	}
	var reply bytes.Buffer
	if writeHeader(&reply, map[string]any{"artifact_bytes": 0, "job_digest": j.Digest(), "phase": "test", "schema": "codevium.worker-output/v1", "passed": true}) != nil {
		t.Fatal("fixture encode")
	}
	if _, e = readResponse(reply.Bytes(), j, p, "test"); e == nil {
		t.Fatal("guest-issued acceptance accepted")
	}
}

func TestWorkerReadinessRetriesOnlyReadOnlyTransportBeforeAcceptance(t *testing.T) {
	p, j, _, _ := fixture(t)
	o := NewHTTPOracle()
	defer o.Close()
	calls, posts := 0, 0
	o.client.Transport = testTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("listener not started")
		}
		status, body := 200, "healthy\n"
		if r.URL.Path == "/missing" {
			status, body = 404, ""
		}
		if r.Method == "POST" {
			posts++
			return nil, errors.New("POST observation unavailable")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})
	_, e := o.Check(context.Background(), j, p, strings.Repeat("a", 64))
	if e == nil || calls != 4 || posts != 1 {
		t.Fatal("unsafe readiness/effect retry", e, calls, posts)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	before := calls
	if _, e = o.Check(ctx, j, p, strings.Repeat("a", 64)); e == nil || calls-before > 1 {
		t.Fatal("readiness escaped original cancellation", e, calls-before)
	}
}
func TestWorkerRequiresModuleBeforeFacilityAndAccountsAllCleanup(t *testing.T) {
	p, j, tree, blobs := fixture(t)
	without := source.Tree{}
	for _, entry := range tree {
		if entry.Path != "go.mod" {
			without = append(without, entry)
		}
	}
	j.TreeID, _ = source.ObjectID("tree", without)
	b := &intercept{t: t, p: p, j: j}
	if _, e := Run(context.Background(), b, oracleIntercept{b}, j, p, without, blobs); e == nil || len(b.events) != 0 {
		t.Fatal("module-less service touched facility", e, b.events)
	}
	p.Limits.BootSeconds = 1
	p.Limits.BuildSeconds = 1
	p.Limits.TestSeconds = 1
	p.Limits.TransferSeconds = 1
	p.Limits.CleanupSeconds = 799
	if p.Check() == nil {
		t.Fatal("three cleanup reserves exceeded 2400-second outer ceiling")
	}
	start := time.Now()
	ctx, stop := cleanupContext(context.Background(), start.Add(-time.Second), time.Second)
	defer stop()
	if ctx.Err() == nil {
		t.Fatal("expired absolute budget acquired fresh cleanup time")
	}
	ctx2, stop2 := cleanupContext(context.Background(), start.Add(time.Second), 2*time.Second)
	defer stop2()
	d, _ := ctx2.Deadline()
	if !d.Equal(start.Add(time.Second)) {
		t.Fatal("cleanup extended absolute deadline", d)
	}
}

func TestWorkerArtifactProtocolCeilingDoesNotAdmitAProfile(t *testing.T) {
	p, _, _, _ := fixture(t)
	for _, maximum := range []int64{4 << 20, 16 << 20} {
		p.Limits.ArtifactBytes = maximum
		if p.Check() != nil {
			t.Fatal("existing governed maximum rejected", maximum)
		}
	}
	p.Limits.ArtifactBytes = (16 << 20) + 1
	if p.Check() == nil {
		t.Fatal("governed artifact maximum widened")
	}
}
