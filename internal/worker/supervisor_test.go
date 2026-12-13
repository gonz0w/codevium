// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

// The real protocol and Run are used over in-memory pipes. Every OS effect is
// intercepted; only literal nonexecutable custody fixtures touch the filesystem.
type brokerHostFixture struct {
	b             *intercept
	records       []supervisorRecord
	failRecord    string
	closed        bool
	starts, stops int
	startContext  context.Context
}

func (h *brokerHostFixture) Check(ctx context.Context, j Job, p Profile) error {
	if j != h.b.j || p.ID() != h.b.p.ID() {
		return ErrUnavailable
	}
	return ctx.Err()
}
func (h *brokerHostFixture) Files(ctx context.Context, phase string) (BhyveFiles, error) {
	tap := ""
	if phase == "test" {
		tap = "tap7"
	}
	return h.b.inputs.Files(ctx, phase, tap)
}
func (h *brokerHostFixture) Start(ctx context.Context, j Job, p Profile, phase string) (Guest, error) {
	h.starts++
	h.startContext = ctx
	if len(h.records) == 0 || h.records[len(h.records)-1].State != phase+"-starting" {
		h.b.t.Fatal("effect preceded durable ambiguous intent")
	}
	f, e := h.Files(ctx, phase)
	if e != nil {
		return nil, e
	}
	l, e := BhyveLaunch(j, p, phase, f)
	if e != nil {
		return nil, e
	}
	g, e := h.b.Start(ctx, l)
	if h.b.bad == "ack-lost-start" {
		return g, ErrUnknown
	}
	return g, e
}
func (h *brokerHostFixture) Retire(ctx context.Context, j Job, p Profile, g Guest) (Retirement, error) {
	h.stops++
	return h.b.Retire(ctx, g)
}
func (h *brokerHostFixture) Record(r supervisorRecord) error {
	r.Proofs = append([]Retirement(nil), r.Proofs...)
	h.records = append(h.records, r)
	if r.State == h.failRecord {
		return ErrUnknown
	}
	return nil
}
func (h *brokerHostFixture) Close() { h.closed = true }
func brokerPair(t *testing.T, b *intercept) (*SupervisorClient, *supervisorSession, *brokerHostFixture, <-chan error) {
	t.Helper()
	_, b.inputs = hostInputsFixture(t, b.p, b.j)
	h := &brokerHostFixture{b: b}
	s := &supervisorSession{host: h, profile: b.p, record: supervisorRecord{Schema: supervisorSchema, Job: b.j, Facility: strings.Repeat("a", 64), Generation: strings.Repeat("b", 32), InputSet: strings.Repeat("c", 64), State: "new", Proofs: []Retirement{}}}
	left, right := net.Pipe()
	c := &SupervisorClient{conn: left, job: b.j, profile: b.p, facility: s.record.Facility}
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, right); close(done) }()
	t.Cleanup(func() {
		c.Close()
		stop()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("broker did not stop after original connection close")
		}
	})
	return c, s, h, done
}

type brokerBoundary struct {
	b *intercept
	c *SupervisorClient
}

func (b brokerBoundary) Reserve(ctx context.Context, j Job, p Profile) (Reservation, error) {
	if _, e := b.b.Reserve(ctx, j, p); e != nil {
		return nil, e
	}
	if _, e := b.c.Inputs(ctx, j, p); e != nil {
		return nil, e
	}
	return b, nil
}
func (b brokerBoundary) Check(ctx context.Context, j Job) error { return b.c.Check(ctx, j, b.b.p) }
func (b brokerBoundary) Files(ctx context.Context, phase string) (BhyveFiles, error) {
	tap := ""
	if phase == "test" {
		tap = "tap7"
	}
	return b.c.Files(ctx, phase, tap)
}
func (b brokerBoundary) Start(ctx context.Context, l Launch) (Guest, error) {
	return b.c.Start(ctx, b.b.j, b.b.p, l)
}
func (b brokerBoundary) Retire(ctx context.Context, g Guest) (Retirement, error) {
	return b.c.Retire(ctx, b.b.j, b.b.p, g)
}
func (b brokerBoundary) StoreArtifact(ctx context.Context, j Job, blob, hash string, body []byte) (ArtifactCustody, error) {
	return b.b.StoreArtifact(ctx, j, blob, hash, body)
}
func (b brokerBoundary) Finish(ctx context.Context, r Result) error {
	if e := b.b.Finish(ctx, r); e != nil {
		return e
	}
	return b.c.Complete(ctx, b.b.j, b.b.p, r)
}
func (b brokerBoundary) Hold(ctx context.Context, r Result) error { return b.b.Hold(ctx, r) }
func TestWorkerBrokerCompleteJourneyUsesFixedRootCustody(t *testing.T) {
	p, j, tree, blobs := fixture(t)
	b := &intercept{t: t, p: p, j: j}
	c, s, h, done := brokerPair(t, b)
	result, e := Run(context.Background(), brokerBoundary{b, c}, oracleIntercept{b}, j, p, tree, blobs)
	if e != nil || result.Outcome != "passed" || b.active != 0 || h.starts != 2 || h.stops != 2 {
		t.Fatal(result, e, b.events)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	states := []string{}
	for _, r := range h.records {
		states = append(states, r.State)
		if r.Job != j || r.Generation != s.record.Generation || r.InputSet != s.record.InputSet {
			t.Fatal("custody identity changed")
		}
	}
	if !reflect.DeepEqual(states, []string{"reserved", "build-starting", "build-running", "build-retired", "test-starting", "test-running", "test-retired", "complete"}) {
		t.Fatal(states)
	}
	if !h.closed || s.record.Result != result || len(s.record.Proofs) != 2 {
		t.Fatal("completion did not retain exact evidence")
	}
}
func TestWorkerBrokerFailureDoesNotReplayStartOrRelease(t *testing.T) {
	for _, failure := range []string{"intent-sync", "running-sync", "ack-lost-start", "retire-build", "complete-sync"} {
		t.Run(failure, func(t *testing.T) {
			p, j, tree, blobs := fixture(t)
			b := &intercept{t: t, p: p, j: j}
			c, s, h, done := brokerPair(t, b)
			switch failure {
			case "intent-sync":
				h.failRecord = "build-starting"
			case "running-sync":
				h.failRecord = "build-running"
			case "complete-sync":
				h.failRecord = "complete"
			default:
				b.bad = failure
			}
			result, e := Run(context.Background(), brokerBoundary{b, c}, oracleIntercept{b}, j, p, tree, blobs)
			c.Close()
			<-done
			if !errors.Is(e, ErrUnknown) || result.Outcome != "unknown" {
				t.Fatal(result, e)
			}
			if failure == "intent-sync" && h.starts != 0 {
				t.Fatal("failed intent reached effect")
			}
			if failure != "complete-sync" && (h.starts > 1 || s.record.State == "complete") {
				t.Fatal("uncertain build reached test/completion")
			}
			if failure == "ack-lost-start" && (h.stops != 1 || b.active != 0) {
				t.Fatal("attributed failed start was not cleaned once")
			}
			// A complete record can exist even when its acknowledgement is lost. The
			// worker correctly reports UNKNOWN, never claims server retention/release.
			if failure == "complete-sync" && (s.record.State != "complete" || !b.finished) {
				t.Fatal("wrong completion ordering")
			}
		})
	}
}
func TestWorkerBrokerEOFOnlyRetiresItsOriginalHandle(t *testing.T) {
	p, j, _, _ := fixture(t)
	b := &intercept{t: t, p: p, j: j}
	c, s, h, done := brokerPair(t, b)
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if _, e := c.Inputs(ctx, j, p); e != nil {
		t.Fatal(e)
	}
	f, e := c.Files(ctx, "build", "")
	if e != nil {
		t.Fatal(e)
	}
	l, _ := BhyveLaunch(j, p, "build", f)
	if _, e = c.Start(ctx, j, p, l); e != nil {
		t.Fatal(e)
	}
	c.Close()
	<-done
	if h.starts != 1 || h.stops != 1 || b.active != 0 || s.record.State != "build-retired" {
		t.Fatal(h.starts, h.stops, b.active, s.record.State)
	}
}
func TestWorkerBrokerRejectsForeignIdentityReplayAndDeadlineExtension(t *testing.T) {
	p, j, _, _ := fixture(t)
	b := &intercept{t: t, p: p, j: j}
	_, b.inputs = hostInputsFixture(t, p, j)
	h := &brokerHostFixture{b: b}
	s := &supervisorSession{host: h, profile: p, hardEnd: time.Now().Add(10 * time.Second), record: supervisorRecord{Schema: supervisorSchema, Job: j, Facility: strings.Repeat("a", 64), Generation: strings.Repeat("b", 32), InputSet: strings.Repeat("c", 64), State: "reserved", Proofs: []Retirement{}}}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	end, _ := supervisorEnd(ctx)
	in := supervisorRequest{Schema: supervisorSchema, Job: j, Facility: s.record.Facility, Generation: s.record.Generation, ProfileID: p.ID(), Op: "start", Phase: "build", EndNS: end}
	for _, change := range []func(*supervisorRequest){func(r *supervisorRequest) { r.Generation = strings.Repeat("d", 32) }, func(r *supervisorRequest) { r.Job.Epoch++ }, func(r *supervisorRequest) { r.ProfileID = strings.Repeat("d", 64) }, func(r *supervisorRequest) { r.Facility = strings.Repeat("d", 64) }, func(r *supervisorRequest) { r.Op = "execute" }, func(r *supervisorRequest) { r.Phase = "shell" }, func(r *supervisorRequest) { r.Result.Outcome = "passed" }} {
		bad := in
		change(&bad)
		if _, _, e := s.operation(ctx, bad, nil); e == nil {
			t.Fatal("foreign operation admitted", bad)
		}
	}
	if h.starts != 0 {
		t.Fatal("foreign data reached effect")
	}
	if _, _, e := s.operation(ctx, in, nil); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.operation(ctx, in, nil); e == nil || h.starts != 1 {
		t.Fatal("start replay reached physical effect")
	}
	// Different wall clocks are irrelevant; the same monotonic end remains bound
	// through IPC and a delayed receive cannot reset the phase lifetime.
	before, _ := supervisorMono()
	late, lateStop, e := supervisorContext(ctx, before-1)
	if lateStop != nil {
		lateStop()
	}
	if e == nil || late != nil {
		t.Fatal("expired original deadline reset")
	}
	if s.phaseEnd > end || s.phaseEnd <= before {
		t.Fatal("original start deadline changed")
	}
	cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, _ = s.retire(cleanup)
}
func TestWorkerBrokerRejectsUnboundedOrExtendedProtocol(t *testing.T) {
	for _, payload := range []string{`{"command":"sh"}`, `{"path":"/tmp/foreign"}`, `{"Schema":"codevium.vm-supervisor/v1","Op":"inspect","extra":true}`} {
		var request supervisorRequest
		if source.DecodeCanonical([]byte(payload), &request) == nil {
			t.Fatal("extra operation field accepted")
		}
	}
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	done := make(chan error, 1)
	go func() { var in supervisorRequest; done <- supervisorRead(right, &in) }()
	if e := binary.Write(left, binary.BigEndian, uint32(8193)); e != nil {
		t.Fatal(e)
	}
	if e := <-done; e == nil {
		t.Fatal("oversized header allocated")
	}
}
func TestWorkerBrokerRemoteCustodyCannotSubstituteLaunch(t *testing.T) {
	p, j, _, _ := fixture(t)
	b := &intercept{t: t, p: p, j: j}
	c, _, h, _ := brokerPair(t, b)
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if _, e := c.Inputs(ctx, j, p); e != nil {
		t.Fatal(e)
	}
	f, e := c.Files(ctx, "build", "")
	if e != nil {
		t.Fatal(e)
	}
	l, e := BhyveLaunch(j, p, "build", f)
	if e != nil {
		t.Fatal(e)
	}
	for _, change := range []func(*Launch){func(l *Launch) { l.Binary = "/foreign/monitor" }, func(l *Launch) { l.Args = append(l.Args, "--foreign") }, func(l *Launch) { l.Environment = []string{"HOME=/foreign"} }, func(l *Launch) { l.Name += "-foreign" }, func(l *Launch) { l.Limits.CPUs++ }} {
		bad := l
		bad.Args = append([]string(nil), l.Args...)
		change(&bad)
		if _, e = c.Start(ctx, j, p, bad); e == nil {
			t.Fatal("substituted privileged invocation")
		}
	}
	if h.starts != 0 {
		t.Fatal("foreign launch reached physical effect")
	}
}

func TestWorkerBrokerStartReplyKeepsPhaseContextAndIdleExpiryCleans(t *testing.T) {
	p, j, _, _ := fixture(t)
	b := &intercept{t: t, p: p, j: j}
	c, s, h, done := brokerPair(t, b)
	ctx, stop := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer stop()
	if _, e := c.Inputs(ctx, j, p); e != nil {
		t.Fatal(e)
	}
	f, e := c.Files(ctx, "build", "")
	if e != nil {
		t.Fatal(e)
	}
	l, _ := BhyveLaunch(j, p, "build", f)
	if _, e = c.Start(ctx, j, p, l); e != nil {
		t.Fatal(e)
	}
	if h.startContext == nil || h.startContext.Err() != nil {
		t.Fatal("Start reply cancelled original phase context")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("idle phase postponed explicit cleanup until whole-job timeout")
	}
	if h.stops != 1 || b.active != 0 || s.record.State != "build-retired" || h.startContext.Err() == nil {
		t.Fatal("original phase not retired/cancelled once")
	}
}
func TestWorkerBrokerReceiveConversionChargesElapsedLatency(t *testing.T) {
	// A delayed receive/conversion uses its earlier captured anchor, never a new
	// full timeout when scheduling resumes. This needs no sleeping or fake clock.
	anchor := time.Now().Add(-time.Second)
	ctx, cancel, e := supervisorLocalContext(context.Background(), anchor.Add(100*time.Millisecond))
	if cancel != nil {
		cancel()
	}
	if e == nil || ctx != nil {
		t.Fatal("conversion latency extended expired effect deadline")
	}
}

func TestWorkerBrokerRestartReadsOriginalJournalWithoutReexecution(t *testing.T) {
	j, records := brokerJournalFixture(t)
	facility := strings.Repeat("a", 64)
	saved := brokerJournalBytes(t, records[:3])
	for _, tail := range []string{"", `{"partial":`} {
		raw := append(append([]byte(nil), saved...), []byte(tail)...)
		out, e := supervisorJournal(bytes.NewReader(raw), j, facility)
		if e != nil || !out.Uncertain || out.Job != j || out.Generation != records[2].Generation || len(out.Proofs) != 0 || tail != "" && out.State != "unknown" {
			t.Fatal(out, e)
		}
	}
	foreign := j
	foreign.Epoch++
	if _, e := supervisorJournal(bytes.NewReader(saved), foreign, facility); e == nil {
		t.Fatal("foreign original journal accepted")
	}
	// A historical UNKNOWN remains visible even after attributable cleanup. It
	// never becomes an accepted/reusable slot from this read-only projection.
	record := records[2]
	record.State = "unknown"
	raw := brokerJournalBytes(t, append(append(records[:3:3], record), records[4]))
	out, e := supervisorJournal(bytes.NewReader(raw), j, facility)
	if e != nil || !out.Uncertain || out.State != "build-retired" {
		t.Fatal(out, e)
	}
	// A complete original chain is an unsigned observation only, but its result
	// must still bind both independently attributable retained retirements.
	out, e = supervisorJournal(bytes.NewReader(brokerJournalBytes(t, records)), j, facility)
	if e != nil || out.Uncertain || out.State != "complete" || out.Result != records[8].Result {
		t.Fatal(out, e)
	}
}

func brokerJournalBytes(t *testing.T, records []supervisorRecord) []byte {
	t.Helper()
	var journal bytes.Buffer
	for _, r := range records {
		b, e := source.Canonical(r)
		if e != nil {
			t.Fatal(e)
		}
		journal.Write(b)
		journal.WriteByte('\n')
	}
	return journal.Bytes()
}

func brokerJournalFixture(t *testing.T) (Job, []supervisorRecord) {
	t.Helper()
	_, j, _, _ := fixture(t)
	r := supervisorRecord{Schema: supervisorSchema, Facility: strings.Repeat("a", 64), Job: j, State: "opened", Proofs: []Retirement{}}
	records := []supervisorRecord{r}
	r.Generation, r.InputSet = strings.Repeat("b", 32), strings.Repeat("c", 64)
	for _, state := range []string{"reserved", "build-starting", "build-running", "build-retired", "test-starting", "test-running", "test-retired", "complete"} {
		r.State = state
		if state == "build-retired" || state == "test-retired" {
			phase := strings.TrimSuffix(state, "-retired")
			name := "codevium-" + j.ID + "-" + strconv.FormatInt(j.Epoch, 10) + "-" + phase
			o := supervisorRetirementObservation{JobDigest: j.Digest(), ProfileID: j.ProfileID, Facility: r.Facility, Generation: r.Generation, QualificationID: strings.Repeat("d", 64), Name: name, Phase: phase, PID: 123, DeviceDev: 7, DeviceInode: 8, DeviceViewDev: 7, DeviceViewInode: 9, ReaperFlags: 1, VMDevicesAbsent: true}
			id, e := source.ObjectID("worker-retirement", o)
			if e != nil {
				t.Fatal(e)
			}
			r.Proofs = append(append([]Retirement(nil), r.Proofs...), Retirement{Name: name, Phase: phase, JobDigest: j.Digest(), ProfileID: j.ProfileID, ObservationID: id})
			r.NativeObservations = append(append([]supervisorRetirementObservation(nil), r.NativeObservations...), o)
		}
		if state == "complete" {
			r.Result = Result{Schema: ResultSchema, JobID: j.ID, JobDigest: j.Digest(), ProfileID: j.ProfileID, OracleID: j.OracleID, Outcome: "passed", ArtifactBlob: strings.Repeat("e", 64), ArtifactSHA256: strings.Repeat("f", 64), ArtifactReceipt: strings.Repeat("a", 64), BuildRetirement: r.Proofs[0].ObservationID, TestRetirement: r.Proofs[1].ObservationID}
		}
		records = append(records, r)
	}
	return j, records
}

func TestWorkerBrokerJournalRejectsCorruptCompletionAndHistory(t *testing.T) {
	for name, corrupt := range map[string]func([]supervisorRecord) []supervisorRecord{
		"complete-alone":      func(r []supervisorRecord) []supervisorRecord { return r[8:] },
		"missing-proof":       func(r []supervisorRecord) []supervisorRecord { r[8].Proofs = nil; return r },
		"missing-result":      func(r []supervisorRecord) []supervisorRecord { r[8].Result = Result{}; return r },
		"missing-observation": func(r []supervisorRecord) []supervisorRecord { r[8].NativeObservations = nil; return r },
		"foreign-observation": func(r []supervisorRecord) []supervisorRecord {
			r[4].NativeObservations[0].Generation = strings.Repeat("e", 32)
			return r
		},
		"unproven-retirement": func(r []supervisorRecord) []supervisorRecord {
			r[4].NativeObservations[0].VMDevicesAbsent = false
			return r
		},
		"wrong-observation-hash": func(r []supervisorRecord) []supervisorRecord {
			r[4].Proofs[0].ObservationID = strings.Repeat("e", 64)
			return r
		},
		"result-proof-mismatch": func(r []supervisorRecord) []supervisorRecord {
			r[8].Result.TestRetirement = r[8].Result.BuildRetirement
			return r
		},
		"foreign-result": func(r []supervisorRecord) []supervisorRecord { r[8].Result.JobID = strings.Repeat("e", 32); return r },
		"early-result":   func(r []supervisorRecord) []supervisorRecord { r[7].Result = r[8].Result; return r },
		"skipped-phase":  func(r []supervisorRecord) []supervisorRecord { return append(r[:2:2], r[4:]...) },
		"evidence-regression": func(r []supervisorRecord) []supervisorRecord {
			r[5].Proofs = nil
			r[5].NativeObservations = nil
			return r
		},
		"replaced-history": func(r []supervisorRecord) []supervisorRecord {
			o := &r[5].NativeObservations[0]
			o.PID++
			r[5].Proofs[0].ObservationID, _ = source.ObjectID("worker-retirement", *o)
			return r
		},
		"after-complete": func(r []supervisorRecord) []supervisorRecord { return append(r, r[8]) },
		"unknown-cannot-resume": func(r []supervisorRecord) []supervisorRecord {
			u := r[3]
			u.State = "unknown"
			return append(append(r[:4:4], u), r[4:]...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			j, records := brokerJournalFixture(t)
			// Each historical line owns its cumulative evidence, as on disk.
			for i := range records {
				records[i].Proofs = append([]Retirement(nil), records[i].Proofs...)
				records[i].NativeObservations = append([]supervisorRetirementObservation(nil), records[i].NativeObservations...)
			}
			out, e := supervisorJournal(bytes.NewReader(brokerJournalBytes(t, corrupt(records))), j, strings.Repeat("a", 64))
			if e == nil || !out.Uncertain {
				t.Fatalf("malformed original evidence became certain: %+v, %v", out, e)
			}
		})
	}
}

func TestWorkerBrokerOriginalInspectionNeedsNoLiveSocket(t *testing.T) {
	p, _, _, _ := fixture(t)
	j, records := brokerJournalFixture(t)
	facility := strings.Repeat("a", 64)
	for _, count := range []int{3, len(records)} {
		raw := brokerJournalBytes(t, records[:count])
		out, e := supervisorOriginalJournal(bytes.NewReader(raw), p, facility)
		if e != nil || out.Job != j || out.Uncertain != (count != len(records)) {
			t.Fatal(out, e)
		}
		if _, e = supervisorOriginalJournal(bytes.NewReader(raw), p, strings.Repeat("f", 64)); e == nil {
			t.Fatal("foreign installed facility accepted")
		}
		foreign := p
		foreign.Limits.CPUs++
		if _, e = supervisorOriginalJournal(bytes.NewReader(raw), foreign, facility); e == nil {
			t.Fatal("foreign installed profile accepted")
		}
	}
	u := records[2]
	u.State = "unknown"
	unknown := brokerJournalBytes(t, append(records[:3:3], u))
	partial := append(brokerJournalBytes(t, records[:3]), []byte(`{"partial":`)...)
	for _, raw := range [][]byte{unknown, partial} {
		out, e := supervisorOriginalJournal(bytes.NewReader(raw), p, facility)
		if e != nil || !out.Uncertain || out.Job != j || out.State != "unknown" {
			t.Fatal("original UNKNOWN/partial prefix lost", out, e)
		}
	}
	malformed := records[0]
	malformed.Generation = strings.Repeat("e", 32)
	// No socket/OS dependency exists in the actual retained-record parser.
	for _, raw := range [][]byte{nil, []byte("{\"partial\":"), brokerJournalBytes(t, []supervisorRecord{malformed}), brokerJournalBytes(t, records[1:]), bytes.Repeat([]byte{'x'}, 12*8193+1)} {
		out, e := supervisorOriginalJournal(bytes.NewReader(raw), p, facility)
		if e == nil || !out.Uncertain {
			t.Fatal("unbound/oversized original journal accepted", out, e)
		}
	}
}

type brokerHeaderReader struct {
	r     io.Reader
	bytes int
}

func (r *brokerHeaderReader) Read(b []byte) (int, error) {
	n, e := r.r.Read(b)
	r.bytes += n
	return n, e
}
func TestWorkerBrokerGuestReplyRejectsBeforeBodyOrOversizedHeaderRead(t *testing.T) {
	p, j, _, _ := fixture(t)
	for _, kind := range []string{"test-artifact", "small-header-limit", "small-artifact-limit"} {
		t.Run(kind, func(t *testing.T) {
			var b bytes.Buffer
			phase := "test"
			artifact := int64(1)
			limit := int64(1<<20) + 4
			if kind == "small-artifact-limit" {
				phase = "build"
				artifact = p.Limits.ArtifactBytes
				limit = 1024
			}
			if e := writeHeader(&b, response{ArtifactBytes: artifact, JobDigest: j.Digest(), Phase: phase, Schema: "codevium.worker-output/v1"}); e != nil {
				t.Fatal(e)
			}
			headerSize := b.Len()
			if kind == "small-header-limit" {
				limit = 8
			}
			r := &brokerHeaderReader{r: bytes.NewReader(b.Bytes())}
			if _, e := supervisorGuestResponse(r, j, p, phase, limit); e == nil {
				t.Fatal("invalid body bound accepted")
			}
			want := headerSize
			if kind == "small-header-limit" {
				want = 4
			}
			if r.bytes != want {
				t.Fatal("read past bounded header before refusal", r.bytes, want)
			}
		})
	}
}
func TestWorkerBrokerLateStartCannotSpendAbsoluteCleanupReserve(t *testing.T) {
	p, j, _, _ := fixture(t)
	b := &intercept{t: t, p: p, j: j}
	_, b.inputs = hostInputsFixture(t, p, j)
	h := &brokerHostFixture{b: b}
	s := &supervisorSession{host: h, profile: p, hardEnd: time.Now().Add(time.Duration(p.Limits.CleanupSeconds) * time.Second / 2), record: supervisorRecord{Schema: supervisorSchema, Facility: strings.Repeat("a", 64), Generation: strings.Repeat("b", 32), InputSet: strings.Repeat("c", 64), Job: j, State: "reserved"}}
	ctx, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	end, _ := supervisorEnd(ctx)
	_, _, e := s.operation(ctx, supervisorRequest{Schema: supervisorSchema, Op: "start", Facility: s.record.Facility, Generation: s.record.Generation, ProfileID: p.ID(), Phase: "build", Job: j, EndNS: end}, nil)
	if e == nil || h.starts != 0 || len(h.records) != 0 {
		t.Fatal("late start spent original cleanup reserve")
	}
	cleanup, cancel := cleanupContext(context.Background(), s.hardEnd, time.Duration(p.Limits.CleanupSeconds)*time.Second)
	defer cancel()
	deadline, _ := cleanup.Deadline()
	if deadline.After(s.hardEnd) {
		t.Fatal("cleanup reset original hard end")
	}
}
func brokerPolicyFixture(t *testing.T) supervisorPolicy {
	p, _, _, _ := fixture(t)
	q := supervisorPolicy{Schema: "codevium.vm-supervisor-policy/v1", Facility: strings.Repeat("a", 64), Release: "15.1-RELEASE-p1", Dataset: "tank/codevium", Tap: "tap7", QualificationID: strings.Repeat("b", 64), KernelVersionSHA256: strings.Repeat("c", 64), BudgetSHA256: "3ee66b9b1f36de4f8782f68de1fe440839bb48e7020cea6ebe58589856aa39c7", Profile: p, WorkerUID: 501, WorkerGID: 501, CPUMask: 1, AggregateVMBytes: 1 << 30, BrokerVMBytes: 1 << 30, CPUSeconds: 120, DiskQuotaBytes: 16 << 30, DiskReserveBytes: 2 << 30, ToolSHA256: map[string]string{}, SnapshotSHA256: map[string]string{}}
	for _, name := range []string{"self", "bhyvectl", "pfctl", "zfs", "rctl", "ifconfig"} {
		q.ToolSHA256[name] = strings.Repeat("d", 64)
	}
	for _, name := range []string{"rctl", "pf-main", "pf-anchor", "tap"} {
		q.SnapshotSHA256[name] = strings.Repeat("e", 64)
	}
	if q.check() != nil {
		t.Fatal("synthetic policy shape invalid")
	}
	return q
}
func TestWorkerBrokerStorageCountsPreparedBytesOnceAndPreservesReserve(t *testing.T) {
	q := brokerPolicyFixture(t)
	q.Profile.Limits.DiskBytes = 12 << 30
	if e := q.storageUsage(12<<30, 4<<30, 100<<20); e != nil {
		t.Fatal("prepared disks double-counted as free capacity", e)
	}
	for _, change := range []func(*supervisorPolicy){func(p *supervisorPolicy) { p.DiskQuotaBytes = 65 << 30 }, func(p *supervisorPolicy) { p.DiskReserveBytes = 1 << 62 }, func(p *supervisorPolicy) { p.AggregateVMBytes = 17 << 30 }, func(p *supervisorPolicy) { p.BrokerVMBytes = 1 << 62 }, func(p *supervisorPolicy) { p.Release = "16.0-CURRENT" }, func(p *supervisorPolicy) { p.WorkerUID = 0 }, func(p *supervisorPolicy) { p.BudgetSHA256 = strings.Repeat("f", 64) }} {
		bad := q
		change(&bad)
		if bad.check() == nil {
			t.Fatal("incompatible source envelope accepted")
		}
	}
	if q.storageUsage((14<<30)+1, 2<<30, 100<<20) == nil || q.storageUsage(12<<30, (2<<30)-1, 100<<20) == nil || q.storageUsage(12<<30, 4<<30, 1<<62) == nil {
		t.Fatal("cleanup reserve or bounded arithmetic bypassed")
	}
}
func TestWorkerBrokerRetirementRequiresCapturedDeviceAndStableView(t *testing.T) {
	o := supervisorRetirementObservation{JobDigest: strings.Repeat("a", 64), ProfileID: strings.Repeat("b", 64), Facility: strings.Repeat("c", 64), QualificationID: strings.Repeat("d", 64), Generation: strings.Repeat("e", 32), Name: "recorded-job-build", Phase: "build", PID: 1234, DeviceDev: 7, DeviceInode: 8, DeviceViewDev: 7, DeviceViewInode: 9, ReaperFlags: 1, VMDevicesAbsent: true}
	if o.check() != nil {
		t.Fatal("synthetic attributable observation invalid")
	}
	for _, change := range []func(*supervisorRetirementObservation){func(o *supervisorRetirementObservation) { o.DeviceInode = 0 }, func(o *supervisorRetirementObservation) { o.DeviceViewDev++ }, func(o *supervisorRetirementObservation) { o.DeviceViewInode = 0 }, func(o *supervisorRetirementObservation) { o.PID = 0 }, func(o *supervisorRetirementObservation) { o.ReaperDescendants = 1 }, func(o *supervisorRetirementObservation) { o.VMDevicesAbsent = false }} {
		bad := o
		change(&bad)
		if bad.check() == nil {
			t.Fatal("name-only/process-only/changed-view absence became proof")
		}
	}
}

func TestWorkerBrokerSuppliedDeadlineCannotInflateProfileEnvelope(t *testing.T) {
	p, _, _, _ := fixture(t)
	anchor := time.Now()
	now, _ := supervisorMono()
	parent, stop := context.WithTimeout(context.Background(), 2400*time.Second)
	defer stop()
	ctx, cancel, e := supervisorJobContext(parent, p, anchor, now+int64(300*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer cancel()
	deadline, _ := ctx.Deadline()
	want := anchor.Add(time.Duration(workSeconds(p.Limits)+3*p.Limits.CleanupSeconds) * time.Second)
	if deadline.After(want) {
		t.Fatal("worker inflated profile toward generic2400s")
	}
	short, shortStop := context.WithTimeout(context.Background(), time.Second)
	defer shortStop()
	ctx2, cancel2, e := supervisorJobContext(short, p, anchor, now+int64(300*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	defer cancel2()
	shortEnd, _ := short.Deadline()
	end2, _ := ctx2.Deadline()
	if end2.After(shortEnd) {
		t.Fatal("parent absolute deadline extended")
	}
}
