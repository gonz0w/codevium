// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/gonz0w/codevium/internal/source"
)

const supervisorSchema = "codevium.vm-supervisor/v1"
const supervisorSocket = "/var/run/codevium/worker.sock"

// The local protocol deliberately has no command, path, UID, network, image,
// resource or configuration field. All of those come from root-owned admission.
// The worker supplies its original SQL-authorized job and monotonic deadline.
type supervisorRequest struct {
	Schema, Op, Facility, ProfileID, Generation, Phase string
	Job                                                Job
	EndNS, BodyBytes, ResponseLimit                    int64
	Result                                             Result
}
type supervisorReply struct {
	Schema, Generation, InputSet, Status string
	Files                                BhyveFiles
	Proof                                Retirement
	BodyBytes                            int64
	Snapshot                             *SupervisorObservation
}

func supervisorHeader(w io.Writer, v any) error {
	b, e := source.Canonical(v)
	if e != nil || len(b) > 8192 {
		return ErrUnavailable
	}
	if e = binary.Write(w, binary.BigEndian, uint32(len(b))); e != nil {
		return e
	}
	n, e := w.Write(b)
	if e == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return e
}
func supervisorRead(r io.Reader, v any) error {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n < 1 || n > 8192 {
		return ErrUnknown
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return e
	}
	return source.DecodeCanonical(b, v)
}
func supervisorEnd(ctx context.Context) (int64, error) {
	n, e := supervisorMono()
	if e != nil {
		return 0, e
	}
	d, ok := ctx.Deadline()
	left := time.Until(d)
	if !ok || ctx.Err() != nil || left <= 0 || left > 2400*time.Second {
		return 0, ErrUnavailable
	}
	return n + int64(left), nil
}
func supervisorContext(parent context.Context, end int64) (context.Context, context.CancelFunc, error) {
	anchor := time.Now()
	n, e := supervisorMono()
	left := time.Duration(end - n)
	if e != nil || end <= n || left > 2400*time.Second {
		return nil, nil, ErrUnavailable
	}
	return supervisorLocalContext(parent, anchor.Add(left))
}
func supervisorLocalContext(parent context.Context, deadline time.Time) (context.Context, context.CancelFunc, error) {
	if !deadline.After(time.Now()) {
		return nil, nil, ErrUnavailable
	}
	ctx, stop := context.WithDeadline(parent, deadline)
	return ctx, stop, nil
}

// SupervisorClient is the unprivileged worker's single original-job connection.
// Production construction authenticates root using the kernel, not a JSON claim.
// An uncertain mutation poisons this connection; no reconnect/retry is automatic.
type SupervisorClient struct {
	mu                             sync.Mutex
	conn                           net.Conn
	job                            Job
	profile                        Profile
	facility, generation, inputSet string
	files                          map[string]BhyveFiles
	active                         *supervisorGuest
	closed, failed                 bool
}
type supervisorGuest struct {
	client             *SupervisorClient
	phase, name        string
	end                int64
	exchanged, retired bool
}

func (c *SupervisorClient) request(ctx context.Context, op, phase string, body []byte, result Result, responseLimit int64) (supervisorReply, []byte, error) {
	var out supervisorReply
	end, e := supervisorEnd(ctx)
	if e != nil || c.conn == nil || c.closed || c.failed {
		return out, nil, ErrUnknown
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Now()) })
	defer stop()
	deadline, _ := ctx.Deadline()
	if e = c.conn.SetDeadline(deadline); e != nil {
		return out, nil, ErrUnknown
	}
	in := supervisorRequest{Schema: supervisorSchema, Op: op, Facility: c.facility, ProfileID: c.profile.ID(), Generation: c.generation, Phase: phase, Job: c.job, EndNS: end, BodyBytes: int64(len(body)), Result: result, ResponseLimit: responseLimit}
	e = supervisorHeader(c.conn, in)
	if e == nil && len(body) > 0 {
		var n int
		n, e = c.conn.Write(body)
		if e == nil && n != len(body) {
			e = io.ErrShortWrite
		}
	}
	if e == nil {
		e = supervisorRead(c.conn, &out)
	}
	identityOK := source.ValidID(out.Generation, 32) && source.ValidID(out.InputSet, 64)
	if op == "inspect" && out.Snapshot != nil && out.Snapshot.Uncertain && out.Generation == "" && out.InputSet == "" {
		identityOK = true
	}
	if e != nil || out.Schema != supervisorSchema || out.Status != "ok" || !identityOK || c.generation != "" && (out.Generation != c.generation || out.InputSet != c.inputSet) || out.BodyBytes < 0 || out.BodyBytes > c.profile.Limits.ArtifactBytes+(1<<20)+4 || op != "exchange" && out.BodyBytes != 0 || op == "exchange" && out.BodyBytes > responseLimit {
		c.failed = true
		return out, nil, ErrUnknown
	}
	c.generation, c.inputSet = out.Generation, out.InputSet
	var b []byte
	if out.BodyBytes > 0 {
		b = make([]byte, out.BodyBytes)
		_, e = io.ReadFull(c.conn, b)
		if e != nil {
			c.failed = true
			return out, nil, ErrUnknown
		}
	}
	return out, b, nil
}
func (c *SupervisorClient) Inputs(ctx context.Context, j Job, p Profile) (HostInputs, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if j != c.job || p.ID() != c.profile.ID() || c.files != nil {
		return nil, ErrUnavailable
	}
	if _, _, e := c.request(ctx, "inputs", "", nil, Result{}, 0); e != nil {
		return nil, e
	}
	c.files = map[string]BhyveFiles{}
	return c, nil
}
func (c *SupervisorClient) Check(ctx context.Context, j Job, p Profile) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if j != c.job || p.ID() != c.profile.ID() {
		return ErrUnavailable
	}
	_, _, e := c.request(ctx, "check", "", nil, Result{}, 0)
	return e
}
func (c *SupervisorClient) Files(ctx context.Context, phase, tap string) (BhyveFiles, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.files == nil {
		return BhyveFiles{}, ErrUnavailable
	}
	out, _, e := c.request(ctx, "files", phase, nil, Result{}, 0)
	if e != nil || out.Files.Tap != tap {
		return BhyveFiles{}, ErrUnavailable
	}
	f := out.Files
	f.inputs = c
	if _, e = BhyveLaunch(c.job, c.profile, phase, f); e != nil {
		return BhyveFiles{}, e
	}
	c.files[phase] = f
	return f, nil
}
func (c *SupervisorClient) revalidate(ctx context.Context, j Job, p Profile, l Launch) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.files[l.Phase]
	if !ok || j != c.job || p.ID() != c.profile.ID() || l.inputs != c {
		return ErrUnavailable
	}
	expected, e := BhyveLaunch(j, p, l.Phase, f)
	if e != nil || l.Name != expected.Name || l.Binary != expected.Binary || l.ProfileID != expected.ProfileID || l.ImageSHA256 != expected.ImageSHA256 || l.Limits != expected.Limits || !slices.Equal(l.Args, expected.Args) || !slices.Equal(l.Environment, expected.Environment) {
		return ErrUnavailable
	}
	_, _, e = c.request(ctx, "check", l.Phase, nil, Result{}, 0)
	return e
}
func (c *SupervisorClient) Start(ctx context.Context, j Job, p Profile, l Launch) (Guest, error) {
	if e := l.RevalidateInputs(ctx, j, p); e != nil {
		return nil, e
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil || l.inputs != c {
		return nil, ErrUnavailable
	}
	end, e := supervisorEnd(ctx)
	if e != nil {
		return nil, e
	}
	g := &supervisorGuest{client: c, phase: l.Phase, name: l.Name, end: end}
	c.active = g
	_, _, e = c.request(ctx, "start", l.Phase, nil, Result{}, 0)
	return g, e
}
func (g *supervisorGuest) Name() string { return g.name }
func (g *supervisorGuest) Exchange(ctx context.Context, body []byte, limit int64) ([]byte, error) {
	c := g.client
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != g || g.exchanged || g.retired || limit < 1 || limit > supervisorPhaseLimit(c.profile, g.phase) {
		return nil, ErrUnknown
	}
	g.exchanged = true
	ctx, stop, e := supervisorContext(ctx, g.end)
	if e != nil {
		return nil, e
	}
	defer stop()
	_, b, e := c.request(ctx, "exchange", g.phase, body, Result{}, limit)
	if int64(len(b)) > limit {
		return nil, ErrUnknown
	}
	return b, e
}
func (c *SupervisorClient) Retire(ctx context.Context, j Job, p Profile, g Guest) (Retirement, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, ok := g.(*supervisorGuest)
	if !ok || raw.client != c || c.active != raw || raw.retired || j != c.job || p.ID() != c.profile.ID() {
		return Retirement{}, ErrUnknown
	}
	raw.retired = true
	out, _, e := c.request(ctx, "retire", raw.phase, nil, Result{}, 0)
	if e == nil {
		c.active = nil
	}
	return out.Proof, e
}
func (c *SupervisorClient) Complete(ctx context.Context, j Job, p Profile, result Result) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil || j != c.job || p.ID() != c.profile.ID() || result.CheckFinal() != nil {
		return ErrUnknown
	}
	_, _, e := c.request(ctx, "complete", "", nil, result, 0)
	return e
}
func (c *SupervisorClient) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		_ = c.conn.Close()
	}
}

// The core is the actual root service dispatch. Tests intercept only physical
// OS effects and durable IO; they do not constitute native qualification.
type supervisorHost interface {
	Check(context.Context, Job, Profile) error
	Files(context.Context, string) (BhyveFiles, error)
	Start(context.Context, Job, Profile, string) (Guest, error)
	Retire(context.Context, Job, Profile, Guest) (Retirement, error)
	Record(supervisorRecord) error
	Close()
}
type supervisorRecord struct {
	Schema, Facility, Generation, InputSet, State string
	Job                                           Job
	Proofs                                        []Retirement
	Result                                        Result
	NativeObservations                            []supervisorRetirementObservation
}
type supervisorSession struct {
	host                                    supervisorHost
	profile                                 Profile
	record                                  supervisorRecord
	guest                                   Guest
	phase                                   string
	phaseEnd                                int64
	hardEnd                                 time.Time
	phaseCancel                             context.CancelFunc
	exchanged, unknown, retirementAttempted bool
}

func (s *supervisorSession) save(state string) error {
	s.record.State = state
	if e := s.host.Record(s.record); e != nil {
		s.unknown = true
		return ErrUnknown
	}
	return nil
}
func (s *supervisorSession) retire(ctx context.Context) (Retirement, error) {
	if s.guest == nil || s.retirementAttempted {
		return Retirement{}, ErrUnknown
	}
	s.retirementAttempted = true
	if s.phaseCancel != nil {
		defer s.phaseCancel()
	}
	proof, e := s.host.Retire(ctx, s.record.Job, s.profile, s.guest)
	if e != nil || proof.Name != s.guest.Name() || proof.Phase != s.phase || proof.JobDigest != s.record.Job.Digest() || proof.ProfileID != s.profile.ID() || !source.ValidID(proof.ObservationID, 64) {
		s.unknown = true
		_ = s.save("unknown")
		return Retirement{}, ErrUnknown
	}
	s.guest = nil
	s.record.Proofs = append(s.record.Proofs, proof)
	if e = s.save(s.phase + "-retired"); e != nil {
		return Retirement{}, e
	}
	return proof, nil
}
func (s *supervisorSession) operation(ctx context.Context, in supervisorRequest, body []byte) (supervisorReply, []byte, error) {
	out := supervisorReply{Schema: supervisorSchema, Generation: s.record.Generation, InputSet: s.record.InputSet, Status: "ok"}
	if s.unknown || in.Job != s.record.Job || in.Facility != s.record.Facility || in.ProfileID != s.profile.ID() || in.Schema != supervisorSchema || in.Op != "inputs" && in.Generation != s.record.Generation || in.Op == "inputs" && in.Generation != "" {
		return out, nil, ErrUnknown
	}
	if in.Op != "exchange" && (len(body) != 0 || in.ResponseLimit != 0) || in.Op != "complete" && in.Result != (Result{}) {
		return out, nil, ErrUnavailable
	}
	var e error
	switch in.Op {
	case "inputs":
		if s.record.State != "new" {
			return out, nil, ErrUnknown
		}
		e = s.host.Check(ctx, in.Job, s.profile)
		if e == nil {
			e = s.save("reserved")
		}
	case "check", "files":
		if s.record.State == "new" || s.record.State == "complete" {
			return out, nil, ErrUnknown
		}
		e = s.host.Check(ctx, in.Job, s.profile)
		if e == nil && in.Phase != "" {
			out.Files, e = s.host.Files(ctx, in.Phase)
		}
		if in.Op == "files" && in.Phase == "" {
			e = ErrUnavailable
		}
	case "start":
		if s.guest != nil || in.Phase == "build" && s.record.State != "reserved" || in.Phase == "test" && s.record.State != "build-retired" || in.Phase != "build" && in.Phase != "test" {
			return out, nil, ErrUnknown
		}
		// Apply the original packet fence here as well as at the RPC receive
		// boundary; an internal caller must not widen it through its context.
		startCtx, startCancel, err := supervisorContext(ctx, in.EndNS)
		if err != nil {
			return out, nil, err
		}
		defer startCancel()
		ctx = startCtx
		phaseAnchor := time.Now()
		if e = s.host.Check(ctx, in.Job, s.profile); e != nil {
			break
		}
		// Keep the original absolute cleanup reserve; a late request cannot
		// spend the reserve or reset an outer job budget.
		d, _ := ctx.Deadline()
		reservedEnd := s.hardEnd.Add(-time.Duration(s.profile.Limits.CleanupSeconds) * time.Second)
		if s.hardEnd.IsZero() || !reservedEnd.After(time.Now()) {
			return out, nil, ErrUnavailable
		}
		if reservedEnd.Before(d) {
			d = reservedEnd
		}
		seconds := s.profile.Limits.BuildSeconds
		if in.Phase == "test" {
			seconds = s.profile.Limits.TestSeconds
		}
		phaseEnd := phaseAnchor.Add(time.Duration(s.profile.Limits.BootSeconds+seconds) * time.Second)
		if phaseEnd.Before(d) {
			d = phaseEnd
		}
		if !d.After(time.Now()) {
			return out, nil, ErrUnavailable
		}
		// The ambiguous intent is durable BEFORE any process or kernel VM effect.
		if e = s.save(in.Phase + "-starting"); e != nil {
			break
		}
		s.phase, s.exchanged, s.retirementAttempted = in.Phase, false, false
		// An RPC reply must not cancel its retained phase lifetime.
		phaseCtx, phaseCancel := context.WithDeadline(context.WithoutCancel(ctx), d)
		s.phaseEnd, err = supervisorEnd(phaseCtx)
		if err != nil {
			phaseCancel()
			s.unknown = true
			_ = s.save("unknown")
			return out, nil, ErrUnknown
		}
		s.phaseCancel = phaseCancel
		s.guest, e = s.host.Start(phaseCtx, in.Job, s.profile, in.Phase)
		if e != nil || s.guest == nil {
			if s.guest == nil {
				phaseCancel()
			}
			s.unknown = true
			_ = s.save("unknown")
			return out, nil, ErrUnknown
		}
		e = s.save(in.Phase + "-running")
	case "exchange":
		if s.guest == nil || in.Phase != s.phase || s.exchanged || in.ResponseLimit < 1 || in.ResponseLimit > supervisorPhaseLimit(s.profile, s.phase) {
			return out, nil, ErrUnknown
		}
		s.exchanged = true
		reader := bytes.NewReader(body)
		header, _, _, err := readRequest(reader, s.profile)
		if err != nil || reader.Len() != 0 || header.Job != in.Job || header.Phase != s.phase {
			return out, nil, ErrUnavailable
		}
		phaseCtx, stop, err := supervisorContext(ctx, s.phaseEnd)
		if err != nil {
			return out, nil, err
		}
		defer stop()
		b, err := s.guest.Exchange(phaseCtx, body, in.ResponseLimit)
		if err == nil {
			_, err = readResponse(b, in.Job, s.profile, s.phase)
		}
		if err != nil {
			return out, nil, ErrUnknown
		}
		out.BodyBytes = int64(len(b))
		return out, b, nil
	case "retire":
		if in.Phase != s.phase {
			return out, nil, ErrUnknown
		}
		out.Proof, e = s.retire(ctx)
	case "complete":
		if s.record.State != "test-retired" || s.guest != nil || len(s.record.Proofs) != 2 || in.Result.CheckFinal() != nil || in.Result.JobID != in.Job.ID || in.Result.JobDigest != in.Job.Digest() || in.Result.ProfileID != s.profile.ID() || in.Result.BuildRetirement != s.record.Proofs[0].ObservationID || in.Result.TestRetirement != s.record.Proofs[1].ObservationID {
			return out, nil, ErrUnknown
		}
		// SQL acknowledged completion must precede this request. This physical
		// record is not evidence of the independent oracle or a signed result.
		s.record.Result = in.Result
		e = s.save("complete")
	default:
		e = ErrUnavailable
	}
	return out, nil, e
}

// serve owns one authenticated original-job connection. EOF/cancellation closes
// only this session and attempts its owned handle once. Startup never adopts a
// saved PID or relaunches from a retained starting/running record.
func (s *supervisorSession) serve(ctx context.Context, conn net.Conn) error {
	return s.serveFirst(ctx, conn, nil)
}
func (s *supervisorSession) serveFirst(ctx context.Context, conn net.Conn, first *supervisorRequest) error {
	defer conn.Close()
	defer s.host.Close()
	var ok bool
	s.hardEnd, ok = ctx.Deadline()
	if !ok {
		return ErrUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	defer func() {
		if s.guest != nil {
			cleanup, cancel := cleanupContext(ctx, s.hardEnd, time.Duration(s.profile.Limits.CleanupSeconds)*time.Second)
			defer cancel()
			_, _ = s.retire(cleanup)
		}
	}()
	for {
		// Idle IO cannot outlive the original whole-job envelope.
		if d, ok := ctx.Deadline(); ok {
			if s.guest != nil {
				anchor := time.Now()
				n, e := supervisorMono()
				if e != nil {
					return e
				}
				phaseDeadline := anchor.Add(time.Duration(s.phaseEnd - n))
				if phaseDeadline.Before(d) {
					d = phaseDeadline
				}
			}
			_ = conn.SetDeadline(d)
		} else {
			return ErrUnavailable
		}
		var in supervisorRequest
		if first != nil {
			in = *first
			first = nil
		} else if e := supervisorRead(conn, &in); e != nil {
			return e
		}
		opCtx, cancel, e := supervisorContext(ctx, in.EndNS)
		if e != nil {
			return e
		}
		d, _ := opCtx.Deadline()
		_ = conn.SetDeadline(d)
		bound := s.profile.Limits.SourceBytes + s.profile.Limits.ArtifactBytes + (1 << 20) + 4
		if in.BodyBytes < 0 || in.BodyBytes > bound || in.Op != "exchange" && in.BodyBytes != 0 {
			cancel()
			return ErrUnavailable
		}
		body := make([]byte, in.BodyBytes)
		_, e = io.ReadFull(conn, body)
		var out supervisorReply
		var response []byte
		if e == nil {
			out, response, e = s.operation(opCtx, in, body)
		}
		if e != nil {
			cancel()
			return e
		}
		e = supervisorHeader(conn, out)
		if e == nil && len(response) > 0 {
			var n int
			n, e = conn.Write(response)
			if e == nil && n != len(response) {
				e = io.ErrShortWrite
			}
		}
		cancel()
		if e != nil {
			return e
		}
		if in.Op == "complete" {
			return nil
		}
	}
}

func supervisorPhaseLimit(p Profile, phase string) int64 {
	if phase == "build" {
		return p.Limits.ArtifactBytes + (1 << 20) + 4
	}
	if phase == "test" {
		return (1 << 20) + 4
	}
	return 0
}

// Parse the actual serial reply under the caller's narrowed bound BEFORE any
// header/artifact allocation. A test guest can never send an artifact body.
func supervisorGuestResponse(r io.Reader, j Job, p Profile, phase string, limit int64) ([]byte, error) {
	if limit < 5 || limit > supervisorPhaseLimit(p, phase) {
		return nil, ErrUnknown
	}
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 || n > 1<<20 || int64(n) > limit-4 {
		return nil, ErrUnknown
	}
	header := make([]byte, n)
	if _, e := io.ReadFull(r, header); e != nil {
		return nil, e
	}
	var h response
	if source.DecodeCanonical(header, &h) != nil || h.Schema != "codevium.worker-output/v1" || h.JobDigest != j.Digest() || h.Phase != phase || h.ArtifactBytes < 0 || h.ArtifactBytes > p.Limits.ArtifactBytes || h.ArtifactBytes > limit-4-int64(n) || phase == "test" && h.ArtifactBytes != 0 || phase == "build" && h.ArtifactBytes == 0 {
		return nil, ErrUnknown
	}
	out := make([]byte, 4+int64(n)+h.ArtifactBytes)
	binary.BigEndian.PutUint32(out[:4], n)
	copy(out[4:], header)
	if _, e := io.ReadFull(r, out[4+int(n):]); e != nil {
		return nil, e
	}
	return out, nil
}

// Root independently caps a worker-supplied deadline by this profile's original
// locally anchored whole-job envelope, including the existing cleanup slices.
func supervisorJobContext(parent context.Context, p Profile, started time.Time, firstEnd int64) (context.Context, context.CancelFunc, error) {
	if p.Check() != nil {
		return nil, nil, ErrUnavailable
	}
	first, cancel, e := supervisorContext(parent, firstEnd)
	if e != nil {
		return nil, nil, e
	}
	defer cancel()
	d, _ := first.Deadline()
	hard := d.Add(3 * time.Duration(p.Limits.CleanupSeconds) * time.Second)
	local := started.Add(time.Duration(workSeconds(p.Limits)+3*p.Limits.CleanupSeconds) * time.Second)
	if local.Before(hard) {
		hard = local
	}
	return supervisorLocalContext(parent, hard)
}
