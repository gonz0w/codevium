// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

// No implementation is registered. This is physical enforcement, not a policy
// bool or an API capability. The actual native implementation must own bounded
// process/VM/IO/resource/network controls and durable attributable observations.
type workerNativeSupervisor interface {
	Inputs(context.Context, worker.Job, worker.Profile) (worker.HostInputs, error)
	Check(context.Context, worker.Job, worker.Profile) error
	Start(context.Context, worker.Job, worker.Profile, worker.Launch) (worker.Guest, error)
	Retire(context.Context, worker.Job, worker.Profile, worker.Guest) (worker.Retirement, error)
	Complete(context.Context, worker.Job, worker.Profile, worker.Result) error
}

// Protected admission/custody inputs only; never a candidate command payload.
type workerHostConfig struct {
	Facility, Root, Tap, ArtifactRequest string
	OwnerUID                             int
}
type workerSQLBoundary struct {
	job         worker.Job
	profile     worker.Profile
	host        workerHostConfig
	native      workerNativeSupervisor
	open        func(context.Context, string, string) (pgx.Tx, session, error)
	store       func(context.Context, workerArtifactInput, worker.Profile, []byte) ([]byte, string, bool, error)
	once        atomic.Bool
	reservation *workerSQLReservation
}
type workerSQLReservation struct {
	mu                                        sync.Mutex
	boundary                                  *workerSQLBoundary
	allocation                                workerAllocation
	inputs                                    worker.HostInputs
	guest                                     *workerSQLGuest
	retired                                   map[string]bool
	proofs                                    []worker.Retirement
	artifact                                  []byte
	artifactInput                             *workerArtifactInput
	artifactResult                            worker.Result
	phaseCancel                               context.CancelFunc
	phaseDeadline                             time.Time
	finishAttempted, artifactAttempted        bool
	failed, held, finished, allocationUnknown bool
}

// A single named dispatch retains the original replay/reclaim semantics.
// A set of pre-matched ready tasks competes for one available facility.
func (s *Server) dispatchAndRunWorker(ctx context.Context, certs []*x509.Certificate, offers []workerOffer, p worker.Profile, h workerHostConfig, native workerNativeSupervisor, oracle worker.Oracle) (worker.Result, workerRunSnapshot, error) {
	if !s.worker || native == nil || oracle == nil {
		return worker.Result{}, workerRunSnapshot{}, worker.ErrUnavailable
	}
	selected, packet, err := s.prepareWorkerTurn(ctx, certs, offers, p)
	if err != nil {
		return worker.Result{}, workerRunSnapshot{Selected: selected}, err
	}
	result, snapshot, err := s.runPreparedWorker(ctx, certs, packet, p, h, native, oracle)
	snapshot.Selected = selected
	return result, snapshot, err
}

type workerSQLGuest struct {
	reservation *workerSQLReservation
	raw         worker.Guest
	phase, name string
	exchanged   atomic.Bool
}
type workerRunSnapshot struct {
	// Resolve this exact assignment on a lost claim/prepare reply.
	Selected                        workerOffer
	Allocation                      *workerAllocation
	OriginalArtifactRequest         *workerArtifactInput
	Retirements                     []worker.Retirement
	AllocationAcknowledgmentUnknown bool
}

// This private application entry joins the saved prepared claim to the actual
// Run/SQL path. No route/config flag supplies a native implementation. Nil native
// refuses before any reservation, input IO or physical effect on all real hosts.
func (s *Server) runPreparedWorker(ctx context.Context, certs []*x509.Certificate, packet preparedWorkerDispatch, p worker.Profile, h workerHostConfig, native workerNativeSupervisor, oracle worker.Oracle) (worker.Result, workerRunSnapshot, error) {
	zero := initialWorkerResult(packet.Job)
	if !s.worker || native == nil || oracle == nil || packet.Job.Check(p) != nil || !source.ValidID(h.Facility, 64) || !source.ValidID(h.ArtifactRequest, 32) || h.ArtifactRequest == packet.Job.ID || h.OwnerUID < 0 || !filepath.IsAbs(h.Root) || filepath.Clean(h.Root) != h.Root || strings.ContainsAny(h.Root, ",\x00\r\n") {
		return zero, workerRunSnapshot{}, worker.ErrUnavailable
	}
	amount := p.Limits.SourceBytes + p.Limits.ArtifactBytes + (2 << 20)
	if !s.reserve(amount) {
		return zero, workerRunSnapshot{}, fault(503, "content-unavailable")
	}
	b := &workerSQLBoundary{job: packet.Job, profile: p, host: h, native: native}
	b.open = func(ctx context.Context, project, action string) (pgx.Tx, session, error) {
		return s.authenticate(ctx, certs, project, action)
	}
	b.store = func(ctx context.Context, a workerArtifactInput, p worker.Profile, body []byte) ([]byte, string, bool, error) {
		return s.storeWorkerArtifact(ctx, certs, a, p, body)
	}
	result, err := worker.Run(ctx, b, oracle, packet.Job, p, packet.Tree, packet.Blobs)
	snapshot := b.finishSnapshot()
	s.unreserve(amount)
	return result, snapshot, err
}

// Preflight descriptors are local read/identity locks, not physical containment.
// The native supervisor must own its effect handles and durable observations.
// Closing these never deletes data, retires a guest or releases SQL capacity.
func (b *workerSQLBoundary) finishSnapshot() workerRunSnapshot {
	out := b.snapshot()
	if r := b.reservation; r != nil {
		r.mu.Lock()
		r.artifact = nil
		if r.inputs != nil {
			r.inputs.Close()
		}
		r.mu.Unlock()
	}
	return out
}

func (b *workerSQLBoundary) snapshot() workerRunSnapshot {
	var out workerRunSnapshot
	if b.reservation == nil {
		return out
	}
	r := b.reservation
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.allocation
	out.Allocation = &a
	out.AllocationAcknowledgmentUnknown = r.allocationUnknown
	if r.artifactInput != nil {
		a := *r.artifactInput
		out.OriginalArtifactRequest = &a
	}
	out.Retirements = append([]worker.Retirement(nil), r.proofs...)
	return out
}
func (b *workerSQLBoundary) Reserve(ctx context.Context, j worker.Job, p worker.Profile) (worker.Reservation, error) {
	if b.native == nil || b.open == nil || b.store == nil || j != b.job || p.ID() != b.profile.ID() || !b.once.CompareAndSwap(false, true) {
		return nil, worker.ErrUnavailable
	}
	tx, state, err := b.open(ctx, j.ProjectID, workerExecuteAction)
	if err != nil {
		return nil, err
	}
	a, err := reserveWorkerAllocation(ctx, tx, state, j, p, b.host.Facility)
	if err != nil {
		if errors.Is(err, worker.ErrUnknown) {
			// Original intended identity only, not an acknowledged row or start permit.
			b.reservation = &workerSQLReservation{boundary: b, allocation: workerAllocation{FacilityID: b.host.Facility, Job: j, Result: initialWorkerResult(j), State: "reserved", Version: 1}, retired: map[string]bool{}, allocationUnknown: true}
		}
		return nil, err
	}
	r := &workerSQLReservation{boundary: b, allocation: a, retired: map[string]bool{}}
	b.reservation = r
	r.inputs, err = b.native.Inputs(ctx, j, p)
	if err == nil {
		err = b.native.Check(ctx, j, p)
	}
	if err != nil {
		_ = r.Hold(ctx, initialWorkerResult(j))
		return nil, worker.ErrUnknown
	}
	return r, nil
}

// Caller owns the returned transaction/locks and must check fresh DB time after
// subsequent waits. No readback creates another starting permit.
func (r *workerSQLReservation) live(ctx context.Context) (pgx.Tx, time.Time, error) {
	b := r.boundary
	j, p := b.job, b.profile
	tx, state, err := b.open(ctx, j.ProjectID, workerExecuteAction)
	if err != nil {
		return nil, time.Time{}, err
	}
	ok := false
	defer func() {
		if !ok {
			rollback(tx)
		}
	}()
	if err = workerAllocationRole(ctx, tx, false, j.ProjectID, j.OwnerID); err != nil {
		return nil, time.Time{}, err
	}
	until, err := workerJobAuthority(ctx, tx, state, j, p, workerExecuteAction, false)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err = workerFacilityLock(ctx, tx, b.host.Facility, p.ID(), j.ProjectID, j.ID); err != nil {
		return nil, time.Time{}, err
	}
	a, err := loadWorkerAllocation(ctx, tx, j, b.host.Facility, r.allocation.Version)
	if err != nil || a.State != r.allocation.State || a.Result != r.allocation.Result || a.ArtifactRequest != r.allocation.ArtifactRequest {
		return nil, time.Time{}, worker.ErrUnknown
	}
	ok = true
	return tx, until, nil
}
func (r *workerSQLReservation) Check(ctx context.Context, j worker.Job) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if j != r.boundary.job || r.failed || r.held || r.finished || r.allocationUnknown {
		return worker.ErrUnknown
	}
	tx, until, err := r.live(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if err = r.boundary.native.Check(ctx, j, r.boundary.profile); err != nil {
		return err
	}
	return workerAllocationTime(ctx, tx, until)
}
func (r *workerSQLReservation) Files(ctx context.Context, phase string) (worker.BhyveFiles, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed || r.held || r.finished || r.allocationUnknown || (phase == "build" && r.allocation.State != "reserved") || (phase == "test" && r.allocation.State != "build-retired") {
		return worker.BhyveFiles{}, worker.ErrUnknown
	}
	tap := ""
	if phase == "test" {
		tap = r.boundary.host.Tap
	}
	return r.inputs.Files(ctx, phase, tap)
}
func (r *workerSQLReservation) advance(ctx context.Context, next string, proof *worker.Retirement, result worker.Result) (*workerStartPermit, error) {
	b := r.boundary
	tx, state, err := b.open(ctx, b.job.ProjectID, workerExecuteAction)
	if err != nil {
		return nil, err
	}
	a, permit, err := advanceWorkerAllocation(ctx, tx, state, b.job, b.profile, b.host.Facility, r.allocation.Version, next, proof, result, b.host.ArtifactRequest, r.artifact)
	if err != nil {
		r.allocationUnknown = true
		return nil, err
	}
	r.allocation = a
	return permit, nil
}
func (r *workerSQLReservation) Start(ctx context.Context, l worker.Launch) (worker.Guest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.boundary
	j, p := b.job, b.profile
	if r.failed || r.held || r.finished || r.allocationUnknown || r.guest != nil || (l.Phase != "build" && l.Phase != "test") || (l.Phase == "build" && r.allocation.State != "reserved") || (l.Phase == "test" && r.allocation.State != "build-retired") {
		return nil, worker.ErrUnknown
	}
	// The input path is rechecked both before committing intent and after every
	// later SQL/host wait. Neither check is a native execution permission.
	if err := l.RevalidateInputs(ctx, j, p); err != nil {
		return nil, err
	}
	permit, err := r.advance(ctx, l.Phase+"-starting", nil, r.artifactResult)
	if err != nil {
		return nil, err
	}
	tx, until, err := r.live(ctx)
	if err != nil {
		r.failed = true
		return nil, err
	}
	defer rollback(tx)
	if err = b.native.Check(ctx, j, p); err == nil {
		err = l.RevalidateInputs(ctx, j, p)
	}
	var deadline time.Time
	if err == nil {
		deadline, err = workerEffectDeadline(ctx, tx, until)
	}
	if err != nil {
		r.failed = true
		return nil, worker.ErrUnknown
	}
	effect, stop := context.WithDeadline(ctx, deadline)
	handedOff := false
	defer func() {
		if !handedOff {
			stop()
		}
	}()
	if effect.Err() != nil || !permit.consume(j, p, l.Phase) {
		r.failed = true
		return nil, worker.ErrUnknown
	}
	r.phaseDeadline = deadline
	r.phaseCancel = stop
	handedOff = true
	raw, err := b.native.Start(effect, j, p, l)
	if raw != nil && raw.Name() == l.Name {
		r.guest = &workerSQLGuest{reservation: r, raw: raw, phase: l.Phase, name: l.Name}
	}
	if err != nil || r.guest == nil || effect.Err() != nil {
		r.failed = true
		return nil, worker.ErrUnknown
	}
	return r.guest, nil
}

// Use DB-relative remaining lifetime, anchored before the query to the local
// monotonic clock. Query latency is charged conservatively; host wall-clock skew
// cannot extend authority. The retained deadline also bounds guest IO.
func workerEffectDeadline(ctx context.Context, tx pgx.Tx, until time.Time) (time.Time, error) {
	anchor := time.Now()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, err
	}
	deadline := anchor.Add(until.Sub(now))
	if !until.After(now) || !deadline.After(time.Now()) {
		return time.Time{}, fault(409, "expired-authority")
	}
	return deadline, nil
}

func (g *workerSQLGuest) Name() string { return g.name }
func (g *workerSQLGuest) Exchange(ctx context.Context, input []byte, maximum int64) ([]byte, error) {
	r := g.reservation
	r.mu.Lock()
	p := r.boundary.profile
	bound := int64(1<<20) + 4
	inputBound := p.Limits.ArtifactBytes + bound
	if g.phase == "build" {
		bound += p.Limits.ArtifactBytes
		inputBound = p.Limits.SourceBytes + (1 << 20) + 4
	}
	deadline := r.phaseDeadline
	valid := !deadline.IsZero() && r.guest == g && !r.retired[g.phase] && !r.failed && maximum > 0 && maximum <= bound && int64(len(input)) <= inputBound && g.exchanged.CompareAndSwap(false, true)
	r.mu.Unlock()
	if !valid {
		return nil, worker.ErrUnknown
	}
	// The actual native Exchange must enforce this bound before buffering. This
	// defensive postcheck does not turn an unbounded supervisor into enforcement.
	effect, stop := context.WithDeadline(ctx, deadline)
	defer stop()
	if effect.Err() != nil {
		return nil, worker.ErrUnknown
	}
	body, err := g.raw.Exchange(effect, input, maximum)
	if err != nil || int64(len(body)) > maximum || effect.Err() != nil {
		return nil, worker.ErrUnknown
	}
	return body, nil
}
func (r *workerSQLReservation) retire(ctx context.Context, g *workerSQLGuest) (worker.Retirement, error) {
	b := r.boundary
	if r.guest != g || r.retired[g.phase] || (r.allocation.State != g.phase+"-starting") {
		return worker.Retirement{}, worker.ErrUnknown
	}
	r.retired[g.phase] = true // one attributable attempt, never retry an unknown stop
	proof, err := b.native.Retire(ctx, b.job, b.profile, g.raw)
	if err != nil || !workerRetirementMatches(b.job, &proof, g.phase) {
		r.failed = true
		return worker.Retirement{}, worker.ErrUnknown
	}
	if r.phaseCancel != nil {
		r.phaseCancel()
		r.phaseCancel = nil
	}
	r.proofs = append(r.proofs, proof)
	r.guest = nil
	if _, err = r.advance(ctx, g.phase+"-retired", &proof, r.artifactResult); err != nil {
		r.failed = true
		return worker.Retirement{}, worker.ErrUnknown
	}
	return proof, nil
}
func (r *workerSQLReservation) Retire(ctx context.Context, g worker.Guest) (worker.Retirement, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	owned, ok := g.(*workerSQLGuest)
	if !ok || owned.reservation != r || r.allocationUnknown {
		return worker.Retirement{}, worker.ErrUnknown
	}
	return r.retire(ctx, owned)
}
func (r *workerSQLReservation) StoreArtifact(ctx context.Context, j worker.Job, blob, hash string, body []byte) (worker.ArtifactCustody, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.boundary
	if j != b.job || r.failed || r.held || r.finished || r.allocationUnknown || r.allocation.State != "build-retired" || r.artifactAttempted || len(body) < 1 || int64(len(body)) > b.profile.Limits.ArtifactBytes {
		return worker.ArtifactCustody{}, worker.ErrUnknown
	}
	r.artifactAttempted = true
	tx, state, err := b.open(ctx, j.ProjectID, workerArtifactAction)
	if err != nil {
		r.failed = true
		return worker.ArtifactCustody{}, err
	}
	rollback(tx)
	a := workerArtifactInput{BlobID: blob, SHA256: hash, Job: j, RequestID: b.host.ArtifactRequest, Incarnation: state.incarnation, ExpiresUnix: state.now.Add(30 * time.Second).Unix()}
	r.artifactInput = &a // retain exact original key/envelope even on lost COMMIT
	response, _, replayed, err := b.store(ctx, a, b.profile, body)
	if err != nil || replayed || !bytes.Equal(response, workerArtifactResponse(a, int64(len(body)))) {
		r.failed = true
		return worker.ArtifactCustody{}, worker.ErrUnknown
	}
	custody, err := workerArtifactCustody(response, a.RequestID)
	if err != nil {
		return worker.ArtifactCustody{}, err
	}
	r.artifact = append([]byte(nil), body...)
	r.artifactResult = r.allocation.Result
	r.artifactResult.ArtifactBlob = blob
	r.artifactResult.ArtifactSHA256 = hash
	r.artifactResult.ArtifactReceipt = custody.ReceiptID
	return custody, nil
}
func (r *workerSQLReservation) Finish(ctx context.Context, result worker.Result) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failed || r.held || r.finished || r.finishAttempted || r.allocationUnknown || r.guest != nil || r.allocation.State != "test-retired" || result.CheckFinal() != nil {
		return worker.ErrUnknown
	}
	r.finishAttempted = true
	_, err := r.advance(ctx, "complete", nil, result)
	if err != nil {
		return worker.ErrUnknown
	}
	r.finished = true
	// Only acknowledged SQL completion may release physical capacity. A lost
	// broker reply is UNKNOWN; it does not prove release or retention.
	return r.boundary.native.Complete(ctx, r.boundary.job, r.boundary.profile, result)
}
func (r *workerSQLReservation) Hold(ctx context.Context, result worker.Result) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finished || r.finishAttempted || r.held || r.allocationUnknown || !workerResultIdentity(result, r.boundary.job) {
		return worker.ErrUnknown
	}
	if r.guest != nil && !r.retired[r.guest.phase] {
		_, _ = r.retire(ctx, r.guest)
	}
	if r.allocationUnknown {
		return worker.ErrUnknown
	}
	_, err := r.advance(ctx, "unknown", nil, r.allocation.Result)
	if err != nil {
		return worker.ErrUnknown
	}
	r.failed = true
	r.held = true
	return nil
}
