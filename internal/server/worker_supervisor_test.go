// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

// Actual Run and server SQL, with only authentication/pgx and physical effects
// intercepted. The four protected inputs are literal data, never VM images or
// executed files. No process, connection, listener, credential or guest is made.
type supervisorStage struct {
	name, action string
	steps        []revisionSQL
	commitLost   bool
}
type supervisorFixture struct {
	t        *testing.T
	v        custodyFixture
	tree     source.Tree
	blobs    map[string][]byte
	b        *workerSQLBoundary
	stages   []supervisorStage
	txs      []*revisionTx
	events   []string
	failure  string
	active   int
	deadline time.Time
	receipt  []byte
}

func supervisorFiles(t *testing.T, example string) *supervisorFixture {
	t.Helper()
	v := allocationInput(t)
	tree, blobs, err := source.SnapshotServer(example)
	if err != nil {
		t.Fatal(err)
	}
	v.f.treeID, _ = source.ObjectID("tree", tree)
	v.f.revision, _ = source.Canonical(source.Revision{ChangeID: strings.Repeat("e", 32), TreeID: v.f.treeID, Dependencies: source.Dependencies{Reads: []source.Read{}, Revisions: []string{}, Writes: []string{"."}}})
	v.f.revisionID = source.ID("revision", v.f.revision)
	v.a.Job.TreeID = v.f.treeID
	v.a.Job.RevisionID = v.f.revisionID
	root := filepath.Join(t.TempDir(), "protected")
	if err = os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	hashes := map[string]string{}
	for _, name := range []string{"monitor", "firmware", "build.disk", "test.disk"} {
		body := []byte("nonexecutable literal input: " + name)
		mode := os.FileMode(0600)
		if name == "monitor" {
			mode = 0500
		}
		if err = os.WriteFile(filepath.Join(root, name), body, mode); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(body)
		hashes[name] = hex.EncodeToString(h[:])
	}
	v.p.MonitorSHA256 = hashes["monitor"]
	v.p.FirmwareSHA256 = hashes["firmware"]
	v.p.BuildImageSHA256 = hashes["build.disk"]
	v.p.TestImageSHA256 = hashes["test.disk"]
	v.a.Job.ProfileID = v.p.ID()
	f := &supervisorFixture{t: t, v: v, tree: tree, blobs: blobs}
	b := &workerSQLBoundary{job: v.a.Job, profile: v.p, host: workerHostConfig{Facility: strings.Repeat("6", 64), ArtifactRequest: v.a.RequestID, Root: root, OwnerUID: os.Getuid(), Tap: "tap0"}}
	f.b = b
	b.native = f
	return f
}

func supervisorInput(t *testing.T, failure string) *supervisorFixture {
	t.Helper()
	f := supervisorFiles(t, "../../examples/first-go-service")
	f.failure = failure
	b, v := f.b, f.v
	a := workerAllocation{FacilityID: b.host.Facility, Job: b.job, Result: initialWorkerResult(b.job), State: "reserved", Version: 1}
	a1 := a
	a1.State = "build-starting"
	a1.Version = 2
	a2 := a1
	a2.State = "build-retired"
	a2.Version = 3
	a2.Result.BuildRetirement = allocationProof(v, "build").ObservationID
	a3 := a2
	a3.State = "test-starting"
	a3.Version = 4
	a3.ArtifactRequest = v.a.RequestID
	a3.Result.ArtifactBlob = v.a.BlobID
	a3.Result.ArtifactSHA256 = v.a.SHA256
	a3.Result.ArtifactReceipt = source.ID("worker-artifact-receipt", workerArtifactResponse(v.a, int64(len(v.body))))
	a4 := a3
	a4.State = "test-retired"
	a4.Version = 5
	a4.Result.TestRetirement = allocationProof(v, "test").ObservationID
	live := func(a workerAllocation) []revisionSQL { return append(allocationAdvancePrefix(v, a), wfClock(v.f.now)) }
	advance := func(a workerAllocation, complete bool) []revisionSQL {
		return append(allocationAdvancePrefix(v, a), allocationAdvanceSuffix(v, complete)...)
	}
	add := func(name string, steps []revisionSQL) {
		f.stages = append(f.stages, supervisorStage{name: name, action: workerExecuteAction, steps: steps})
	}
	add("reserve", allocationReserveSQL(v))
	add("check build files", live(a))
	add("check build launch", live(a))
	add("build intent", advance(a, false))
	add("build handoff fence", live(a1))
	add("build retirement", advance(a1, false))
	add("check artifact", live(a2))
	f.stages = append(f.stages, supervisorStage{name: "artifact authentication", action: workerArtifactAction})
	add("check test files", live(a2))
	add("check test launch", live(a2))
	testSteps := allocationAdvancePrefix(v, a2)
	testSteps = append(testSteps, revisionSQL{kind: "row", fragment: "FROM codevium.requests", values: []any{workerArtifactResponse(v.a, int64(len(v.body))), 200}}, revisionSQL{kind: "row", fragment: "SELECT body=$3", values: []any{true}})
	add("test intent", append(testSteps, allocationAdvanceSuffix(v, false)...))
	add("test handoff fence", live(a3))
	add("check external oracle", live(a3))
	add("test retirement", advance(a3, false))
	add("check completion", live(a4))
	suffix := allocationAdvanceSuffix(v, true)
	suffix[7].check = func(args []any) {
		f.receipt = append([]byte(nil), args[4].([]byte)...)
		if args[2] != b.job.ID || !validCommandReceipt(workerExecuteAction, f.receipt, 200, b.job.ID) {
			t.Fatal("completion lost original JobID")
		}
	}
	add("complete", append(allocationAdvancePrefix(v, a4), suffix...))
	switch failure {
	case "reserve commit":
		f.stages = f.stages[:1]
		f.stages[0].commitLost = true
	case "build intent commit":
		f.stages = f.stages[:4]
		f.stages[3].commitLost = true
	case "test intent commit":
		f.stages = f.stages[:11]
		f.stages[10].commitLost = true
	case "retire commit":
		f.stages = f.stages[:6]
		f.stages[5].commitLost = true
	case "finish commit":
		f.stages[15].commitLost = true
	case "expired fence":
		f.stages = f.stages[:5]
		steps := f.stages[4].steps
		steps[len(steps)-1] = wfClock(v.lease)
		f.stages[4].steps = steps
		expiredHold := append(allocationAdvancePrefix(v, a1), revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfClock(v.lease))
		add("hold expired intent", expiredHold)
	case "unknown start":
		f.stages = f.stages[:6]
		add("hold retired unknown start", advance(a2, false))
	case "unknown retirement":
		f.stages = f.stages[:5]
		add("hold original unknown retirement", advance(a1, false))
	case "artifact commit", "artifact replay":
		f.stages = f.stages[:8]
		add("hold unresolved artifact", advance(a2, false))
	}
	b.open = func(_ context.Context, project, action string) (pgx.Tx, session, error) {
		if len(f.stages) == 0 {
			t.Fatal("unexpected authentication/SQL retry")
		}
		stage := f.stages[0]
		f.stages = f.stages[1:]
		if project != b.job.ProjectID || action != stage.action {
			t.Fatal(stage.name, "wrong authentication scope")
		}
		tx := v.f.tx(t, stage.steps)
		if stage.commitLost {
			tx.commitErr = errors.New("lost COMMIT acknowledgment")
		}
		f.txs = append(f.txs, tx)
		f.events = append(f.events, stage.name)
		return tx, v.f.state, nil
	}
	b.store = func(ctx context.Context, a workerArtifactInput, p worker.Profile, body []byte) ([]byte, string, bool, error) {
		f.events = append(f.events, "durable artifact")
		if f.active != 0 || a.Job != b.job || a.RequestID != b.host.ArtifactRequest || !bytes.Equal(body, v.body) {
			t.Fatal("artifact custody before retirement or wrong original input")
		}
		local := v
		local.a = a
		tx := v.f.tx(t, local.steps())
		if failure == "artifact commit" {
			tx.commitErr = errors.New("lost artifact COMMIT")
		}
		response, inc, replayed, err := (&Server{}).workerArtifactTransaction(ctx, tx, v.f.state, a, p, body)
		tx.done()
		f.txs = append(f.txs, tx)
		if failure == "artifact replay" {
			replayed = true
		}
		// Protected content post-COMMIT readback is separately intercepted here;
		// production uses storeWorkerArtifact's authenticated actual content path.
		return response, inc, replayed, err
	}
	return f
}
func (f *supervisorFixture) Check(ctx context.Context, j worker.Job, p worker.Profile) error {
	if ctx.Err() != nil || j != f.b.job || p.ID() != f.b.profile.ID() {
		return worker.ErrUnknown
	}
	return nil
}
func (f *supervisorFixture) Inputs(ctx context.Context, j worker.Job, p worker.Profile) (worker.HostInputs, error) {
	return worker.OpenBhyveInputs(ctx, f.b.host.Root, f.b.host.OwnerUID, j, p)
}
func (f *supervisorFixture) Complete(ctx context.Context, j worker.Job, p worker.Profile, result worker.Result) error {
	if f.active != 0 || f.b.reservation.allocation.State != "complete" || !f.b.reservation.finished {
		f.t.Fatal("physical release before acknowledged SQL completion")
	}
	return nil
}
func (f *supervisorFixture) Start(ctx context.Context, j worker.Job, p worker.Profile, l worker.Launch) (worker.Guest, error) {
	if f.active != 0 || f.b.reservation.allocation.State != l.Phase+"-starting" {
		f.t.Fatal("effect before starting state or overlapping guest")
	}
	if len(f.txs) < 2 || f.txs[len(f.txs)-2].commits != 1 || len(f.txs[len(f.txs)-1].steps) != 0 {
		f.t.Fatal("effect before acknowledged intent/final clock fence")
	}
	deadline, ok := ctx.Deadline()
	// Fixture DB clock is in 2030; authority expires twenty DB-relative seconds
	// from its now, regardless of this host's wall clock.
	if !ok || time.Until(deadline) > 21*time.Second || time.Until(deadline) <= 0 {
		f.t.Fatal("effect authority used DB timestamp as local wall time")
	}
	f.deadline = deadline
	f.active++
	f.events = append(f.events, "start "+l.Phase)
	g := &supervisorGuest{f: f, name: l.Name, phase: l.Phase, ctx: ctx}
	if f.failure == "unknown start" {
		return g, worker.ErrUnknown
	}
	return g, nil
}
func (f *supervisorFixture) Retire(_ context.Context, j worker.Job, p worker.Profile, g worker.Guest) (worker.Retirement, error) {
	raw, ok := g.(*supervisorGuest)
	if !ok || raw.f != f || f.active != 1 {
		f.t.Fatal("unattributed/repeated physical retirement")
	}
	f.events = append(f.events, "retire "+raw.phase)
	if f.failure == "unknown retirement" {
		return worker.Retirement{}, worker.ErrUnknown
	}
	f.active--
	return *allocationProof(f.v, raw.phase), nil
}
func (f *supervisorFixture) oracle() worker.Oracle { return supervisorOracle{f} }

type supervisorOracle struct{ f *supervisorFixture }

func (o supervisorOracle) Check(ctx context.Context, j worker.Job, p worker.Profile, artifact string) (worker.Observation, error) {
	o.f.events = append(o.f.events, "external oracle")
	if o.f.active != 1 || ctx.Err() != nil || artifact != o.f.v.a.BlobID {
		o.f.t.Fatal("oracle wrong custody")
	}
	return worker.Observation{ArtifactBlob: artifact, JobDigest: j.Digest(), ProfileID: p.ID(), OracleID: j.OracleID, Passed: true}, nil
}

type supervisorGuest struct {
	f           *supervisorFixture
	name, phase string
	ctx         context.Context
}

func (g *supervisorGuest) Name() string { return g.name }
func (g *supervisorGuest) Exchange(ctx context.Context, input []byte, maximum int64) ([]byte, error) {
	if g.ctx.Err() != nil {
		g.f.t.Fatal("Start canceled effect context before guest IO")
	}
	d, ok := ctx.Deadline()
	if !ok || d.After(g.f.deadline) {
		g.f.t.Fatal("exchange escaped original authority deadline")
	}
	if len(input) < 4 || int(binary.BigEndian.Uint32(input[:4])) > len(input)-4 {
		g.f.t.Fatal("missing actual input frame")
	}
	header := input[4 : 4+binary.BigEndian.Uint32(input[:4])]
	if !bytes.Contains(header, []byte(g.f.b.job.Digest())) { // Job is encoded directly, not by digest.
		if !bytes.Contains(header, []byte(g.f.b.job.ID)) || !bytes.Contains(header, []byte(g.phase)) {
			g.f.t.Fatal("wrong job/phase packet")
		}
	}
	body := []byte{}
	if g.phase == "build" {
		body = g.f.v.body
	}
	h, _ := source.Canonical(map[string]any{"artifact_bytes": len(body), "job_digest": g.f.b.job.Digest(), "phase": g.phase, "schema": "codevium.worker-output/v1"})
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, uint32(len(h)))
	out = append(out, h...)
	out = append(out, body...)
	if int64(len(out)) > maximum {
		g.f.t.Fatal("fixture exceeds exchange cap")
	}
	return out, nil
}
func TestWorkerSupervisorFullSQLRunAndUncertainty(t *testing.T) {
	for _, failure := range []string{"", "reserve commit", "build intent commit", "test intent commit", "retire commit", "finish commit", "expired fence", "unknown start", "unknown retirement", "artifact commit", "artifact replay"} {
		t.Run(failure, func(t *testing.T) {
			f := supervisorInput(t, failure)
			result, err := worker.Run(context.Background(), f.b, f.oracle(), f.b.job, f.b.profile, f.tree, f.blobs)
			snapshot := f.b.finishSnapshot()
			if len(f.stages) != 0 {
				t.Fatal("unconsumed stage", f.stages[0].name, "error", err)
			}
			for _, tx := range f.txs {
				tx.done()
			}
			if failure == "" {
				if err != nil || result.Outcome != "passed" || snapshot.Allocation.State != "complete" || len(snapshot.Retirements) != 2 || snapshot.AllocationAcknowledgmentUnknown {
					t.Fatal("full source job not completed", result, err)
				}
				expected := []string{"start build", "retire build", "durable artifact", "start test", "external oracle", "retire test"}
				effects := []string{}
				for _, e := range f.events {
					if strings.HasPrefix(e, "start ") || strings.HasPrefix(e, "retire ") || e == "durable artifact" || e == "external oracle" {
						effects = append(effects, e)
					}
				}
				if !reflect.DeepEqual(effects, expected) {
					t.Fatal(effects)
				}
				q := f.v.f.tx(t, []revisionSQL{{kind: "row", fragment: "FROM codevium.requests", values: []any{workerExecuteAction, f.receipt, 200}}, wfClock(f.v.f.now)})
				body, _, err := newServer(nil, "replacement").receiptTransaction(context.Background(), q, f.v.f.state, f.b.job.ProjectID, f.b.job.ID)
				q.done()
				var recovered receiptQuery
				if err != nil || source.DecodeCanonical(body, &recovered) != nil || recovered.State != "committed" || !bytes.Equal(recovered.Response, f.receipt) {
					t.Fatal("restart lost original result", err)
				}
			} else {
				if !errors.Is(err, worker.ErrUnknown) || snapshot.Allocation == nil || snapshot.Allocation.Job != f.b.job || snapshot.Allocation.State == "complete" {
					t.Fatal("uncertainty lost original identity", snapshot, err)
				}
				lost := (strings.Contains(failure, "commit") && failure != "artifact commit") || failure == "expired fence"
				if snapshot.AllocationAcknowledgmentUnknown != lost {
					t.Fatal("wrong allocation uncertainty", snapshot)
				}
				for _, tx := range f.txs {
					for _, q := range tx.seen {
						if strings.Contains(q, "SET project_id=NULL") && failure != "finish commit" {
							t.Fatal("unknown released capacity")
						}
					}
				}
				if strings.HasPrefix(failure, "artifact") && (snapshot.OriginalArtifactRequest == nil || snapshot.OriginalArtifactRequest.RequestID != f.b.host.ArtifactRequest) {
					t.Fatal("original artifact retry identity lost")
				}
				if failure == "retire commit" && len(snapshot.Retirements) != 1 {
					t.Fatal("unrecorded physical proof lost")
				}
			}
			// Unknown SQL debt/data remains. Local preflight descriptors must nevertheless
			// be deterministically closed; they are not physical containment handles.
			inputs, e := worker.OpenBhyveInputs(context.Background(), f.b.host.Root, f.b.host.OwnerUID, f.b.job, f.b.profile)
			if e != nil {
				t.Fatal("unreachable retained preflight handles", e)
			}
			inputs.Close()
			if _, e = os.Stat(filepath.Join(f.b.host.Root, "build.disk")); e != nil {
				t.Fatal("cleanup deleted data", e)
			}
		})
	}
}
func TestWorkerSupervisorMissingPhysicalCapabilityRefusesBeforeClaim(t *testing.T) {
	s := newServer(nil, "inactive")
	s.worker = true
	if _, _, err := s.dispatchAndRunWorker(context.Background(), nil, "", "", wire.Command{}, worker.Profile{}, workerHostConfig{}, nil, nil); !errors.Is(err, worker.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, _, err := s.runPreparedWorker(context.Background(), nil, preparedWorkerDispatch{}, worker.Profile{}, workerHostConfig{}, nil, nil); !errors.Is(err, worker.ErrUnavailable) {
		t.Fatal(err)
	}
}
func TestWorkerSupervisorDeadlineChargesQueryLatencyAndExpires(t *testing.T) {
	for _, failure := range []string{"", "expired", "query latency"} {
		t.Run(failure, func(t *testing.T) {
			v := allocationInput(t)
			now := v.f.now
			remaining := time.Second
			if failure == "expired" {
				remaining = 0
			}
			if failure == "query latency" {
				remaining = 5 * time.Millisecond
			}
			step := wfClock(now)
			before := time.Now()
			step.makeValues = func() []any { time.Sleep(10 * time.Millisecond); return []any{now} }
			tx := v.f.tx(t, []revisionSQL{step})
			deadline, err := workerEffectDeadline(context.Background(), tx, now.Add(remaining))
			tx.done()
			if failure != "" {
				if err == nil {
					t.Fatal("expired authority extended")
				}
				return
			}
			if err != nil || deadline.Before(before) || deadline.After(before.Add(time.Second+5*time.Millisecond)) {
				t.Fatal("query latency not charged conservatively", deadline, err)
			}
		})
	}
}
