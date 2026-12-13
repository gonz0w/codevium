// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

func observationSQL(v custodyFixture, a workerAllocation, history []workerTransition) []revisionSQL {
	row := allocationLoadSQL(a)
	row.fragment = "FOR SHARE"
	rows := [][]any{}
	for _, h := range history {
		body, _ := source.Canonical(h)
		rows = append(rows, []any{h.Version, h.State, body})
	}
	steps := []revisionSQL{allocationRoleSQL(), row, {kind: "rows", fragment: "FROM codevium.worker_transitions", rows: rows}}
	if a.State == "complete" {
		data, _ := source.Canonical(worker.ResultRecord{ArtifactRequestID: a.ArtifactRequest, Result: a.Result})
		body, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: a.Job.ID, Incarnation: v.a.Incarnation, Versions: wire.Versions{Task: 3}, Data: data})
		digest, _ := source.ObjectID("worker-result-request", map[string]any{"facility": a.FacilityID, "job": a.Job})
		steps = append(steps, revisionSQL{kind: "row", fragment: "action='worker:execute'", values: []any{digest, body, 200}, check: func(args []any) {
			if args[0] != a.Job.ProjectID || args[1] != a.Job.OwnerID || args[2] != a.Job.ID {
				panic("wrong original result scope")
			}
		}})
	}
	if a.Result.ArtifactBlob != "" {
		steps = append(steps, revisionSQL{kind: "row", fragment: "action='worker:artifact'", values: []any{workerArtifactResponse(v.a, int64(len(v.body))), 200}, check: func(args []any) {
			if args[0] != a.Job.ProjectID || args[1] != a.Job.OwnerID || args[2] != v.a.RequestID {
				panic("wrong original artifact scope")
			}
		}})
		steps = append(steps, blobSQL(a.Result.ArtifactBlob, v.body)...)
	}
	return append(steps, wfClock(v.f.now.Add(25*time.Second)))
}
func observedInitial(v custodyFixture) (workerAllocation, []workerTransition) {
	a := workerAllocation{FacilityID: strings.Repeat("6", 64), Job: v.a.Job, State: "unknown", Version: 3, Result: initialWorkerResult(v.a.Job)}
	history := []workerTransition{{AllocationID: a.Job.ID, ProfileID: a.Job.ProfileID, Result: a.Result, State: "reserved", Version: 1}, {AllocationID: a.Job.ID, ProfileID: a.Job.ProfileID, From: "reserved", Result: a.Result, State: "build-starting", Version: 2}, {AllocationID: a.Job.ID, ProfileID: a.Job.ProfileID, From: "build-starting", Result: a.Result, State: "unknown", Version: 3}}
	return a, history
}
func TestWorkerReconciliationRetainsOriginalUnknownAfterLeaseExpiry(t *testing.T) {
	v := allocationInput(t)
	a, history := observedInitial(v)
	tx := v.f.tx(t, observationSQL(v, a, history))
	got, err := inspectWorkerAllocation(context.Background(), tx, v.f.state, a.Job, v.p, a.FacilityID)
	tx.done()
	if err != nil || got.Allocation != a || len(got.History) != 3 || tx.commits != 0 || tx.rollbacks != 1 {
		t.Fatal("read-only original observation unavailable", err)
	}
	for _, q := range tx.seen {
		if strings.Contains(q, "FOR UPDATE") || strings.HasPrefix(q, "UPDATE") || strings.HasPrefix(q, "INSERT") {
			t.Fatal("reconciliation changed capacity or issued a start")
		}
	}
}

func TestWorkerReconciliationReadsAdminContainmentWithoutRevivingUnknown(t *testing.T) {
	v := allocationInput(t)
	a, history := observedInitial(v)
	proof := allocationProof(v, "build")
	a.Result.BuildRetirement = proof.ObservationID
	history[2].Result = a.Result
	history[2].Proof = proof
	a.Version = 4
	history = append(history, workerTransition{AllocationID: a.Job.ID, ProfileID: a.Job.ProfileID, From: "unknown", State: "unknown", Result: a.Result, Version: 4})
	tx := v.f.tx(t, observationSQL(v, a, history))
	got, err := inspectWorkerAllocation(context.Background(), tx, v.f.state, a.Job, v.p, a.FacilityID)
	tx.done()
	if err != nil || got.Allocation.State != "unknown" || got.Allocation.Result.BuildRetirement != proof.ObservationID || tx.commits != 0 {
		t.Fatal("original containment lost or revived unknown", err)
	}
}
func TestWorkerReconciliationRejectsMissingForeignExpiredAndBrokenHistory(t *testing.T) {
	for _, failure := range []string{"missing", "digest", "job", "gap", "head", "transition", "proof", "over-limit", "expired", "actor", "action"} {
		t.Run(failure, func(t *testing.T) {
			v := allocationInput(t)
			a, history := observedInitial(v)
			steps := observationSQL(v, a, history)
			switch failure {
			case "missing":
				steps[1].err = pgx.ErrNoRows
				steps = steps[:2]
			case "digest":
				steps[1].values[1] = strings.Repeat("0", 64)
				steps = steps[:2]
			case "job":
				different := a.Job
				different.Epoch++
				body, _ := source.Canonical(different)
				steps[1].values[0] = body
				steps = steps[:2]
			case "gap":
				steps[2].rows = steps[2].rows[1:]
				steps = steps[:3]
			case "head":
				steps[1].values[3] = "test-starting"
				steps = steps[:3]
			case "transition":
				history[1].State = "complete"
				steps = observationSQL(v, a, history)[:3]
			case "proof":
				history[2].Proof = &worker.Retirement{Name: "unattributed"}
				steps = observationSQL(v, a, history)[:3]
			case "over-limit":
				steps[1].values[4] = int64(17)
				steps = steps[:2]
			case "expired":
				steps[3] = wfClock(v.f.state.validUntil)
			case "actor":
				v.f.state.actor = strings.Repeat("0", 32)
				steps = nil
			case "action":
				v.f.state.actions = nil
				steps = nil
			}
			tx := v.f.tx(t, steps)
			got, err := inspectWorkerAllocation(context.Background(), tx, v.f.state, a.Job, v.p, a.FacilityID)
			tx.done()
			if err == nil || got.Allocation.Job.ID != "" || tx.commits != 0 {
				t.Fatal("uncertain/foreign reconciliation accepted", err)
			}
		})
	}
}

func completedObservation(v custodyFixture) (workerAllocation, []workerTransition) {
	a, _ := observedInitial(v)
	a.State = "complete"
	a.Version = 6
	a.ArtifactRequest = v.a.RequestID
	r := a.Result
	states := []string{"reserved", "build-starting", "build-retired", "test-starting", "test-retired", "complete"}
	var history []workerTransition
	from := ""
	for i, next := range states {
		var proof *worker.Retirement
		if next == "build-retired" {
			proof = allocationProof(v, "build")
			r.BuildRetirement = proof.ObservationID
		}
		if next == "test-starting" {
			r.ArtifactBlob = v.a.BlobID
			r.ArtifactSHA256 = v.a.SHA256
			r.ArtifactReceipt = source.ID("worker-artifact-receipt", workerArtifactResponse(v.a, int64(len(v.body))))
		}
		if next == "test-retired" {
			proof = allocationProof(v, "test")
			r.TestRetirement = proof.ObservationID
		}
		if next == "complete" {
			r.Outcome = "passed"
		}
		history = append(history, workerTransition{AllocationID: a.Job.ID, ProfileID: a.Job.ProfileID, From: from, State: next, Version: int64(i + 1), Result: r, Proof: proof})
		from = next
	}
	a.Result = r
	return a, history
}

func TestWorkerReconciliationReadsCompletedResultWithoutCurrentFacilityOwnership(t *testing.T) {
	v := allocationInput(t)
	a, history := completedObservation(v)
	r := a.Result
	for _, broken := range []bool{false, true} {
		candidate := a
		entries := append([]workerTransition(nil), history...)
		if broken {
			candidate.Result.TestRetirement = ""
			entries[len(entries)-1].Result = candidate.Result
		}
		steps := observationSQL(v, candidate, entries)
		if broken {
			steps = steps[:3]
		}
		tx := v.f.tx(t, steps)
		got, err := inspectWorkerAllocation(context.Background(), tx, v.f.state, a.Job, v.p, a.FacilityID)
		tx.done()
		if !broken && (err != nil || got.Allocation.Result != r) {
			t.Fatal("original completed observation unavailable", err)
		}
		if broken && (err == nil || got.Allocation.Job.ID != "") {
			t.Fatal("incomplete final observation accepted")
		}
		if tx.commits != 0 {
			t.Fatal("completion inspection mutated state")
		}
	}
}

func TestWorkerReconciliationRejectsMissingWrongOrChangedRetirementCustody(t *testing.T) {
	for _, failure := range []string{"no-build-proof", "no-test-proof", "wrong-phase", "different-observation", "dropped-build", "changed-custody", "unknown-drops-custody", "unknown-unstarted-proof"} {
		t.Run(failure, func(t *testing.T) {
			v := allocationInput(t)
			a, history := completedObservation(v)
			switch failure {
			case "no-build-proof":
				history[2].Proof = nil
			case "no-test-proof":
				history[4].Proof = nil
			case "wrong-phase":
				history[2].Proof = allocationProof(v, "test")
			case "different-observation":
				history[2].Result.BuildRetirement = strings.Repeat("0", 64)
			case "dropped-build":
				history[3].Result.BuildRetirement = ""
			case "changed-custody":
				history[4].Result.ArtifactReceipt = strings.Repeat("0", 64)
			case "unknown-drops-custody":
				history = history[:5]
				history[4].State = "unknown"
				history[4].Proof = nil
				history[4].Result = initialWorkerResult(a.Job)
			case "unknown-unstarted-proof":
				history = history[:2]
				history[1].State = "unknown"
				history[1].Proof = allocationProof(v, "build")
				history[1].Result.BuildRetirement = history[1].Proof.ObservationID
			}
			a.Version = int64(len(history))
			a.State = history[len(history)-1].State
			a.Result = history[len(history)-1].Result
			steps := observationSQL(v, a, history)[:3]
			tx := v.f.tx(t, steps)
			got, err := inspectWorkerAllocation(context.Background(), tx, v.f.state, a.Job, v.p, a.FacilityID)
			tx.done()
			if err == nil || got.Allocation.Job.ID != "" || tx.commits != 0 {
				t.Fatal("incomplete custody history exposed as resolved", err)
			}
		})
	}
}

func TestWorkerRestartRequiresOriginalReceiptsAndBytes(t *testing.T) {
	for _, problem := range []string{"missing result", "different facility", "different outcome", "different artifact key", "missing custody", "foreign custody", "oversize", "missing blob", "changed blob", "expired after read"} {
		t.Run(problem, func(t *testing.T) {
			v := allocationInput(t)
			a, history := completedObservation(v)
			steps := observationSQL(v, a, history)
			switch problem {
			case "missing result":
				steps[3].err = pgx.ErrNoRows
				steps = steps[:4]
			case "different facility":
				steps[3].values[0] = strings.Repeat("0", 64)
				steps = steps[:4]
			case "different outcome", "different artifact key":
				var reply wire.Response
				if source.DecodeCanonical(steps[3].values[1].([]byte), &reply) != nil {
					t.Fatal("result fixture")
				}
				other := worker.ResultRecord{ArtifactRequestID: a.ArtifactRequest, Result: a.Result}
				if problem == "different outcome" {
					other.Result.Outcome = "failed"
				} else {
					other.ArtifactRequestID = strings.Repeat("8", 32)
				}
				reply.Data, _ = source.Canonical(other)
				body, _ := source.Canonical(reply)
				if !validWorkerResultReceipt(body, 200, a.Job.ID) {
					t.Fatal("expected individually valid receipt")
				}
				steps[3].values[1] = body
				steps = steps[:4]
			case "missing custody":
				steps[4].err = pgx.ErrNoRows
				steps = steps[:5]
			case "foreign custody":
				v.a.Job.Epoch++
				steps[4].values[0] = workerArtifactResponse(v.a, int64(len(v.body)))
				steps = steps[:5]
			case "oversize":
				steps[5].values[0] = int(v.p.Limits.ArtifactBytes) + 1
				steps = steps[:6]
			case "missing blob":
				steps[5].err = pgx.ErrNoRows
				steps = steps[:6]
			case "changed blob":
				steps[6].values[0] = make([]byte, len(v.body))
				steps = steps[:7]
			case "expired after read":
				steps[7] = wfClock(v.f.state.validUntil)
			}
			tx := v.f.tx(t, steps)
			got, err := inspectWorkerAllocation(context.Background(), tx, v.f.state, a.Job, v.p, a.FacilityID)
			tx.done()
			if err == nil || got.Allocation.Job.ID != "" || tx.commits != 0 || tx.rollbacks != 1 {
				t.Fatal("restart returned an unverified completion or wrote state", err)
			}
		})
	}
}
