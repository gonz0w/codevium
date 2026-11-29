// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/x509"
	"slices"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

type workerObservation struct {
	Allocation workerAllocation
	History    []workerTransition
}

// The separate worker pool is the only application caller. No API route exposes
// private allocation history and no current task lease is manufactured here.
func (s *Server) observeWorker(ctx context.Context, certs []*x509.Certificate, j worker.Job, p worker.Profile, facility string) (workerObservation, error) {
	if !s.worker {
		return workerObservation{}, worker.ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if !s.reserve(1 << 20) {
		return workerObservation{}, fault(503, "content-unavailable")
	}
	defer s.unreserve(1 << 20)
	tx, state, err := s.authenticate(ctx, certs, j.ProjectID, workerExecuteAction)
	if err != nil {
		return workerObservation{}, err
	}
	return inspectWorkerAllocation(ctx, tx, state, j, p, facility)
}

// Read the original allocation, even after its task lease expires. This never
// produces a start permit, releases a facility, retries a claim or accepts work.
// The supplied session comes from current project authentication, not the job.
func inspectWorkerAllocation(ctx context.Context, tx pgx.Tx, state session, j worker.Job, p worker.Profile, facility string) (workerObservation, error) {
	defer rollback(tx)
	var zero workerObservation
	if j.Check(p) != nil || !source.ValidID(facility, 64) || state.class != "runner" || state.actor != j.OwnerID || !validRevisionGrant(state.grant) || !slices.Contains(state.actions, workerExecuteAction) || !slices.Contains(state.grant.Actions, workerExecuteAction) {
		return zero, fault(403, "scope-rejected")
	}
	if err := workerAllocationRole(ctx, tx, false, j.ProjectID, j.OwnerID); err != nil {
		return zero, err
	}
	a := workerAllocation{FacilityID: facility, Job: j}
	var body, result []byte
	var digest, profile string
	// SHARE holds a consistent head while reading its immutable history. It does
	// not require an occupied facility: a completed allocation has released it.
	err := tx.QueryRow(ctx, `SELECT job_body,job_digest,profile_id,state,version,result,artifact_request_id FROM codevium.worker_allocations WHERE project_id=$1 AND id=$2 AND facility_id=$3 FOR SHARE`, j.ProjectID, j.ID, facility).Scan(&body, &digest, &profile, &a.State, &a.Version, &result, &a.ArtifactRequest)
	var stored worker.Job
	if err != nil || source.DecodeCanonical(body, &stored) != nil || stored != j || digest != j.Digest() || profile != p.ID() || a.Version < 1 || a.Version > 16 || source.DecodeCanonical(result, &a.Result) != nil || !workerResultIdentity(a.Result, j) {
		return zero, worker.ErrUnknown
	}
	rows, err := tx.Query(ctx, `SELECT version,state,CASE WHEN octet_length(body)<=65536 THEN body END FROM codevium.worker_transitions WHERE project_id=$1 AND allocation_id=$2 ORDER BY version LIMIT 17`, j.ProjectID, j.ID)
	if err != nil {
		return zero, worker.ErrUnknown
	}
	defer rows.Close()
	var history []workerTransition
	previous := ""
	previousResult := initialWorkerResult(j)
	started := map[string]bool{}
	for rows.Next() {
		var version int64
		var stateName string
		var raw []byte
		var h workerTransition
		if rows.Scan(&version, &stateName, &raw) != nil || len(history) >= 16 || source.DecodeCanonical(raw, &h) != nil || version != int64(len(history)+1) || h.Version != version || h.State != stateName || h.From != previous || h.AllocationID != j.ID || h.ProfileID != p.ID() || !workerResultIdentity(h.Result, j) || !workerObservedTransition(previous, h.State) {
			return zero, worker.ErrUnknown
		}
		if !workerObservedResult(j, h, previousResult, started) {
			return zero, worker.ErrUnknown
		}
		history = append(history, h)
		previous = h.State
		previousResult = h.Result
		if h.State == "build-starting" {
			started["build"] = true
		}
		if h.State == "test-starting" {
			started["test"] = true
		}
	}
	if rows.Err() != nil || int64(len(history)) != a.Version || previous != a.State || history[len(history)-1].Result != a.Result {
		return zero, worker.ErrUnknown
	}
	if a.State == "complete" && (a.Result.CheckFinal() != nil || !source.ValidID(a.ArtifactRequest, 32)) {
		return zero, worker.ErrUnknown
	}
	if err = currentWorkerAuthority(ctx, tx, state); err != nil {
		return zero, err
	}
	return workerObservation{Allocation: a, History: history}, nil
}

// Retained history must describe the same custody and attributable retirements
// as the write transactions. It is an unsigned observation, never an effect
// permit or acceptance. Admin UNKNOWN updates may add only a proved retirement
// for an original starting intent; previously observed fields never disappear.
func workerObservedResult(j worker.Job, h workerTransition, prior worker.Result, started map[string]bool) bool {
	expected := prior
	phase := ""
	switch h.State {
	case "reserved", "build-starting":
	case "build-retired":
		phase = "build"
	case "test-starting":
		if !source.ValidID(h.Result.ArtifactBlob, 64) || !source.ValidID(h.Result.ArtifactSHA256, 64) || !source.ValidID(h.Result.ArtifactReceipt, 64) {
			return false
		}
		expected.ArtifactBlob = h.Result.ArtifactBlob
		expected.ArtifactSHA256 = h.Result.ArtifactSHA256
		expected.ArtifactReceipt = h.Result.ArtifactReceipt
	case "test-retired":
		phase = "test"
	case "complete":
		if h.Result.Outcome != "passed" && h.Result.Outcome != "failed" {
			return false
		}
		expected.Outcome = h.Result.Outcome
	case "unknown":
		expected.Outcome = "unknown"
		if h.Proof != nil {
			phase = h.Proof.Phase
		}
	default:
		return false
	}
	if phase != "" {
		if !started[phase] || !workerRetirementMatches(j, h.Proof, phase) {
			return false
		}
		if phase == "build" {
			if expected.BuildRetirement != "" && expected.BuildRetirement != h.Proof.ObservationID {
				return false
			}
			expected.BuildRetirement = h.Proof.ObservationID
		} else if phase == "test" {
			if expected.TestRetirement != "" && expected.TestRetirement != h.Proof.ObservationID {
				return false
			}
			expected.TestRetirement = h.Proof.ObservationID
		} else {
			return false
		}
	} else if h.Proof != nil {
		return false
	}
	return h.Result == expected
}

func workerObservedTransition(from, to string) bool {
	if from == "" {
		return to == "reserved"
	}
	if from == "complete" {
		return false
	}
	if to == "unknown" {
		return true
	} // includes retained Admin containment updates
	return (from == "reserved" && to == "build-starting") || (from == "build-starting" && to == "build-retired") || (from == "build-retired" && to == "test-starting") || (from == "test-starting" && to == "test-retired") || (from == "test-retired" && to == "complete")
}
