// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"bytes"
	"context"
	"github.com/gonz0w/codevium/internal/source"
	"io"
	"slices"
	"strconv"
)

// SupervisorObservation is retained original metadata only. Reading a journal
// does not inspect a live process/VM, prove retirement, release capacity, create
// a permit or accept a result. Uncertain is sticky across partial/unknown records.
type SupervisorObservation struct {
	Schema, Facility, Generation, InputSet, State string
	Job                                           Job
	Proofs                                        []Retirement
	Result                                        Result
	Uncertain                                     bool
	NativeObservations                            []supervisorRetirementObservation
}

// The explicit root recovery entry has no caller-selected identity or path.
// Read the original protected opened record, bind it to installed policy, then
// validate its complete retained history through the same inspection contract.
func supervisorOriginalJournal(r io.Reader, p Profile, facility string) (SupervisorObservation, error) {
	var out SupervisorObservation
	out.Uncertain = true
	raw, e := io.ReadAll(io.LimitReader(r, 12*8193+1))
	if e != nil || len(raw) > 12*8193 {
		return out, ErrUnknown
	}
	n := bytes.IndexByte(raw, '\n')
	var first supervisorRecord
	if n < 1 || n > 8192 || source.DecodeCanonical(raw[:n], &first) != nil || first.State != "opened" || first.Schema != supervisorSchema || first.Facility != facility || first.Job.Check(p) != nil {
		return out, ErrUnknown
	}
	return supervisorJournal(bytes.NewReader(raw), first.Job, facility)
}

func supervisorJournal(r io.Reader, j Job, facility string) (SupervisorObservation, error) {
	out := SupervisorObservation{Schema: supervisorSchema, Facility: facility, Job: j, State: "unknown", Proofs: []Retirement{}, Uncertain: true}
	raw, e := io.ReadAll(io.LimitReader(r, 12*8193+1))
	if e != nil || len(raw) == 0 || len(raw) > 12*8193 {
		return out, ErrUnknown
	}
	lines := bytes.Split(raw, []byte{'\n'})
	complete := len(lines[len(lines)-1]) == 0
	lines = lines[:len(lines)-1]
	valid, unknown := false, false
	var previous supervisorRecord
	cleanupPhase := ""
	for _, line := range lines {
		var record supervisorRecord
		if len(line) < 1 || len(line) > 8192 || source.DecodeCanonical(line, &record) != nil || record.Schema != supervisorSchema || record.Job != j || record.Facility != facility || len(record.Proofs) > 2 {
			return out, ErrUnknown
		}
		switch record.State {
		case "opened", "reserved", "build-starting", "build-running", "build-retired", "test-starting", "test-running", "test-retired", "complete", "unknown":
		default:
			return out, ErrUnknown
		}
		if record.State != "opened" {
			if !source.ValidID(record.Generation, 32) || !source.ValidID(record.InputSet, 64) || out.Generation != "" && (out.Generation != record.Generation || out.InputSet != record.InputSet) {
				return out, ErrUnknown
			}
		} else if valid || record.Generation != "" || record.InputSet != "" {
			return out, ErrUnknown
		}
		// These are cumulative original records, not independent status labels.
		// Reject skipped phases, evidence replacement/regression and any forward
		// progress after UNKNOWN except its original attributable cleanup.
		allowed := false
		if !valid {
			allowed = record.State == "opened"
		} else if unknown {
			allowed = previous.State == "unknown" && (record.State == "unknown" || cleanupPhase != "" && record.State == cleanupPhase+"-retired")
		} else {
			switch previous.State {
			case "opened":
				allowed = record.State == "reserved"
			case "reserved":
				allowed = record.State == "build-starting"
			case "build-starting", "build-running", "test-starting", "test-running":
				cleanupPhase = "build"
				if previous.State == "test-starting" || previous.State == "test-running" {
					cleanupPhase = "test"
				}
				allowed = record.State == "unknown" || record.State == cleanupPhase+"-retired" || previous.State == cleanupPhase+"-starting" && record.State == cleanupPhase+"-running"
			case "build-retired":
				allowed = record.State == "test-starting"
			case "test-retired":
				allowed = record.State == "complete"
			}
		}
		if !allowed || len(record.NativeObservations) != len(record.Proofs) || len(record.Proofs) < len(previous.Proofs) || !slices.Equal(previous.Proofs, record.Proofs[:len(previous.Proofs)]) || !slices.Equal(previous.NativeObservations, record.NativeObservations[:len(previous.NativeObservations)]) {
			return out, ErrUnknown
		}
		want := 0
		switch record.State {
		case "build-retired", "test-starting", "test-running":
			want = 1
		case "test-retired", "complete":
			want = 2
		case "unknown":
			want = len(previous.Proofs)
		}
		if len(record.Proofs) != want {
			return out, ErrUnknown
		}
		for i, p := range record.Proofs {
			phase := "build"
			if i == 1 {
				phase = "test"
			}
			o := record.NativeObservations[i]
			id, e := source.ObjectID("worker-retirement", o)
			name := "codevium-" + j.ID + "-" + strconv.FormatInt(j.Epoch, 10) + "-" + phase
			if e != nil || o.check() != nil || o.JobDigest != j.Digest() || o.ProfileID != j.ProfileID || o.Facility != facility || o.Generation != record.Generation || o.Phase != phase || o.Name != name || i > 0 && o.QualificationID != record.NativeObservations[0].QualificationID || p != (Retirement{Name: name, Phase: phase, JobDigest: j.Digest(), ProfileID: j.ProfileID, ObservationID: id}) {
				return out, ErrUnknown
			}
		}
		if record.State == "complete" {
			r := record.Result
			if r.CheckFinal() != nil || r.JobID != j.ID || r.JobDigest != j.Digest() || r.ProfileID != j.ProfileID || r.OracleID != j.OracleID || r.BuildRetirement != record.Proofs[0].ObservationID || r.TestRetirement != record.Proofs[1].ObservationID {
				return out, ErrUnknown
			}
		} else if record.Result != (Result{}) {
			return out, ErrUnknown
		}
		if record.State == "unknown" {
			unknown = true
		}
		out.Generation, out.InputSet, out.State = record.Generation, record.InputSet, record.State
		out.Proofs = append([]Retirement(nil), record.Proofs...)
		out.Result = record.Result
		out.NativeObservations = append([]supervisorRetirementObservation(nil), record.NativeObservations...)
		valid = true
		previous = record
	}
	out.Uncertain = !valid || !complete || unknown || out.State != "complete"
	if !complete {
		out.State = "unknown"
	}
	if !valid {
		return out, ErrUnknown
	}
	return out, nil
}
func (c *SupervisorClient) InspectOriginal(ctx context.Context) (SupervisorObservation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.files != nil || c.active != nil {
		return SupervisorObservation{}, ErrUnavailable
	}
	out, _, e := c.request(ctx, "inspect", "", nil, Result{}, 0)
	if e != nil || out.Snapshot == nil || out.Snapshot.Job != c.job || out.Snapshot.Facility != c.facility {
		return SupervisorObservation{}, ErrUnknown
	}
	return *out.Snapshot, nil
}
