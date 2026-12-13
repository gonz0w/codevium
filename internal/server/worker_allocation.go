// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

const workerExecuteAction = "worker:execute"

func validWorkerResultReceipt(body []byte, status int, key string) bool {
	var envelope wire.Response
	var record worker.ResultRecord
	if status != 200 || source.DecodeCanonical(body, &envelope) != nil || envelope.Schema != "codevium.responses/v1" || envelope.Category != "ok" || envelope.RequestID != key || !source.ValidID(envelope.Incarnation, 64) || envelope.Versions.Task < 1 || source.DecodeCanonical(envelope.Data, &record) != nil || record.Result.CheckFinal() != nil || record.Result.JobID != key || !source.ValidID(record.ArtifactRequestID, 32) {
		return false
	}
	return source.ValidID(key, 32)
}

type workerAllocation struct {
	FacilityID      string        `json:"facility_id"`
	ArtifactRequest string        `json:"artifact_request"`
	Job             worker.Job    `json:"job"`
	Result          worker.Result `json:"result"`
	State           string        `json:"state"`
	Version         int64         `json:"version"`
}

func (a workerAllocation) resultRequestDigest() string {
	digest, _ := source.ObjectID("worker-result-request", struct {
		Facility string     `json:"facility"`
		Job      worker.Job `json:"job"`
	}{a.FacilityID, a.Job})
	return digest
}

type workerTransition struct {
	AllocationID string             `json:"allocation_id"`
	From         string             `json:"from"`
	ProfileID    string             `json:"profile_id"`
	Proof        *worker.Retirement `json:"proof"`
	Result       worker.Result      `json:"result"`
	State        string             `json:"state"`
	Version      int64              `json:"version"`
}

// Only a fresh acknowledged starting transition creates a permit. Reading the
// retained intent never creates one; an ambiguous COMMIT returns no permit.
// The concrete host adapter must consume it immediately before that single start.
type workerStartPermit struct {
	used                atomic.Bool
	job, profile, phase string
}

func (p *workerStartPermit) consume(j worker.Job, profile worker.Profile, phase string) bool {
	return p != nil && p.job == j.Digest() && p.profile == profile.ID() && p.phase == phase && p.used.CompareAndSwap(false, true)
}

// These private transactions require a separately admitted worker connection.
// The public API pool has no allocation privileges; no host adapter is registered.
func workerAllocationRole(ctx context.Context, tx pgx.Tx, admin bool, project, actor string) error {
	role := "codevium_worker"
	if admin {
		role = "codevium_admin"
	}
	var safe bool
	query := `SELECT current_user='` + role + `' AND codevium.scope()=$1 AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit AND NOT rolreplication AND NOT EXISTS(SELECT 1 FROM pg_auth_members m WHERE m.member=(SELECT oid FROM pg_roles WHERE rolname=current_user)) AND NOT has_schema_privilege(current_user,'codevium','CREATE') AND NOT EXISTS(SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN ('codevium','codevium_anchor') AND c.relowner=(SELECT oid FROM pg_roles WHERE rolname=current_user))`
	args := []any{project}
	if !admin {
		query += ` AND codevium.actor()=$2`
		args = append(args, actor)
	}
	query += ` FROM pg_roles WHERE rolname=current_user`
	err := tx.QueryRow(ctx, query, args...).Scan(&safe)
	if err != nil || !safe {
		return fault(503, "worker-unavailable")
	}
	return nil
}

func initialWorkerResult(j worker.Job) worker.Result {
	return worker.Result{Schema: worker.ResultSchema, JobID: j.ID, JobDigest: j.Digest(), ProfileID: j.ProfileID, OracleID: j.OracleID, Outcome: "unknown"}
}
func workerResultIdentity(r worker.Result, j worker.Job) bool {
	return r.Schema == worker.ResultSchema && r.JobID == j.ID && r.JobDigest == j.Digest() && r.ProfileID == j.ProfileID && r.OracleID == j.OracleID
}
func workerFacilityLock(ctx context.Context, tx pgx.Tx, facility, profile, project, allocation string) error {
	var p string
	var owner, id *string
	err := tx.QueryRow(ctx, `SELECT profile_id,project_id,allocation_id FROM codevium.worker_facilities WHERE id=$2 AND (project_id IS NULL OR project_id=$1) FOR UPDATE`, project, facility).Scan(&p, &owner, &id)
	if err != nil || p != profile {
		return fault(429, "facility-unavailable")
	}
	if allocation == "" {
		if owner != nil || id != nil {
			return fault(429, "facility-unavailable")
		}
	} else if owner == nil || id == nil || *owner != project || *id != allocation {
		return fault(409, "stale-allocation")
	}
	return nil
}
func workerAllocationTime(ctx context.Context, tx pgx.Tx, until time.Time) error {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if !until.After(now) {
		return fault(409, "expired-authority")
	}
	return nil
}
func workerTransitionBody(a workerAllocation, from string, proof *worker.Retirement) ([]byte, error) {
	b, e := source.Canonical(workerTransition{AllocationID: a.Job.ID, From: from, ProfileID: a.Job.ProfileID, Proof: proof, Result: a.Result, State: a.State, Version: a.Version})
	if e != nil || len(b) > 65536 {
		return nil, fault(413, "limit-exceeded")
	}
	return b, nil
}
func appendWorkerTransition(ctx context.Context, tx pgx.Tx, a workerAllocation, body []byte) error {
	_, err := tx.Exec(ctx, `INSERT INTO codevium.worker_transitions(project_id,allocation_id,version,state,body) VALUES($1,$2,$3,$4,$5)`, a.Job.ProjectID, a.Job.ID, a.Version, a.State, body)
	return err
}

func reserveWorkerAllocation(ctx context.Context, tx pgx.Tx, state session, j worker.Job, p worker.Profile, facility string) (workerAllocation, error) {
	defer rollback(tx)
	var zero workerAllocation
	if !source.ValidID(facility, 64) {
		return zero, fault(400, "invalid-envelope")
	}
	if err := workerAllocationRole(ctx, tx, false, j.ProjectID, j.OwnerID); err != nil {
		return zero, err
	}
	until, err := workerJobAuthority(ctx, tx, state, j, p, workerExecuteAction, false)
	if err != nil {
		return zero, err
	}
	if err = workerFacilityLock(ctx, tx, facility, p.ID(), j.ProjectID, ""); err != nil {
		return zero, err
	}
	if err = lockWorkflowUsage(ctx, tx, j.ProjectID); err != nil {
		return zero, err
	}
	if err = workerAllocationTime(ctx, tx, until); err != nil {
		return zero, err
	}
	a := workerAllocation{FacilityID: facility, Job: j, Result: initialWorkerResult(j), State: "reserved", Version: 1}
	job, _ := source.Canonical(j)
	result, _ := source.Canonical(a.Result)
	history, err := workerTransitionBody(a, "", nil)
	if err != nil {
		return zero, err
	}
	tag, err := tx.Exec(ctx, `INSERT INTO codevium.worker_allocations(project_id,id,facility_id,profile_id,task_id,owner_epoch,job_digest,job_body,state,version,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'reserved',1,$9) ON CONFLICT DO NOTHING`, j.ProjectID, j.ID, facility, p.ID(), j.TaskID, j.Epoch, j.Digest(), job, result)
	if err != nil {
		return zero, err
	}
	if tag.RowsAffected() != 1 {
		return zero, worker.ErrUnknown
	}
	if err = appendWorkerTransition(ctx, tx, a, history); err != nil {
		return zero, err
	}
	if err = chargeWorkflowBytes(ctx, tx, j.ProjectID, int64(len(job)+len(result)+len(history))); err != nil {
		return zero, err
	}
	tag, err = tx.Exec(ctx, `UPDATE codevium.worker_facilities SET project_id=$1,allocation_id=$4 WHERE id=$2 AND profile_id=$3 AND project_id IS NULL AND allocation_id IS NULL AND $5::timestamptz>clock_timestamp()`, j.ProjectID, facility, p.ID(), j.ID, until)
	if err != nil {
		return zero, err
	}
	if tag.RowsAffected() != 1 {
		return zero, fault(409, "expired-authority")
	}
	if err = tx.Commit(ctx); err != nil {
		return zero, worker.ErrUnknown
	}
	return a, nil
}

func loadWorkerAllocation(ctx context.Context, tx pgx.Tx, j worker.Job, facility string, version int64) (workerAllocation, error) {
	a := workerAllocation{FacilityID: facility, Job: j}
	var job, result []byte
	var digest, profile string
	err := tx.QueryRow(ctx, `SELECT job_body,job_digest,profile_id,state,version,result,artifact_request_id FROM codevium.worker_allocations WHERE project_id=$1 AND id=$2 AND facility_id=$3 FOR UPDATE`, j.ProjectID, j.ID, facility).Scan(&job, &digest, &profile, &a.State, &a.Version, &result, &a.ArtifactRequest)
	if err != nil {
		return a, fault(409, "stale-allocation")
	}
	var stored worker.Job
	if source.DecodeCanonical(job, &stored) != nil || stored != j || digest != j.Digest() || profile != j.ProfileID || source.DecodeCanonical(result, &a.Result) != nil || !workerResultIdentity(a.Result, j) || a.Version != version || version < 1 || version >= 16 || a.State == "complete" {
		return a, fault(409, "stale-allocation")
	}
	return a, nil
}
func workerRetirementMatches(j worker.Job, proof *worker.Retirement, phase string) bool {
	return proof != nil && proof.Name == fmt.Sprintf("codevium-%s-%d-%s", j.ID, j.Epoch, phase) && proof.Phase == phase && proof.JobDigest == j.Digest() && proof.ProfileID == j.ProfileID && source.ValidID(proof.ObservationID, 64)
}

// Verify the original actor-scoped receipt before reading or comparing content.
func workerArtifactLength(ctx context.Context, tx pgx.Tx, j worker.Job, p worker.Profile, r worker.Result, key string) (int64, error) {
	var response []byte
	var status int
	err := tx.QueryRow(ctx, `SELECT response,status FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3 AND action='worker:artifact'`, j.ProjectID, j.OwnerID, key).Scan(&response, &status)
	if err != nil {
		return 0, fault(409, "artifact-unresolved")
	}
	var envelope wire.Response
	var record workerArtifactRecord
	if source.DecodeCanonical(response, &envelope) != nil || !validWorkerArtifactReceipt(response, status, key) || source.DecodeCanonical(envelope.Data, &record) != nil || record.JobDigest != j.Digest() || record.ProfileID != j.ProfileID || record.ArtifactBlob != r.ArtifactBlob || record.ArtifactSHA256 != r.ArtifactSHA256 || record.ByteLength > p.Limits.ArtifactBytes || source.ID("worker-artifact-receipt", response) != r.ArtifactReceipt {
		return 0, fault(409, "artifact-unresolved")
	}

	return record.ByteLength, nil
}

func workerArtifactFromReceipt(ctx context.Context, tx pgx.Tx, j worker.Job, p worker.Profile, r worker.Result, key string, body []byte) error {
	if !source.ValidID(key, 32) || len(body) < 1 || int64(len(body)) > p.Limits.ArtifactBytes || source.ID("blob", body) != r.ArtifactBlob {
		return fault(409, "artifact-unresolved")
	}
	hash := sha256.Sum256(body)
	if hex.EncodeToString(hash[:]) != r.ArtifactSHA256 {
		return fault(409, "artifact-unresolved")
	}
	n, err := workerArtifactLength(ctx, tx, j, p, r, key)
	if err != nil || n != int64(len(body)) {
		return fault(409, "artifact-unresolved")
	}
	var equal bool
	if err = tx.QueryRow(ctx, `SELECT body=$3 AND byte_length=$4 AND octet_length(body)=$4 FROM codevium.blobs WHERE project_id=$1 AND id=$2`, j.ProjectID, r.ArtifactBlob, body, len(body)).Scan(&equal); err != nil || !equal {
		return fault(409, "artifact-unresolved")
	}
	return nil
}

// advanceWorkerAllocation records the real host's next fenced transition. It
// never executes bhyve, infers retirement, or issues governing acceptance.
func advanceWorkerAllocation(ctx context.Context, tx pgx.Tx, state session, j worker.Job, p worker.Profile, facility string, version int64, next string, proof *worker.Retirement, result worker.Result, artifactRequest string, artifact []byte) (workerAllocation, *workerStartPermit, error) {
	defer rollback(tx)
	var zero workerAllocation
	if err := workerAllocationRole(ctx, tx, false, j.ProjectID, j.OwnerID); err != nil {
		return zero, nil, err
	}
	until, err := workerJobAuthority(ctx, tx, state, j, p, workerExecuteAction, next == "complete")
	if err != nil {
		return zero, nil, err
	}
	if err = workerFacilityLock(ctx, tx, facility, p.ID(), j.ProjectID, j.ID); err != nil {
		return zero, nil, err
	}
	a, err := loadWorkerAllocation(ctx, tx, j, facility, version)
	if err != nil {
		return zero, nil, err
	}
	from := a.State
	phase := ""
	switch next {
	case "build-starting":
		if from != "reserved" {
			return zero, nil, worker.ErrUnknown
		}
		phase = "build"
	case "build-retired":
		if from != "build-starting" || !workerRetirementMatches(j, proof, "build") {
			return zero, nil, worker.ErrUnknown
		}
		a.Result.BuildRetirement = proof.ObservationID
	case "test-starting":
		if from != "build-retired" || !workerResultIdentity(result, j) || result.BuildRetirement != a.Result.BuildRetirement || result.TestRetirement != "" || result.Outcome != "unknown" {
			return zero, nil, worker.ErrUnknown
		}
		if err = workerArtifactFromReceipt(ctx, tx, j, p, result, artifactRequest, artifact); err != nil {
			return zero, nil, err
		}
		a.Result = result
		a.ArtifactRequest = artifactRequest
		phase = "test"
	case "test-retired":
		if from != "test-starting" || !workerRetirementMatches(j, proof, "test") {
			return zero, nil, worker.ErrUnknown
		}
		a.Result.TestRetirement = proof.ObservationID
	case "complete":
		if from != "test-retired" || !workerResultIdentity(result, j) || result.BuildRetirement != a.Result.BuildRetirement || result.TestRetirement != a.Result.TestRetirement || result.ArtifactBlob != a.Result.ArtifactBlob || result.ArtifactSHA256 != a.Result.ArtifactSHA256 || result.ArtifactReceipt != a.Result.ArtifactReceipt || (result.Outcome != "passed" && result.Outcome != "failed") {
			return zero, nil, worker.ErrUnknown
		}
		a.Result = result
	case "unknown":
		a.Result.Outcome = "unknown"
	default:
		return zero, nil, fault(400, "invalid-envelope")
	}
	if proof != nil && next != "build-retired" && next != "test-retired" {
		return zero, nil, fault(400, "invalid-envelope")
	}
	a.State = next
	a.Version++
	if err = lockWorkflowUsage(ctx, tx, j.ProjectID); err != nil {
		return zero, nil, err
	}
	if err = workerAllocationTime(ctx, tx, until); err != nil {
		return zero, nil, err
	}
	if err = writeWorkerAllocation(ctx, tx, a, from, version, proof, until, state.incarnation); err != nil {
		return zero, nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return zero, nil, worker.ErrUnknown
	}
	var permit *workerStartPermit
	if phase != "" {
		permit = &workerStartPermit{job: j.Digest(), profile: p.ID(), phase: phase}
	}
	return a, permit, nil
}

func writeWorkerAllocation(ctx context.Context, tx pgx.Tx, a workerAllocation, from string, version int64, proof *worker.Retirement, until time.Time, incarnation string) error {
	history, err := workerTransitionBody(a, from, proof)
	if err != nil {
		return err
	}
	result, _ := source.Canonical(a.Result)
	if err = appendWorkerTransition(ctx, tx, a, history); err != nil {
		return err
	}
	// Charge the retained history plus the full new current result conservatively;
	// no refund/reclamation or disposal is inferred from a phase transition.
	if err = chargeWorkflowBytes(ctx, tx, a.Job.ProjectID, int64(len(history)+len(result))); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE codevium.worker_allocations SET state=$4,version=version+1,result=$5,artifact_request_id=$9 WHERE project_id=$1 AND id=$2 AND version=$3 AND facility_id=$6 AND job_digest=$7 AND $8::timestamptz>clock_timestamp()`, a.Job.ProjectID, a.Job.ID, version, a.State, result, a.FacilityID, a.Job.Digest(), until, a.ArtifactRequest)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return fault(409, "stale-allocation")
	}
	if a.State == "complete" {

		if !source.ValidID(incarnation, 64) {
			return fault(503, "recovering")
		}
		var version int64
		err = tx.QueryRow(ctx, `UPDATE codevium.tasks SET state='complete',lease_until=NULL,version=version+1 WHERE project_id=$1 AND objective_id=$2 AND id=$3 AND owner=$4 AND owner_epoch=$5 AND state='owned' AND NOT cancelled AND lease_until>clock_timestamp() AND $6::timestamptz>clock_timestamp() RETURNING version`, a.Job.ProjectID, a.Job.ObjectiveID, a.Job.TaskID, a.Job.OwnerID, a.Job.Epoch, until).Scan(&version)
		if err != nil || version < 1 {
			return fault(409, "stale-owner")
		}
		tag, err = tx.Exec(ctx, `UPDATE codevium.project_queue SET active=active-1 WHERE project_id=$1 AND active>0`, a.Job.ProjectID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fault(503, "recovering")
		}
		data, _ := source.Canonical(worker.ResultRecord{ArtifactRequestID: a.ArtifactRequest, Result: a.Result})
		response, _ := source.Canonical(wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: a.Job.ID, Incarnation: incarnation, Versions: wire.Versions{Task: version}, Data: data})
		digest := a.resultRequestDigest()
		tag, err = tx.Exec(ctx, `INSERT INTO codevium.requests(project_id,principal_id,action,request_id,body_digest,response,status) VALUES($1,$2,'worker:execute',$3,$4,$5,200) ON CONFLICT DO NOTHING`, a.Job.ProjectID, a.Job.OwnerID, a.Job.ID, digest, response)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fault(409, "body-conflict")
		}
		if err = chargeWorkflowBytes(ctx, tx, a.Job.ProjectID, int64(len(response))); err != nil {
			return err
		}
		tag, err = tx.Exec(ctx, `UPDATE codevium.worker_facilities SET project_id=NULL,allocation_id=NULL WHERE id=$2 AND profile_id=$3 AND project_id=$1 AND allocation_id=$4 AND $5::timestamptz>clock_timestamp()`, a.Job.ProjectID, a.FacilityID, a.Job.ProfileID, a.Job.ID, until)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fault(409, "stale-allocation")
		}
	}
	return nil
}

// Existing separately authorized Admin maintenance can retain original
// containment after revocation. It cannot return a start permit or release the
// slot. Current exact-input recovery/disposal authority remains separate.
func retainWorkerContainment(ctx context.Context, tx pgx.Tx, j worker.Job, facility string, version int64, proof *worker.Retirement) error {
	defer rollback(tx)
	if err := workerAllocationRole(ctx, tx, true, j.ProjectID, ""); err != nil {
		return err
	}
	if err := workerFacilityLock(ctx, tx, facility, j.ProfileID, j.ProjectID, j.ID); err != nil {
		return err
	}
	a, err := loadWorkerAllocation(ctx, tx, j, facility, version)
	if err != nil {
		return err
	}
	if proof != nil {
		var started bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM codevium.worker_transitions WHERE project_id=$1 AND allocation_id=$2 AND state=$3)`, j.ProjectID, j.ID, proof.Phase+"-starting").Scan(&started); err != nil || !started {
			return errors.New("original phase start intent unavailable")
		}
		if workerRetirementMatches(j, proof, "build") {
			if a.Result.BuildRetirement != "" && a.Result.BuildRetirement != proof.ObservationID {
				return errors.New("original retirement conflict")
			}
			a.Result.BuildRetirement = proof.ObservationID
		} else if workerRetirementMatches(j, proof, "test") {
			if a.Result.TestRetirement != "" && a.Result.TestRetirement != proof.ObservationID {
				return errors.New("original retirement conflict")
			}
			a.Result.TestRetirement = proof.ObservationID
		} else {
			return errors.New("unattributed containment")
		}
	}
	from := a.State
	a.State = "unknown"
	a.Version++
	a.Result.Outcome = "unknown"
	if err = lockWorkflowUsage(ctx, tx, j.ProjectID); err != nil {
		return err
	}
	// The caller's bounded maintenance context is not a revoked runner lease.
	until, ok := ctx.Deadline()
	if !ok {
		return errors.New("bounded maintenance context required")
	}
	if err = writeWorkerAllocation(ctx, tx, a, from, version, proof, until, ""); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return worker.ErrUnknown
	}
	return nil
}
