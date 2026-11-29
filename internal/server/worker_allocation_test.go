// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/worker"
	"github.com/jackc/pgx/v5"
)

func allocationInput(t *testing.T) custodyFixture {
	v := custodyInput(t)
	v.f.state.actions = []string{workerArtifactAction, workerExecuteAction}
	v.f.state.grant.Actions = v.f.state.actions
	v.f.policy, _ = source.Canonical(v.f.state.grant)
	v.f.policyID = source.ID("policy", v.f.policy)
	v.a.Job.PolicyID = v.f.policyID
	var cp revisionCheckpoint
	_ = source.DecodeCanonical(v.cp, &cp)
	cp.Grant = v.f.state.grant
	v.cp, _ = source.Canonical(cp)
	return v
}
func allocationRoleSQL() revisionSQL {
	return revisionSQL{kind: "row", fragment: "current_user='codevium_worker' AND codevium.scope()=$1", values: []any{true}}
}

func allocationSlotSQL(v custodyFixture, owned bool) revisionSQL {
	var project, id *string
	if owned {
		project = &v.a.Job.ProjectID
		id = &v.a.Job.ID
	}
	return revisionSQL{kind: "row", fragment: "FROM codevium.worker_facilities", values: []any{v.p.ID(), project, id}}
}
func allocationAuthoritySQL(v custodyFixture) []revisionSQL { return v.steps()[1:7] }
func allocationReserveSQL(v custodyFixture) []revisionSQL {
	steps := append([]revisionSQL{allocationRoleSQL()}, allocationAuthoritySQL(v)...)
	return append(steps, allocationSlotSQL(v, false), revisionSQL{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfClock(v.f.now), wfExec("INSERT INTO codevium.worker_allocations"), wfExec("INSERT INTO codevium.worker_transitions"), wfExec("UPDATE codevium.project_usage"), wfExec("UPDATE codevium.worker_facilities"))
}
func allocationLoadSQL(a workerAllocation) revisionSQL {
	job, _ := source.Canonical(a.Job)
	result, _ := source.Canonical(a.Result)
	return revisionSQL{kind: "row", fragment: "FROM codevium.worker_allocations", values: []any{job, a.Job.Digest(), a.Job.ProfileID, a.State, a.Version, result, a.ArtifactRequest}}
}
func allocationAdvancePrefix(v custodyFixture, a workerAllocation) []revisionSQL {
	steps := append([]revisionSQL{allocationRoleSQL()}, allocationAuthoritySQL(v)...)
	return append(steps, allocationSlotSQL(v, true), allocationLoadSQL(a))
}
func allocationAdvanceSuffix(v custodyFixture, complete bool) []revisionSQL {
	steps := []revisionSQL{{kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfClock(v.f.now), wfExec("INSERT INTO codevium.worker_transitions"), wfExec("UPDATE codevium.project_usage"), wfExec("UPDATE codevium.worker_allocations")}
	if complete {
		steps = append(steps, revisionSQL{kind: "row", fragment: "UPDATE codevium.tasks", values: []any{int64(3)}}, wfExec("UPDATE codevium.project_queue"), wfExec("INSERT INTO codevium.requests"), wfExec("UPDATE codevium.project_usage"), wfExec("UPDATE codevium.worker_facilities"))
	}
	return steps
}
func allocationProof(v custodyFixture, phase string) *worker.Retirement {
	return &worker.Retirement{Name: "codevium-" + v.a.Job.ID + "-1-" + phase, Phase: phase, JobDigest: v.a.Job.Digest(), ProfileID: v.p.ID(), ObservationID: source.ID("retirement-fixture", []byte(phase))}
}
func TestWorkerAllocationReserveAndSequentialCustodyRelease(t *testing.T) {
	v := allocationInput(t)
	facility := strings.Repeat("6", 64)
	ctx := context.Background()
	tx := v.f.tx(t, allocationReserveSQL(v))
	a, err := reserveWorkerAllocation(ctx, tx, v.f.state, v.a.Job, v.p, facility)
	tx.done()
	if err != nil || tx.commits != 1 || a.State != "reserved" || a.Version != 1 {
		t.Fatal("durable reservation unavailable", err)
	}
	for _, next := range []string{"build-starting", "build-retired", "test-starting", "test-retired", "complete"} {
		steps := allocationAdvancePrefix(v, a)
		result := a.Result
		var proof *worker.Retirement
		if next == "build-retired" {
			proof = allocationProof(v, "build")
		}
		if next == "test-retired" {
			proof = allocationProof(v, "test")
		}
		key := ""
		var artifact []byte
		if next == "test-starting" {
			result.ArtifactBlob = v.a.BlobID
			result.ArtifactSHA256 = v.a.SHA256
			response := workerArtifactResponse(v.a, int64(len(v.body)))
			result.ArtifactReceipt = source.ID("worker-artifact-receipt", response)
			key = v.a.RequestID
			artifact = v.body
			steps = append(steps, revisionSQL{kind: "row", fragment: "FROM codevium.requests", values: []any{response, 200}}, revisionSQL{kind: "row", fragment: "SELECT body=$3", values: []any{true}})
		}
		if next == "complete" {
			result.Outcome = "passed"
		}
		suffix := allocationAdvanceSuffix(v, next == "complete")
		var receipt []byte
		if next == "complete" {
			suffix[7].check = func(args []any) {
				receipt = args[4].([]byte)
				if args[1] != v.a.Job.OwnerID || args[2] != v.a.Job.ID || !validCommandReceipt(workerExecuteAction, receipt, 200, v.a.Job.ID) {
					t.Fatal("completion lost original result identity")
				}
			}
		}
		steps = append(steps, suffix...)
		tx = v.f.tx(t, steps)
		var permit *workerStartPermit
		a, permit, err = advanceWorkerAllocation(ctx, tx, v.f.state, v.a.Job, v.p, facility, a.Version, next, proof, result, key, artifact)
		tx.done()
		if err != nil || tx.commits != 1 || a.State != next {
			t.Fatal(next, err)
		}
		if strings.HasSuffix(next, "-starting") {
			phase := strings.TrimSuffix(next, "-starting")
			if !permit.consume(v.a.Job, v.p, phase) || permit.consume(v.a.Job, v.p, phase) {
				t.Fatal("start permit not single-use")
			}
		} else if permit != nil {
			t.Fatal("non-start issued execution permit")
		}
		if next == "complete" {
			if !strings.Contains(strings.Join(tx.seen, "\n"), "FOR UPDATE OF t FOR SHARE OF o") {
				t.Fatal("completion upgraded a shared task lock")
			}
			query := v.f.tx(t, []revisionSQL{{kind: "row", fragment: "FROM codevium.requests", values: []any{workerExecuteAction, receipt, 200}}, wfClock(v.f.now)})
			body, _, err := newServer(nil, "replacement").receiptTransaction(ctx, query, v.f.state, v.a.Job.ProjectID, v.a.Job.ID)
			query.done()
			if err != nil || !strings.Contains(string(body), v.a.Job.Digest()) {
				t.Fatal("original result not retrievable", err)
			}
		}
		if next != "complete" {
			for _, q := range tx.seen {
				if strings.Contains(q, "SET project_id=NULL") {
					t.Fatal("capacity released before result/retirements")
				}
			}
		}
	}
	if a.Result.ArtifactReceipt == "" || a.Result.BuildRetirement == "" || a.Result.TestRetirement == "" || a.Result.Outcome != "passed" {
		t.Fatal("completion lost original custody")
	}
}
func TestWorkerAllocationReserveRejectsBusyDuplicateExpiredAndLostCommit(t *testing.T) {
	for _, failure := range []string{"busy", "other-project", "duplicate-epoch", "expired", "quota", "final-expiry", "commit"} {
		t.Run(failure, func(t *testing.T) {
			v := allocationInput(t)
			steps := allocationReserveSQL(v)
			switch failure {
			case "busy":
				steps[7] = allocationSlotSQL(v, true)
				steps = steps[:8]
			case "other-project":
				steps[7].values = nil
				steps[7].err = pgx.ErrNoRows
				steps = steps[:8]
			case "expired":
				steps[9] = wfClock(v.lease)
				steps = steps[:10]
			case "duplicate-epoch":
				steps[10].affected = 0
				steps = steps[:11]
			case "quota":
				steps[12].affected = 0
				steps = steps[:13]
			case "final-expiry":
				steps[13].affected = 0
			}
			tx := v.f.tx(t, steps)
			if failure == "commit" {
				tx.commitErr = errors.New("COMMIT acknowledgment lost")
			}
			a, err := reserveWorkerAllocation(context.Background(), tx, v.f.state, v.a.Job, v.p, strings.Repeat("6", 64))
			tx.done()
			if err == nil || a.Job.ID != "" {
				t.Fatal("uncertain allocation acknowledged")
			}
			if failure == "commit" || failure == "duplicate-epoch" {
				if !errors.Is(err, worker.ErrUnknown) {
					t.Fatal(err)
				}
			}
			if failure != "commit" && tx.commits != 0 {
				t.Fatal("denied reserve committed")
			}
		})
	}
}
func TestWorkerAllocationUnknownAndReplayCannotLaunchOrFree(t *testing.T) {
	v := allocationInput(t)
	a := workerAllocation{FacilityID: strings.Repeat("6", 64), Job: v.a.Job, Result: initialWorkerResult(v.a.Job), State: "reserved", Version: 1}
	for _, failure := range []string{"commit", "stale-version", "unknown", "wrong-order", "wrong-retirement"} {
		t.Run(failure, func(t *testing.T) {
			old := a
			next := "build-starting"
			version := old.Version
			var proof *worker.Retirement
			if failure == "unknown" {
				old.State = "unknown"
			}
			if failure == "stale-version" {
				version++
			}
			if failure == "wrong-order" {
				next = "complete"
			}
			if failure == "wrong-retirement" {
				next = "build-retired"
				old.State = "build-starting"
				proof = allocationProof(v, "test")
			}
			steps := allocationAdvancePrefix(v, old)
			if failure == "commit" {
				steps = append(steps, allocationAdvanceSuffix(v, false)...)
			}
			tx := v.f.tx(t, steps)
			if failure == "commit" {
				tx.commitErr = errors.New("lost start-intent acknowledgment")
			}
			got, permit, err := advanceWorkerAllocation(context.Background(), tx, v.f.state, v.a.Job, v.p, a.FacilityID, version, next, proof, old.Result, "", nil)
			tx.done()
			if err == nil || permit != nil || got.Job.ID != "" {
				t.Fatal("recovery created launch permission")
			}
			for _, q := range tx.seen {
				if strings.Contains(q, "SET project_id=NULL") {
					t.Fatal("uncertain intent released facility")
				}
			}
		})
	}
	steps := append(allocationAdvancePrefix(v, a), allocationAdvanceSuffix(v, false)...)
	tx := v.f.tx(t, steps)
	got, permit, err := advanceWorkerAllocation(context.Background(), tx, v.f.state, v.a.Job, v.p, a.FacilityID, a.Version, "unknown", nil, a.Result, "", nil)
	tx.done()
	if err != nil || permit != nil || got.State != "unknown" {
		t.Fatal("UNKNOWN retention unavailable", err)
	}
}
func TestWorkerAllocationArtifactMismatchBlocksTestBeforeEffect(t *testing.T) {
	v := allocationInput(t)
	a := workerAllocation{FacilityID: strings.Repeat("6", 64), Job: v.a.Job, Result: initialWorkerResult(v.a.Job), State: "build-retired", Version: 3}
	a.Result.BuildRetirement = allocationProof(v, "build").ObservationID
	result := a.Result
	result.ArtifactBlob = v.a.BlobID
	result.ArtifactSHA256 = v.a.SHA256
	result.ArtifactReceipt = strings.Repeat("f", 64)
	response := workerArtifactResponse(v.a, int64(len(v.body)))
	steps := append(allocationAdvancePrefix(v, a), revisionSQL{kind: "row", fragment: "FROM codevium.requests", values: []any{response, 200}})
	tx := v.f.tx(t, steps)
	_, permit, err := advanceWorkerAllocation(context.Background(), tx, v.f.state, v.a.Job, v.p, a.FacilityID, a.Version, "test-starting", nil, result, v.a.RequestID, v.body)
	tx.done()
	if err == nil || permit != nil || tx.commits != 0 {
		t.Fatal("wrong artifact receipt started test")
	}
}
func TestWorkerAllocationAdminCanRetainAfterRevocationButNeverRelease(t *testing.T) {
	v := allocationInput(t)
	a := workerAllocation{FacilityID: strings.Repeat("6", 64), Job: v.a.Job, Result: initialWorkerResult(v.a.Job), State: "unknown", Version: 3}
	proof := allocationProof(v, "build")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	role := allocationRoleSQL()
	role.fragment = "current_user='codevium_admin' AND codevium.scope()=$1"

	steps := []revisionSQL{role, allocationSlotSQL(v, true), allocationLoadSQL(a), {kind: "row", fragment: "SELECT EXISTS", values: []any{true}}, {kind: "row", fragment: "FROM codevium.project_usage", values: []any{1}}, wfExec("INSERT INTO codevium.worker_transitions"), wfExec("UPDATE codevium.project_usage"), wfExec("UPDATE codevium.worker_allocations")}
	tx := v.f.tx(t, steps)
	err := retainWorkerContainment(ctx, tx, v.a.Job, a.FacilityID, a.Version, proof)
	tx.done()
	if err != nil || tx.commits != 1 {
		t.Fatal("post-revocation containment record unavailable", err)
	}
	for _, q := range tx.seen {
		if strings.Contains(q, "SET project_id=NULL") {
			t.Fatal("maintenance released unknown capacity")
		}
	}
}
func TestWorkerAllocationSchemaPreservesExistingRoleAndImmutableHistory(t *testing.T) {
	for _, required := range []string{"CHECK(schema_version=2)", "UNIQUE(project_id,task_id,owner_epoch)", "REFERENCES codevium.worker_transitions(project_id,allocation_id,version) DEFERRABLE INITIALLY DEFERRED", "GRANT UPDATE(project_id,allocation_id) ON codevium.worker_facilities TO codevium_worker", "CREATE POLICY worker_capacity", "project_id IS NULL OR project_id=codevium.scope()", "'worker_transitions']", "immutable-worker-identity"} {
		if !strings.Contains(schemaSQL, required) {
			t.Fatal("allocation schema lost boundary", required)
		}
	}
	if strings.Contains(schemaSQL, "INSERT INTO codevium.worker_facilities") || strings.Contains(schemaSQL, "SECURITY DEFINER") {
		t.Fatal("source seeded execution authority")
	}
	if !knownActions([]string{workerExecuteAction}, false) || knownActions([]string{workerExecuteAction}, true) {
		t.Fatal("execute capability became global")
	}
}

func TestWorkerAllocationFinalFenceAndQuotaCannotReleaseOtherDebt(t *testing.T) {
	for _, failure := range []string{"quota", "expiry-after-wait", "allocation-fence", "task-fence", "active-counter", "receipt-conflict", "result-quota", "facility-fence", "commit"} {
		t.Run(failure, func(t *testing.T) {
			v := allocationInput(t)
			a := workerAllocation{FacilityID: strings.Repeat("6", 64), Job: v.a.Job, Result: initialWorkerResult(v.a.Job), State: "test-retired", Version: 5, ArtifactRequest: v.a.RequestID}
			a.Result.BuildRetirement = allocationProof(v, "build").ObservationID
			a.Result.TestRetirement = allocationProof(v, "test").ObservationID
			a.Result.ArtifactBlob = v.a.BlobID
			a.Result.ArtifactSHA256 = v.a.SHA256
			a.Result.ArtifactReceipt = source.ID("worker-artifact-receipt", workerArtifactResponse(v.a, int64(len(v.body))))
			result := a.Result
			result.Outcome = "passed"
			suffix := allocationAdvanceSuffix(v, true)
			switch failure {
			case "quota":
				suffix[3].affected = 0
				suffix = suffix[:4]
			case "expiry-after-wait":
				suffix[1] = wfClock(v.lease)
				suffix = suffix[:2]
			case "allocation-fence":
				suffix[4].affected = 0
				suffix = suffix[:5]
			case "task-fence":
				suffix[5].values = nil
				suffix[5].err = pgx.ErrNoRows
				suffix = suffix[:6]
			case "active-counter":
				suffix[6].affected = 0
				suffix = suffix[:7]
			case "receipt-conflict":
				suffix[7].affected = 0
				suffix = suffix[:8]
			case "result-quota":
				suffix[8].affected = 0
				suffix = suffix[:9]
			case "facility-fence":
				suffix[9].affected = 0
			}
			steps := append(allocationAdvancePrefix(v, a), suffix...)
			tx := v.f.tx(t, steps)
			if failure == "commit" {
				tx.commitErr = errors.New("lost result commit acknowledgment")
			}
			got, permit, err := advanceWorkerAllocation(context.Background(), tx, v.f.state, v.a.Job, v.p, a.FacilityID, a.Version, "complete", nil, result, "", nil)
			tx.done()
			if err == nil || permit != nil || got.Job.ID != "" {
				t.Fatal("uncertain completion exposed success")
			}
			if failure != "commit" && tx.commits != 0 {
				t.Fatal("failed completion committed")
			}
		})
	}
}

func TestWorkerAllocationRejectsUnsafeRoleBeforeAuthorityOrCapacity(t *testing.T) {
	v := allocationInput(t)
	step := allocationRoleSQL()
	step.values = []any{false}
	tx := v.f.tx(t, []revisionSQL{step})
	_, err := reserveWorkerAllocation(context.Background(), tx, v.f.state, v.a.Job, v.p, strings.Repeat("6", 64))
	tx.done()
	if err == nil || tx.commits != 0 {
		t.Fatal("unsafe DB role reached allocation")
	}
}

func TestWorkerAllocationRolePredicateBindsActorAndRejectsMembership(t *testing.T) {
	v := allocationInput(t)
	step := allocationRoleSQL()
	step.fragment = "NOT rolinherit AND NOT rolreplication AND NOT EXISTS(SELECT 1 FROM pg_auth_members"
	step.check = func(args []any) {
		if len(args) != 2 || args[0] != v.a.Job.ProjectID || args[1] != v.a.Job.OwnerID {
			t.Fatal("worker SQL session actor mismatch", args)
		}
	}
	tx := v.f.tx(t, []revisionSQL{step})
	if err := workerAllocationRole(context.Background(), tx, false, v.a.Job.ProjectID, v.a.Job.OwnerID); err != nil {
		t.Fatal(err)
	}
	tx.done()
	if !strings.Contains(tx.seen[0], "AND codevium.actor()=$2") {
		t.Fatal("role proof omitted current actor")
	}
}
