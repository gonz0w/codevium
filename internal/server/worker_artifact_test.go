// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/worker"
)

type custodyFixture struct {
	f        publicationFixture
	a        workerArtifactInput
	p        worker.Profile
	body, cp []byte
	lease    time.Time
}

func custodyInput(t *testing.T) custodyFixture {
	t.Helper()
	f := publicationInput()
	f.state.class = "runner"
	f.state.actions = []string{workerArtifactAction}
	f.state.grant.Actions = f.state.actions
	f.state.validUntil = f.now.Add(40 * time.Second)
	f.policy, _ = source.Canonical(f.state.grant)
	f.policyID = source.ID("policy", f.policy)
	p := worker.Profile{Schema: worker.ProfileSchema, Platform: "freebsd/amd64", AgentSHA256: strings.Repeat("a", 64), BuildImageSHA256: strings.Repeat("b", 64), TestImageSHA256: strings.Repeat("c", 64), MonitorSHA256: strings.Repeat("d", 64), FirmwareSHA256: strings.Repeat("e", 64), GoSHA256: strings.Repeat("f", 64), OracleAddress: "10.0.0.2:8080", Limits: worker.Limits{CPUs: 1, MemoryMiB: 64, DiskBytes: 1 << 20, SourceBytes: 1 << 20, ArtifactBytes: 4096, LogBytes: 1024, BootSeconds: 2, BuildSeconds: 10, BuildCPUSeconds: 12, TestSeconds: 2, TransferSeconds: 2, CleanupSeconds: 2}}
	lease := f.now.Add(20 * time.Second)
	j := worker.Job{Schema: worker.JobSchema, ID: strings.Repeat("2", 32), ProjectID: f.project, ObjectiveID: strings.Repeat("3", 32), TaskID: strings.Repeat("4", 32), OwnerID: f.state.actor, Epoch: 1, LeaseUntilUnix: lease.Unix(), ProfileID: p.ID(), PolicyID: f.policyID, RevisionID: f.revisionID, TreeID: f.treeID, OracleID: source.ID("oracle", []byte(worker.OracleIDText))}
	body := []byte("actual artifact byte fixture, never executable")
	h := sha256.Sum256(body)
	a := workerArtifactInput{BlobID: source.ID("blob", body), SHA256: hex.EncodeToString(h[:]), Job: j, RequestID: strings.Repeat("5", 32), Incarnation: f.state.incarnation, ExpiresUnix: f.now.Unix() + 15}
	cp, _ := source.Canonical(revisionCheckpoint{Schema: "codevium.checkpoint/v1", Role: "build", Context: json.RawMessage(`{"build":"first"}`), Grant: f.state.grant, Reads: []source.Read{}})
	if j.Check(p) != nil {
		t.Fatal("fixture")
	}
	return custodyFixture{f, a, p, body, cp, lease}
}
func (v custodyFixture) steps() []revisionSQL {
	j := v.a.Job
	steps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 1},
		{kind: "row", fragment: "FROM codevium.objectives o", values: []any{int64(1), "running", v.f.now.Add(time.Minute), v.f.policyID, (*string)(nil)}},
		{kind: "row", fragment: "FROM codevium.policies", values: []any{v.f.policy}},
		{kind: "row", fragment: "FROM codevium.tasks t", values: []any{"build", "owned", v.f.state.actor, int64(1), v.lease, false, j.RevisionID, source.ID("blob", v.cp), j.PolicyID}, check: func(args []any) {
			if args[1] != j.ObjectiveID || args[2] != j.TaskID {
				panic("missing job scope")
			}
		}}}
	steps = append(steps, blobSQL(source.ID("blob", v.cp), v.cp)...)
	steps = append(steps, revisionSQL{kind: "row", fragment: "FROM codevium.revisions r", values: []any{v.f.revision, strings.Repeat("e", 32), v.f.treeID, (*string)(nil)}})
	return append(steps, revisionSQL{kind: "row", fragment: "SELECT 1 FROM codevium.project_usage", values: []any{1}},
		revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{v.f.now}},
		revisionSQL{kind: "exec", fragment: "INSERT INTO codevium.blobs", affected: 1, check: func(args []any) {
			if string(args[2].([]byte)) != string(v.body) || args[1] != v.a.BlobID {
				panic("artifact handoff lost")
			}
		}},
		revisionSQL{kind: "row", fragment: "SELECT body=$3", values: []any{true}},
		revisionSQL{kind: "exec", fragment: "UPDATE codevium.project_usage", affected: 1},
		revisionSQL{kind: "exec", fragment: "UPDATE codevium.requests", affected: 1, check: func(args []any) {
			if args[5].(time.Time) != v.lease {
				panic("lease/authority widened")
			}
		}})
}
func TestWorkerCustodyActualTransactionAndOriginalReceipt(t *testing.T) {
	v := custodyInput(t)
	tx := v.f.tx(t, v.steps())
	s := &Server{}
	body, inc, replayed, e := s.workerArtifactTransaction(context.Background(), tx, v.f.state, v.a, v.p, v.body)
	tx.done()
	if e != nil || replayed || inc != v.a.Incarnation || !validCommandReceipt(workerArtifactAction, body, 200, v.a.RequestID) || tx.commits != 1 {
		t.Fatal(string(body), e, tx.seen)
	}
	if !strings.Contains(strings.Join(tx.seen, "\n"), "t.parent_id IS NULL") {
		t.Fatal("unqualified descendant task accepted")
	}
	for _, failure := range []string{"commit", "quota", "readback", "expired-after-wait", "expired-at-receipt"} {
		t.Run(failure, func(t *testing.T) {
			v := custodyInput(t)
			steps := v.steps()
			switch failure {
			case "quota":
				steps[11].affected = 0
				steps = steps[:12]
			case "readback":
				steps[10].values = []any{false}
				steps = steps[:11]
			case "expired-after-wait":
				steps[8].values = []any{v.lease}
				steps = steps[:9]
			case "expired-at-receipt":
				steps[12].affected = 0
			}
			tx := v.f.tx(t, steps)
			if failure == "commit" {
				tx.commitErr = errors.New("COMMIT acknowledgment lost")
			}
			_, _, _, e := (&Server{}).workerArtifactTransaction(context.Background(), tx, v.f.state, v.a, v.p, v.body)
			tx.done()
			if e == nil || (failure != "commit" && tx.commits != 0) || (failure == "commit" && !strings.Contains(e.Error(), "unresolved-request")) {
				t.Fatal("failed custody acknowledged", e, tx.seen)
			}
		})
	}
}
func TestWorkerCustodyReadOnlyReplayAfterLeaseAndRequestExpiry(t *testing.T) {
	v := custodyInput(t)
	response := workerArtifactResponse(v.a, int64(len(v.body)))
	for _, bad := range []string{"", "digest", "receipt", "current-expiry"} {
		t.Run(bad, func(t *testing.T) {
			digest := v.a.digest()
			if bad == "digest" {
				digest = strings.Repeat("0", 64)
			}
			stored := response
			if bad == "receipt" {
				stored = []byte(`{}`)
			}
			now := v.f.now.Add(25 * time.Second)
			if bad == "current-expiry" {
				now = v.f.state.validUntil
			}
			steps := []revisionSQL{{kind: "exec", fragment: "INSERT INTO codevium.requests", affected: 0}, {kind: "row", fragment: "SELECT action,body_digest", values: []any{workerArtifactAction, digest, stored, 200}}}
			if bad != "digest" && bad != "receipt" {
				steps = append(steps, revisionSQL{kind: "row", fragment: "SELECT clock_timestamp()", values: []any{now}})
			}
			tx := v.f.tx(t, steps)
			body, _, replayed, e := (&Server{}).workerArtifactTransaction(context.Background(), tx, v.f.state, v.a, v.p, v.body)
			tx.done()
			if bad == "" && (e != nil || !replayed || string(body) != string(response)) {
				t.Fatal("original expired receipt lost", e)
			}
			if bad != "" && e == nil {
				t.Fatal("bad replay accepted")
			}
			if tx.commits != 0 {
				t.Fatal("replay committed effects")
			}
		})
	}
}
func TestWorkerCustodyRejectsUnprivilegedOrMismatchedInputBeforeSQL(t *testing.T) {
	for _, bad := range []string{"class", "action", "owner", "blob", "hash", "oversize", "profile", "certificate"} {
		t.Run(bad, func(t *testing.T) {
			v := custodyInput(t)
			switch bad {
			case "class":
				v.f.state.class = "agent"
			case "action":
				v.f.state.actions = nil
			case "owner":
				v.a.Job.OwnerID = strings.Repeat("0", 32)
			case "blob":
				v.a.BlobID = strings.Repeat("0", 64)
			case "hash":
				v.a.SHA256 = strings.Repeat("0", 64)
			case "oversize":
				v.p.Limits.ArtifactBytes = 1
			case "profile":
				v.a.Job.ProfileID = strings.Repeat("0", 64)
			case "certificate":
				v.f.state.validUntil = time.Time{}
			}
			tx := v.f.tx(t, nil)
			if _, _, _, e := (&Server{}).workerArtifactTransaction(context.Background(), tx, v.f.state, v.a, v.p, v.body); e == nil {
				t.Fatal("unprivileged artifact accepted")
			}
			tx.done()
		})
	}
}

func TestWorkerCustodyReceiptQueryChecksCurrentChainNotOriginalLease(t *testing.T) {
	v := custodyInput(t)
	response := workerArtifactResponse(v.a, int64(len(v.body)))
	for _, offset := range []time.Duration{-time.Second, 0, time.Second} {
		t.Run(offset.String(), func(t *testing.T) {
			now := v.f.state.validUntil.Add(offset)
			steps := []revisionSQL{{kind: "row", fragment: "SELECT action,response,status", values: []any{workerArtifactAction, response, 200}}, {kind: "row", fragment: "SELECT clock_timestamp()", values: []any{now}}}
			tx := v.f.tx(t, steps)
			body, _, e := (&Server{}).receiptTransaction(context.Background(), tx, v.f.state, v.a.Job.ProjectID, v.a.RequestID)
			tx.done()
			if offset < 0 && (e != nil || len(body) == 0 || tx.commits != 1) {
				t.Fatal("live current chain lost historical receipt", e)
			}
			if offset >= 0 && (e == nil || tx.commits != 0) {
				t.Fatal("expired current chain received worker receipt", e)
			}
		})
	}
	custody, e := workerArtifactCustody(response, v.a.RequestID)
	if e != nil || custody.JobDigest != v.a.Job.Digest() || custody.ProfileID != v.p.ID() || custody.ArtifactBlob != v.a.BlobID || custody.ReceiptID != source.ID("worker-artifact-receipt", response) {
		t.Fatal("worker custody handoff differs", custody, e)
	}
}
func TestWorkerCustodySignedInitializerCanExpressNarrowRunnerAction(t *testing.T) {
	c, e, key := installFixture(t)
	add := func(actions []string) []string {
		actions = append(slices.Clone(actions), workerArtifactAction)
		slices.Sort(actions)
		return slices.Compact(actions)
	}
	e.Snapshot.Registry.Principals[0].Class = "runner"
	e.Snapshot.Registry.Principals[2].ControllerCharter.ProjectActions = add(e.Snapshot.Registry.Principals[2].ControllerCharter.ProjectActions)
	for i := range e.Snapshot.Registry.Projects {
		e.Snapshot.Registry.Projects[i].Charter.Actions = add(e.Snapshot.Registry.Projects[i].Charter.Actions)
	}
	for i := range e.Snapshot.Registry.Memberships {
		e.Snapshot.Registry.Memberships[i].Actions = add(e.Snapshot.Registry.Memberships[i].Actions)
	}
	c.Witness = signInstall(t, e, key)
	if _, err := installStatus(c); err != nil {
		t.Fatal("signed initializer cannot express actual worker authority", err)
	}
	if knownActions([]string{workerArtifactAction}, true) || knownActions([]string{"worker:*"}, false) {
		t.Fatal("worker action widened global/wildcard authority")
	}
}
