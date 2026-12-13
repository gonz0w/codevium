// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/gonz0w/codevium/internal/worker/localvm"
	"github.com/jackc/pgx/v5"
)

func attachGoverningVerifier(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, reg *securityRegistry) (tls.Certificate, ed25519.PrivateKey) {
	t.Helper()
	issuer := strings.Repeat("5", 32)
	project := strings.Repeat("4", 32)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, _ := url.Parse("urn:codevium:principal:" + issuer)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: serial, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * time.Minute), URIs: []*url.URL{uri}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, public, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	reg.Principals = append(reg.Principals, registryPrincipal{CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), Class: "verifier", CredentialEpoch: 1, EvidencePublicKey: public, Fingerprint: security.Fingerprint(der), GlobalActions: []string{}, NotAfter: cert.NotAfter.Unix(), PrincipalID: issuer})
	for i := range reg.Principals {
		p := &reg.Principals[i]
		if p.Class == "controller" {
			p.ControllerCharter.ProjectActions = append(p.ControllerCharter.ProjectActions, "compose", "publish-evidence")
			slices.Sort(p.ControllerCharter.ProjectActions)
		}
	}
	for i := range reg.Projects {
		p := &reg.Projects[i]
		if p.ID == project {
			p.Charter.Actions = append(slices.Clone(p.Charter.Actions), "compose", "publish-evidence")
			slices.Sort(p.Charter.Actions)
		}
	}
	for i := range reg.Memberships {
		m := &reg.Memberships[i]
		if m.ProjectID == project && m.PrincipalID == strings.Repeat("3", 32) {
			m.Actions = append(slices.Clone(m.Actions), "compose")
			slices.Sort(m.Actions)
		}
	}
	reg.Memberships = append(reg.Memberships, registryMembership{[]string{"content:read", "content:write", "inspect", "publish-evidence"}, 1, issuer, project, false})
	slices.SortFunc(reg.Memberships, func(a, b registryMembership) int {
		if a.ProjectID != b.ProjectID {
			return strings.Compare(a.ProjectID, b.ProjectID)
		}
		return strings.Compare(a.PrincipalID, b.PrincipalID)
	})
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: cert}, private
}

func governedPairContracts(t *testing.T, ctx context.Context, db *pgx.Conn, address, recoveryAddress, inc string, controller, agentA, agentB, verifier *http.Client, signer ed25519.PrivateKey, loseAcceptance *atomic.Bool, acceptanceObserved <-chan struct{}, localPilot bool) {
	t.Helper()
	project, seed, objective := strings.Repeat("4", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	seedTask, taskA, taskB := strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	issuer := strings.Repeat("5", 32)
	n := 200
	key := func() string { n++; return fmt.Sprintf("%032x", n) }
	clock := func() time.Time {
		t.Helper()
		var now time.Time
		if e := db.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); e != nil {
			t.Fatal(e)
		}
		return now
	}
	send := func(client *http.Client, c wire.Command, status int) uploadResult {
		t.Helper()
		r := sendCommand(client, address, project, c)
		if r.err != nil || r.status != status {
			t.Fatalf("%s status %d expected %d (transport %v): %.300s", c.Action, r.status, status, r.err, r.body)
		}
		return r
	}
	cmd := func(action, objective string, task, base *string, version, epoch int64, p any) wire.Command {
		t.Helper()
		b, e := source.Canonical(p)
		if e != nil {
			t.Fatal(e)
		}
		return wire.Command{Schema: "codevium.commands/v1", Action: action, ObjectiveID: &objective, TaskID: task, BaseRevision: base, ExpectedVersion: version, WorkerEpoch: epoch, Incarnation: &inc, RequestID: key(), ExpiresUnix: clock().Add(45 * time.Second).Unix(), Payload: b}
	}
	count := func(q string, args ...any) int {
		t.Helper()
		var v int
		if e := db.QueryRow(ctx, q, args...).Scan(&v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	upload := func(client *http.Client, b []byte) string {
		t.Helper()
		id := oracleBlobID(b)
		uploadRequest(t, client, address, project, id, key(), inc, clock().Add(45*time.Second).Unix(), b, 200)
		return id
	}
	cp := func(role string, paths ...string) revisionCheckpoint {
		return revisionCheckpoint{Role: role, Schema: "codevium.checkpoint/v1", Context: json.RawMessage(`{}`), Reads: []source.Read{}, Grant: charter{Actions: []string{"checkpoint", "claim", "heartbeat", "inspect", "publish-revision"}, Paths: paths, Budget: 16, Deadline: clock().Unix() + 200}}
	}
	variant := validation.Variant
	var httpChecks []validation.HTTPCheck
	pathsA, pathsB := []string{"expiration.go"}, []string{"cache.go", "status.go"}
	failedChecks := []string{"SESSION-BOUNDARY", "SESSION-EXPIRED-CACHE-HIT"}
	if localPilot {
		variant, httpChecks = quotaPilot(t)
		pathsA, pathsB = []string{"policy.go"}, []string{"cache.go"}
		failedChecks = []string{"BULK-AFTER-STANDARD"}
	}
	baseline, baseBytes := variant(false, false, false, false)
	create := func(objective string, base *string, first initialWorkflowTask, second *initialWorkflowTask) {
		send(controller, cmd("create-objective", objective, nil, base, 0, 0, createWorkflowPayload{Budget: 64, Deadline: clock().Unix() + 240, InitialTask: first, SecondTask: second}), 200)
	}
	publish := func(client *http.Client, objective string, task, base *string, version, epoch int64, before, tree source.Tree, blobs map[string][]byte) string {
		t.Helper()
		for _, entry := range tree {
			if entry.Blob != nil && upload(client, blobs[*entry.Blob]) != *entry.Blob {
				t.Fatal("source identity mismatch")
			}
		}
		deps, e := source.NewDependencies(before, tree, nil, nil)
		if e != nil {
			t.Fatal(e)
		}
		manifest, _ := source.Canonical(tree)
		metadata, _ := source.Canonical(deps)
		treeID := source.ID("tree", manifest)
		change := key()
		r := source.Revision{ChangeID: change, Dependencies: deps, ParentID: base, TreeID: treeID}
		body, _ := source.Canonical(r)
		id := revisionOracleID("revision", body)
		rsp := send(client, cmd("publish-revision", objective, task, base, version, epoch, revisionPublicationPayload{ChangeID: change, DependenciesBlob: upload(client, metadata), Intent: "governed fixture source", ManifestBlob: upload(client, manifest), ParentID: base, TreeID: treeID}), 200)
		if !bytes.Contains(rsp.body, []byte(id)) {
			t.Fatal("proposal receipt has wrong revision")
		}
		return id
	}
	claim := func(client *http.Client, task, base string) workflowTask {
		t.Helper()
		r := send(client, cmd("claim", objective, &task, &base, 1, 0, struct{}{}), 200)
		var env wire.Response
		var data workflowTask
		if source.DecodeCanonical(r.body, &env) != nil || source.DecodeCanonical(env.Data, &data) != nil || data.Owner == nil || data.SourceRevision == nil || *data.SourceRevision != base {
			t.Fatal("wrong claim baseline or owner")
		}
		return data
	}
	create(seed, nil, initialWorkflowTask{ID: seedTask, Checkpoint: cp("seed", ".")}, nil)
	base := publish(controller, seed, nil, nil, 1, 0, source.Tree{}, baseline, baseBytes)
	create(objective, &base, initialWorkflowTask{ID: taskA, Checkpoint: cp("health-policy", pathsA...)}, &initialWorkflowTask{ID: taskB, Checkpoint: cp("cache", pathsB...)})
	a, b := claim(agentA, taskA, base), claim(agentB, taskB, base)
	if *a.Owner == *b.Owner {
		t.Fatal("distinct agents required")
	}
	treeA, blobsA := variant(true, false, false, false)
	treeB, blobsB := variant(false, true, true, false)
	revA := publish(agentA, objective, &taskA, &base, a.Version, a.OwnerEpoch, baseline, treeA, blobsA)
	revB := publish(agentB, objective, &taskB, &base, b.Version, b.OwnerEpoch, baseline, treeB, blobsB)
	var tool validation.Tool
	var e error
	var vm *localvm.Images
	if config := os.Getenv("CODEVIUM_TEST_LOCAL_VM"); config != "" {
		if !localPilot {
			t.Fatal("local VM requires the owned local PostgreSQL pilot")
		}
		var inputs struct {
			localvm.Images
			Tool string
		}
		if err := json.Unmarshal([]byte(config), &inputs); err != nil {
			t.Fatal(err)
		}
		vm = &inputs.Images
		var descriptor []byte
		descriptor, e = os.ReadFile(inputs.Tool)
		if e == nil {
			e = json.Unmarshal(descriptor, &tool)
		}
	} else {
		binary := os.Getenv("CODEVIUM_TEST_GO_BINARY")
		if binary == "" {
			// A local component checkout keeps its test executables in a private
			// build directory alongside the checkout's pinned .tools directory.
			root := filepath.Dir(filepath.Dir(os.Getenv("CODEVIUM_TEST_SERVER_BINARY")))
			binary = filepath.Join(root, ".tools", "go", "bin", "go")
		}
		tool, e = validation.PinTool(binary)
	}
	if e != nil {
		t.Fatal(e)
	}
	public := signer.Public().(ed25519.PublicKey)
	caps := []string{"fixture-alpha", "fixture-beta"}
	manifest := validation.NewManifest(tool, issuer, objective, public, caps)
	if localPilot {
		manifest, e = validation.NewGoHTTPManifest(tool, issuer, objective, public, caps, httpChecks)
		if e != nil || len(manifest.Trees) != 0 || len(manifest.TargetTrees) != 0 {
			t.Fatal("general Go project must not supply any revision or tree list", e)
		}
	}
	manifestBody, _ := source.Canonical(manifest)
	manifestID := upload(controller, manifestBody)
	var policy string
	var policyEpoch, trustEpoch int64
	e = db.QueryRow(ctx, `SELECT o.charter_id,a.policy_epoch,m.security_epoch FROM codevium.objectives o JOIN codevium.project_authority a ON a.project_id=o.project_id CROSS JOIN codevium.server_meta m WHERE o.project_id=$1 AND o.id=$2`, project, objective).Scan(&policy, &policyEpoch, &trustEpoch)
	if e != nil {
		t.Fatal(e)
	}
	decode := func(resp uploadResult) governingResult {
		t.Helper()
		var env wire.Response
		var out governingResult
		if source.DecodeCanonical(resp.body, &env) != nil || source.DecodeCanonical(env.Data, &out) != nil {
			t.Fatal("governing response invalid")
		}
		return out
	}
	run := func(members []string, version int64, repaired bool) (wire.Command, string) {
		t.Helper()
		slices.Sort(members)
		expected, blobs := variant(true, true, true, repaired)
		expectedTree, _ := source.ObjectID("tree", expected)
		c := source.Composition{BaseRevision: base, Members: members, ObjectiveID: objective, TreeID: expectedTree}
		body, _ := source.Canonical(c)
		id := revisionOracleID("composition", body)
		selection := cmd("compose", objective, nil, &base, version, 0, governingSelection{Members: members, Manifest: manifestID})
		if localPilot && repaired {
			// A controller cannot replace the independent check contract in the
			// repair round to turn a failed behavior into a passing one.
			weakened := slices.Clone(httpChecks)
			weakened[1].Body = "10\n"
			other, e := validation.NewGoHTTPManifest(tool, issuer, objective, public, caps, weakened)
			if e != nil {
				t.Fatal(e)
			}
			body, _ := source.Canonical(other)
			send(controller, cmd("compose", objective, nil, &base, version, 0, governingSelection{Members: members, Manifest: upload(controller, body)}), 409)
		}
		selectResult := decode(send(controller, selection, 200))
		if selectResult.Composition != id || count(`SELECT count(*) FROM codevium.compositions WHERE project_id=$1 AND id=$2 AND body=$3`, project, id, body) != 1 {
			t.Fatal("stored composition disagrees with oracle")
		}
		// Use the actual content-addressed tree the server selected and verify
		// bytes against the independent scenario before execution and signing.
		var sourceTree source.Tree
		if localPilot {
			request := cmd("inspect", objective, nil, nil, 0, 0, workflowInspectPayload{ID: &id, Kind: "composition"})
			send(agentA, request, 403)
			response := send(verifier, request, 200)
			var info wire.Response
			var input pilotComposition
			if source.DecodeCanonical(response.body, &info) != nil || source.DecodeCanonical(info.Data, &input) != nil ||
				input.Job.Composition != id || input.Job.Manifest != manifestID || input.Job.Policy != policy || input.Job.PolicyEpoch != policyEpoch || input.Job.TrustEpoch != trustEpoch || input.Job.IssuerEpoch != 1 {
				t.Fatal("verifier API selection differs")
			}
			sourceTree = input.Tree
			// Fetch every exact source blob through authenticated content reads.
			// The SQL observer binds identities but never supplies executed bytes.
			blobs = map[string][]byte{}
			for _, entry := range sourceTree {
				if entry.Blob == nil {
					continue
				}
				resp, err := verifier.Get(address + "/v1/projects/" + project + "/content/" + *entry.Blob)
				if err != nil {
					t.Fatal(err)
				}
				content, err := io.ReadAll(io.LimitReader(resp.Body, source.ServerMaxFileBytes+1))
				resp.Body.Close()
				if err != nil || resp.StatusCode != 200 || len(content) > source.ServerMaxFileBytes || oracleBlobID(content) != *entry.Blob {
					t.Fatal("verified source retrieval failed")
				}
				blobs[*entry.Blob] = content
			}
		} else {
			var actual []byte
			if e := db.QueryRow(ctx, `SELECT t.body FROM codevium.compositions c JOIN codevium.trees t USING(project_id) WHERE c.project_id=$1 AND c.id=$2 AND t.id=c.tree_id`, project, id).Scan(&actual); e != nil {
				t.Fatal(e)
			}
			if source.DecodeCanonical(actual, &sourceTree) != nil {
				t.Fatal("stored tree is not canonical")
			}
		}
		actual, _ := source.ObjectID("tree", sourceTree)
		if actual != expectedTree {
			t.Fatal("stored tree differs")
		}
		var artifact []byte
		var failures []string
		if vm != nil {
			var observed localvm.Observation
			started := time.Now()
			artifact, failures, observed, e = localvm.Run(ctx, *vm, manifest, expectedTree, sourceTree, blobs, t.TempDir())
			t.Logf("local VM repaired=%t tree=%s build_pid=%d test_pid=%d artifact_sha256=%s failures=%v elapsed=%s", repaired, expectedTree,
				observed.BuildPID, observed.TestPID, observed.ArtifactSHA256, failures, time.Since(started).Round(time.Millisecond))
		} else if localPilot {
			// The test driver independently derives the exact reviewed tree
			// from the authored repository and agent changes. This is not a
			// pre-registered ID, nor authority to execute other Go source.
			artifact, failures, e = validation.RunReviewedGoHTTP(ctx, manifest, expectedTree, sourceTree, blobs, t.TempDir(), t.TempDir())
		} else {
			artifact, failures, e = validation.Run(ctx, manifest, sourceTree, blobs, t.TempDir(), t.TempDir())
		}
		if e != nil {
			t.Fatal(e)
		}
		want := failedChecks
		if repaired {
			want = nil
		}
		if !slices.Equal(failures, want) {
			t.Fatalf("unexpected independent behavior: %v", failures)
		}
		artifactID := upload(verifier, artifact)
		p := validation.Expected(manifest, c, id, artifactID, validation.Raw(artifact), policy, policyEpoch, trustEpoch, 1, clock().Unix())
		p.Passed = len(failures) == 0
		p.Failures = append([]string{}, failures...)
		env, e := validation.Sign(p, signer)
		if e != nil {
			t.Fatal(e)
		}
		valid := cmd("publish-evidence", objective, nil, &base, version+1, 0, env)
		send(agentA, valid, 403)
		wrong := p
		wrong.TreeID = strings.Repeat("f", 64)
		signedWrong, e := validation.Sign(wrong, signer)
		if e != nil {
			t.Fatal(e)
		}
		send(verifier, cmd("publish-evidence", objective, nil, &base, version+1, 0, signedWrong), 403)
		env.Signature[0] ^= 1
		send(verifier, cmd("publish-evidence", objective, nil, &base, version+1, 0, env), 403)
		return valid, artifactID
	}
	failed, _ := run([]string{revA, revB}, 1, false)
	negative := send(verifier, failed, 200)
	out := decode(negative)
	if !source.ValidID(out.Repair, 32) || out.Revision != "" || count(`SELECT count(*) FROM codevium.acceptances WHERE project_id=$1 AND objective_id=$2`, project, objective) != 0 {
		t.Fatal("failed composition accepted or repair absent")
	}
	replayed := send(verifier, failed, 200)
	if replayed.replayed != "true" || !bytes.Equal(replayed.body, negative.body) {
		t.Fatal("repair replay changed work")
	}
	repair := claim(agentA, out.Repair, base)
	repairTree, repairBytes := variant(true, true, true, true)
	repairID := publish(agentA, objective, &out.Repair, &base, repair.Version, repair.OwnerEpoch, baseline, repairTree, repairBytes)
	passed, artifact := run([]string{repairID}, 3, true)
	if address == recoveryAddress || loseAcceptance == nil || acceptanceObserved == nil || !loseAcceptance.CompareAndSwap(false, true) {
		t.Fatal("acceptance fault requires a fresh bridge and separate recovery API")
	}
	unknown := send(verifier, passed, 503)
	var rejected wire.Response
	if source.DecodeCanonical(unknown.body, &rejected) != nil || rejected.Category != "unresolved-request" {
		t.Fatal("API did not report the committed acceptance as unresolved")
	}
	select {
	case <-acceptanceObserved:
	case <-ctx.Done():
		t.Fatal("PostgreSQL did not acknowledge the selected acceptance COMMIT")
	case <-time.After(time.Second):
		t.Fatal("acceptance COMMIT observation missing")
	}
	var original []byte
	if err := db.QueryRow(ctx, `SELECT response FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND action='publish-evidence' AND request_id=$3 AND status=200`, project, issuer, passed.RequestID).Scan(&original); err != nil {
		t.Fatal("backend-confirmed acceptance did not commit its receipt", err)
	}
	observed, err := verifier.Get(recoveryAddress + "/v1/projects/" + project + "/receipts/" + passed.RequestID)
	if err != nil {
		t.Fatal("second API could not read committed receipt", err)
	}
	var receipt receiptQuery
	err = json.NewDecoder(io.LimitReader(observed.Body, wire.MaxResponse)).Decode(&receipt)
	observed.Body.Close()
	if err != nil || observed.StatusCode != 200 || receipt.State != "committed" || receipt.RequestID != passed.RequestID ||
		receipt.Status == nil || *receipt.Status != 200 || !bytes.Equal(receipt.Response, original) {
		t.Fatal("second API did not return the exact committed acceptance receipt")
	}
	recovered := sendCommand(verifier, recoveryAddress, project, passed)
	if recovered.err != nil || recovered.status != 200 || recovered.replayed != "true" || !bytes.Equal(recovered.body, original) {
		t.Fatal("same-key replay did not recover original result", recovered.status, recovered.err)
	}
	result := decode(recovered)
	if !source.ValidID(result.Revision, 64) || count(`SELECT count(*) FROM codevium.objectives o JOIN codevium.acceptances a ON a.project_id=o.project_id AND a.id=o.accepted_id JOIN codevium.intent_batches b ON b.project_id=a.project_id AND b.id=a.batch_id JOIN codevium.evidence e ON e.project_id=a.project_id AND e.id=a.evidence_id WHERE o.project_id=$1 AND o.id=$2 AND a.revision_id=$3 AND b.accepted_revision=$3 AND b.operation_count=0 AND e.artifact_id=$4 AND o.state='complete'`, project, objective, result.Revision, artifact) != 1 {
		t.Fatal("signed accepted artifact or intent missing")
	}
	if count(`SELECT count(*) FROM codevium.acceptances WHERE project_id=$1 AND objective_id=$2`, project, objective) != 1 ||
		count(`SELECT count(*) FROM codevium.evidence e JOIN codevium.compositions c ON c.project_id=e.project_id AND c.id=e.composition_id WHERE e.project_id=$1 AND c.objective_id=$2`, project, objective) != 2 ||
		count(`SELECT count(*) FROM codevium.intent_batches b JOIN codevium.plans p ON p.project_id=b.project_id AND p.id=b.plan_id WHERE b.project_id=$1 AND p.objective_id=$2`, project, objective) != 1 {
		t.Fatal("acceptance replay duplicated or lost evidence or intent")
	}
	t.Log("governing acceptance recovery: backend-confirmed COMMIT acknowledgment lost, original receipt and replay matched across APIs, one acceptance and one intent")
	if localPilot {
		t.Log("general Go pilot: separate quota-service Go repo, empty tree lists, API-selected source, independent HTTP conflict and signed repair")
		t.Logf("general Go pilot identities: baseline=%s proposals=%s,%s repair=%s accepted=%s artifact=%s manifest=%s", base, revA, revB, repairID, result.Revision, artifact, manifestID)
	}
	t.Log("governed two-agent PostgreSQL: shared baseline, independent Go/HTTP conflict, one replay-safe repair, fresh signed acceptance and atomic zero-effect intent")
}
