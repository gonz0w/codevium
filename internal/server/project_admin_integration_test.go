// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/jackc/pgx/v5"
)

const projectAdminRuntimeBlob = "bounded project Admin integration bytes\n"

// Request construction is inert. Fixed IDs identify only this fresh private
// fixture; callers supply time and already-bound principals, never credentials.
func projectAdminRuntimeCreate(now time.Time, controller, actor, peer string) serverclient.ProjectAdminRequest {
	actions := []string{"content:read", "content:write", "project:authority", "project:discover"}
	agentActions := []string{"content:read", "content:write", "project:discover"}
	return serverclient.ProjectAdminRequest{Schema: "codevium.admin.project-create/v1", RequestID: fmt.Sprintf("%032x", 1101), ProjectID: strings.Repeat("5", 32), Name: "private Admin component", SourceProfile: source.ServerSourceProfile, ExpectedSecurityEpoch: 1, ExpiresUnix: now.Unix() + 10, QuotaBytes: 4096, Charter: serverclient.ProjectAdminCharter{Actions: actions, Budget: 100, Deadline: now.Add(90 * time.Second).Unix(), Paths: []string{"."}}, Memberships: []serverclient.ProjectAdminMembership{{PrincipalID: actor, ExpectedCredentialEpoch: 1, Actions: agentActions}, {PrincipalID: peer, ExpectedCredentialEpoch: 1, Actions: agentActions}, {PrincipalID: controller, ExpectedCredentialEpoch: 1, Actions: actions}}}
}
func projectAdminRuntimeAuthority(now time.Time, create serverclient.ProjectAdminRequest, actor string) serverclient.ProjectAuthorityRequest {
	quota := int64(128)
	g := create.Charter
	g.Budget = 50
	g.Deadline--
	g.Paths = []string{}
	return serverclient.ProjectAuthorityRequest{Schema: "codevium.admin.project-authority/v1", RequestID: fmt.Sprintf("%032x", 1102), ExpectedProjectVersion: 1, ExpectedSecurityEpoch: 2, ExpiresUnix: now.Unix() + 60, Charter: &g, QuotaBytes: &quota, Memberships: []serverclient.ProjectAuthorityMembership{{PrincipalID: actor, ExpectedCredentialEpoch: 1, ExpectedMembershipEpoch: 1, Revoked: true, Actions: []string{"content:read", "content:write", "project:discover"}}}}
}
func TestProjectAdminRuntimeRequestPreparation(t *testing.T) {
	now := time.Unix(1793233800, 0)
	controller, actor, peer := strings.Repeat("3", 32), strings.Repeat("1", 32), strings.Repeat("2", 32)
	create := projectAdminRuntimeCreate(now, controller, actor, peer)
	raw, err := source.Canonical(create)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serverclient.ValidateProjectAdminRequest(raw); err != nil {
		t.Fatal(err)
	}
	update := projectAdminRuntimeAuthority(now, create, actor)
	body, err := source.Canonical(update)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := serverclient.ValidateProjectAuthorityRequest(create.ProjectID, body); err != nil {
		t.Fatal(err)
	}
	if len(create.Memberships) != 3 || len(update.Memberships) != 1 || !update.Memberships[0].Revoked || *update.QuotaBytes < int64(len(projectAdminRuntimeBlob)) || *update.QuotaBytes >= create.QuotaBytes || update.Charter.Budget >= create.Charter.Budget || len(update.Charter.Paths) != 0 || bytes.Contains(body, []byte(`"project_id"`)) {
		t.Fatal("prepared request effects exceed selected fixture")
	}
	if create.ExpiresUnix != now.Unix()+10 || update.ExpectedSecurityEpoch != 2 || update.ExpectedProjectVersion != 1 {
		t.Fatal("prepared recovery identity differs")
	}
}

// Called only by the owner-checked TestPostgresProjectAdminAPI path. Preparation
// compiles this body but never runs it: credentials/signing/listeners/SQL/process
// effects require separate approval of the adapter's exact project-admin plan.
func projectAdminContracts(t *testing.T, ctx context.Context, oracle *pgx.Conn, database DatabaseConfig, initial FreshInstall, signer ed25519.PrivateKey, witnessDirectory string, controller tls.Certificate, certFile, keyFile, directory string, serverCA []byte, clientA, clientB tls.Certificate, agentA, agentB *http.Client, first, second, actor, peer, incarnation string, foreignBody []byte, foreignProject string, lose *atomic.Bool, observed <-chan struct{}, resources *principalAdminResources, api1 *exec.Cmd, startAPI func(int) (string, *exec.Cmd), makeClient func(tls.Certificate) *http.Client, retireAPI func(*exec.Cmd) error) {
	t.Helper()
	if len(signer) != ed25519.PrivateKeySize || !bytes.Equal(signer.Public().(ed25519.PublicKey), initial.IssuerPublicKey) {
		t.Fatal("external fixture signer differs")
	}
	initialEnvelope, err := verifySecurityEnvelope(initial.Witness, initial.IssuerPublicKey, 1)
	if err != nil || len(initialEnvelope.Snapshot.Registry.Projects) != 4 {
		t.Fatal("initial four-project fixture differs")
	}
	fixture := prepareAdminContract(t, ctx, oracle, database, initial, witnessDirectory, certFile, keyFile, directory, resources)
	clock, count, startAdmin := fixture.clock, fixture.count, fixture.start
	retain := func(name string, body []byte) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(directory, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("fresh private project evidence unavailable")
		}
		_, writeErr := f.Write(body)
		syncErr := f.Sync()
		closeErr := f.Close()
		if writeErr != nil || syncErr != nil || closeErr != nil {
			t.Fatal("private project evidence retention failed")
		}
	}
	canonical := func(value any) []byte {
		t.Helper()
		body, err := source.Canonical(value)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	get := func(client *http.Client, address, path string, status int) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", address+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(req)
		if err != nil {
			t.Fatal("established project HTTP observation unavailable")
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil || response.StatusCode != status {
			t.Fatalf("project HTTP status=%d want=%d", response.StatusCode, status)
		}
		if status == 200 && response.Header.Get("Codevium-Incarnation") != incarnation {
			t.Fatal("public incarnation changed")
		}
		return body
	}
	discover := func(client *http.Client, address string, want []string) {
		t.Helper()
		var page projectPage
		if json.Unmarshal(get(client, address, "/v1/projects?limit=32", 200), &page) != nil || page.NextCursor != nil {
			t.Fatal("project discovery page differs")
		}
		ids := []string{}
		for _, p := range page.Projects {
			if p.SourceProfile != source.ServerSourceProfile {
				t.Fatal("source profile changed")
			}
			ids = append(ids, p.ID)
		}
		if !slices.Equal(ids, want) {
			t.Fatal("own/cross-project discovery differs")
		}
	}
	contentPath := func(project, id string) string { return "/v1/projects/" + project + "/content/" + id }
	// Warm each ordinary connection before pending state denies new handshakes.
	for _, address := range []string{first, second} {
		discover(agentA, address, []string{strings.Repeat("a", 32), strings.Repeat("b", 32)})
		discover(agentB, address, []string{foreignProject})
	}
	address, retireFirstAdmin := startAdmin(1)
	submitter, err := serverclient.New(address, serverCA, controller)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(submitter.Close)
	create := projectAdminRuntimeCreate(clock(), initialEnvelope.Snapshot.ControllerID, actor, peer)
	raw := canonical(create)
	retain("project-create-request.json", raw)
	pending, err := submitter.SubmitProjectAdmin(ctx, raw)
	if err != nil || pending.State != "pending-signature" || pending.SecurityEpoch != 2 {
		t.Fatal("actual project create did not stage", err)
	}
	retain("project-create-pending.json", canonical(pending))
	if count(`SELECT count(*) FROM codevium.security_operations o JOIN codevium.server_meta m ON m.pending_security_operation=o.id WHERE o.id=$1 AND o.principal_id=$2 AND o.method='POST' AND o.route='/v1/admin/projects' AND o.body=$3 AND o.planned_snapshot=$4 AND o.expected_epoch=1 AND o.state='pending' AND o.response IS NULL AND m.mode='recovering' AND m.security_epoch=1`, create.RequestID, initialEnvelope.Snapshot.ControllerID, raw, pending.Snapshot) != 1 || count(`SELECT count(*) FROM codevium.projects WHERE id=$1`, create.ProjectID) != 0 || count(`SELECT count(*) FROM codevium.project_authority WHERE project_id=$1`, create.ProjectID) != 0 {
		t.Fatal("pending create acknowledged before durable debt or project activated early")
	}
	for _, endpoint := range []string{first, second} {
		get(agentA, endpoint, "/v1/projects", 503)
		get(agentB, endpoint, "/v1/projects", 503)
	}
	if err := retireFirstAdmin(); err != nil {
		t.Fatal("owned first Admin retirement failed", err)
	}
	submitter.Close()
	publish := func(name string, pending serverclient.PrincipalAdminResult, previous []byte, route string, body []byte) []byte {
		t.Helper()
		var snapshot securitySnapshot
		if decodeSecurityObject(pending.Snapshot, &snapshot) != nil || snapshot.Previous != sha256Hex(previous) || snapshot.BodyDigest != adminDigest(initialEnvelope.Snapshot.ControllerID, route, body) || snapshot.OperationID != pending.OperationID {
			t.Fatal("unsigned project plan lost exact parent/route/body")
		}
		envelope := securityEnvelope{Schema: "codevium.security-witness/v1", Snapshot: snapshot, Signature: ed25519.Sign(signer, pending.Snapshot)}
		witness := canonical(envelope)
		retain(name, witness)
		if _, err := verifySecurityEnvelope(witness, initial.IssuerPublicKey, 1); err != nil {
			t.Fatal("external fixture signature differs", err)
		}
		if err := PublishPrincipalWitness(ctx, witnessDirectory, previous, witness, initial.IssuerPublicKey, 1); err != nil {
			t.Fatal("operator project witness publication failed", err)
		}
		if err := PublishPrincipalWitness(ctx, witnessDirectory, previous, witness, initial.IssuerPublicKey, 1); err != nil {
			t.Fatal("exact operator publication replay failed", err)
		}
		return witness
	}
	createdWitness := publish("project-create-witness.fixture", pending, initial.Witness, projectAdminRoute, raw)
	if count(`SELECT count(*) FROM codevium.server_meta WHERE mode='recovering' AND security_epoch=1 AND pending_security_operation=$1`, create.RequestID) != 1 || count(`SELECT count(*) FROM codevium.projects WHERE id=$1`, create.ProjectID) != 0 {
		t.Fatal("witness publication alone activated project")
	}
	address, _ = startAdmin(2)
	replacement, err := serverclient.New(address, serverCA, controller)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replacement.Close)
	for until := time.Now().Add(12 * time.Second); clock().Unix() < create.ExpiresUnix; {
		if time.Now().After(until) {
			t.Fatal("original create did not expire in finite wait")
		}
		time.Sleep(25 * time.Millisecond)
	}
	complete, err := replacement.SubmitProjectAdmin(ctx, raw)
	if err != nil || complete.State != "complete" || complete.Snapshot != nil || complete.PlannedSnapshotDigest != pending.PlannedSnapshotDigest || complete.SecurityEpoch != 2 {
		t.Fatal("expired original create did not reconcile", err)
	}
	retain("project-create-complete.json", canonical(complete))
	createdReplay, err := replacement.SubmitProjectAdmin(ctx, raw)
	if err != nil || !bytes.Equal(canonical(createdReplay), canonical(complete)) {
		t.Fatal("create receipt replay differs", err)
	}
	assertReceipt := func(id string, body, result, witness []byte, epoch int64) {
		t.Helper()
		if count(`SELECT count(*) FROM codevium.security_operations WHERE id=$1 AND body=$2 AND state='complete' AND status=200 AND response=$3`, id, body, result) != 1 || count(`SELECT count(*) FROM codevium.server_meta m JOIN codevium_anchor.runtime a ON a.singleton=m.singleton WHERE m.mode='active' AND m.pending_security_operation IS NULL AND m.activation_nonce=$1 AND a.instance_nonce=$1 AND m.resource_incarnation=$2 AND m.security_epoch=$3 AND a.security_epoch=$3 AND m.snapshot_digest=$4 AND a.snapshot_digest=$4 AND a.active`, initial.ActivationNonce, incarnation, epoch, sha256Hex(witness)) != 1 {
			t.Fatal("exact durable project receipt/anchor differs")
		}
	}
	assertReceipt(create.RequestID, raw, canonical(complete), createdWitness, 2)
	assertProjection := func(version, policyEpoch, limit, used int64, grant serverclient.ProjectAdminCharter) {
		t.Helper()
		body := canonical(grant)
		if count(`SELECT count(*) FROM codevium.projects p JOIN codevium.project_authority a ON a.project_id=p.id JOIN codevium.policies c ON c.project_id=p.id AND c.id=a.charter_id JOIN codevium.project_usage u ON u.project_id=p.id JOIN codevium.project_queue q ON q.project_id=p.id WHERE p.id=$1 AND p.name=$2 AND p.source_profile=$3 AND a.version=$4 AND a.policy_epoch=$5 AND a.charter_id=$6 AND c.body=$7 AND u.limit_bytes=$8 AND u.used_bytes=$9 AND u.reserved_bytes=0 AND q.active_limit=1 AND q.ready=0 AND q.active=0 AND q.last_ticket=0`, create.ProjectID, create.Name, source.ServerSourceProfile, version, policyEpoch, source.ID("policy", body), body, limit, used) != 1 {
			t.Fatal("independent project/charter/quota/queue projection differs")
		}
		if count(`SELECT count(*) FROM codevium.memberships WHERE project_id=$1`, create.ProjectID) != 3 || count(`SELECT count(*) FROM codevium.project_keys WHERE project_id=$1`, create.ProjectID) != 3 || count(`SELECT count(*) FROM codevium.project_keys k JOIN codevium.memberships m USING(project_id,principal_id) JOIN codevium.principals p ON p.id=k.principal_id WHERE k.project_id=$1 AND k.credential_epoch=p.credential_epoch AND k.certificate=p.certificate AND k.evidence_key IS NOT DISTINCT FROM p.evidence_key AND k.revoked=(m.revoked OR p.revoked)`, create.ProjectID) != 3 {
			t.Fatal("independent membership/key projection differs")
		}
	}
	assertProjection(1, 1, 4096, 0, create.Charter)
	for _, m := range create.Memberships {
		if count(`SELECT count(*) FROM codevium.memberships WHERE project_id=$1 AND principal_id=$2 AND epoch=1 AND NOT revoked AND actions=$3`, create.ProjectID, m.PrincipalID, m.Actions) != 1 {
			t.Fatal("initial explicit membership differs")
		}
	}
	if count(`SELECT count(*) FROM codevium.projects`) != 5 || count(`SELECT count(*) FROM codevium.authority_snapshots`) != 2 || count(`SELECT count(*) FROM codevium.security_operations`) != 1 {
		t.Fatal("create replay duplicated project/epoch/operation")
	}
	for _, endpoint := range []string{first, second} {
		discover(agentA, endpoint, []string{create.ProjectID, strings.Repeat("a", 32), strings.Repeat("b", 32)})
		discover(agentB, endpoint, []string{create.ProjectID, foreignProject})
		get(agentA, endpoint, contentPath(foreignProject, oracleBlobID(foreignBody)), 403)
		get(agentB, endpoint, contentPath(strings.Repeat("a", 32), strings.Repeat("0", 64)), 403)
	}
	remote, err := serverclient.New(first, serverCA, clientA)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remote.Close)
	blob := []byte(projectAdminRuntimeBlob)
	blobID := oracleBlobID(blob)
	upload, err := remote.PutBlob(ctx, create.ProjectID, fmt.Sprintf("%032x", 1103), incarnation, clock().Add(30*time.Second).Unix(), blob)
	if err != nil || upload.Replayed {
		t.Fatal("actual small project blob publication failed", err)
	}
	if count(`SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1`, create.ProjectID) != int64(len(blob)) || count(`SELECT count(*) FROM codevium.blobs WHERE project_id=$1 AND id=$2 AND body=$3`, create.ProjectID, blobID, blob) != 1 {
		t.Fatal("actual used-byte accounting differs")
	}
	for _, endpoint := range []string{first, second} {
		if !bytes.Equal(get(agentA, endpoint, contentPath(create.ProjectID, blobID), 200), blob) || !bytes.Equal(get(agentB, endpoint, contentPath(create.ProjectID, blobID), 200), blob) {
			t.Fatal("own content bytes differ")
		}
		get(agentA, endpoint, contentPath(create.ProjectID, oracleBlobID(foreignBody)), 404)
	}
	update := projectAdminRuntimeAuthority(clock(), create, actor)
	updateBody := canonical(update)
	controllerHTTP := makeClient(controller)
	rejected := []struct {
		Name, Target string
		Body         []byte
		Status       int
	}{}
	reject := func(name, target string, body []byte, status int) {
		t.Helper()
		beforeOps := count(`SELECT count(*) FROM codevium.security_operations`)
		req, err := http.NewRequestWithContext(ctx, "POST", address+adminAuthorityRoute(target), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.GetBody = nil
		req.Header.Set("Content-Type", "application/json")
		response, err := controllerHTTP.Do(req)
		if err != nil {
			t.Fatal("rejection must be an actual HTTP result")
		}
		_, readErr := io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
		response.Body.Close()
		if readErr != nil || response.StatusCode != status {
			t.Fatalf("authority rejection %s status=%d want=%d", name, response.StatusCode, status)
		}
		if count(`SELECT count(*) FROM codevium.security_operations`) != beforeOps || count(`SELECT security_epoch FROM codevium.server_meta WHERE singleton`) != 2 || count(`SELECT version FROM codevium.project_authority WHERE project_id=$1`, create.ProjectID) != 1 {
			t.Fatal("rejected authority mutated operation/epoch/version")
		}
		rejected = append(rejected, struct {
			Name, Target string
			Body         []byte
			Status       int
		}{name, target, body, status})
	}
	for index, name := range []string{"wrong-target", "stale-version", "stale-credential", "no-op", "low-used-quota"} {
		q := update
		q.RequestID = fmt.Sprintf("%032x", 1200+index)
		target := create.ProjectID
		switch name {
		case "wrong-target":
			target = strings.Repeat("a", 32)
		case "stale-version":
			q.ExpectedProjectVersion++
		case "stale-credential":
			q.Memberships = append([]serverclient.ProjectAuthorityMembership(nil), update.Memberships...)
			q.Memberships[0].ExpectedCredentialEpoch++
		case "no-op":
			q.Charter = nil
			q.QuotaBytes = nil
			q.Memberships = []serverclient.ProjectAuthorityMembership{}
		case "low-used-quota":
			limit := int64(len(blob) - 1)
			q.QuotaBytes = &limit
		}
		status := 409
		if name == "wrong-target" {
			status = 403
		}
		reject(name, target, canonical(q), status)
	}
	tag, err := oracle.Exec(ctx, `UPDATE codevium.project_usage SET reserved_bytes=64 WHERE project_id=$1 AND used_bytes=$2 AND reserved_bytes=0`, create.ProjectID, len(blob))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("bounded private reservation oracle failed")
	}
	reserved := update
	reserved.RequestID = fmt.Sprintf("%032x", 1205)
	low := int64(len(blob) + 63)
	reserved.QuotaBytes = &low
	reject("low-used-plus-reserved", create.ProjectID, canonical(reserved), 409)
	tag, err = oracle.Exec(ctx, `UPDATE codevium.project_usage SET reserved_bytes=0 WHERE project_id=$1 AND used_bytes=$2 AND reserved_bytes=64`, create.ProjectID, len(blob))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("exact private reservation could not be cleared")
	}
	// Changed-body replay uses the original create identity and its fixed route.
	changed := create
	changed.Name = "changed exact replay"
	changedBody := canonical(changed)
	req, err := http.NewRequestWithContext(ctx, "POST", address+projectAdminRoute, bytes.NewReader(changedBody))
	if err != nil {
		t.Fatal(err)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	response, err := controllerHTTP.Do(req)
	if err != nil {
		t.Fatal("changed create replay observation unavailable")
	}
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	if err != nil || response.StatusCode != 409 || count(`SELECT count(*) FROM codevium.security_operations`) != 1 || count(`SELECT security_epoch FROM codevium.server_meta WHERE singleton`) != 2 {
		t.Fatal("changed create replay mutated authority")
	}
	rejected = append(rejected, struct {
		Name, Target string
		Body         []byte
		Status       int
	}{"changed-create-body", create.ProjectID, changedBody, 409})
	var preserved []byte
	preserveSQL := `SELECT convert_to(jsonb_agg(jsonb_build_array(m.principal_id,m.epoch,m.revoked,m.actions,k.credential_epoch,k.revoked,encode(k.certificate,'hex'),encode(k.evidence_key,'hex')) ORDER BY m.principal_id)::text,'UTF8') FROM codevium.memberships m JOIN codevium.project_keys k USING(project_id,principal_id) WHERE m.project_id=$1 AND m.principal_id<>$2`
	if oracle.QueryRow(ctx, preserveSQL, create.ProjectID, actor).Scan(&preserved) != nil {
		t.Fatal("unmentioned membership oracle unavailable")
	}
	retain("project-authority-request.json", updateBody)
	authorityPending, err := replacement.SubmitProjectAuthority(ctx, create.ProjectID, updateBody)
	if err != nil || authorityPending.State != "pending-signature" || authorityPending.SecurityEpoch != 3 {
		t.Fatal("actual authority did not stage", err)
	}
	retain("project-authority-pending.json", canonical(authorityPending))
	if count(`SELECT count(*) FROM codevium.security_operations o JOIN codevium.server_meta m ON m.pending_security_operation=o.id WHERE o.id=$1 AND o.route=$2 AND o.body=$3 AND o.planned_snapshot=$4 AND o.state='pending' AND o.response IS NULL AND m.mode='recovering' AND m.security_epoch=2`, update.RequestID, adminAuthorityRoute(create.ProjectID), updateBody, authorityPending.Snapshot) != 1 || count(`SELECT version FROM codevium.project_authority WHERE project_id=$1`, create.ProjectID) != 1 {
		t.Fatal("authority pending not durable or activated early")
	}
	for _, endpoint := range []string{first, second} {
		get(agentA, endpoint, contentPath(create.ProjectID, blobID), 503)
		get(agentB, endpoint, contentPath(create.ProjectID, blobID), 503)
	}
	updatedWitness := publish("project-authority-witness.fixture", authorityPending, createdWitness, adminAuthorityRoute(create.ProjectID), updateBody)
	lose.Store(true)
	_, err = replacement.SubmitProjectAuthority(ctx, create.ProjectID, updateBody)
	var unresolved *serverclient.PrincipalAdminUnresolved
	if !errors.As(err, &unresolved) || unresolved.OperationID != update.RequestID {
		t.Fatal("activation COMMIT loss lost original authority identity", err)
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("backend-confirmed authority COMMIT not observed")
	}
	if count(`SELECT count(*) FROM codevium.security_operations WHERE id=$1 AND state='complete' AND status=200`, update.RequestID) != 1 {
		t.Fatal("lost acknowledgement did not durably commit authority")
	}
	authorityComplete, err := replacement.SubmitProjectAuthority(ctx, create.ProjectID, updateBody)
	if err != nil || authorityComplete.State != "complete" || authorityComplete.SecurityEpoch != 3 || authorityComplete.PlannedSnapshotDigest != authorityPending.PlannedSnapshotDigest {
		t.Fatal("original authority receipt recovery failed", err)
	}
	retain("project-authority-complete.json", canonical(authorityComplete))
	assertReceipt(update.RequestID, updateBody, canonical(authorityComplete), updatedWitness, 3)
	assertProjection(2, 2, 128, int64(len(blob)), *update.Charter)
	if count(`SELECT count(*) FROM codevium.memberships WHERE project_id=$1 AND principal_id=$2 AND epoch=2 AND revoked AND actions=$3`, create.ProjectID, actor, update.Memberships[0].Actions) != 1 || count(`SELECT count(*) FROM codevium.project_keys WHERE project_id=$1 AND principal_id=$2 AND credential_epoch=1 AND revoked`, create.ProjectID, actor) != 1 {
		t.Fatal("revocation epoch/history/key projection differs")
	}
	var after []byte
	if oracle.QueryRow(ctx, preserveSQL, create.ProjectID, actor).Scan(&after) != nil || !bytes.Equal(preserved, after) {
		t.Fatal("unmentioned peer/controller authority changed")
	}
	changedUpdate := update
	otherLimit := int64(127)
	changedUpdate.QuotaBytes = &otherLimit
	changedUpdateBody := canonical(changedUpdate)
	req, err = http.NewRequestWithContext(ctx, "POST", address+adminAuthorityRoute(create.ProjectID), bytes.NewReader(changedUpdateBody))
	if err != nil {
		t.Fatal(err)
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	response, err = controllerHTTP.Do(req)
	if err != nil {
		t.Fatal("changed authority replay unavailable")
	}
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	response.Body.Close()
	if err != nil || response.StatusCode != 409 {
		t.Fatal("changed authority replay accepted")
	}
	rejected = append(rejected, struct {
		Name, Target string
		Body         []byte
		Status       int
	}{"changed-authority-body", create.ProjectID, changedUpdateBody, 409})
	retain("project-admin-rejections.json", canonical(rejected))
	for _, endpoint := range []string{first, second} {
		get(agentA, endpoint, contentPath(create.ProjectID, blobID), 403)
		if !bytes.Equal(get(agentB, endpoint, contentPath(create.ProjectID, blobID), 200), blob) {
			t.Fatal("unmentioned peer lost content")
		}
		discover(agentA, endpoint, []string{strings.Repeat("a", 32), strings.Repeat("b", 32)})
		discover(agentB, endpoint, []string{create.ProjectID, foreignProject})
	}
	if err := retireAPI(api1); err != nil {
		t.Fatal("owned first API retirement failed", err)
	}
	restarted, _ := startAPI(3)
	peerRemote, err := serverclient.New(restarted, serverCA, clientB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(peerRemote.Close)
	got, _, err := peerRemote.Blob(ctx, create.ProjectID, blobID)
	if err != nil || !bytes.Equal(got, blob) {
		t.Fatal("restarted real API lost persisted project bytes", err)
	}
	get(makeClient(clientA), restarted, contentPath(create.ProjectID, blobID), 403)
	if !bytes.Equal(get(agentB, second, contentPath(create.ProjectID, blobID), 200), blob) {
		t.Fatal("surviving API2 lost authorized peer content")
	}
	assertProjection(2, 2, 128, int64(len(blob)), *update.Charter)
	assertReceipt(update.RequestID, updateBody, canonical(authorityComplete), updatedWitness, 3)
	if count(`SELECT count(*) FROM codevium.projects`) != 5 || count(`SELECT count(*) FROM codevium.security_operations`) != 2 || count(`SELECT count(*) FROM codevium.authority_snapshots`) != 3 || count(`SELECT count(*) FROM codevium.policies WHERE project_id=$1`, create.ProjectID) != 2 || count(`SELECT count(*) FROM codevium.tasks`) != 0 || count(`SELECT count(*) FROM codevium.queue_slots WHERE project_id IS NULL AND task_id IS NULL`) != 400 || count(`SELECT count(*) FROM codevium.worker_allocations`) != 0 {
		t.Fatal("project Admin replay reset work/capacity or duplicated effects")
	}
	t.Log("project Admin actual path: real server binaries; pending create absent in SQL; Admin replacement and expired exact create recovery; external harness witness; scoped update, locked used+reserved quota rejection; backend-confirmed activation COMMIT loss; original receipt; unmentioned peer/controller retained; established revoked connection denied; API1 retirement/API3 restart and exact persisted bytes; no workflow/rotation/worker campaign")
}
