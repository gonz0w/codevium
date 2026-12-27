// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// Only the opt-in owned lab's test executable can mount the staged dispatcher.
// No product configuration, binary, environment flag or alternate route enables it.
// The shared HTTP router, admission, mTLS and PostgreSQL functions are unchanged.
func TestPostgresFirstWorkflowAPIChild(t *testing.T) {
	path := os.Getenv("CODEVIUM_TEST_FIRST_WORKFLOW_CONFIG")
	if path == "" {
		t.Skip("owned first-workflow test child only")
	}
	if !contractPlatform(os.Getenv("CODEVIUM_TEST_SERVER_LAB"), runtime.GOOS, runtime.GOARCH, true) {
		t.Fatal("first-workflow child requires the explicitly owned platform/component lab")
	}
	if os.Getenv("CODEVIUM_TEST_SERVER_LAB") == "owned-darwin-arm64-component" {
		body, err := security.ReadPrivate("owner.json", 16384)
		var owner contractOwner
		if err != nil || json.Unmarshal(body, &owner) != nil {
			t.Fatal("private child fixture ownership unavailable")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		verifyMacContractOwner(t, ctx, owner)
	}
	body, err := security.ReadPrivate(path, wire.MaxCommand)
	if err != nil {
		t.Fatal("private child configuration unavailable")
	}
	var cfg struct {
		ActivationNonce   string          `json:"activation_nonce"`
		Database          json.RawMessage `json:"database"`
		Listen            string          `json:"listen"`
		Schema            string          `json:"schema"`
		ServerCertificate string          `json:"server_certificate"`
		ServerKey         string          `json:"server_key"`
	}
	if wire.Decode(body, &cfg) != nil || cfg.Schema != "codevium.server-config/v1" || cfg.Listen != "127.0.0.1:0" || !source.ValidID(cfg.ActivationNonce, 32) {
		t.Fatal("invalid private child configuration")
	}
	var database DatabaseConfig
	if wire.Decode(cfg.Database, &database) != nil {
		t.Fatal("invalid private child database")
	}
	cert, err := security.ReadPrivate(cfg.ServerCertificate, wire.MaxCommand)
	if err != nil {
		t.Fatal("private child certificate unavailable")
	}
	key, err := security.ReadPrivate(cfg.ServerKey, wire.MaxCommand)
	if err != nil {
		t.Fatal("private child key unavailable")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal("invalid private child key pair")
	}
	lifetime := 105 * time.Second
	combined := os.Getenv("CODEVIUM_GOVERNED_WINDOW") == "owned" && os.Getenv("CODEVIUM_TEST_SERVER_LAB") == "owned-linux-arm64"
	if combined {
		lifetime = 2140 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), lifetime)
	defer cancel()
	api, err := Open(ctx, database, cfg.ActivationNonce)
	if err != nil {
		t.Fatal(err)
	}
	defer api.Close()
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { api.serveHTTP(w, r, api.workflow) })
	if combined {
		handler = governedLoadHandler(api)
		if os.Getenv("CODEVIUM_TEST_LOSS") == "owned" {
			handler = delayUploadReply(handler)
		}
	}
	server := &http.Server{Handler: handler, TLSConfig: api.TLSConfig(pair), ReadTimeout: 5 * time.Second, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() { <-ctx.Done(); _ = server.Close() }()
	fmt.Fprintln(os.Stdout, "Codevium API listening on", listener.Addr().String())
	if err = server.Serve(tls.NewListener(listener, server.TLSConfig)); err != http.ErrServerClosed {
		t.Fatal("first-workflow child stopped")
	}
}

func firstWorkflowContracts(t *testing.T, ctx context.Context, admin *pgx.Conn, agent, peerClient *http.Client, first, second, foreign, actor, peer, inc string, lose *atomic.Bool, observed <-chan struct{}, process *exec.Cmd, startAPI func(int) (string, *exec.Cmd), makeClient func(tls.Certificate) *http.Client, ca *x509.Certificate, caKey *ecdsa.PrivateKey, database DatabaseConfig, controlPair tls.Certificate, verifier *http.Client, signer ed25519.PrivateKey, loseAcceptance *atomic.Bool, acceptanceObserved <-chan struct{}, localPilot, production bool) {
	t.Helper()
	sql := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, q, args...); err != nil {
			t.Fatalf("first-workflow fixture statement failed (%T)", err)
		}
	}
	count := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		if err := admin.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	clock := func() time.Time {
		t.Helper()
		var now time.Time
		if err := admin.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
			t.Fatal(err)
		}
		return now
	}
	command := func(client *http.Client, address, project string, c wire.Command, status int) uploadResult {
		t.Helper()
		r := sendCommand(client, address, project, c)
		if r.err != nil || r.status != status {
			t.Fatalf("first-workflow %s status=%d want=%d error=%v body=%s", c.Action, r.status, status, r.err, r.body)
		}
		return r
	}
	receipt := func(client *http.Client, address, project, key string) receiptQuery {
		t.Helper()
		r, err := client.Get(address + "/v1/projects/" + project + "/receipts/" + key)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		var got receiptQuery
		if r.StatusCode != 200 || json.NewDecoder(r.Body).Decode(&got) != nil {
			t.Fatal("durable receipt query failed")
		}
		return got
	}
	decodeTask := func(raw []byte) workflowTask {
		t.Helper()
		var response wire.Response
		var task workflowTask
		if source.DecodeCanonical(raw, &response) != nil || source.DecodeCanonical(response.Data, &task) != nil || !validWorkflowTask(task) {
			t.Fatal("invalid workflow task result")
		}
		return task
	}
	key := func(n int) string { return fmt.Sprintf("%032x", n) }
	project, objective, taskID := strings.Repeat("4", 32), strings.Repeat("5", 32), strings.Repeat("6", 32)
	// The production fresh initializer supplied this bounded controller/project.
	now := clock()
	grant := charter{Actions: []string{"checkpoint", "claim", "compose", "content:read", "content:write", "create-objective", "heartbeat", "inspect", "publish-revision"}, Paths: []string{"."}, Budget: 100, Deadline: now.Unix() + 600}
	controlClient := makeClient(controlPair)
	cp := revisionCheckpoint{Candidate: nil, Context: json.RawMessage(`{"step":"start"}`), Grant: charter{Actions: []string{"checkpoint", "claim", "heartbeat", "inspect", "publish-revision"}, Paths: []string{"."}, Budget: 50, Deadline: now.Unix() + 180}, Reads: []source.Read{}, Role: "implement", Schema: "codevium.checkpoint/v1"}
	payload := createWorkflowPayload{Budget: 80, Deadline: now.Unix() + 240, InitialTask: initialWorkflowTask{ID: taskID, Checkpoint: cp}}
	c := wire.Command{Action: "create-objective", ExpiresUnix: now.Unix() + 45, Incarnation: &inc, ObjectiveID: &objective, RequestID: key(100), Schema: "codevium.commands/v1"}
	c.Payload, _ = source.Canonical(payload)
	if production {
		// Use otherwise valid pilot envelopes. A role or DB denial would not prove
		// that the production surface excluded these actions before authentication.
		for i, cmd := range localPOCCommands() {
			if cmd.Action != "compose" && cmd.Action != "publish-evidence" {
				continue
			}
			cmd.Incarnation = &inc
			cmd.ExpiresUnix = clock().Unix() + 45
			cmd.RequestID = key(220 + i)
			command(controlClient, first, project, cmd, 405)
		}
		_, enqueue, _, _, _ := enqueueInput()
		command(controlClient, second, project, enqueue, 405)
		pair := payload
		extra := payload.InitialTask
		extra.ID = key(230)
		pair.SecondTask = &extra
		invalid := c
		invalid.Payload, _ = source.Canonical(pair)
		command(controlClient, second, project, invalid, 400)
		if count(`SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND request_id=$2`, project, c.RequestID) != 0 {
			t.Fatal("unsupported creation retained a request")
		}
	}
	denied := c
	denied.RequestID = key(101)
	command(agent, first, project, denied, 403)
	command(controlClient, first, foreign, denied, 403)
	// Two real replicas duplicate one controller request; SQL is the independent
	// durability/accounting oracle, not the returned JSON or an in-memory model.
	results := make(chan uploadResult, 2)
	for _, address := range []string{first, second} {
		go func(address string) { results <- sendCommand(controlClient, address, project, c) }(address)
	}
	one, two := <-results, <-results
	if one.err != nil || two.err != nil || one.status != 200 || two.status != 200 || !bytes.Equal(one.body, two.body) || one.replayed == two.replayed {
		t.Fatal("atomic creation duplicate disagrees", one.status, two.status)
	}
	cpBody, _ := source.Canonical(cp)
	objectivePolicy := charter{Actions: grant.Actions, Paths: grant.Paths, Budget: 80, Deadline: payload.Deadline}
	objectiveBody, _ := source.Canonical(objectivePolicy)
	if count(`SELECT count(*) FROM codevium.objectives WHERE project_id=$1 AND id=$2`, project, objective) != 1 || count(`SELECT count(*) FROM codevium.tasks WHERE project_id=$1 AND objective_id=$2`, project, objective) != 1 || count(`SELECT count(*) FROM codevium.queue_slots WHERE project_id=$1 AND task_id=$2`, project, taskID) != 1 || count(`SELECT ready FROM codevium.project_queue WHERE project_id=$1`, project) != 1 || count(`SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1`, project) != int64(len(cpBody)+len(objectiveBody)) {
		t.Fatal("creation lost atomic rows, capacity or metadata accounting")
	}
	// Observe the real runtime login and absence of unscoped tenant visibility.
	runtimeAPI, err := Open(ctx, database, strings.Repeat("9", 32))
	if err != nil {
		t.Fatal(err)
	}
	var runtimeUser string
	var unscoped int
	if err = runtimeAPI.pool.QueryRow(ctx, `SELECT current_user,(SELECT count(*) FROM codevium.tasks)`).Scan(&runtimeUser, &unscoped); err != nil || runtimeUser != "codevium_api" || unscoped != 0 {
		runtimeAPI.Close()
		t.Fatal("runtime RLS/login boundary failed", err)
	}
	leafDER := agent.Transport.(*http.Transport).TLSClientConfig.Certificates[0].Certificate[0]
	peerCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		runtimeAPI.Close()
		t.Fatal(err)
	}
	scoped, _, err := runtimeAPI.authenticate(ctx, []*x509.Certificate{peerCert}, project, "inspect")
	if err != nil {
		runtimeAPI.Close()
		t.Fatal(err)
	}
	var visible int
	if err = scoped.QueryRow(ctx, `SELECT count(*) FROM codevium.tasks WHERE project_id=$1 AND id=$2`, project, taskID).Scan(&visible); err != nil || visible != 1 {
		rollback(scoped)
		runtimeAPI.Close()
		t.Fatal("authorized runtime scope cannot see committed task", err)
	}
	if err = scoped.Commit(ctx); err != nil {
		runtimeAPI.Close()
		t.Fatal(err)
	}
	if err = runtimeAPI.pool.QueryRow(ctx, `SELECT count(*) FROM codevium.tasks`).Scan(&unscoped); err != nil || unscoped != 0 {
		runtimeAPI.Close()
		t.Fatal("pooled runtime leaked prior project scope", err)
	}
	runtimeAPI.Close()
	original := receipt(controlClient, second, project, c.RequestID)
	if original.State != "committed" || !bytes.Equal(original.Response, one.body) {
		t.Fatal("created work receipt not durable")
	}
	if got := receipt(peerClient, second, project, c.RequestID); got.State != "unknown" {
		t.Fatal("foreign principal receipt exposed")
	}
	changed := c
	payload.Budget = 79
	changed.Payload, _ = source.Canonical(payload)
	command(controlClient, first, project, changed, 409)
	changed.RequestID = key(102)
	command(controlClient, second, project, changed, 409)
	if count(`SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND request_id=$2`, project, changed.RequestID) != 0 {
		t.Fatal("ID collision left partial receipt")
	}
	// Race different agents for one exact ready version; only one can reserve the
	// active slot. The loser does not get to silently adopt the new owner epoch.
	claim := c
	claim.Action = "claim"
	claim.TaskID = &taskID
	claim.ExpectedVersion = 1
	claim.Payload = json.RawMessage(`{}`)
	claim.RequestID = key(103)
	peerClaim := claim
	peerClaim.RequestID = key(104)
	go func() { results <- sendCommand(agent, first, project, claim) }()
	go func() { results <- sendCommand(peerClient, second, project, peerClaim) }()
	one, two = <-results, <-results
	if one.err != nil || two.err != nil || !((one.status == 200 && two.status == 409) || (one.status == 409 && two.status == 200)) {
		t.Fatal("claim race did not fence one loser", one.status, two.status)
	}
	winner := one
	if winner.status != 200 {
		winner = two
	}
	task := decodeTask(winner.body)
	ownerClient, replacementClient := agent, peerClient
	replacementID := peer
	if *task.Owner == peer {
		ownerClient, replacementClient = peerClient, agent
		replacementID = actor
	} else if *task.Owner != actor {
		t.Fatal("claim selected an unknown owner")
	}
	if task.Version != 2 || task.OwnerEpoch != 1 || task.Attempts != 1 || count(`SELECT ready FROM codevium.project_queue WHERE project_id=$1`, project) != 0 || count(`SELECT active FROM codevium.project_queue WHERE project_id=$1`, project) != 1 || count(`SELECT count(*) FROM codevium.queue_slots WHERE project_id=$1`, project) != 0 {
		t.Fatal("claim capacity/version mismatch")
	}
	// Publish actual content/metadata through the existing binary API, with IDs
	// independently computed from literal adopted-format bytes.
	sourceBody := []byte("durable first-workflow source\n")
	blob := oracleBlobID(sourceBody)
	manifest := []byte(fmt.Sprintf(`[{"blob":%q,"kind":"file","mode":420,"path":"hello.txt"}]`, blob))
	readVersion := revisionOracleID("read", []byte(`{"blob":null,"exists":false,"kind":null,"members":[],"mode":null,"path":"hello.txt"}`))
	dependencies := []byte(fmt.Sprintf(`{"reads":[{"path":"hello.txt","version":%q}],"revisions":[],"writes":["hello.txt"]}`, readVersion))
	var module []byte
	if production {
		// Real, source-bound service files supplied by the driver. Construct the
		// canonical manifest and dependency IDs independently from the server.
		module, err = os.ReadFile("go.mod")
		if err != nil || len(module) == 0 {
			t.Fatal("missing Go module fixture")
		}
		sourceBody, err = os.ReadFile("main.go")
		if err != nil || len(sourceBody) == 0 {
			t.Fatal("missing Go service fixture")
		}
		blob = oracleBlobID(sourceBody)
		manifest = []byte(fmt.Sprintf(`[{"blob":%q,"kind":"file","mode":420,"path":"go.mod"},{"blob":%q,"kind":"file","mode":420,"path":"main.go"}]`, oracleBlobID(module), blob))
		absent := func(name string) string {
			return revisionOracleID("read", []byte(fmt.Sprintf(`{"blob":null,"exists":false,"kind":null,"members":[],"mode":null,"path":%q}`, name)))
		}
		dependencies = []byte(fmt.Sprintf(`{"reads":[{"path":"go.mod","version":%q},{"path":"main.go","version":%q}],"revisions":[],"writes":["go.mod","main.go"]}`, absent("go.mod"), absent("main.go")))
		uploadRequest(t, ownerClient, first, project, oracleBlobID(module), key(231), inc, clock().Unix()+45, module, 200)
	}
	changeID := strings.Repeat("7", 32)
	treeID := revisionOracleID("tree", manifest)
	revisionBody := []byte(fmt.Sprintf(`{"change_id":%q,"dependencies":%s,"parent_id":null,"tree_id":%q}`, changeID, dependencies, treeID))
	revisionID := revisionOracleID("revision", revisionBody)
	checkpoint := claim
	checkpoint.Action = "checkpoint"
	checkpoint.RequestID = key(105)
	checkpoint.ExpectedVersion = 2
	checkpoint.WorkerEpoch = 1
	checkpoint.ExpiresUnix = clock().Unix() + 45
	checkpoint.Payload = json.RawMessage(fmt.Sprintf(`{"context":{"expected_revision_id":%q,"publication_request":%q,"step":"publish"}}`, revisionID, key(109)))
	saved := command(ownerClient, first, project, checkpoint, 200)
	task = decodeTask(saved.body)
	var storedVersion int64
	var storedCheckpoint string
	var storedLease time.Time
	if err = admin.QueryRow(ctx, `SELECT version,checkpoint_id,lease_until FROM codevium.tasks WHERE project_id=$1 AND id=$2`, project, taskID).Scan(&storedVersion, &storedCheckpoint, &storedLease); err != nil || storedVersion != 3 || storedCheckpoint != task.CheckpointID || storedLease.Unix() != task.LeaseUntilUnix {
		t.Fatal("checkpoint result differs from committed state", err)
	}
	for i, body := range [][]byte{sourceBody, manifest, dependencies} {
		uploadRequest(t, ownerClient, first, project, oracleBlobID(body), key(106+i), inc, clock().Unix()+45, body, 200)
	}
	publication := checkpoint
	publication.Action = "publish-revision"
	publication.RequestID = key(109)
	publication.ExpectedVersion = 3
	publication.ExpiresUnix = clock().Unix() + 45
	publication.Payload = json.RawMessage(fmt.Sprintf(`{"change_id":%q,"dependencies_blob":%q,"intent":"first durable workflow","manifest_blob":%q,"parent_id":null,"tree_id":%q}`, changeID, oracleBlobID(dependencies), oracleBlobID(manifest), treeID))
	// Warm the exact TLS connection before arming the inherited SQL bridge. Any
	// wrong-boundary interception still fails independent committed-row checks.
	warm, err := ownerClient.Get(first + "/v1/projects/" + project + "/content/" + blob)
	if err != nil {
		t.Fatal(err)
	}
	if warm.StatusCode != 200 {
		warm.Body.Close()
		t.Fatal("publication connection warmup failed")
	}
	_, _ = io.Copy(io.Discard, warm.Body)
	warm.Body.Close()
	lose.Store(true)
	lost := command(ownerClient, first, project, publication, 503)
	if !bytes.Contains(lost.body, []byte("unresolved-request")) {
		t.Fatal("COMMIT loss was falsely resolved")
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("backend COMMIT not observed")
	}
	if count(`SELECT count(*) FROM codevium.revisions WHERE project_id=$1 AND id=$2`, project, revisionID) != 1 || count(`SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, project, *task.Owner, publication.RequestID) != 1 {
		t.Fatal("COMMIT loss did not commit exactly one proposal/receipt")
	}
	used := count(`SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1`, project)
	resolved := receipt(ownerClient, second, project, publication.RequestID)
	replayed := command(ownerClient, second, project, publication, 200)
	if resolved.State != "committed" || replayed.replayed != "true" || !bytes.Equal(resolved.Response, replayed.body) || !bytes.Contains(replayed.body, []byte(revisionID)) || count(`SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1`, project) != used {
		t.Fatal("lost COMMIT replay repeated or lost publication")
	}
	if count(`SELECT count(*) FROM codevium.acceptances WHERE project_id=$1`, project) != 0 || count(`SELECT count(*) FROM codevium.tasks WHERE project_id=$1 AND id=$2 AND source_revision IS NULL AND version=3`, project, taskID) != 1 {
		t.Fatal("proposal changed accepted base or task causality")
	}
	// Kill an actual API while a checkpoint is independently observed waiting for
	// quota. No checkpoint/receipt may survive; restart must retrieve prior bytes.
	hold, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollback(hold)
	if _, err = hold.Exec(ctx, `SELECT project_id FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE`, project); err != nil {
		t.Fatal(err)
	}
	interrupted := checkpoint
	interrupted.RequestID = key(110)
	interrupted.ExpectedVersion = 3
	interrupted.ExpiresUnix = clock().Unix() + 45
	interrupted.Payload = json.RawMessage(`{"context":{"step":"must-not-commit"}}`)
	go func() { results <- sendCommand(ownerClient, first, project, interrupted) }()
	blocked := false
	for until := time.Now().Add(700 * time.Millisecond); time.Now().Before(until); {
		// The held transaction can retain a backend-list snapshot from before
		// COMMIT-loss replacement connections. Refresh before the separate read.
		if _, err = admin.Exec(ctx, `SELECT pg_stat_clear_snapshot()`); err != nil {
			t.Fatal("activity snapshot refresh failed")
		}
		if count(`SELECT count(*) FROM pg_stat_activity WHERE application_name='codevium-api' AND wait_event_type='Lock'`) > 0 {
			blocked = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("checkpoint did not reach real quota wait")
	}
	if err = killContractAPI(process); err != nil {
		t.Fatal(err)
	}
	if err = hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	interruptedResult := <-results
	if interruptedResult.err == nil && interruptedResult.status == 200 {
		t.Fatal("pre-COMMIT API death acknowledged success")
	}
	// A row lock after the dead connection is gone orders this count after rollback.
	check, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = check.Exec(ctx, `SELECT id FROM codevium.tasks WHERE project_id=$1 AND id=$2 FOR UPDATE`, project, taskID); err != nil {
		rollback(check)
		t.Fatal(err)
	}
	rollback(check)
	if count(`SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND request_id=$2`, project, interrupted.RequestID) != 0 {
		t.Fatal("pre-COMMIT death retained a receipt")
	}
	restarted, _ := startAPI(3)
	inspect := c
	inspect.Action = "inspect"
	inspect.RequestID = key(111)
	inspect.ExpiresUnix = clock().Unix() + 45
	inspect.Payload, _ = source.Canonical(workflowInspectPayload{ID: &taskID, Kind: "task"})
	recovered := decodeTask(command(ownerClient, restarted, project, inspect, 200).body)
	if recovered.Version != 3 || recovered.CheckpointID != storedCheckpoint || !bytes.Equal(recovered.Checkpoint.Context, task.Checkpoint.Context) || recovered.OwnerEpoch != 1 {
		t.Fatal("restart lost durable checkpoint/owner")
	}
	// Wait on actual DB time for the 30-second claim to expire. Do not manufacture
	// expiry by privileged task updates or infer it from the development host clock.
	expired := false
	for until := time.Now().Add(32 * time.Second); time.Now().Before(until); {
		if !clock().Before(storedLease) {
			expired = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !expired {
		t.Fatal("actual owner lease did not expire within finite bound")
	}
	resume := claim
	resume.RequestID = key(112)
	resume.ExpectedVersion = 3
	resume.WorkerEpoch = 1
	resume.ExpiresUnix = clock().Unix() + 45
	replacement := decodeTask(command(replacementClient, restarted, project, resume, 200).body)
	if replacement.Owner == nil || *replacement.Owner != replacementID || replacement.OwnerEpoch != 2 || replacement.Version != 4 || replacement.Attempts != 2 || replacement.CheckpointID != storedCheckpoint || count(`SELECT active FROM codevium.project_queue WHERE project_id=$1`, project) != 1 || count(`SELECT ready FROM codevium.project_queue WHERE project_id=$1`, project) != 0 {
		t.Fatal("replacement did not preserve checkpoint/capacity and fence owner")
	}
	stale := checkpoint
	stale.RequestID = key(113)
	stale.ExpectedVersion = 4
	stale.ExpiresUnix = clock().Unix() + 45
	command(ownerClient, second, project, stale, 409)
	// Receipt privacy remains principal-scoped. A replacement instead uses the
	// deterministic proposed revision ID persisted BEFORE submission, including
	// when the original owner never received the COMMIT acknowledgment.
	var resumeContext struct {
		ExpectedRevisionID string `json:"expected_revision_id"`
		PublicationRequest string `json:"publication_request"`
		Step               string `json:"step"`
	}
	if source.DecodeCanonical(replacement.Checkpoint.Context, &resumeContext) != nil || resumeContext.ExpectedRevisionID != revisionID || resumeContext.PublicationRequest != publication.RequestID {
		t.Fatal("replacement lacks durable publication identity")
	}
	if receipt(replacementClient, restarted, project, publication.RequestID).State != "unknown" {
		t.Fatal("replacement read another principal's private receipt")
	}

	historical := command(ownerClient, second, project, publication, 200)
	if historical.replayed != "true" || !bytes.Equal(historical.body, replayed.body) {
		t.Fatal("replacement fenced legitimate historical receipt recovery")
	}
	inspect.RequestID = key(114)
	inspect.ExpiresUnix = clock().Unix() + 45
	inspect.Payload, _ = source.Canonical(workflowInspectPayload{ID: &resumeContext.ExpectedRevisionID, Kind: "revision"})
	inspected := command(replacementClient, restarted, project, inspect, 200)
	if !bytes.Contains(inspected.body, []byte(treeID)) {
		t.Fatal("replacement could not retrieve durable proposal")
	}
	command(agent, restarted, foreign, inspect, 403)
	response, err := replacementClient.Get(restarted + "/v1/projects/" + project + "/content/" + blob)
	if err != nil {
		t.Fatal(err)
	}
	var actual bytes.Buffer
	_, err = actual.ReadFrom(io.LimitReader(response.Body, wire.MaxCommand+1))
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || !bytes.Equal(actual.Bytes(), sourceBody) || oracleBlobID(actual.Bytes()) != blob {
		t.Fatal("replacement retrieved different actual source bytes")
	}
	if production {
		// Fetch as the replacement through the normal production client. Never
		// resubmit the publication or take the revision ID from an owner receipt.
		pair := replacementClient.Transport.(*http.Transport).TLSClientConfig.Certificates[0]
		roots := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
		client, err := serverclient.New(restarted, roots, pair)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		inspect.RequestID = key(232)
		inspect.ExpiresUnix = clock().Unix() + 45
		saved, err := source.Canonical(inspect)
		if err != nil {
			t.Fatal(err)
		}
		parent := t.TempDir()
		if err := os.Chmod(parent, 0700); err != nil {
			t.Fatal(err)
		}
		output := filepath.Join(parent, "service")
		fetched, err := client.FetchRevision(ctx, project, saved, output)
		if err != nil || fetched.RevisionID != revisionID || fetched.TreeID != treeID {
			t.Fatal("replacement could not fetch exact service", err)
		}
		for name, want := range map[string][]byte{"main.go": sourceBody, "go.mod": module} {
			got, err := os.ReadFile(filepath.Join(output, name))
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("replacement source differs", name)
			}
		}
		t.Log("production client verified the checkpoint revision, tree and both Go service files")
	}
	// Real quota refusal must roll back the second objective, first task, queue
	// reservation and request, while the first workflow's durable state survives.
	sql(`UPDATE codevium.project_usage SET limit_bytes=used_bytes WHERE project_id=$1`, project)
	quota := c
	extraObjective, extraTask := strings.Repeat("8", 32), strings.Repeat("9", 32)
	quota.ObjectiveID = &extraObjective
	quota.RequestID = key(115)
	quota.ExpiresUnix = clock().Unix() + 45
	payload.InitialTask.ID = extraTask
	quota.Payload, _ = source.Canonical(payload)
	command(controlClient, restarted, project, quota, 429)
	if count(`SELECT count(*) FROM codevium.objectives WHERE project_id=$1 AND id=$2`, project, extraObjective) != 0 || count(`SELECT count(*) FROM codevium.tasks WHERE project_id=$1 AND id=$2`, project, extraTask) != 0 || count(`SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND request_id=$2`, project, quota.RequestID) != 0 || count(`SELECT count(*) FROM codevium.queue_slots WHERE project_id=$1`, project) != 0 {
		t.Fatal("quota refusal left partial work")
	}
	sql(`UPDATE codevium.project_usage SET limit_bytes=$2 WHERE project_id=$1`, project, 512<<20)
	if !production {
		// Two tasks are queued atomically in one objective, then claimed by separate
		// authenticated agents. Check persisted ownership independently of replies.
		pair := quota
		pair.RequestID = key(116)
		pair.BaseRevision = &revisionID
		pair.ExpiresUnix = clock().Unix() + 45
		secondID := strings.Repeat("a", 32)
		payload.InitialTask.Checkpoint.Role = "expiration"
		payload.InitialTask.Checkpoint.Grant.Paths = []string{"expiration.go"}
		secondCheckpoint := payload.InitialTask.Checkpoint
		secondCheckpoint.Role = "cache"
		secondCheckpoint.Grant.Paths = []string{"cache.go"}
		payload.SecondTask = &initialWorkflowTask{ID: secondID, Checkpoint: secondCheckpoint}
		pair.Payload, _ = source.Canonical(payload)
		firstResponse := command(controlClient, restarted, project, pair, 200)
		replayResponse := command(controlClient, second, project, pair, 200)
		if replayResponse.replayed != "true" || !bytes.Equal(firstResponse.body, replayResponse.body) {
			t.Fatal("two-task replay differs from original response")
		}
		var pairReply wire.Response
		var both createdWorkflow
		if source.DecodeCanonical(firstResponse.body, &pairReply) != nil ||
			source.DecodeCanonical(pairReply.Data, &both) != nil || both.TaskID != extraTask ||
			both.SecondTask == nil || both.SecondTask.TaskID != secondID ||
			count(`SELECT count(*) FROM codevium.tasks WHERE project_id=$1 AND objective_id=$2 AND checkpoint_id IS NOT NULL AND state='ready' AND source_revision=$3`, project, extraObjective, revisionID) != 2 ||
			count(`SELECT count(*) FROM codevium.queue_slots WHERE project_id=$1 AND task_id IN ($2,$3)`, project, extraTask, secondID) != 2 {
			t.Fatal("atomic two-task create or queue state differs")
		}
		// This fixture already owns one task from the restart case. Reserve two
		// further active places through the disposable lab's capacity policy.
		sql(`UPDATE codevium.project_queue SET active_limit=3 WHERE project_id=$1`, project)
		for i, spec := range []struct {
			id, owner, path string
			client          *http.Client
		}{{extraTask, actor, "expiration.go", agent}, {secondID, peer, "cache.go", peerClient}} {
			cmd := pair
			cmd.Action, cmd.TaskID, cmd.ExpectedVersion = "claim", &spec.id, 1
			cmd.RequestID = key(117 + i)
			cmd.Payload = json.RawMessage(`{}`)
			wrongBase := cmd
			wrongBase.BaseRevision = nil
			wrongBase.RequestID = key(130 + i)
			command(spec.client, restarted, project, wrongBase, 409)
			claimed := decodeTask(command(spec.client, restarted, project, cmd, 200).body)
			if claimed.Owner == nil || *claimed.Owner != spec.owner || claimed.TaskID != spec.id || claimed.SourceRevision == nil || *claimed.SourceRevision != revisionID ||
				count(`SELECT count(*) FROM codevium.tasks WHERE project_id=$1 AND objective_id=$2 AND id=$3 AND owner=$4 AND state='owned'`, project, extraObjective, spec.id, spec.owner) != 1 {
				t.Fatal("separate task ownership was not recorded")
			}
			// Independent byte oracle for each edit. Both candidates keep hello.txt and
			// add one distinct file in canonical path order.
			edited := []byte("package fixture\n")
			newBlob := oracleBlobID(edited)
			newManifest := []byte(fmt.Sprintf(`[{"blob":%q,"kind":"file","mode":420,"path":%q},{"blob":%q,"kind":"file","mode":420,"path":"hello.txt"}]`, newBlob, spec.path, blob))
			readID := revisionOracleID("read", []byte(fmt.Sprintf(`{"blob":null,"exists":false,"kind":null,"members":[],"mode":null,"path":%q}`, spec.path)))
			deps := []byte(fmt.Sprintf(`{"reads":[{"path":%q,"version":%q}],"revisions":[],"writes":[%q]}`, spec.path, readID, spec.path))
			for j, part := range [][]byte{edited, newManifest, deps} {
				uploadRequest(t, spec.client, restarted, project, oracleBlobID(part), key(133+i*4+j), inc, clock().Unix()+45, part, 200)
			}
			tree := revisionOracleID("tree", newManifest)
			change := key(150 + i)
			id := revisionOracleID("revision", []byte(fmt.Sprintf(`{"change_id":%q,"dependencies":%s,"parent_id":%q,"tree_id":%q}`, change, deps, revisionID, tree)))
			cmd.Action, cmd.RequestID, cmd.ExpectedVersion, cmd.WorkerEpoch = "publish-revision", key(137+i*4), claimed.Version, claimed.OwnerEpoch
			cmd.ExpiresUnix = clock().Unix() + 45
			cmd.Payload = json.RawMessage(fmt.Sprintf(`{"change_id":%q,"dependencies_blob":%q,"intent":"shared baseline proposal","manifest_blob":%q,"parent_id":%q,"tree_id":%q}`, change, oracleBlobID(deps), oracleBlobID(newManifest), revisionID, tree))
			reply := command(spec.client, restarted, project, cmd, 200)
			if !bytes.Contains(reply.body, []byte(id)) || count(`SELECT count(*) FROM codevium.revisions r JOIN codevium.changes c ON c.project_id=r.project_id AND c.id=r.change_id WHERE r.project_id=$1 AND c.objective_id=$2 AND r.id=$3 AND r.parent_id=$4`, project, extraObjective, id, revisionID) != 1 {
				t.Fatal("agent publication did not retain shared baseline")
			}
		}
		if count(`SELECT count(*) FROM codevium.acceptances WHERE project_id=$1`, project) != 0 || count(`SELECT count(*) FROM codevium.objectives WHERE project_id=$1 AND id=$2 AND accepted_id IS NULL`, project, extraObjective) != 1 {
			t.Fatal("baseline or publication manufactured acceptance")
		}
		t.Log("shared-baseline component: distinct mTLS agents published independently hashed proposals with one exact parent; nil base rejected and acceptance unchanged")
		// The earlier recovery and source-only cases intentionally retain active
		// tasks in this disposable fixture. Keep their accounting and admit room
		// for the separate governed pair and repair.
		sql(`UPDATE codevium.project_queue SET active_limit=8 WHERE project_id=$1`, project)
		governedPairContracts(t, ctx, admin, restarted, second, inc, controlClient, agent, peerClient, verifier, signer, loseAcceptance, acceptanceObserved, localPilot)
	} else if count(`SELECT count(*) FROM codevium.acceptances WHERE project_id=$1`, project) != 0 {
		t.Fatal("first-work production path accepted a proposal")
	}
	// Warm/drain the exact surviving connection, then require an HTTP denial on
	// that established mTLS session. An unrelated transport error is not proof.
	warm, err = ownerClient.Get(second + "/v1/projects/" + project + "/content/" + blob)
	if err != nil {
		t.Fatal(err)
	}
	if warm.StatusCode != 200 {
		warm.Body.Close()
		t.Fatal("revocation connection warmup failed")
	}
	_, _ = io.Copy(io.Discard, warm.Body)
	warm.Body.Close()
	sql(`UPDATE codevium.principals SET revoked=true,credential_epoch=credential_epoch+1 WHERE id=$1`, *task.Owner)
	revoked := sendCommand(ownerClient, second, project, publication)
	if revoked.err != nil || revoked.status != 401 {
		t.Fatal("revoked established identity did not receive explicit denial", revoked.err, revoked.status)
	}
	if production {
		t.Log("production first-work: --config replicas and replacement passed PostgreSQL/RLS, mTLS, COMMIT loss, API death, lease recovery, quota rollback and revocation")
		return
	}
	t.Log("first-workflow actual PostgreSQL/RLS and mTLS: atomic create and duplicate/quota rollback, competing claim, checkpoint, backend-confirmed COMMIT loss, pre-COMMIT API death, restart, real lease expiry/replacement and verified proposal/source retrieval passed; staged test dispatcher only, no public activation or BSD qualification")
}
