// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

func sendCommand(client *http.Client, address, project string, c wire.Command) uploadResult {
	body, _ := source.Canonical(c)
	r, e := http.NewRequest(http.MethodPost, address+"/v1/projects/"+project+"/commands", bytes.NewReader(body))
	if e != nil {
		return uploadResult{err: e}
	}
	r.Header.Set("Content-Type", "application/json")
	response, e := client.Do(r)
	if e != nil {
		return uploadResult{err: e}
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(response.Body, wire.MaxResponse+1))
	return uploadResult{raw, response.StatusCode, response.Header.Get("Codevium-Replayed"), response.Header.Get("Codevium-Incarnation"), e}
}

// Called only by the explicitly owned actual PostgreSQL/two-API contract. SQL
// fixture mutations are privileged lab setup, never a claim of Admin support.
func heartbeatContracts(t *testing.T, ctx context.Context, admin *pgx.Conn, agent, peerClient *http.Client, first, second, a, b, c, actor, peer, inc string, lose *atomic.Bool, observed <-chan struct{}) {
	t.Helper()
	sql := func(q string, args ...any) {
		t.Helper()
		if _, e := admin.Exec(ctx, q, args...); e != nil {
			t.Fatalf("heartbeat fixture failed (%T)", e)
		}
	}
	task, objective := strings.Repeat("d", 32), strings.Repeat("e", 32)
	expectedCheckpoints := map[string]string{}
	// Distinct task versions make cross-project receipt swaps observable.
	for i, project := range []string{a, b} {
		sql(`INSERT INTO codevium.objectives(project_id,id,version,state,charter_id,budget_limit,deadline) SELECT project_id,$2,1,'running',charter_id,100,clock_timestamp()+interval '20 seconds' FROM codevium.project_authority WHERE project_id=$1`, project, objective)
		var policy []byte
		if e := admin.QueryRow(ctx, `SELECT p.body FROM codevium.policies p JOIN codevium.project_authority a ON a.project_id=p.project_id AND a.charter_id=p.id WHERE p.project_id=$1`, project).Scan(&policy); e != nil {
			t.Fatal(e)
		}
		var grant charter
		if source.DecodeCanonical(policy, &grant) != nil {
			t.Fatal("invalid heartbeat fixture charter")
		}
		cp, e := source.Canonical(revisionCheckpoint{Candidate: nil, Context: json.RawMessage(`{}`), Grant: grant, Reads: []source.Read{}, Role: "heartbeat", Schema: "codevium.checkpoint/v1"})
		if e != nil {
			t.Fatal(e)
		}
		cpID := source.ID("blob", cp)
		expectedCheckpoints[project] = cpID
		sql(`INSERT INTO codevium.blobs(project_id,id,body,byte_length) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, project, cpID, cp, len(cp))
		sql(`INSERT INTO codevium.tasks(project_id,id,objective_id,kind,state,owner,owner_epoch,version,lease_until,checkpoint_id,attempts) VALUES($1,$2,$3,'agent','owned',$4,1,$6,clock_timestamp()+interval '2 seconds',$5,1)`, project, task, objective, actor, cpID, 7+i)
	}
	command := heartbeatCommand()
	command.TaskID = &task
	command.Incarnation = &inc
	command.RequestID = strings.Repeat("a0", 16)
	command.ExpiresUnix = time.Now().Add(45 * time.Second).Unix()
	expect := func(client *http.Client, address, project string, c wire.Command, status int) uploadResult {
		t.Helper()
		r := sendCommand(client, address, project, c)
		if r.err != nil || r.status != status {
			t.Fatalf("heartbeat status=%d expected=%d error=%v body=%s", r.status, status, r.err, r.body)
		}
		return r
	}
	results := make(chan uploadResult, 2)
	for _, address := range []string{first, second} {
		go func() { results <- sendCommand(agent, address, a, command) }()
	}
	one, two := <-results, <-results
	if one.err != nil || two.err != nil || one.status != 200 || two.status != 200 || !bytes.Equal(one.body, two.body) || one.replayed == two.replayed {
		t.Fatal("heartbeat duplicate receipt/effect mismatch", one.status, two.status)
	}
	var count, version, epoch int64
	var lease, deadline time.Time
	var checkpoint *string
	if e := admin.QueryRow(ctx, `SELECT version,owner_epoch,lease_until,checkpoint_id FROM codevium.tasks WHERE project_id=$1 AND id=$2`, a, task).Scan(&version, &epoch, &lease, &checkpoint); e != nil {
		t.Fatal(e)
	}
	if e := admin.QueryRow(ctx, `SELECT deadline FROM codevium.objectives WHERE project_id=$1 AND id=$2`, a, objective).Scan(&deadline); e != nil {
		t.Fatal(e)
	}
	if e := admin.QueryRow(ctx, `SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, a, actor, command.RequestID).Scan(&count); e != nil {
		t.Fatal(e)
	}
	if version != 7 || epoch != 1 || checkpoint == nil || *checkpoint != expectedCheckpoints[a] || !lease.Equal(deadline) || count != 1 {
		t.Fatal("heartbeat changed causal state, exceeded grant deadline or duplicated receipt")
	}
	var response wire.Response
	var result heartbeatResult
	if json.Unmarshal(one.body, &response) != nil || json.Unmarshal(response.Data, &result) != nil || result.TaskID != task || result.OwnerEpoch != epoch || result.LeaseUntilUnix != lease.Unix() || response.Versions.Task != version {
		t.Fatal("response disagrees with independently read SQL state")
	}
	// Owner replacement fences new requests; historical exact replay does not
	// extend the replacement lease or consult new-mutation ownership preconditions.
	sql(`UPDATE codevium.tasks SET owner=$3,owner_epoch=2 WHERE project_id=$1 AND id=$2`, a, task, peer)
	replay := expect(agent, second, a, command, 200)
	if replay.replayed != "true" || !bytes.Equal(replay.body, one.body) {
		t.Fatal("exact heartbeat replay changed immutable response")
	}
	changed := command
	changed.WorkerEpoch = 2
	expect(agent, first, a, changed, 409)
	changed.RequestID = strings.Repeat("a1", 16)
	expect(agent, first, a, changed, 409)
	expect(agent, first, c, changed, 403)
	expect(peerClient, first, a, changed, 403)
	sql(`UPDATE codevium.tasks SET owner=$3,owner_epoch=1 WHERE project_id=$1 AND id=$2`, a, task, actor)
	// A lock waiter must check the actual database clock after acquiring the task
	// row. Lock A, commit B independently, then release A only after its lease dies.
	hold, e := admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer rollback(hold)
	leaseExpiry := nextLockDeadline(t, ctx, admin)
	if _, e = hold.Exec(ctx, `UPDATE codevium.tasks SET lease_until=to_timestamp($3::bigint) WHERE project_id=$1 AND id=$2`, a, task, leaseExpiry); e != nil {
		t.Fatal(e)
	}
	waiting := command
	waiting.RequestID = strings.Repeat("a2", 16)
	checkCommit := func(project string, wantVersion int64, key string, reply uploadResult) {
		t.Helper()
		var stored []byte
		var until time.Time
		err := admin.QueryRow(ctx, `SELECT r.response,t.lease_until FROM codevium.requests r
			JOIN codevium.tasks t ON t.project_id=r.project_id AND t.id=$4
			JOIN codevium.objectives o ON o.project_id=t.project_id AND o.id=t.objective_id
			WHERE r.project_id=$1 AND r.principal_id=$2 AND r.request_id=$3 AND r.action='heartbeat' AND r.status=200
			AND t.owner=$2 AND t.owner_epoch=1 AND t.version=$5 AND t.checkpoint_id=$6 AND t.lease_until=o.deadline`,
			project, actor, key, task, wantVersion, expectedCheckpoints[project]).Scan(&stored, &until)
		var envelope wire.Response
		var renewal heartbeatResult
		if err != nil || reply.err != nil || reply.status != 200 || reply.replayed != "false" || reply.incarnation != inc || !bytes.Equal(stored, reply.body) ||
			json.Unmarshal(stored, &envelope) != nil || envelope.RequestID != key ||
			envelope.Incarnation != inc || envelope.Versions.Task != wantVersion ||
			json.Unmarshal(envelope.Data, &renewal) != nil || renewal != (heartbeatResult{task, 1, until.Unix()}) {
			t.Fatal("project heartbeat disagrees with committed task and receipt", project, err)
		}
	}
	go func() { results <- sendCommand(agent, first, a, waiting) }()
	// Observe the real SQL lock boundary rather than assuming a goroutine ran.
	pid := waitForAPIBlock(t, ctx, hold)
	// Only the route changes. B must commit the identical key and body
	// even while A holds an uncommitted reservation for that actor.
	before := time.Now()
	bReply := expect(agent, second, b, waiting, 200)
	elapsed := time.Since(before)
	if elapsed > time.Second {
		t.Fatal("unrelated project's heartbeat serialized", elapsed)
	}
	checkCommit(b, 8, waiting.RequestID, bReply)
	holdAcrossDeadline(t, ctx, hold, pid, leaseExpiry)
	if hold.Commit(ctx) != nil {
		t.Fatal("held task release failed")
	}
	stale := <-results
	if stale.err != nil || stale.status != 409 || !bytes.Contains(stale.body, []byte("stale-owner")) {
		t.Fatal("expired blocked claim revived", stale.status)
	}
	if e = admin.QueryRow(ctx, `SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, a, actor, waiting.RequestID).Scan(&count); e != nil || count != 0 {
		t.Fatal("rejected heartbeat left receipt reservation")
	}
	checkLookup := func(r uploadResult, project string, body []byte) {
		t.Helper()
		want := `{"schema":"codevium.receipt-query/v1","request_id":"` + waiting.RequestID + `","state":`
		if body == nil {
			want += `"unknown","response":null,"status":null}`
		} else {
			want += `"committed","response":` + string(body) + `,"status":200}`
		}
		if r.err != nil || r.status != 200 || r.incarnation != inc || r.replayed != "" || string(r.body) != want {
			t.Fatal("wrong project receipt after heartbeat", project, r.status, r.err)
		}
	}
	lookup := func(address, project string, body []byte) {
		t.Helper()
		checkLookup(waitRead(agent, address+"/v1/projects/"+project+"/receipts/"+waiting.RequestID), project, body)
	}
	lookup(second, a, nil)
	lookup(first, b, bReply.body)

	// A can use its rolled-back key once the fixture grants a live lease.
	sql(`UPDATE codevium.tasks SET lease_until=clock_timestamp()+interval '10 seconds' WHERE project_id=$1 AND id=$2`, a, task)
	aReply := expect(agent, first, a, waiting, 200)
	checkCommit(a, 7, waiting.RequestID, aReply)
	snapshot := replayState(t, ctx, admin)
	checkReceipt := func(address, project string, body []byte) {
		t.Helper()
		lookup(address, project, body)
		if !exactReplay(sendCommand(agent, address, project, waiting), inc, body) {
			t.Fatal("same-key heartbeat replay crossed project boundary", project)
		}
	}
	checkBoth := func() {
		t.Helper()
		for _, address := range []string{first, second} {
			checkReceipt(address, a, aReply.body)
			checkReceipt(address, b, bReply.body)
		}
	}
	checkBoth()
	if len(snapshot) != 34 || !maps.Equal(snapshot, replayState(t, ctx, admin)) {
		t.Fatal("same-key heartbeat replay changed application state")
	}
	t.Logf("same-key heartbeat: B committed in %d ns while A blocked, stale A unknown, distinct commits 2, lookups 6, exact replays 4, matched tables %d", elapsed.Nanoseconds(), len(snapshot))

	// The request deadline is distinct from the owner lease. Hold a still-live
	// task until only the envelope expires, then require no mutation or receipt.
	sql(`UPDATE codevium.tasks SET lease_until=clock_timestamp()+interval '10 seconds' WHERE project_id=$1 AND id=$2`, a, task)
	var beforeExpiry time.Time
	if e = admin.QueryRow(ctx, `SELECT lease_until FROM codevium.tasks WHERE project_id=$1 AND id=$2`, a, task).Scan(&beforeExpiry); e != nil {
		t.Fatal(e)
	}
	hold, e = admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer rollback(hold)
	if _, e = hold.Exec(ctx, `SELECT id FROM codevium.tasks WHERE project_id=$1 AND id=$2 FOR UPDATE`, a, task); e != nil {
		t.Fatal(e)
	}
	expiring := command
	expiring.RequestID = strings.Repeat("a7", 16)
	expiring.ExpiresUnix = nextLockDeadline(t, ctx, admin)
	go func() { results <- sendCommand(agent, first, a, expiring) }()
	pid = waitForAPIBlock(t, ctx, hold)
	holdAcrossDeadline(t, ctx, hold, pid, expiring.ExpiresUnix)
	if hold.Commit(ctx) != nil {
		t.Fatal("request-expiry lock release failed")
	}
	expired := <-results
	if expired.err != nil || expired.status != 409 || !bytes.Contains(expired.body, []byte("expired-request")) {
		t.Fatalf("expired blocked request status=%d want=409 expired-request error=%v body=%s", expired.status, expired.err, expired.body)
	}
	if e = admin.QueryRow(ctx, `SELECT lease_until FROM codevium.tasks WHERE project_id=$1 AND id=$2`, a, task).Scan(&lease); e != nil || !lease.Equal(beforeExpiry) {
		t.Fatal("expired request changed owner lease")
	}
	if e = admin.QueryRow(ctx, `SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, a, actor, expiring.RequestID).Scan(&count); e != nil || count != 0 {
		t.Fatal("expired request left receipt reservation")
	}
	// Independently withhold a backend-confirmed COMMIT acknowledgment, then resolve
	// the same key on the other API without applying another lease renewal.
	sql(`UPDATE codevium.tasks SET lease_until=clock_timestamp()+interval '10 seconds' WHERE project_id=$1 AND id=$2`, a, task)
	lost := command
	lost.RequestID = strings.Repeat("a4", 16)
	lose.Store(true)
	ambiguous := expect(agent, first, a, lost, 503)
	if !bytes.Contains(ambiguous.body, []byte("unresolved-request")) {
		t.Fatal("heartbeat COMMIT loss mislabeled")
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("heartbeat COMMIT not independently observed")
	}
	if e = admin.QueryRow(ctx, `SELECT lease_until FROM codevium.tasks WHERE project_id=$1 AND id=$2`, a, task).Scan(&lease); e != nil {
		t.Fatal(e)
	}
	resolved := expect(agent, second, a, lost, 200)
	var afterReplay time.Time
	if e = admin.QueryRow(ctx, `SELECT lease_until FROM codevium.tasks WHERE project_id=$1 AND id=$2`, a, task).Scan(&afterReplay); e != nil {
		t.Fatal(e)
	}
	if resolved.replayed != "true" || !afterReplay.Equal(lease) {
		t.Fatal("heartbeat lost COMMIT repeated mutation")
	}
	queried, e := agent.Get(second + "/v1/projects/" + a + "/receipts/" + lost.RequestID)
	if e != nil {
		t.Fatal(e)
	}
	var receipt receiptQuery
	decodeError := json.NewDecoder(queried.Body).Decode(&receipt)
	queried.Body.Close()
	if decodeError != nil || queried.StatusCode != 200 || receipt.State != "committed" || !bytes.Equal(receipt.Response, resolved.body) {
		t.Fatal("heartbeat receipt query disagrees with original commit")
	}
	old := command
	old.RequestID = strings.Repeat("a5", 16)
	old.ExpiresUnix = time.Now().Add(2 * time.Second).Unix()
	original := expect(agent, first, a, old, 200)
	time.Sleep(time.Until(time.Unix(old.ExpiresUnix, 0)) + 10*time.Millisecond)
	nextInc := strings.Repeat("f", 64)
	sql(`UPDATE codevium.server_meta SET resource_incarnation=$1`, nextInc)
	oldReplay := expect(agent, second, a, old, 200)
	if oldReplay.replayed != "true" || oldReplay.incarnation != nextInc || !bytes.Equal(oldReplay.body, original.body) {
		t.Fatal("expired heartbeat replay changed original response/current incarnation header")
	}
	newRequest := old
	newRequest.RequestID = strings.Repeat("a6", 16)
	expect(agent, second, a, newRequest, 409)
	newRequest.ExpiresUnix = time.Now().Add(40 * time.Second).Unix()
	expect(agent, second, a, newRequest, 409)
	sql(`UPDATE codevium.server_meta SET resource_incarnation=$1`, inc)
	// Revoke only A's heartbeat action. Both projects still have a committed
	// receipt for the same actor and key, distinguishable by task version.
	beforeRevocation := replayState(t, ctx, admin)
	endpoints := [2]string{first, second}
	checkOther := func(address string) { checkReceipt(address, b, bReply.body) }
	for _, commit := range []bool{false, true} {
		var replies [2]heartbeatReplies
		expected := pendingHeartbeatRevocation(t, ctx, admin, endpoints, a, actor, commit, 4, checkOther, func(group *sync.WaitGroup, i int, address string) {
			url := address + "/v1/projects/" + a + "/receipts/" + waiting.RequestID
			group.Go(func() { replies[i].lookup = waitRead(agent, url) })
			group.Go(func() { replies[i].replay = sendCommand(agent, address, a, waiting) })
		})
		if !maps.Equal(expected, replayState(t, ctx, admin)) {
			t.Fatal("historical heartbeat probes changed state")
		}
		for _, reply := range replies {
			if commit {
				if !scopeDenied(reply.lookup) || !scopeDenied(reply.replay) {
					t.Fatal("pending heartbeat disclosed a revoked receipt")
				}
			} else {
				checkLookup(reply.lookup, a, aReply.body)
				if !exactReplay(reply.replay, inc, aReply.body) {
					t.Fatal("rollback changed the original heartbeat replay")
				}
			}
		}
		outcome := "original"
		if commit {
			outcome = "scope-rejected"
		}
		t.Logf("heartbeat membership wait commit=%t: same waiters 4, B exact lookups 2, B exact replays 2, A %s lookups 2, A %s replays 2, matched tables 34", commit, outcome, outcome)
	}
	// Repeat the probes after commit to cover requests arriving after revocation.
	revoked := replayState(t, ctx, admin)
	for _, address := range []string{first, second} {
		if !scopeDenied(waitRead(agent, address+"/v1/projects/"+a+"/receipts/"+waiting.RequestID)) ||
			!scopeDenied(sendCommand(agent, address, a, waiting)) {
			t.Fatal("revoked same-key heartbeat must return exact scope denial")
		}
		checkReceipt(address, b, bReply.body)
	}
	expect(agent, second, a, lost, 403)
	r, e := agent.Get(second + "/v1/projects/" + a + "/receipts/" + lost.RequestID)
	if e != nil {
		t.Fatal(e)
	}
	r.Body.Close()
	if r.StatusCode != 403 {
		t.Fatal("revoked heartbeat receipt exposed")
	}
	if len(revoked) != 34 || !maps.Equal(revoked, replayState(t, ctx, admin)) {
		t.Fatal("heartbeat probes changed state during revocation")
	}
	restore := func() {
		sql(`UPDATE codevium.memberships SET actions=$1 WHERE project_id=$2 AND principal_id=$3`, []string{"content:read", "content:write", "heartbeat", "project:discover"}, a, actor)
	}
	restore()
	checkBoth()
	if len(beforeRevocation) != 34 || !maps.Equal(beforeRevocation, replayState(t, ctx, admin)) {
		t.Fatal("heartbeat state differs after restoring authority")
	}
	t.Log("same-key heartbeat revocation: A denied lookups 2, denied replays 2, B exact lookups 2, exact replays 2, restored lookups 4, restored replays 4, matched tables 34 in both phases")
	// Deny a previously unused key first, then reuse the identical command
	// after restoration. Only the rollback trial may publish a receipt.
	fresh := command
	fresh.RequestID = strings.Repeat("a8", 16)
	fresh.ExpiresUnix = databaseClock(t, ctx, admin).Unix() + 40
	var originalLease time.Time
	err := admin.QueryRow(ctx, `UPDATE codevium.tasks SET lease_until=clock_timestamp()+interval '5 seconds'
		WHERE project_id=$1 AND id=$2 AND lease_until>clock_timestamp()+interval '5 seconds'
		AND NOT EXISTS (SELECT FROM codevium.requests WHERE project_id=$1 AND principal_id=$3 AND request_id=$4)
		RETURNING lease_until`, a, task, actor, fresh.RequestID).Scan(&originalLease)
	if err != nil {
		t.Fatal("expected live heartbeat lease and unused key", err)
	}
	baseline := replayState(t, ctx, admin)
	for _, commit := range []bool{true, false} {
		var replies [2]uploadResult
		expected := pendingHeartbeatRevocation(t, ctx, admin, endpoints, a, actor, commit, 2, checkOther, func(group *sync.WaitGroup, i int, address string) {
			group.Go(func() { replies[i] = sendCommand(agent, address, a, fresh) })
		})
		if !databaseClock(t, ctx, admin).Before(originalLease) {
			t.Fatal("original lease expired during fresh heartbeat trial")
		}
		if commit {
			if !maps.Equal(expected, replayState(t, ctx, admin)) || !scopeDenied(replies[0]) || !scopeDenied(replies[1]) {
				t.Fatal("fresh heartbeat escaped revocation")
			}
			restore()
			if !maps.Equal(baseline, replayState(t, ctx, admin)) {
				t.Fatal("fresh denial changed state after restoration")
			}
			t.Log("fresh heartbeat wait commit=true: same waiters 2, B exact lookups 2, B exact replays 2, A scope-rejected 2, receipts 0, matched tables 34")
			continue
		}
		created, duplicate := replies[0], replies[1]
		if created.replayed == "true" {
			created, duplicate = duplicate, created
		}
		checkCommit(a, 7, fresh.RequestID, created)
		if !exactReplay(duplicate, inc, created.body) {
			t.Fatal("fresh heartbeat duplicate changed response")
		}
		// Compare every row after projecting out exactly the new receipt
		// and substituting the prior lease in a read-only snapshot.
		tx, err := admin.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer rollback(tx)
		actual := snapshotRows(t, ctx, tx)
		actual["requests"] = snapshotHash(t, ctx, tx, `SELECT to_jsonb(r)::text COLLATE "C" FROM codevium.requests r
			WHERE NOT (project_id=$1 AND principal_id=$2 AND request_id=$3) ORDER BY 1`, a, actor, fresh.RequestID)
		actual["tasks"] = snapshotHash(t, ctx, tx, `SELECT (CASE WHEN project_id=$1 AND id=$2
			THEN jsonb_set(to_jsonb(r),'{lease_until}',to_jsonb($3::timestamptz)) ELSE to_jsonb(r) END)::text COLLATE "C"
			FROM codevium.tasks r ORDER BY 1`, a, task, originalLease)
		if err = tx.QueryRow(ctx, `SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3`, a, actor, fresh.RequestID).Scan(&count); err != nil || count != 1 || !maps.Equal(expected, actual) {
			t.Fatal("expected only one new heartbeat receipt and the renewed lease", err)
		}
		t.Log("fresh heartbeat wait commit=false: same waiters 2, B exact lookups 2, B exact replays 2, A renewed 1, exact replay 1, receipts 1, matched tables 34")
	}
	t.Log("heartbeat oracle: DB-time lease/deadline, exact duplicate/replay, unchanged version/checkpoint, stale owner/lock-wait expiry, independent project, current authority and lost-COMMIT recovery passed")
}

type heartbeatReplies struct {
	lookup, replay uploadResult
}

// Check the same blocked sessions before and after the independent B probes.
// The fresh rollback caller checks its two permitted changes separately.
func pendingHeartbeatRevocation(t *testing.T, ctx context.Context, db *pgx.Conn, endpoints [2]string, project, actor string, commit bool, waiters int, checkOther func(string), launch func(*sync.WaitGroup, int, string)) map[string][32]byte {
	t.Helper()
	if endpoints[0] == endpoints[1] {
		t.Fatal("expected distinct heartbeat APIs")
	}
	expected := replayState(t, ctx, db)
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	defer group.Wait()
	defer rollback(tx)
	tag, err := tx.Exec(ctx, `UPDATE codevium.memberships SET actions=array_remove(actions,'heartbeat')
		WHERE project_id=$1 AND principal_id=$2 AND NOT revoked AND 'heartbeat'=ANY(actions)`, project, actor)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("expected one active heartbeat membership", err)
	}
	if commit {
		expected = snapshotRows(t, ctx, tx)
	}
	for i, address := range endpoints {
		launch(&group, i, address)
	}
	blocked := waitForMembershipRequests(t, ctx, tx, waiters)
	for _, address := range endpoints {
		checkOther(address)
	}
	if !slices.Equal(blocked, waitForMembershipRequests(t, ctx, tx, waiters)) {
		t.Fatal("heartbeat waiters changed during project B probes")
	}
	if commit {
		err = tx.Commit(ctx)
	} else {
		err = tx.Rollback(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	group.Wait()
	if len(expected) != 34 {
		t.Fatal("incomplete heartbeat snapshot")
	}
	return expected
}
