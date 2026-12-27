// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type uploadResult struct {
	body                  []byte
	status                int
	replayed, incarnation string
	err                   error
}

func sendUpload(client *http.Client, address, project, id, key, inc string, expiry int64, body []byte) uploadResult {
	return tracedUpload(client, address, project, id, key, inc, expiry, body, nil)
}

func tracedUpload(client *http.Client, address, project, id, key, inc string, expiry int64, body []byte, trace *uploadTrace) uploadResult {
	r, e := http.NewRequest(http.MethodPut, address+"/v1/projects/"+project+"/content/"+id, bytes.NewReader(body))
	if e != nil {
		return uploadResult{err: e}
	}
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Codevium-Request-ID", key)
	r.Header.Set("Codevium-Incarnation", inc)
	r.Header.Set("Codevium-Expires-Unix", strconv.FormatInt(expiry, 10))
	if trace != nil {
		r = r.WithContext(httptrace.WithClientTrace(r.Context(), trace.trace()))
	}
	response, e := client.Do(r)
	if e != nil {
		return uploadResult{err: e}
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return uploadResult{raw, response.StatusCode, response.Header.Get("Codevium-Replayed"), response.Header.Get("Codevium-Incarnation"), e}
}
func uploadRequest(t *testing.T, client *http.Client, address, project, id, key, inc string, expiry int64, body []byte, status int) uploadResult {
	t.Helper()
	result := sendUpload(client, address, project, id, key, inc, expiry, body)
	if result.err != nil || result.status != status {
		t.Fatalf("upload status=%d expected=%d error=%v body=%s", result.status, status, result.err, result.body)
	}
	return result
}
func publicationContracts(t *testing.T, ctx context.Context, admin *pgx.Conn, agent, peerClient *http.Client, first, second, a, b, c, actor, peer, inc string, lose *atomic.Bool, observed <-chan struct{}) {
	t.Helper()
	sql := func(q string, args ...any) {
		t.Helper()
		if _, e := admin.Exec(ctx, q, args...); e != nil {
			t.Fatalf("publication fixture failed (%T)", e)
		}
	}
	count := func(q string, args ...any) int64 {
		t.Helper()
		var n int64
		if e := admin.QueryRow(ctx, q, args...).Scan(&n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	query := func(client *http.Client, address, project, key string, status int) receiptQuery {
		t.Helper()
		response, e := client.Get(address + "/v1/projects/" + project + "/receipts/" + key)
		if e != nil {
			t.Fatal(e)
		}
		defer response.Body.Close()
		raw, e := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if e != nil || response.StatusCode != status {
			t.Fatalf("receipt status=%d expected=%d", response.StatusCode, status)
		}
		var result receiptQuery
		if status == 200 && json.Unmarshal(raw, &result) != nil {
			t.Fatal("invalid receipt JSON")
		}
		return result
	}
	key := strings.Repeat("3", 32)
	body := []byte("durable binary publication\x00\xff")
	id := oracleBlobID(body)
	expiry := time.Now().Add(45 * time.Second).Unix()
	used := count("SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1", a)
	// Block a real usage row, start two replicas, and observe no committed receipt
	// while publication is in flight. Another project must durably write meanwhile.
	hold, e := admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = hold.Exec(ctx, "SELECT project_id FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE", a); e != nil {
		t.Fatal(e)
	}
	defer rollback(hold)
	results := make(chan uploadResult, 2)
	for _, address := range []string{first, second} {
		go func() { results <- sendUpload(agent, address, a, id, key, inc, expiry, body) }()
	}
	waitForAPIBlock(t, ctx, hold)
	unknown := query(agent, second, a, key, 200)
	if unknown.State != "unknown" || !bytes.Equal(unknown.Response, []byte("null")) || unknown.Status != nil {
		t.Fatalf("inflight receipt falsely resolved: %+v", unknown)
	}
	before := time.Now()
	other := []byte("independent project commits while A waits")
	uploadRequest(t, agent, second, b, oracleBlobID(other), key, inc, expiry, other, 200)
	if time.Since(before) > time.Second {
		t.Fatal("independent publication blocked")
	}
	if hold.Commit(ctx) != nil {
		t.Fatal("usage lock release failed")
	}
	one, two := <-results, <-results
	if one.err != nil || two.err != nil || one.status != 200 || two.status != 200 || !bytes.Equal(one.body, two.body) || one.replayed == two.replayed || !(one.replayed == "true" || two.replayed == "true") {
		t.Fatalf("duplicate results differ: %+v %+v", one, two)
	}
	if count("SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3", a, actor, key) != 1 || count("SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1", a) != used+int64(len(body)) {
		t.Fatal("duplicate publication charged twice")
	}
	stored := query(agent, second, a, key, 200)
	if stored.State != "committed" || stored.Status == nil || *stored.Status != 200 || !bytes.Equal(stored.Response, one.body) {
		t.Fatal("receipt differs from original response")
	}
	changed := []byte("changed valid body")
	uploadRequest(t, agent, first, a, oracleBlobID(changed), key, inc, expiry, changed, 409)
	uploadRequest(t, agent, first, a, id, key, inc, expiry+1, body, 409)
	uploadRequest(t, agent, first, a, id, key, strings.Repeat("0", 64), expiry, body, 409)
	uploadRequest(t, agent, first, a, id, strings.Repeat("4", 32), inc, expiry, changed, 400)
	uploadRequest(t, agent, first, c, id, key, inc, expiry, body, 403)
	query(agent, first, c, key, 403)
	// Same digest/new key is a new receipt, without a second quota charge.
	uploadRequest(t, agent, first, a, id, strings.Repeat("4", 32), inc, expiry, body, 200)
	if count("SELECT used_bytes FROM codevium.project_usage WHERE project_id=$1", a) != used+int64(len(body)) {
		t.Fatal("deduplicated bytes charged twice")
	}
	// Own membership does not allow querying another principal's receipt.
	sql("INSERT INTO codevium.memberships(project_id,principal_id,epoch,revoked,actions) VALUES($1,$2,1,false,$3)", a, peer, []string{"content:read", "content:write"})
	if query(peerClient, first, a, key, 200).State != "unknown" {
		t.Fatal("foreign principal receipt exposed")
	}
	uploadRequest(t, peerClient, first, a, id, key, inc, expiry, body, 200)
	sql("UPDATE codevium.memberships SET revoked=true,epoch=2 WHERE project_id=$1 AND principal_id=$2", a, peer)
	// Commit a restriction while an exact replay waits on this membership.
	// The blocked request, a fresh retry and the other API's receipt lookup
	// must all see the restriction without losing the original receipt.
	revoke, e := admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer rollback(revoke)
	if _, e = revoke.Exec(ctx, "UPDATE codevium.memberships SET actions=$1,epoch=2 WHERE project_id=$2 AND principal_id=$3", []string{"content:read", "project:discover"}, a, actor); e != nil {
		t.Fatal(e)
	}
	started := time.Now()
	go func() { results <- sendUpload(agent, first, a, id, key, inc, expiry, body) }()
	waitForAPIBlock(t, ctx, revoke)
	if e = revoke.Commit(ctx); e != nil || time.Since(started) >= time.Second {
		t.Fatalf("membership restriction missed lock budget: %v", e)
	}
	denied := <-results
	if denied.err != nil || denied.status != 403 || denied.replayed != "" || !bytes.Contains(denied.body, []byte("scope-rejected")) {
		t.Fatal("blocked replay bypassed membership restriction", denied.status, denied.err)
	}
	query(agent, second, a, key, 403)
	uploadRequest(t, agent, first, a, id, key, inc, expiry, body, 403)
	sql("UPDATE codevium.memberships SET actions=$1,epoch=3 WHERE project_id=$2 AND principal_id=$3", []string{"content:read", "content:write", "project:discover"}, a, actor)
	if restored := query(agent, second, a, key, 200); restored.State != "committed" || !bytes.Equal(restored.Response, one.body) {
		t.Fatal("membership restriction changed the stored receipt")
	}
	t.Log("membership restriction committed ahead of a blocked replay: both replicas denied access, original receipt recovered after regrant")
	// A quota failure rolls back the reservation, body and charge together.
	sql("UPDATE codevium.project_usage SET limit_bytes=used_bytes WHERE project_id=$1", a)
	quotaKey := strings.Repeat("5", 32)
	uploadRequest(t, agent, first, a, oracleBlobID(changed), quotaKey, inc, expiry, changed, 413)
	if query(agent, second, a, quotaKey, 200).State != "unknown" || count("SELECT count(*) FROM codevium.blobs WHERE project_id=$1 AND id=$2", a, oracleBlobID(changed)) != 0 {
		t.Fatal("failed publication left authoritative state")
	}
	sql("UPDATE codevium.project_usage SET limit_bytes=$1 WHERE project_id=$2", 512<<20, a)
	// The very same failed key remains usable after capacity becomes available.
	uploadRequest(t, agent, second, a, oracleBlobID(changed), quotaKey, inc, expiry, changed, 200)
	// Lose a server-confirmed COMMIT acknowledgment on the actual TLS DB path.
	lostKey := strings.Repeat("6", 32)
	lostBody := []byte("server confirmed commit; client must resolve original identity")
	lose.Store(true)
	lost := uploadRequest(t, agent, first, a, oracleBlobID(lostBody), lostKey, inc, expiry, lostBody, 503)
	if !bytes.Contains(lost.body, []byte("unresolved-request")) {
		t.Fatal("COMMIT ambiguity mislabeled")
	}
	select {
	case <-observed:
	case <-time.After(time.Second):
		t.Fatal("backend COMMIT not independently observed")
	}
	if query(agent, second, a, lostKey, 200).State != "committed" {
		t.Fatal("lost COMMIT receipt not durable")
	}
	resolved := uploadRequest(t, agent, second, a, oracleBlobID(lostBody), lostKey, inc, expiry, lostBody, 200)
	if resolved.replayed != "true" || count("SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3", a, actor, lostKey) != 1 {
		t.Fatal("lost COMMIT repeated effect")
	}
	// An expired exact request resolves after a resource incarnation change. New
	// mutations still reject both stale incarnation and expired envelopes.
	oldKey := strings.Repeat("7", 32)
	oldExpiry := time.Now().Add(2 * time.Second).Unix()
	original := uploadRequest(t, agent, first, a, id, oldKey, inc, oldExpiry, body, 200)
	time.Sleep(time.Until(time.Unix(oldExpiry, 0)) + 10*time.Millisecond)
	nextInc := strings.Repeat("7", 64)
	sql("UPDATE codevium.server_meta SET resource_incarnation=$1", nextInc)
	replay := uploadRequest(t, agent, second, a, id, oldKey, inc, oldExpiry, body, 200)
	if replay.replayed != "true" || replay.incarnation != nextInc || !bytes.Equal(replay.body, original.body) {
		t.Fatal("historical replay changed response or current header")
	}
	uploadRequest(t, agent, first, a, id, strings.Repeat("8", 32), inc, time.Now().Add(40*time.Second).Unix(), body, 409)
	uploadRequest(t, agent, first, a, id, strings.Repeat("8", 32), nextInc, oldExpiry, body, 409)
	sql("UPDATE codevium.server_meta SET resource_incarnation=$1", inc)
	// The empty binary object is valid and remains project scoped.
	uploadRequest(t, agent, first, b, oracleBlobID(nil), strings.Repeat("9", 32), inc, time.Now().Add(40*time.Second).Unix(), nil, 200)
	t.Log("publication oracle: one cross-replica receipt/effect, independent write, actor/action isolation, quota rollback, actual lost COMMIT, expired/incarnation replay passed")
}

func publicationCrashContract(t *testing.T, ctx context.Context, admin *pgx.Conn, client *http.Client, first, second, project, actor, inc string, process *exec.Cmd) {
	t.Helper()
	body := []byte("crash before durable publication")
	id := oracleBlobID(body)
	key := strings.Repeat("0", 32)
	expiry := time.Now().Add(45 * time.Second).Unix()
	hold, e := admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer rollback(hold)
	if _, e = hold.Exec(ctx, "SELECT project_id FROM codevium.project_usage WHERE project_id=$1 FOR UPDATE", project); e != nil {
		t.Fatal(e)
	}
	pending := make(chan uploadResult, 1)
	go func() { pending <- sendUpload(client, first, project, id, key, inc, expiry, body) }()
	waitForAPIBlock(t, ctx, hold)
	if process.Process.Kill() != nil {
		t.Fatal("API kill failed")
	}
	result := <-pending
	if result.err == nil && result.status == 200 {
		t.Fatal("killed pre-COMMIT request acknowledged success")
	}
	if hold.Rollback(ctx) != nil {
		t.Fatal("crash fixture lock release failed")
	}
	var n int
	if admin.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3", project, actor, key).Scan(&n) != nil || n != 0 {
		t.Fatal("pre-COMMIT kill left receipt")
	}
	uploadRequest(t, client, second, project, id, key, inc, expiry, body, 200)
	if admin.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND principal_id=$2 AND request_id=$3", project, actor, key).Scan(&n) != nil || n != 1 {
		t.Fatal("crash retry did not produce one receipt")
	}
	t.Log("API death at backend-observed pre-COMMIT boundary: no acknowledged success; same-key retry on second process committed once")
}
func canceledUploadContract(t *testing.T, ctx context.Context, admin *pgx.Conn, client *http.Client, address, project, id, inc string) {
	t.Helper()
	transport := client.Transport.(*http.Transport)
	socket, e := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", strings.TrimPrefix(address, "https://"), transport.TLSClientConfig.Clone())
	if e != nil {
		t.Fatal(e)
	}
	defer socket.Close()
	_ = socket.SetDeadline(time.Now().Add(5 * time.Second))
	key := strings.Repeat("e", 32)
	_, e = fmt.Fprintf(socket, "PUT /v1/projects/%s/content/%s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nExpect: 100-continue\r\nContent-Length: 33554432\r\nCodevium-Request-ID: %s\r\nCodevium-Incarnation: %s\r\nCodevium-Expires-Unix: %d\r\n\r\n", project, id, key, inc, time.Now().Add(45*time.Second).Unix())
	if e != nil {
		t.Fatal(e)
	}
	ack, err := http.ReadResponse(bufio.NewReader(socket), nil)
	if err != nil || ack.StatusCode != http.StatusContinue {
		t.Fatal("stalled upload did not reach body-read boundary")
	}
	_ = ack.Body.Close()
	// No bytes follow the headers. Wait for an independent maximum read to observe
	// the upload's byte reservation; drain any read that won the race first.
	reserved := false
	path := address + "/v1/projects/" + project + "/content/" + id
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		response, err := client.Get(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode == 503 {
			reserved = true
			break
		}
		if response.StatusCode != 200 {
			t.Fatal("unexpected competing transfer outcome")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !reserved {
		t.Fatal("stalled upload did not reserve bytes")
	}
	hold, e := admin.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	// This would time out if client IO retained the shared charter lock.
	if _, e = hold.Exec(ctx, "SELECT project_id FROM codevium.project_authority WHERE project_id=$1 FOR UPDATE", project); e != nil {
		rollback(hold)
		t.Fatal("stalled upload retained authority locks")
	}
	rollback(hold)
	_ = socket.Close()
	reclaimed := false
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		response, err := client.Get(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode == 200 {
			reclaimed = true
			break
		}
		if response.StatusCode != 503 {
			t.Fatal("canceled upload recovery differs")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !reclaimed {
		t.Fatal("canceled upload retained reservation")
	}
	var n int
	if admin.QueryRow(ctx, "SELECT count(*) FROM codevium.requests WHERE project_id=$1 AND request_id=$2", project, key).Scan(&n) != nil || n != 0 {
		t.Fatal("canceled upload left receipt")
	}
	t.Log("stalled/canceled maximum upload: byte admission, no authority lock over client IO, reservation reclamation and no receipt passed")
}

// Independent SHA-256 oracle from the admitted byte-identity contract. This does
// not call the product's source hash helper.
func oracleBlobID(body []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("codevium/blob/v1\x00"))
	_, _ = h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}
