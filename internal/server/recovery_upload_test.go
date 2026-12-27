// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// Only the owned recovery test serves this handler. Let the real API commit
// and buffer its small response, then delay the HTTP flush past the unmodified
// five-second write deadline. TLS, authorization and receipt storage are real.
func delayUploadReply(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.Header.Get("Codevium-Request-ID") == turnID(1800001) {
			start := time.Now()
			next(w, r)
			time.Sleep(time.Until(start.Add(5100 * time.Millisecond)))
			return
		}
		next(w, r)
	}
}

type uploadTrace struct {
	reused, written, response atomic.Bool
}

func (tr *uploadTrace) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GotConn:              func(c httptrace.GotConnInfo) { tr.reused.Store(c.Reused) },
		WroteRequest:         func(w httptrace.WroteRequestInfo) { tr.written.Store(w.Err == nil) },
		GotFirstResponseByte: func() { tr.response.Store(true) },
	}
}

func (tr *uploadTrace) String() string {
	return fmt.Sprintf("reused=%t written=%t response=%t", tr.reused.Load(), tr.written.Load(), tr.response.Load())
}

// Always use a new authenticated connection to resolve the original key.
// An unknown receipt does not establish rollback or authorize resubmission.
func resolveFixtureUpload(cfg laneConfig, addr, project, key string, body []byte, observe func(laneTransfer)) (string, error) {
	client, err := cfg.client()
	if err != nil {
		return "", err
	}
	defer client.CloseIdleConnections()
	raw, tr, err := laneCall(client, addr, "/v1/projects/"+project+"/receipts/"+key, nil, 65536)
	if observe != nil {
		observe(tr)
	}
	if err != nil {
		return "", err
	}
	var query receiptQuery
	if source.DecodeCanonical(raw, &query) != nil || query.Schema != "codevium.receipt-query/v1" || query.RequestID != key {
		return "", errors.New("bad receipt identity")
	}
	if query.State == "unknown" && query.Status == nil && (query.Response == nil || bytes.Equal(query.Response, []byte("null"))) {
		return "unknown", nil
	}
	id := fixtureID("blob", body)
	if !matchesFixtureUpload(query, key, cfg.Incarnation, id, len(body)) {
		return "", errors.New("bad committed receipt")
	}
	data, tr, err := laneCall(client, addr, "/v1/projects/"+project+"/content/"+id, nil, int64(len(body)))
	if observe != nil {
		tr.Route = "download"
		observe(tr)
	}
	if err != nil || !bytes.Equal(data, body) {
		return "", errors.New("committed bytes unavailable")
	}
	return "committed", nil
}

func matchesFixtureUpload(q receiptQuery, key, inc, id string, size int) bool {
	var r wire.Response
	var b struct {
		ID     string `json:"id"`
		Length int    `json:"byte_length"`
	}
	return q.State == "committed" && q.Status != nil && validUploadReceipt(q.Response, *q.Status, key) &&
		source.DecodeCanonical(q.Response, &r) == nil && r.Incarnation == inc &&
		source.DecodeCanonical(r.Data, &b) == nil && b.ID == id && b.Length == size
}

func TestFixtureUploadBinding(t *testing.T) {
	key, inc, blob := turnID(77), strings.Repeat("c", 64), strings.Repeat("a", 64)
	status := 200
	data := fixtureJSON(struct {
		ID     string `json:"id"`
		Length int    `json:"byte_length"`
	}{blob, artifactSize})
	q := receiptQuery{State: "committed", Status: &status, Response: fixtureJSON(wire.Response{Schema: "codevium.responses/v1", RequestID: key, Incarnation: inc, Category: "ok", Data: data})}
	if !matchesFixtureUpload(q, key, inc, blob, artifactSize) || matchesFixtureUpload(q, key, inc, blob, 1) || matchesFixtureUpload(q, key, inc, inc, artifactSize) || matchesFixtureUpload(q, turnID(78), inc, blob, artifactSize) || matchesFixtureUpload(q, key, blob, blob, artifactSize) {
		t.Fatal("upload receipt binding")
	}
	q.State = "unknown"
	if matchesFixtureUpload(q, key, inc, blob, artifactSize) {
		t.Fatal("unknown upload accepted")
	}
}

func (q *saturatedQueue) deadlineProbe(t *testing.T, cfg laneConfig) {
	t.Helper()
	c, err := cfg.client()
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	project, key := loadProject(49), turnID(1800001)
	body := bytes.Repeat([]byte{0x5a}, artifactSize)
	// Warm the same HTTP/1.1 connection. A one-shot PUT follows the read.
	_, warm, err := laneCall(c, cfg.Endpoints[1], "/v1/projects/"+project+"/receipts/"+key, nil, 65536)
	if err != nil {
		t.Fatal(err)
	}
	q.recordProbe(warm)
	tr := &uploadTrace{}
	start := time.Now()
	reply := tracedUpload(c, cfg.Endpoints[1], project, fixtureID("blob", body), key, cfg.Incarnation, start.Unix()+30, body, tr)
	elapsed := time.Since(start)
	q.recordProbe(laneTransfer{"upload", start.UnixNano(), elapsed, len(body), len(reply.body), reply.status})
	if reply.err == nil || !strings.Contains(reply.err.Error(), "local error: tls: bad record MAC") || reply.status != 0 || !tr.reused.Load() || !tr.written.Load() || tr.response.Load() || elapsed < 5*time.Second || elapsed > 7*time.Second {
		t.Fatal("missed reply deadline probe", tr, reply.status, reply.err, elapsed)
	}
	state, err := resolveFixtureUpload(cfg, cfg.Endpoints[0], project, key, body, q.recordProbe)
	if err != nil || state != "committed" {
		t.Fatal("unresolved delayed upload", state, err)
	}
	t.Logf("deadline probe HTTP 0 %s elapsed %s peer receipt committed bytes %d error %v", tr, elapsed, len(body), reply.err)
}
