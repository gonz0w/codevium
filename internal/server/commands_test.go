// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func heartbeatCommand() wire.Command {
	task, inc := strings.Repeat("a", 32), strings.Repeat("b", 64)
	return wire.Command{Action: "heartbeat", ExpiresUnix: 1900000000, Incarnation: &inc, Payload: json.RawMessage(`{}`), RequestID: strings.Repeat("c", 32), Schema: "codevium.commands/v1", TaskID: &task, WorkerEpoch: 1}
}
func commandRequest(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "https://localhost/v1/projects/"+strings.Repeat("d", 32)+"/commands", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	return r
}
func TestHeartbeatEnvelopeRejectsAliasesAndCausalFields(t *testing.T) {
	original := heartbeatCommand()
	body, _ := source.Canonical(original)
	c, e := parseCommand(commandRequest(body))
	if e != nil || c.Action != "heartbeat" {
		t.Fatal("valid heartbeat rejected", e)
	}
	for name, change := range map[string]func(*wire.Command){
		"missing-task":        func(c *wire.Command) { c.TaskID = nil },
		"missing-incarnation": func(c *wire.Command) { c.Incarnation = nil },
		"missing-owner-epoch": func(c *wire.Command) { c.WorkerEpoch = 0 },
		"version":             func(c *wire.Command) { c.ExpectedVersion = 1 },
		"objective":           func(c *wire.Command) { c.ObjectiveID = c.TaskID },
		"base":                func(c *wire.Command) { c.BaseRevision = c.Incarnation },
		"payload":             func(c *wire.Command) { c.Payload = json.RawMessage(`{"lease":90}`) },
		"null-payload":        func(c *wire.Command) { c.Payload = json.RawMessage(`null`) },
	} {
		t.Run(name, func(t *testing.T) {
			c := original
			change(&c)
			b, _ := source.Canonical(c)
			if _, e := parseCommand(commandRequest(b)); e == nil {
				t.Fatal("invalid heartbeat accepted")
			}
		})
	}
	for _, b := range [][]byte{
		bytes.Replace(body, []byte(`"worker_epoch":1`), []byte(`"worker_epoch":1.0`), 1),
		bytes.Replace(body, []byte(`"worker_epoch":1`), []byte(`"worker_epoch":1,"worker_epoch":1`), 1),
		bytes.Replace(body, []byte(`"task_id"`), []byte(`"TASK_ID"`), 1),
		bytes.Replace(body, []byte(`"base_revision":null,`), nil, 1),
		append(append([]byte{}, body...), []byte(` {}`)...),
	} {
		if _, e := parseCommand(commandRequest(b)); e == nil {
			t.Fatal("alias or ambiguous JSON accepted")
		}
	}
	for _, action := range append(append([]string{}, wire.Actions...), "foreign-action") {
		switch action {
		case "create-objective", "claim", "checkpoint", "publish-revision", "inspect":
			continue // Covered with valid workflow envelopes in TestFirstWorkProductionCommands.
		}
		c := original
		c.Action = action
		b, _ := source.Canonical(c)
		var f *wire.Fault
		if _, e := parseCommand(commandRequest(b)); !errors.As(e, &f) || f.Status != 405 || f.Category != "unsupported-action" {
			t.Fatal("unimplemented command not explicitly rejected", action, e)
		}
	}
}
func TestCommandBodyBoundsAndMediaType(t *testing.T) {
	body, _ := source.Canonical(heartbeatCommand())
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Header.Del("Content-Type") },
		func(r *http.Request) { r.Header.Add("Content-Type", "application/json") },
		func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") },
	} {
		r := commandRequest(body)
		change(r)
		if _, e := parseCommand(r); e == nil {
			t.Fatal("ambiguous media accepted")
		}
	}
	for _, length := range []int64{-1, wire.MaxCommand + 1} {
		r := commandRequest(bytes.Repeat([]byte(" "), wire.MaxCommand+1))
		r.ContentLength = length
		var f *wire.Fault
		if _, e := parseCommand(r); !errors.As(e, &f) || f.Status != 413 {
			t.Fatal("unbounded metadata accepted", e)
		}
	}
}
func TestCommandDigestBindsFullSemanticIdentity(t *testing.T) {
	c := heartbeatCommand()
	project, actor := strings.Repeat("1", 32), strings.Repeat("2", 32)
	baseline := commandDigest(project, actor, c)
	b, _ := source.Canonical(c)
	var decoded wire.Command
	if wire.Decode(append([]byte(" \n"), b...), &decoded) != nil || commandDigest(project, actor, decoded) != baseline {
		t.Fatal("JSON formatting changed command identity")
	}
	if commandDigest(actor, actor, c) == baseline || commandDigest(project, project, c) == baseline {
		t.Fatal("project or principal omitted")
	}
	for name, change := range map[string]func(*wire.Command){
		"key":         func(c *wire.Command) { c.RequestID = project },
		"expiry":      func(c *wire.Command) { c.ExpiresUnix++ },
		"incarnation": func(c *wire.Command) { id := strings.Repeat("f", 64); c.Incarnation = &id },
		"task":        func(c *wire.Command) { c.TaskID = &project },
		"owner":       func(c *wire.Command) { c.WorkerEpoch++ },
		"action":      func(c *wire.Command) { c.Action = "checkpoint" },
		"version":     func(c *wire.Command) { c.ExpectedVersion++ },
		"payload":     func(c *wire.Command) { c.Payload = json.RawMessage(`{"context":{}}`) },
	} {
		changed := c
		change(&changed)
		if commandDigest(project, actor, changed) == baseline {
			t.Fatal("digest omitted", name)
		}
	}
}
func TestHeartbeatReceiptRequiresTypedTaskAndVersion(t *testing.T) {
	c := heartbeatCommand()
	response, _ := wire.Reply(c, *c.Incarnation, wire.Versions{Task: 4}, heartbeatResult{*c.TaskID, 1, 1900000030})
	encode := func() []byte { body, _ := source.Canonical(response); return body }
	if !validCommandReceipt("heartbeat", encode(), 200, c.RequestID) {
		t.Fatal("valid receipt rejected")
	}
	if validCommandReceipt("heartbeat", encode(), 200, strings.Repeat("e", 32)) || validCommandReceipt("foreign", encode(), 200, c.RequestID) || validCommandReceipt("heartbeat", encode(), 503, c.RequestID) {
		t.Fatal("receipt identity/status not checked")
	}
	response.Versions.Task = 0
	if validCommandReceipt("heartbeat", encode(), 200, c.RequestID) {
		t.Fatal("missing task version accepted")
	}
	response.Versions.Task = 4
	response.Data = json.RawMessage(`{"task_id":"foreign","owner_epoch":1,"lease_until_unix":1900000030}`)
	if validCommandReceipt("heartbeat", encode(), 200, c.RequestID) {
		t.Fatal("invalid task identity accepted")
	}
}
func TestCommandsRejectNoncanonicalRoutesAndMethodsBeforeDatabase(t *testing.T) {
	project := strings.Repeat("d", 32)
	for _, example := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/v1/projects/" + project + "/commands", 404},
		{"PUT", "/v1/projects/" + project + "/commands", 404},
		{"POST", "/v1/projects/" + project + "/commands/extra", 404},
		{"POST", "/v1/projects/" + project + "/commands?project=foreign", 404},
		{"POST", "/v1/projects/" + project + "/%63ommands", 400},
		{"POST", "/v1/projects/" + project + "/commands/", 404},
		{"POST", "/v1/projects/" + project + "/content/" + strings.Repeat("b", 64), 404},
	} {
		r := httptest.NewRequest(example.method, "https://localhost"+example.path, nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{}}}
		w := httptest.NewRecorder()
		newServer(nil, strings.Repeat("1", 32)).ServeHTTP(w, r)
		if w.Code != example.status {
			t.Fatalf("%s %s: %d", example.method, example.path, w.Code)
		}
	}
}

// This is the regression for the retained native attempt's primary failure:
// a two-second lock hold exceeded the existing one-second lock timeout. The
// fixture's deadline scheduler must leave margin, including at second rollover.
func TestHeartbeatExpiryWindowFitsExistingSQLLockBudget(t *testing.T) {
	base := time.Unix(1900000000, 0)
	for _, example := range []struct {
		fraction time.Duration
		wait     time.Duration
		ready    bool
	}{
		{0, 500 * time.Millisecond, false},
		{499 * time.Millisecond, time.Millisecond, false},
		{500 * time.Millisecond, 0, true},
		{650 * time.Millisecond, 0, true},
		{750 * time.Millisecond, 0, true},
		{751 * time.Millisecond, 749 * time.Millisecond, false},
		{999 * time.Millisecond, 501 * time.Millisecond, false},
	} {
		now := base.Add(example.fraction)
		expires, wait := heartbeatExpiryWindow(now)
		if wait != example.wait || (expires != 0) != example.ready {
			t.Fatalf("fraction=%s expiry=%d wait=%s", example.fraction, expires, wait)
		}
		if example.ready {
			remaining := time.Unix(expires, 0).Sub(now)
			if remaining < 250*time.Millisecond || remaining > 500*time.Millisecond {
				t.Fatal("fixture deadline exceeds lock budget margin", remaining)
			}
		} else {
			nextExpiry, nextWait := heartbeatExpiryWindow(now.Add(wait))
			if nextExpiry == 0 || nextWait != 0 {
				t.Fatal("pause did not reach a fresh deadline window", example.fraction)
			}
		}
	}
}
