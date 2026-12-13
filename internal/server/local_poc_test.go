// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

func localPOCCommands() []wire.Command {
	f, c, p := workflowInput()
	commands := []wire.Command{c}
	claim := c
	claim.Action = "claim"
	claim.TaskID = &p.InitialTask.ID
	claim.ExpectedVersion = 1
	claim.Payload = json.RawMessage(`{}`)
	commands = append(commands, claim)
	checkpoint := claim
	checkpoint.Action = "checkpoint"
	checkpoint.WorkerEpoch = 1
	checkpoint.Payload = json.RawMessage(`{"context":{"step":"ready"}}`)
	commands = append(commands, checkpoint)
	commands = append(commands, f.c)
	inspect := c
	inspect.Action = "inspect"
	inspect.Payload, _ = source.Canonical(workflowInspectPayload{ID: &p.InitialTask.ID, Kind: "task"})
	commands = append(commands, inspect, heartbeatCommand())
	base := strings.Repeat("a", 64)
	compose := c
	compose.Action = "compose"
	compose.ExpectedVersion = 1
	compose.BaseRevision = &base
	compose.Payload, _ = source.Canonical(governingSelection{
		Members: []string{strings.Repeat("b", 64)}, Manifest: strings.Repeat("c", 64),
	})
	evidence := compose
	evidence.Action = "publish-evidence"
	// Only framing is checked here. This placeholder cannot authenticate evidence.
	evidence.Payload, _ = source.Canonical(validation.Envelope{
		PayloadType: validation.PayloadType, Payload: []byte("{}"), Signature: make([]byte, ed25519.SignatureSize),
	})
	return append(commands, compose, evidence)
}
func localPOCRequest(c wire.Command) *http.Request {
	body, _ := source.Canonical(c)
	r := commandRequest(body)
	// A nil placeholder meets only the router's presence check. It is no actual
	// certificate and must never be dereferenced by these pre-DB rejection cases.
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{nil}}
	return r
}
func TestWorkflowParserPreservesFirstWorkCommands(t *testing.T) {
	commands := localPOCCommands()
	if len(commands) != 8 {
		t.Fatal("fixture action count")
	}
	for _, c := range commands {
		t.Run(c.Action, func(t *testing.T) {
			body, _ := source.Canonical(c)
			expected, parseErr := wire.Parse(body)
			got, err := parseWorkflowCommand(localPOCRequest(c))
			if parseErr != nil || err != nil || got.Action != c.Action || commandDigest(strings.Repeat("d", 32), strings.Repeat("1", 32), got) != commandDigest(strings.Repeat("d", 32), strings.Repeat("1", 32), expected) {
				t.Fatal("workflow parser changed caller command identity", err)
			}
		})
	}
}
func TestLocalPOCRejectsOtherActionsBeforeDatabase(t *testing.T) {
	allowed := map[string]bool{"create-objective": true, "claim": true, "checkpoint": true, "publish-revision": true, "inspect": true, "heartbeat": true, "compose": true, "publish-evidence": true}
	actions := append(append([]string{}, wire.Actions...), workerEnqueueAction, workerExecuteAction, workerArtifactAction, "provider:apply", "project:authority", "server:projects:create", "foreign-action")
	for _, action := range actions {
		if allowed[action] {
			continue
		}
		t.Run(action, func(t *testing.T) {
			c := heartbeatCommand()
			c.Action = action
			r := localPOCRequest(c)
			_, err := parseWorkflowCommand(r)
			revisionFault(t, err, "unsupported-action")
			w := httptest.NewRecorder()
			s := newServer(nil, "unused")
			s.LocalPOCHandler().ServeHTTP(w, localPOCRequest(c))
			if w.Code != 405 || !strings.Contains(w.Body.String(), "unsupported-action") || s.active != 0 || len(s.projects) != 0 {
				t.Fatal("POC action reached DB or leaked admission", w.Code)
			}
		})
	}
}

func TestFirstWorkflowRejectsValidWorkerEnqueueBeforeDatabase(t *testing.T) {
	_, enqueue, _, _, _ := enqueueInput()
	if _, err := workflowEnvelope(enqueue); err != nil {
		t.Fatal("invalid internal worker fixture", err)
	}
	_, err := parseWorkflowCommand(localPOCRequest(enqueue))
	revisionFault(t, err, "unsupported-action")
	s := newServer(nil, "unused")
	staged := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveHTTP(w, r, s.workflow)
	})
	for name, handler := range map[string]http.Handler{
		"production": s, "staged": staged, "local-poc": s.LocalPOCHandler(), "installed": s.LocalDeploymentHandler(),
	} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, localPOCRequest(enqueue))
			if w.Code != http.StatusMethodNotAllowed || !strings.Contains(w.Body.String(), "unsupported-action") || s.active != 0 || len(s.projects) != 0 {
				t.Fatalf("worker enqueue reached the wrong boundary or leaked admission: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestLocalPOCDefaultHandlerStillHoldsWorkflow(t *testing.T) {
	for _, c := range localPOCCommands() {
		if c.Action == "heartbeat" {
			if _, err := parseCommand(localPOCRequest(c)); err != nil {
				t.Fatal("default heartbeat changed", err)
			}
			continue
		}
		t.Run(c.Action, func(t *testing.T) {
			w := httptest.NewRecorder()
			newServer(nil, "unused").ServeHTTP(w, localPOCRequest(c))
			if w.Code != 405 || !strings.Contains(w.Body.String(), "unsupported-action") {
				t.Fatal("default production workflow activated", w.Code)
			}
		})
	}
}
func TestLocalPOCHandlerRetainsProtocolAndParentDeadline(t *testing.T) {
	c := heartbeatCommand()
	c.Action = workerEnqueueAction
	for _, which := range []string{"plaintext", "old-tls", "admin-route"} {
		t.Run(which, func(t *testing.T) {
			r := localPOCRequest(c)
			status := 401
			switch which {
			case "plaintext":
				r.TLS = nil
			case "old-tls":
				r.TLS.Version = tls.VersionTLS12
			case "admin-route":
				r.URL.Path = "/v1/admin/projects"
				status = 404
			}
			w := httptest.NewRecorder()
			newServer(nil, "unused").LocalPOCHandler().ServeHTTP(w, r)
			if w.Code != status {
				t.Fatal("POC bypassed existing protocol/route guard", w.Code)
			}
		})
	}
	deadline := time.Now().Add(time.Second)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	r := localPOCRequest(c).WithContext(ctx)
	w := httptest.NewRecorder()
	called := false
	newServer(nil, "unused").serveHTTP(w, r, func(got context.Context, _ *http.Request, _ string) ([]byte, string, bool, error) {
		called = true
		d, ok := got.Deadline()
		if !ok || !d.Equal(deadline) {
			t.Fatal("request widened POC/parent deadline")
		}
		return nil, "", false, fault(405, "unsupported-action")
	})
	if !called || w.Code != 405 {
		t.Fatal("existing bounded HTTP dispatcher not used")
	}
}
func TestLocalPOCParserKeepsEnvelopeValidation(t *testing.T) {
	c := localPOCCommands()[1]
	c.TaskID = nil
	_, err := parseWorkflowCommand(localPOCRequest(c))
	revisionFault(t, err, "invalid-envelope")
	r := localPOCRequest(heartbeatCommand())
	r.Header.Set("Content-Type", "application/octet-stream")
	_, err = parseWorkflowCommand(r)
	revisionFault(t, err, "invalid-envelope")
}
