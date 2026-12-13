// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestFirstWorkProductionCommands(t *testing.T) {
	_, _, p := workflowInput()
	actions := map[string]bool{"heartbeat": true, "create-objective": true, "claim": true, "checkpoint": true, "publish-revision": true, "inspect": true}
	for _, c := range localPOCCommands() {
		if !actions[c.Action] {
			continue
		}
		delete(actions, c.Action)
		if c.Action == "publish-revision" {
			c.TaskID = &p.InitialTask.ID
			c.WorkerEpoch = 1
			c.ExpectedVersion = 3
		}
		t.Run(c.Action, func(t *testing.T) {
			body, err := source.Canonical(c)
			if err != nil {
				t.Fatal(err)
			}
			expected, err := wire.Parse(body)
			if err != nil {
				t.Fatal(err)
			}
			got, err := parseCommand(localPOCRequest(c))
			if err != nil || commandDigest("project", "actor", got) != commandDigest("project", "actor", expected) {
				t.Fatalf("command changed or was refused: %v", err)
			}
		})
	}
	if len(actions) != 0 {
		t.Fatal("missing cases", actions)
	}
}

func TestFirstWorkProductionRejectsPilotExtensions(t *testing.T) {
	f, create, p := workflowInput()
	base := strings.Repeat("a", 64)
	cases := map[string]wire.Command{"unowned-publication": f.c}
	withBase := create
	withBase.BaseRevision = &base
	cases["creation-base"] = withBase
	second := p.InitialTask
	second.ID = strings.Repeat("b", 32)
	p.SecondTask = &second
	pair := create
	pair.Payload, _ = source.Canonical(p)
	cases["second-task"] = pair
	for _, kind := range []string{"objective", "composition"} {
		inspect := create
		inspect.Action = "inspect"
		id := create.ObjectiveID
		if kind == "composition" {
			id = &base
		}
		inspect.Payload, _ = source.Canonical(workflowInspectPayload{Kind: kind, ID: id})
		cases["inspect-"+kind] = inspect
	}
	for _, c := range localPOCCommands() {
		if c.Action == "compose" || c.Action == "publish-evidence" {
			cases[c.Action] = c
		}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parseWorkflowCommand(localPOCRequest(c)); err != nil {
				t.Fatal("pilot input invalid", err)
			}
			s := newServer(nil, "unused")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, localPOCRequest(c))
			want := http.StatusBadRequest
			if c.Action == "compose" || c.Action == "publish-evidence" {
				want = http.StatusMethodNotAllowed
			}
			if w.Code != want || s.active != 0 || len(s.projects) != 0 {
				t.Fatalf("got %d, want %d with released admission", w.Code, want)
			}
		})
	}
}

func TestFirstWorkPrincipalBoundary(t *testing.T) {
	allowed := map[string][]string{
		"controller": {"create-objective", "inspect"},
		"agent":      {"claim", "checkpoint", "publish-revision", "inspect", "heartbeat"},
		"runner":     {"heartbeat"},
		"verifier":   nil,
		"":           nil,
	}
	for class, actions := range allowed {
		for _, action := range []string{"create-objective", "claim", "checkpoint", "inspect", "publish-revision", "heartbeat", "compose", "publish-evidence", workerEnqueueAction, "unknown"} {
			if firstWorkPrincipal(action, class) != slices.Contains(actions, action) {
				t.Errorf("wrong admission for class %q action %q", class, action)
			}
		}
	}
}
