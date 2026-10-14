// SPDX-License-Identifier: BSD-3-Clause
package statecontracts

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
)

type command struct {
	Schema, ID, Objective, Task, Action, Payload, Child, ChildAgent, BaseRevision, Revision string
	Epoch, Version, Expires                                                                 int
}

type taskState struct {
	Owner, Parent, Checkpoint, SourceRevision, Candidate, Evidence string
	Epoch, Version, Deadline                                       int
	Cancelled                                                      bool
}

type replay struct {
	Digest   string
	Response response
}
type response struct {
	Category, Checkpoint, Candidate, Evidence string
	Epoch, Version                            int
	Schema                                    string
	Capabilities                              []string
}
type protocolState struct {
	Tasks  map[string]taskState
	Grants map[string]string
	Seen   map[string]replay
}
type protocol struct {
	mu    sync.Mutex
	File  string
	Now   int
	Keys  map[string]ed25519.PublicKey
	State protocolState
}

func newProtocol(t *testing.T, file string) *protocol {
	t.Helper()
	p := &protocol{File: file, Now: 1, Keys: map[string]ed25519.PublicKey{}}
	for _, agent := range []string{"agent-A", "agent-B", "agent-C"} {
		p.Keys[agent] = syntheticKey(agent).Public().(ed25519.PublicKey)
	}
	p.State = protocolState{map[string]taskState{"task": {Owner: "agent-A", SourceRevision: "source-v1", Epoch: 1, Version: 1, Deadline: 5}},
		map[string]string{"agent-A": "objective/task", "agent-B": "objective/task"}, map[string]replay{}}
	data, err := os.ReadFile(file)
	if err == nil {
		if err := json.Unmarshal(data, &p.State); err != nil {
			t.Fatal(err)
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return p
}

func within(parent, child string) bool {
	return parent != "" && path.Clean(child) == child && !strings.HasPrefix(child, "/") &&
		(child == parent || strings.HasPrefix(child, parent+"/"))
}

// Reject duplicate keys before decoding the fixed envelope schema.
func uniqueJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if token == json.Delim('{') {
			seen := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || seen[name] {
					return errors.New("duplicate or invalid key")
				}
				seen[name] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
		} else if token == json.Delim('[') {
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
		}
		return err
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON input")
	}
	return nil
}

func (p *protocol) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	fail := func(status int, category string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(response{Category: category})
	}
	if request.Method != "POST" || request.URL.Path != "/v1/commands" {
		fail(400, "unsupported-endpoint")
		return
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, 4097))
	if err != nil || len(body) > 4096 {
		fail(400, "invalid-envelope")
		return
	}
	agent := request.Header.Get("X-Agent-Key")
	key, exists := p.Keys[agent]
	signature, err := base64.StdEncoding.DecodeString(request.Header.Get("X-Agent-Signature"))
	if !exists || err != nil || !ed25519.Verify(key, append([]byte("POST /v1/commands\x00"), body...), signature) {
		fail(401, "identity-rejected")
		return
	}
	var c command
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(body, &fields)
	allowed := map[string]bool{"Schema": true, "ID": true, "Objective": true, "Task": true, "Action": true, "Payload": true, "Child": true, "ChildAgent": true, "BaseRevision": true, "Revision": true, "Epoch": true, "Version": true, "Expires": true}
	for name := range fields {
		if !allowed[name] {
			fail(400, "invalid-envelope")
			return
		}
	}
	if uniqueJSON(body) != nil || decoder.Decode(&c) != nil || c.Schema != "commands/v1" || c.ID == "" || c.Expires <= p.Now || c.Objective != "objective" {
		fail(400, "invalid-envelope")
		return
	}
	if !within(p.State.Grants[agent], c.Objective+"/"+c.Task) {
		fail(403, "scope-rejected")
		return
	}
	replayKey := agent + "/" + c.ID
	if old, exists := p.State.Seen[replayKey]; exists {
		if old.Digest != identity(c) {
			fail(409, "request-reused")
		} else {
			_ = json.NewEncoder(w).Encode(old.Response)
		}
		return
	}
	var state protocolState
	encoded, _ := json.Marshal(p.State)
	_ = json.Unmarshal(encoded, &state) // isolate candidate mutation from authoritative memory
	task, exists := state.Tasks[c.Task]
	if !exists {
		fail(404, "unknown-task")
		return
	}
	if c.Action == "discover" {
		_ = json.NewEncoder(w).Encode(response{Schema: "commands/v1", Capabilities: []string{
			"discover", "get", "claim", "checkpoint", "publish-candidate", "publish-evidence", "delegate", "cancel",
		}})
		return
	}
	if c.Action == "get" {
		_ = json.NewEncoder(w).Encode(response{Checkpoint: task.Checkpoint, Candidate: task.Candidate, Evidence: task.Evidence, Epoch: task.Epoch, Version: task.Version})
		return
	}
	if task.Version != c.Version {
		fail(409, "stale-version")
		return
	}
	for current := c.Task; current != ""; current = state.Tasks[current].Parent {
		if state.Tasks[current].Cancelled && c.Action != "get" {
			fail(403, "cancelled")
			return
		}
	}
	if c.Action == "claim" {
		if p.Now < task.Deadline {
			fail(409, "lease-live")
			return
		}
		task.Owner, task.Epoch, task.Deadline = agent, task.Epoch+1, p.Now+5
	} else if task.Owner != agent || task.Epoch != c.Epoch || p.Now >= task.Deadline {
		fail(409, "stale-owner")
		return
	} else {
		switch c.Action {
		case "checkpoint":
			task.Checkpoint = c.Payload
		case "publish-candidate", "publish-evidence":
			if c.BaseRevision != task.SourceRevision || c.Revision == "" {
				fail(409, "stale-source-or-missing-revision")
				return
			}
			if c.Action == "publish-candidate" {
				task.Candidate = c.Revision
			} else {
				task.Evidence = c.Revision
			}
		case "cancel":
			task.Cancelled = true
		case "delegate":
			if c.Child == c.Task || !within("objective/"+c.Task, "objective/"+c.Child) || c.ChildAgent == agent {
				fail(403, "delegation-rejected")
				return
			}
			if _, trusted := p.Keys[c.ChildAgent]; !trusted {
				fail(401, "identity-rejected")
				return
			}
			if state.Grants[c.ChildAgent] != "" {
				fail(409, "grant-exists")
				return
			}
			if _, exists := state.Tasks[c.Child]; exists {
				fail(409, "task-exists")
				return
			}
			state.Grants[c.ChildAgent] = "objective/" + c.Child
			state.Tasks[c.Child] = taskState{Owner: c.ChildAgent, Parent: c.Task, SourceRevision: task.SourceRevision, Epoch: 1, Version: 1, Deadline: task.Deadline}
		default:
			fail(400, "unsupported-command")
			return
		}
	}
	task.Version++
	state.Tasks[c.Task] = task
	result := response{Checkpoint: task.Checkpoint, Epoch: task.Epoch, Version: task.Version}
	state.Seen[replayKey] = replay{identity(c), result}
	encoded, _ = json.Marshal(state)
	if err := os.WriteFile(p.File+".new", encoded, 0o600); err != nil {
		fail(500, "persistence-failed")
		return
	}
	if err := os.Rename(p.File+".new", p.File); err != nil {
		fail(500, "persistence-failed")
		return
	}
	p.State = state
	_ = json.NewEncoder(w).Encode(result)
}

func sendRaw(p *protocol, agent string, body []byte, key ed25519.PrivateKey) *httptest.ResponseRecorder {
	request := httptest.NewRequest("POST", "/v1/commands", bytes.NewReader(body))
	request.Header.Set("X-Agent-Key", agent)
	signature := ed25519.Sign(key, append([]byte("POST /v1/commands\x00"), body...))
	request.Header.Set("X-Agent-Signature", base64.StdEncoding.EncodeToString(signature))
	result := httptest.NewRecorder()
	p.ServeHTTP(result, request)
	return result
}

func send(p *protocol, agent string, c command) *httptest.ResponseRecorder {
	body, _ := json.Marshal(c)
	return sendRaw(p, agent, body, syntheticKey(agent))
}

func baseCommand(id, action string, version, epoch int) command {
	return command{Schema: "commands/v1", ID: id, Objective: "objective", Task: "task", Action: action, Version: version, Epoch: epoch, Expires: 20}
}

func TestAgentProfilesDiscoverSameContractWithoutEffectAuthority(t *testing.T) {
	// Placement and model are client metadata, absent from the authority schema.
	profiles := []struct{ Agent, Placement, Model string }{
		{"agent-A", "local", "model-one"}, {"agent-B", "cloud", "model-two"},
	}
	file := t.TempDir() + "/protocol.json"
	p := newProtocol(t, file)
	var contract response
	for i, profile := range profiles {
		t.Run(profile.Placement, func(t *testing.T) {
			result := send(p, profile.Agent, baseCommand("discover", "discover", 0, 0))
			var found response
			if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &found) != nil || found.Schema != "commands/v1" || len(found.Capabilities) != 8 {
				t.Fatal("client could not discover the machine contract", result.Body.String())
			}
			if i == 0 {
				contract = found
			} else if identity(found) != identity(contract) {
				t.Fatal("placement or model changed the contract")
			}
			if result := send(p, profile.Agent, baseCommand("effect", "provider:mutate", 1, 1)); result.Code == 200 {
				t.Fatal("agent hosting granted provider effect authority")
			}
		})
	}
	c := baseCommand("local-checkpoint", "checkpoint", 1, 1)
	c.Payload = "source-v1; candidate-A; pending operation-A"
	if result := send(p, profiles[0].Agent, c); result.Code != 200 {
		t.Fatal(result.Body.String())
	}
	if result := send(p, profiles[1].Agent, baseCommand("premature", "checkpoint", 2, 1)); result.Code != 409 {
		t.Fatal("cloud placement bypassed task ownership")
	}
	p = newProtocol(t, file)
	p.Now = 5
	result := send(p, profiles[1].Agent, baseCommand("claim", "claim", 2, 0))
	var recovered response
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &recovered) != nil || recovered.Checkpoint != c.Payload || recovered.Epoch != 2 {
		t.Fatal("cloud-profile replacement required private session state", result.Body.String())
	}
	if result := send(p, profiles[1].Agent, baseCommand("cloud-checkpoint", "checkpoint", 3, 2)); result.Code != 200 {
		t.Fatal("cloud profile could not use the same mutation contract", result.Body.String())
	}
	if _, err := os.ReadFile(file); err != nil {
		t.Fatal("factory did not retain authoritative state", err)
	}
}

func TestAgentCheckpointReplacementAndReplay(t *testing.T) {
	file := t.TempDir() + "/protocol.json"
	p := newProtocol(t, file)
	c := baseCommand("checkpoint", "checkpoint", 1, 1)
	c.Payload = `{"candidate":"revision-A","read_set":{"contract":"v1"},"pending_operations":["operation-A"]}`
	if result := send(p, "agent-A", c); result.Code != 200 {
		t.Fatal(result.Body.String())
	}
	p = newProtocol(t, file)
	if result := send(p, "agent-A", c); result.Code != 200 || p.State.Tasks["task"].Version != 2 {
		t.Fatal("restart replay duplicated mutation")
	}
	c.Payload = "different checkpoint"
	if result := send(p, "agent-A", c); result.Code != 409 {
		t.Fatal("request identity changed payload")
	}
	p.Now = 5
	inspection := send(p, "agent-B", baseCommand("inspect", "get", 0, 0))
	var observed response
	if inspection.Code != 200 || json.Unmarshal(inspection.Body.Bytes(), &observed) != nil || observed.Version != 2 {
		t.Fatal("replacement could not discover current preconditions")
	}
	if result := send(p, "agent-B", baseCommand("claim", "claim", observed.Version, 0)); result.Code != 200 {
		t.Fatal(result.Body.String())
	}
	result := send(p, "agent-B", baseCommand("read", "get", 3, 2))
	var recovered response
	if result.Code != 200 || json.Unmarshal(result.Body.Bytes(), &recovered) != nil || !strings.Contains(recovered.Checkpoint, "operation-A") {
		t.Fatal("replacement lacked durable context", result.Body.String())
	}
	if result := send(p, "agent-A", baseCommand("stale", "checkpoint", 3, 1)); result.Code != 409 {
		t.Fatal("old owner published after replacement")
	}
	if result := send(p, "agent-B", baseCommand("cancel", "cancel", 3, 2)); result.Code != 200 || !strings.Contains(p.State.Tasks["task"].Checkpoint, "operation-A") {
		t.Fatal("cancellation lost unfinished effect context")
	}
}

func TestAgentDelegationAndParentCancellation(t *testing.T) {
	p := newProtocol(t, t.TempDir()+"/protocol.json")
	c := baseCommand("delegate", "delegate", 1, 1)
	c.Child, c.ChildAgent = "task/child", "agent-C"
	if result := send(p, "agent-A", c); result.Code != 200 {
		t.Fatal(result.Body.String())
	}
	if result := send(p, "agent-C", baseCommand("escape", "checkpoint", 2, 1)); result.Code != 403 {
		t.Fatal("child escaped into parent scope")
	}
	child := baseCommand("child-write", "checkpoint", 1, 1)
	child.Task = "task/child"
	child.Payload = "synthetic child checkpoint"
	if result := send(p, "agent-C", child); result.Code != 200 {
		t.Fatal(result.Body.String())
	}
	if result := send(p, "agent-A", baseCommand("cancel", "cancel", 2, 1)); result.Code != 200 {
		t.Fatal(result.Body.String())
	}
	child.ID, child.Version = "after-cancel", 2
	if result := send(p, "agent-C", child); result.Code != 403 {
		t.Fatal("cancelled parent still delegated mutation authority")
	}
}

func TestAgentRejectsImpersonationMalformedAndStaleRequests(t *testing.T) {
	p := newProtocol(t, t.TempDir()+"/protocol.json")
	c := baseCommand("forgery", "checkpoint", 1, 1)
	body, _ := json.Marshal(c)
	if result := sendRaw(p, "agent-A", body, syntheticKey("agent-B")); result.Code != 401 {
		t.Fatal("claimed agent name bypassed authentication")
	}
	for _, malformed := range []string{`{"Schema":"commands/v1","ID":"a","ID":"b"}`, `{"Schema":"commands/v1","ID":"a","id":"b"}`, `{"extra":true}`, `{}`} {
		if result := sendRaw(p, "agent-A", []byte(malformed), syntheticKey("agent-A")); result.Code != 400 {
			t.Fatal("malformed envelope accepted")
		}
	}
	c.Version = 0
	if result := send(p, "agent-A", c); result.Code != 409 {
		t.Fatal("stale revision precondition accepted")
	}
	c.Version, c.Expires = 1, 1
	if result := send(p, "agent-A", c); result.Code != 400 {
		t.Fatal("expired signed request accepted")
	}
	if within("objective/task", "objective/taskish") || within("objective/task", "objective/task/../other") {
		t.Fatal("scope prefix or traversal escaped")
	}
}

func TestAgentPersistenceFailureDoesNotPublishMemoryMutation(t *testing.T) {
	p := newProtocol(t, t.TempDir()+"/absent/protocol.json")
	c := baseCommand("checkpoint", "checkpoint", 1, 1)
	c.Payload = "must not publish"
	if result := send(p, "agent-A", c); result.Code != 500 || p.State.Tasks["task"].Version != 1 || len(p.State.Seen) != 0 {
		t.Fatal("failed persistence changed authoritative state")
	}
}

func TestAgentPublicationsBindOwnerAndSourceRevision(t *testing.T) {
	p := newProtocol(t, t.TempDir()+"/protocol.json")
	c := baseCommand("candidate", "publish-candidate", 1, 1)
	c.BaseRevision, c.Revision = "wrong-base", "candidate-A"
	if result := send(p, "agent-A", c); result.Code != 409 {
		t.Fatal("candidate publication ignored source precondition")
	}
	c.BaseRevision = "source-v1"
	if result := send(p, "agent-A", c); result.Code != 200 || p.State.Tasks["task"].Candidate != "candidate-A" {
		t.Fatal("candidate publication failed", result.Body.String())
	}
	c.ID, c.Action, c.Version, c.Revision = "evidence", "publish-evidence", 2, "attestation-A"
	if result := send(p, "agent-A", c); result.Code != 200 || p.State.Tasks["task"].Evidence != "attestation-A" {
		t.Fatal("evidence proposal publication failed", result.Body.String())
	}
	task := p.State.Tasks["task"]
	task.SourceRevision = "source-v2"
	p.State.Tasks["task"] = task
	c.ID, c.Version = "stale-evidence", 3
	if result := send(p, "agent-A", c); result.Code != 409 {
		t.Fatal("stale evidence publication accepted after source changed")
	}
}
