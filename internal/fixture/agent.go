// SPDX-License-Identifier: BSD-3-Clause
// Package fixture implements deterministic proposal and independent verifier
// clients of the real machine contract. Proposal clients cannot grant acceptance.
package fixture

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
	"github.com/gonz0w/codevium/internal/transport"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

func request(action, objective string, payload any, now time.Time) (wire.Command, error) {
	id, e := source.NewID()
	if e != nil {
		return wire.Command{}, e
	}
	b, e := source.Canonical(payload)
	return wire.Command{Action: action, ObjectiveID: &objective, Payload: b, RequestID: id, Schema: "codevium.commands/v1", ExpiresUnix: now.Unix() + 60}, e
}
func Run(ctx context.Context, client *transport.Client, objective, taskID string) (store.Task, error) {
	return RunWithClock(ctx, client, objective, taskID, time.Now)
}

func RunWithClock(ctx context.Context, client *transport.Client, objective, taskID string, clock func() time.Time) (store.Task, error) {
	inspect, e := request("inspect", objective, struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{&taskID, "task", 0}, clock())
	if e != nil {
		return store.Task{}, e
	}
	response, e := client.Do(ctx, inspect)
	if e != nil {
		return store.Task{}, e
	}
	var task store.Task
	if e = json.Unmarshal(response.Data, &task); e != nil {
		return task, e
	}
	if task.State == "complete" {
		return task, nil
	}
	incarnation := response.Incarnation
	mutate := func(action string, payload any) (wire.Response, error) {
		command, e := request(action, objective, payload, clock())
		if e != nil {
			return wire.Response{}, e
		}
		command.TaskID = &task.ID
		command.BaseRevision = task.SourceRevision
		command.ExpectedVersion = task.Version
		command.WorkerEpoch = task.OwnerEpoch
		command.Incarnation = &incarnation
		response, e := client.Do(ctx, command)
		if e == nil {
			task.Version = response.Versions.Task
		}
		return response, e
	}
	response, e = mutate("claim", struct{}{})
	if e != nil {
		return task, e
	}
	if e = json.Unmarshal(response.Data, &task); e != nil {
		return task, e
	}
	response, e = mutate("checkpoint", struct {
		Context json.RawMessage `json:"context"`
	}{json.RawMessage(`{"phase":"prepare-source-proposal","schema":"codevium.fixture-context/v1"}`)})
	if e != nil {
		return task, e
	}
	if e = json.Unmarshal(response.Data, &task); e != nil {
		return task, e
	}
	if task.SourceRevision == nil {
		return task, errors.New("fixture baseline missing")
	}
	inspect, e = request("inspect", objective, struct {
		ID     *string `json:"id"`
		Kind   string  `json:"kind"`
		Offset int     `json:"offset"`
	}{task.SourceRevision, "revision", 0}, clock())
	if e != nil {
		return task, e
	}
	response, e = client.Do(ctx, inspect)
	if e != nil {
		return task, e
	}
	var baseline struct {
		Revision source.Revision `json:"revision"`
		Tree     source.Tree     `json:"tree"`
	}
	if e = json.Unmarshal(response.Data, &baseline); e != nil {
		return task, e
	}
	governed := len(baseline.Tree) != 0
	workload := false
	if governed {
		expected, _ := validation.Variant(false, false, false, false)
		a, _ := source.ObjectID("tree", expected)
		b, _ := source.ObjectID("tree", baseline.Tree)
		if a != b {
			expected, _ = validation.WorkloadVariant(0, false)
			a, _ = source.ObjectID("tree", expected)
			if a != b {
				return task, errors.New("unknown governed fixture baseline")
			}
			workload = true
		}
	}
	upload := func(b []byte) (string, error) {
		id := source.ID("blob", b)
		if len(b) == 0 {
			_, e := mutate("put-blob", store.Chunk{BlobID: id, Bytes: []byte{}, Final: true})
			return id, e
		}
		for offset := 0; offset < len(b); {
			end := min(offset+32768, len(b))
			if _, e := mutate("put-blob", store.Chunk{BlobID: id, Bytes: b[offset:end], Final: end == len(b), Offset: offset, TotalBytes: len(b)}); e != nil {
				return "", e
			}
			offset = end
		}
		return id, nil
	}
	content := []byte("source-only deterministic " + task.Checkpoint.Role + " proposal\n")
	blob := ""
	if !governed {
		blob, e = upload(content)
		if e != nil {
			return task, e
		}
	}
	tree := source.Tree{{Blob: &blob, Kind: "file", Mode: 0644, Path: task.Checkpoint.Role + ".txt"}}
	if governed {
		var all map[string][]byte
		if workload {
			mask := uint8(0)
			if task.Checkpoint.Role == "repair" {
				mask = 255
			} else {
				for i, role := range validation.WorkloadRoles() {
					if role == task.Checkpoint.Role {
						mask = 1 << i
					}
				}
				if mask == 0 {
					return task, errors.New("unknown workload fixture role")
				}
			}
			tree, all = validation.WorkloadVariant(mask, task.Checkpoint.Role == "repair")
		} else {
			switch task.Checkpoint.Role {
			case "expiration":
				tree, _ = validation.Variant(true, false, false, false)
			case "cache":
				tree, _ = validation.Variant(false, true, false, false)
			case "status":
				tree, _ = validation.Variant(false, false, true, false)
			case "repair":
				tree, _ = validation.Variant(true, true, true, true)
			default:
				return task, errors.New("unknown fixture role")
			}
			_, all = validation.Variant(task.Checkpoint.Role == "expiration" || task.Checkpoint.Role == "repair", task.Checkpoint.Role == "cache" || task.Checkpoint.Role == "repair", task.Checkpoint.Role == "status" || task.Checkpoint.Role == "repair", task.Checkpoint.Role == "repair")
		}
		before := baseline.Tree.Index()
		for _, entry := range tree {
			if prior, ok := before[entry.Path]; ok && source.Equal(prior, entry) {
				continue
			}
			if _, e = upload(all[*entry.Blob]); e != nil {
				return task, e
			}
		}
	}
	manifest, e := source.Canonical(tree)
	if e != nil {
		return task, e
	}
	manifestID, e := upload(manifest)
	if e != nil {
		return task, e
	}
	deps, e := source.NewDependencies(baseline.Tree, tree, nil, nil)
	if e != nil {
		return task, e
	}
	depBytes, e := source.Canonical(deps)
	if e != nil {
		return task, e
	}
	depsID, e := upload(depBytes)
	if e != nil {
		return task, e
	}
	treeID, e := source.ObjectID("tree", tree)
	if e != nil {
		return task, e
	}
	change, e := source.NewID()
	if e != nil {
		return task, e
	}
	response, e = mutate("publish-revision", struct {
		ChangeID         string  `json:"change_id"`
		DependenciesBlob string  `json:"dependencies_blob"`
		Intent           string  `json:"intent"`
		ManifestBlob     string  `json:"manifest_blob"`
		ParentID         *string `json:"parent_id"`
		TreeID           string  `json:"tree_id"`
	}{change, depsID, "deterministic " + task.Checkpoint.Role + " proposal", manifestID, task.SourceRevision, treeID})
	if e != nil {
		return task, e
	}
	var published store.Published
	if e = json.Unmarshal(response.Data, &published); e != nil {
		return task, e
	}
	response, e = mutate("publish-candidate", struct {
		RevisionID string `json:"revision_id"`
	}{published.RevisionID})
	if e != nil {
		return task, e
	}
	e = json.Unmarshal(response.Data, &task)
	return task, e
}
