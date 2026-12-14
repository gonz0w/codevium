// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestCompactCheckpointAndProgressScope(t *testing.T) {
	c := wire.Command{Payload: []byte(`{"context":{},"summary":true}`)}
	if string(checkpointContext(c)) != "{}" {
		t.Fatal("opt-in summary")
	}
	for _, raw := range []string{`{"context":null,"summary":true}`, `{"context":{},"summary":false}`, `{"context":{},"Summary":true}`, `{"context":{},"summary":true,"grant":{}}`} {
		c.Payload = []byte(raw)
		if checkpointContext(c) != nil {
			t.Fatal("invalid checkpoint", raw)
		}
	}
	task, actor := turnID(1), turnID(2)
	r := wire.Response{Category: "ok", Schema: "codevium.responses/v1", RequestID: task, Versions: wire.Versions{Task: 2, Objective: 1}, Incarnation: strings.Repeat("f", 64),
		Data: fixtureJSON(taskSummary{strings.Repeat("a", 64), 1, &actor, 1, "owned", task, 2})}
	raw := fixtureJSON(r)
	if !validWorkflowReceipt("checkpoint", raw, 200, task) || validWorkflowReceipt("claim", raw, 200, task) {
		t.Fatal("compact receipt action")
	}
	r.Versions.Task++
	if validWorkflowReceipt("checkpoint", fixtureJSON(r), 200, task) {
		t.Fatal("stale version")
	}
	if validInspectionID("delivery-status", actor, task) || validInspectionID("history", actor, task) || validInspectionID("task-summary", r.Incarnation, task) {
		t.Fatal("wrong scope or ID")
	}
	for _, kind := range []string{"history", "delivery-status"} {
		scope := charter{Paths: []string{"."}}
		narrow := charter{Paths: []string{"private"}}
		for _, pair := range [][2]charter{{scope, narrow}, {narrow, scope}} {
			if _, err := inspectProgress(t.Context(), nil, session{grant: pair[0]}, workflowObjective{grant: pair[1]}, task, actor, workflowInspectPayload{Kind: kind, ID: &r.Incarnation}); err == nil {
				t.Fatal("progress exposed under narrow paths", kind)
			}
		}
	}
}

func TestInlineMetadataAndBoundedContent(t *testing.T) {
	f := publicationInput()
	actor := turnID(3)
	cmd := f.c
	in := inlineRevision{turnID(4), f.dependencies, "new source", f.manifest, nil, f.treeID}
	cmd.Payload = fixtureJSON(in)
	if _, _, err := revisionCommand(cmd); err == nil {
		t.Fatal("inline publication without task")
	}
	cmd.TaskID = &actor
	cmd.WorkerEpoch = 1
	cmd.ExpectedVersion = 1
	parsed, p, err := revisionCommand(cmd)
	if err != nil || p.ManifestBlob != fixtureID("blob", f.manifest) {
		t.Fatal("manifest identity", err)
	}
	if _, err = prepareRevisionMetadata(parsed, f.manifest, f.dependencies, nil, nil); err != nil {
		t.Fatal(err)
	}
	in.TreeID = strings.Repeat("1", 64)
	cmd.Payload = fixtureJSON(in)
	if _, _, err = revisionCommand(cmd); err == nil {
		t.Fatal("wrong tree hash")
	}
	data := []byte("file")
	id := fixtureID("blob", data)
	tree := source.Tree{{Path: "a", Kind: "file", Mode: 0644, Blob: &id}, {Path: "b", Kind: "file", Mode: 0644, Blob: &id}}
	for _, test := range []struct {
		size  int32
		body  []byte
		valid bool
	}{{4, data, true}, {4, []byte("evil"), false}, {inlineTreeBytes/2 + 1, nil, false}} {
		steps := []revisionSQL{{kind: "rows", fragment: "project_id=$1", rows: [][]any{{id, test.size}}}}
		if test.body != nil {
			steps = append(steps, revisionSQL{kind: "rows", fragment: "b.project_id=$1", rows: [][]any{{id, test.body}}})
		}
		tx := &revisionTx{t: t, project: f.project, steps: steps}
		blobs := map[string][]byte{"unused": data}
		err = verifyInlineTree(t.Context(), tx, f.project, tree, blobs)
		if err == nil {
			if len(blobs) != 1 {
				t.Fatal("unused parent retained")
			}
			err = verifyInlineTree(t.Context(), tx, f.project, tree, blobs)
		}
		if (err == nil) != test.valid || len(tx.steps) != 0 {
			t.Fatal("repeated blob charge or hash", err)
		}
	}
}

func TestLeasedRepository(t *testing.T) {
	h := initialHistory()
	if len(h.tree) != 128 || len(h.entries) != 100 || h.tree.ValidateServer(h.blobs) != nil {
		t.Fatal("repository dimensions")
	}
	for i, r := range h.entries {
		var decoded source.Revision
		body := h.revisions[99-i]
		if json.Unmarshal(body, &decoded) != nil || fixtureID("revision", body) != r.Revision || fixtureID("tree", h.trees[r.Tree]) != r.Tree || i < 99 && (len(decoded.Dependencies.Writes) != 2 || decoded.ParentID == nil || *decoded.ParentID != h.entries[i+1].Revision) {
			t.Fatal("invalid history", i)
		}
	}
	for _, entry := range h.tree {
		if len(h.blobs[*entry.Blob]) != 8192 {
			t.Fatal("file size", entry.Path)
		}
	}
}
