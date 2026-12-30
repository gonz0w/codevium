// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/gonz0w/codevium/internal/localrelease"
	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/validation"
	"github.com/gonz0w/codevium/internal/wire"
)

type consoleDetail struct {
	Objective, State, Baseline, Revision string
	Receipt, Verdict, Evidence, Repair   string
	Next, Notice                         string
	Members                              []string
	Version                              int64
	Tasks                                []consoleTask
	Changes                              []consoleChange
	Failures                             []string
}
type consoleTask struct {
	ID         string `json:"task_id"`
	Objective  string `json:"objective_id"`
	Base       string `json:"source_revision"`
	State      string `json:"state"`
	Owner      string `json:"owner"`
	Epoch      int64  `json:"owner_epoch"`
	Version    int64  `json:"version"`
	Lease      int64  `json:"lease_until_unix"`
	Checkpoint struct {
		Role string `json:"role"`
	} `json:"checkpoint"`
	Hint string `json:"-"`
}
type consoleChange struct{ Kind, Path, Blob, Before string }

func observeConsole(ctx context.Context, s localSession, w localWork, receipt, revision, seed string) consoleDetail {
	status, err := inspectLocalObjective(ctx, s, w)
	if err != nil {
		return consoleDetail{Notice: "Work unavailable. Check access and the saved work file."}
	}
	d := consoleDetail{Objective: w.Objective, State: status.State, Version: status.Version, Baseline: w.Baseline}
	if status.AcceptedRevision != nil {
		revision = *status.AcceptedRevision
	}
	if receipt != "" {
		d.readReceipt(ctx, s, w, receipt, status)
	}
	if status.State == "ready" || status.State == "running" {
		ids := []string{w.TaskA}
		if w.TaskB != "" {
			ids = append(ids, w.TaskB)
		}
		if d.Repair != "" {
			ids = []string{d.Repair}
		}
		for _, id := range ids {
			r, err := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, map[string]any{"kind": "task", "id": id, "offset": 0})
			var t consoleTask
			if err != nil || r.Incarnation != s.incarnation || r.Versions.Objective != status.Version || json.Unmarshal(r.Data, &t) != nil ||
				t.ID != id || t.Objective != w.Objective || t.Base != w.Baseline || t.Version != r.Versions.Task || t.Version < 1 {
				d.Next = ""
				d.Notice = "Task data unavailable or stale. Refresh to check the current assignment."
				continue
			}
			if t.ID == d.Repair && t.State != "ready" {
				d.Next = ""
			}
			if t.State == "owned" && t.Lease <= time.Now().Unix() {
				t.Hint = "Expired · inspect task-status before claim --expired"
			}
			d.Tasks = append(d.Tasks, t)
		}
	}
	if revision != "" && status.State != "validating" {
		r, err := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, inspectRevision(revision))
		if err != nil || r.Incarnation != s.incarnation || r.Versions.Objective != status.Version || !d.readChanges(r.Data, revision) {
			d.Notice = "Revision details unavailable or stale. Refresh before using this observation."
		} else if seed != "" {
			prior, err := s.send(ctx, "inspect", seed, nil, nil, 0, 0, inspectRevision(w.Baseline))
			if err != nil || prior.Incarnation != s.incarnation || !d.compareBaseline(prior.Data, w.Tree) {
				d.Notice = "Baseline unavailable. Showing the revision write set only."
			}
		}
	}
	return d
}

// Show only the verified revision's path-level diff. Never render source
// contents, raw command bodies or unstructured agent progress.
type consoleRevision struct {
	Revision source.Revision `json:"revision"`
	Tree     source.Tree     `json:"tree"`
}

func (v *consoleRevision) decode(data []byte, id string) bool {
	if source.DecodeCanonical(data, v) != nil {
		return false
	}
	rid, err := source.ObjectID("revision", v.Revision)
	if err != nil || rid != id {
		return false
	}
	tree, err := source.ObjectID("tree", v.Tree)
	return err == nil && tree == v.Revision.TreeID
}
func (d *consoleDetail) compareBaseline(data []byte, tree string) bool {
	var v consoleRevision
	if !v.decode(data, d.Baseline) || v.Revision.TreeID != tree {
		return false
	}
	before := map[string]source.Entry{}
	for _, entry := range v.Tree {
		before[entry.Path] = entry
	}
	for i := range d.Changes {
		change := &d.Changes[i]
		prior, ok := before[change.Path]
		if !ok {
			change.Kind = "Added"
			continue
		}
		if prior.Blob != nil {
			change.Before = *prior.Blob
		}
		if change.Kind != "Removed" {
			change.Kind = "Modified"
		}
	}
	return true
}

func (d *consoleDetail) readChanges(data []byte, id string) bool {
	var v consoleRevision
	if !v.decode(data, id) || v.Revision.ParentID == nil || *v.Revision.ParentID != d.Baseline {
		return false
	}
	entries := map[string]source.Entry{}
	for _, e := range v.Tree {
		entries[e.Path] = e
	}
	for _, path := range v.Revision.Dependencies.Writes {
		change := consoleChange{Path: path, Kind: "Removed"}
		if entry, ok := entries[path]; ok {
			change.Kind = "Added or modified"
			if entry.Blob != nil {
				change.Blob = *entry.Blob
			}
		}
		d.Changes = append(d.Changes, change)
	}
	d.Members = v.Revision.Dependencies.Revisions
	d.Revision = id
	return true
}

func (d *consoleDetail) readReceipt(ctx context.Context, s localSession, w localWork, id string, status wire.ObjectiveStatus) {
	d.Verdict = "Receipt unavailable or unconfirmed"
	raw, err := security.ReadPrivate(filepath.Join(s.state, "requests", id+".json"), wire.MaxCommand)
	if err != nil {
		return
	}
	cmd, err := wire.Parse(raw)
	if err != nil || cmd.RequestID != id || cmd.ObjectiveID == nil || *cmd.ObjectiveID != w.Objective || cmd.Incarnation == nil || *cmd.Incarnation != s.incarnation || cmd.BaseRevision == nil || *cmd.BaseRevision != w.Baseline {
		return
	}
	receipt, inc, err := s.client.Receipt(ctx, s.project, id)
	if err != nil || inc != s.incarnation || receipt.State != "committed" || receipt.Response == nil || receipt.Response.Incarnation != inc || receipt.Response.RequestID != id || receipt.Response.Category != "ok" || receipt.Response.Versions.Objective > status.Version {
		return
	}
	var result struct{ Conflict, Repair, Revision, Evidence, Composition string }
	if json.Unmarshal(receipt.Response.Data, &result) != nil {
		return
	}
	d.Receipt = id
	d.Verdict = "Committed · " + cmd.Action
	if cmd.Action == "compose" && (result.Conflict == "overlapping-writes" || result.Conflict == "changed-read") && source.ValidID(result.Repair, 32) {
		d.Verdict = "Conflict · " + result.Conflict
		d.repairAction(result.Repair, status, receipt.Response.Versions.Objective)
		return
	}
	if cmd.Action != "publish-evidence" {
		return
	}
	d.Verdict = "Evidence signature unavailable"
	cert, err := localrelease.ReadCertificate(s.state)
	if err != nil {
		return
	}
	key, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return
	}
	issuer, err := security.Identity(cert)
	if err != nil {
		return
	}
	env, err := wire.Payload[validation.Envelope](cmd)
	if err != nil {
		return
	}
	digest, err := source.ObjectID("evidence", env)
	if err != nil || digest != result.Evidence {
		return
	}
	proof, err := env.Decode(key)
	if err != nil || proof.Issuer != issuer || proof.Scope != w.Objective || proof.BaseRevision != w.Baseline || proof.Purpose != "governing-acceptance" || proof.CompositionID != result.Composition {
		return
	}
	if proof.Passed && len(proof.Failures) == 0 && status.State == "complete" && status.AcceptedRevision != nil && *status.AcceptedRevision == result.Revision {
		d.Verdict = "Accepted · signature verified"
	} else if !proof.Passed && len(proof.Failures) > 0 && source.ValidID(result.Repair, 32) && result.Revision == "" {
		d.Verdict = "Validation failed · signature verified"
		d.Failures = proof.Failures
		d.repairAction(result.Repair, status, receipt.Response.Versions.Objective)
	} else {
		return
	}
	d.Evidence = digest
}

func (d *consoleDetail) repairAction(task string, status wire.ObjectiveStatus, version int64) {
	d.Repair = task
	if status.State == "complete" {
		d.Verdict += " · repaired"
		return
	}
	if status.State == "running" && status.Version == version {
		d.Next = "codevium-client local claim --agent agent-a --repair " + task + " --config \"$profile\" --project \"$project\" --incarnation \"$inc\" --work \"$work\""
	}
}
