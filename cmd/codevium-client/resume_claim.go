// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func savedLocalClaim(s localSession, w localWork, task, request string) (wire.Command, error) {
	var command wire.Command
	if !source.ValidID(request, 32) {
		return command, errors.New("invalid saved claim request ID")
	}
	body, err := readWorkflowFile(filepath.Join(s.state, "requests", request+".json"))
	if err != nil {
		return command, err
	}
	if source.DecodeCanonical(body, &command) != nil || command.Schema != "codevium.commands/v1" || command.RequestID != request ||
		command.ObjectiveID == nil || *command.ObjectiveID != w.Objective || command.TaskID == nil || *command.TaskID != task ||
		command.BaseRevision == nil || *command.BaseRevision != w.Baseline || command.Incarnation == nil || *command.Incarnation != s.incarnation ||
		command.ExpectedVersion < 1 || command.WorkerEpoch < 0 || !validOwnershipCommand(command) {
		return wire.Command{}, errors.New("saved claim does not match selected task and deployment")
	}
	return command, nil
}

func resumeLocalClaim(ctx context.Context, s localSession, w localWork, task, role, request string) (wire.Response, error) {
	command, err := savedLocalClaim(s, w, task, request)
	if err != nil {
		return wire.Response{}, err
	}
	receipt, incarnation, err := s.client.Receipt(ctx, s.project, request)
	if err != nil {
		return wire.Response{}, err
	}
	if incarnation != s.incarnation || receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || receipt.Response == nil ||
		receipt.Response.RequestID != request || receipt.Response.Incarnation != s.incarnation {
		return wire.Response{}, errors.New("original claim has no confirmed receipt in this deployment")
	}
	prior := *receipt.Response
	var owned struct {
		Epoch int64 `json:"owner_epoch"`
	}
	epoch := command.WorkerEpoch
	if command.Action == "claim" {
		epoch++
	} else if !checkpointMatches(command, prior) {
		return wire.Response{}, errors.New("checkpoint receipt does not match saved progress")
	}
	if json.Unmarshal(prior.Data, &owned) != nil || owned.Epoch != epoch || prior.Versions.Task != command.ExpectedVersion+1 {
		return wire.Response{}, errors.New("claim receipt does not match saved ownership transition")
	}
	observed, err := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, map[string]any{"id": task, "kind": "task", "offset": 0})
	if err != nil {
		return wire.Response{}, err
	}
	if err := s.client.CheckClaimObservation(prior, observed, w.Objective, task, w.Baseline, role); err != nil {
		return wire.Response{}, fmt.Errorf("%w: inspect task-status and the latest receipt; use claim --expired only for your expired assignment", err)
	}
	return prior, nil
}

type progressPayload struct {
	Context struct {
		Progress string `json:"progress"`
	} `json:"context"`
}

func validProgress(v string) bool {
	return len(v) <= 512 && strings.TrimSpace(v) != "" && utf8.ValidString(v)
}

func validOwnershipCommand(c wire.Command) bool {
	if c.Action == "claim" {
		return string(c.Payload) == "{}"
	}
	var p progressPayload
	return c.Action == "checkpoint" && c.WorkerEpoch > 0 && c.ExpectedVersion >= 2 && source.DecodeCanonical(c.Payload, &p) == nil && validProgress(p.Context.Progress)
}

func checkpointMatches(c wire.Command, r wire.Response) bool {
	var p progressPayload
	var result struct {
		Checkpoint progressPayload `json:"checkpoint"`
	}
	return json.Unmarshal(c.Payload, &p) == nil && json.Unmarshal(r.Data, &result) == nil && p == result.Checkpoint
}

func checkpointLocalTask(ctx context.Context, s localSession, w localWork, role, repair, receipt, progress string) (localClaim, error) {
	if !validProgress(progress) || !source.ValidID(receipt, 32) {
		return localClaim{}, errors.New("provide --resume-claim and --progress (1-512 bytes)")
	}
	if w.Schema == singleWork && (role != "agent-a" || repair != "") {
		return localClaim{}, errors.New("single Go work requires original agent A task")
	}
	task := w.TaskA
	if role == "agent-b" {
		task = w.TaskB
	}
	if repair != "" {
		task, role = repair, "repair"
	}
	prior, err := resumeLocalClaim(ctx, s, w, task, role, receipt)
	if err != nil {
		return localClaim{}, err
	}
	var owned struct {
		Epoch int64 `json:"owner_epoch"`
		Lease int64 `json:"lease_until_unix"`
	}
	if err := json.Unmarshal(prior.Data, &owned); err != nil {
		return localClaim{}, err
	}
	var payload progressPayload
	payload.Context.Progress = progress
	r, err := s.send(ctx, "checkpoint", w.Objective, &task, &w.Baseline, prior.Versions.Task, owned.Epoch, payload)
	if err != nil {
		return localClaim{}, err
	}
	var updated struct {
		Checkpoint progressPayload `json:"checkpoint"`
		Epoch      int64           `json:"owner_epoch"`
		Lease      int64           `json:"lease_until_unix"`
	}
	if r.Incarnation != s.incarnation || r.Versions.Task != prior.Versions.Task+1 || s.client.CheckClaimObservation(r, r, w.Objective, task, w.Baseline, role) != nil ||
		json.Unmarshal(r.Data, &updated) != nil || updated.Epoch != owned.Epoch || updated.Lease != owned.Lease || updated.Checkpoint != payload {
		return localClaim{}, fmt.Errorf("checkpoint receipt %s requires inspection before use", r.RequestID)
	}
	return localClaim{Receipt: r.RequestID, Task: task, Baseline: w.Baseline, OwnerEpoch: owned.Epoch, Version: r.Versions.Task, LeaseUntilUnix: owned.Lease}, nil
}
