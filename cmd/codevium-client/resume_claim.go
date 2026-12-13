// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"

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
	if source.DecodeCanonical(body, &command) != nil || command.Schema != "codevium.commands/v1" || command.Action != "claim" || command.RequestID != request ||
		command.ObjectiveID == nil || *command.ObjectiveID != w.Objective || command.TaskID == nil || *command.TaskID != task ||
		command.BaseRevision == nil || *command.BaseRevision != w.Baseline || command.Incarnation == nil || *command.Incarnation != s.incarnation ||
		command.ExpectedVersion < 1 || command.WorkerEpoch < 0 || string(command.Payload) != "{}" {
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
	if json.Unmarshal(prior.Data, &owned) != nil || owned.Epoch != command.WorkerEpoch+1 || prior.Versions.Task != command.ExpectedVersion+1 {
		return wire.Response{}, errors.New("claim receipt does not match saved ownership transition")
	}
	observed, err := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, map[string]any{"id": task, "kind": "task", "offset": 0})
	if err != nil {
		return wire.Response{}, err
	}
	if err := s.client.CheckClaimObservation(prior, observed, w.Objective, task, w.Baseline, role); err != nil {
		return wire.Response{}, err
	}
	return prior, nil
}
