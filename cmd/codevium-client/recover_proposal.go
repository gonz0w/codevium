// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/gonz0w/codevium/internal/serverclient"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type recoveredProposal struct {
	Receipt  string `json:"receipt"`
	Revision string `json:"revision"`
	Task     string `json:"task"`
}

func savedLocalPublication(s localSession, w localWork, task, request string) (wire.Command, serverclient.PublicationPayload, error) {
	var c wire.Command
	var payload serverclient.PublicationPayload
	if !source.ValidID(request, 32) {
		return c, payload, errors.New("original publication request ID required")
	}
	raw, err := readWorkflowFile(filepath.Join(s.state, "requests", request+".json"))
	if err != nil {
		return c, payload, err
	}
	parsed, parseErr := wire.Parse(raw)
	if parseErr != nil || source.DecodeCanonical(raw, &c) != nil || parsed.RequestID != request || c.Action != "publish-revision" ||
		c.ObjectiveID == nil || *c.ObjectiveID != w.Objective || c.TaskID == nil || *c.TaskID != task ||
		c.BaseRevision == nil || *c.BaseRevision != w.Baseline || c.Incarnation == nil || *c.Incarnation != s.incarnation ||
		c.ExpectedVersion < 2 || c.WorkerEpoch < 1 || source.DecodeCanonical(c.Payload, &payload) != nil ||
		payload.ParentID == nil || *payload.ParentID != w.Baseline {
		return wire.Command{}, payload, errors.New("saved publication does not match selected task and deployment")
	}
	return c, payload, nil
}

func recoverLocalProposal(ctx context.Context, s localSession, w localWork, role, repair, request string) (recoveredProposal, error) {
	if w.Schema == singleWork && (role != "agent-a" || repair != "") {
		return recoveredProposal{}, errors.New("single Go work requires original agent A task")
	}
	task := w.TaskA
	if role == "agent-b" {
		task = w.TaskB
	}
	if repair != "" {
		if repair == w.TaskA || repair == w.TaskB {
			return recoveredProposal{}, errors.New("ordinary task cannot select repair recovery")
		}
		task = repair
	}
	command, payload, err := savedLocalPublication(s, w, task, request)
	if err != nil {
		return recoveredProposal{}, err
	}
	receipt, incarnation, err := s.client.Receipt(ctx, s.project, request)
	if err != nil {
		return recoveredProposal{}, err
	}
	if incarnation != s.incarnation || receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || receipt.Response == nil ||
		receipt.Response.RequestID != request || receipt.Response.Incarnation != s.incarnation || receipt.Response.Versions.Task != command.ExpectedVersion {
		return recoveredProposal{}, errors.New("original publication has no matching committed success in this deployment")
	}
	dependencies, incarnation, err := s.client.ReadBlob(ctx, s.project, payload.DependenciesBlob, source.MaxManifestBytes)
	if err != nil {
		return recoveredProposal{}, err
	}
	if incarnation != s.incarnation {
		return recoveredProposal{}, errors.New("publication dependencies belong to another deployment")
	}
	revision, err := serverclient.RecoverPublicationID(payload, dependencies, *receipt.Response)
	if err != nil {
		return recoveredProposal{}, err
	}
	return recoveredProposal{Receipt: request, Revision: revision, Task: task}, nil
}
