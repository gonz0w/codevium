// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"errors"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func inspectLocalObjective(ctx context.Context, s localSession, w localWork) (wire.ObjectiveStatus, error) {
	response, err := s.send(ctx, "inspect", w.Objective, nil, nil, 0, 0, map[string]any{"id": w.Objective, "kind": "objective", "offset": 0})
	if err != nil {
		return wire.ObjectiveStatus{}, err
	}
	return checkedObjectiveStatus(response, w.Objective, s.incarnation)
}
func checkedObjectiveStatus(response wire.Response, objective, incarnation string) (wire.ObjectiveStatus, error) {
	var status wire.ObjectiveStatus
	if response.Schema != "codevium.responses/v1" || response.Category != "ok" || response.NextAction != nil || response.Reason != nil ||
		!source.ValidID(response.RequestID, 32) || !source.ValidID(incarnation, 64) || response.Incarnation != incarnation || response.Versions.Task != 0 ||
		source.DecodeCanonical(response.Data, &status) != nil || status.Check(objective, response.Versions.Objective) != nil {
		return wire.ObjectiveStatus{}, errors.New("objective observation is unverified")
	}
	return status, nil
}
