// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gonz0w/codevium/internal/serverclient"
)

type localClaim struct {
	Receipt        string `json:"receipt"`
	Task           string `json:"task"`
	Baseline       string `json:"baseline"`
	OwnerEpoch     int64  `json:"owner_epoch"`
	Version        int64  `json:"version"`
	LeaseUntilUnix int64  `json:"lease_until_unix"`
}

func claimLocalTask(ctx context.Context, s localSession, work localWork, role, repair string, expired bool) (localClaim, error) {
	if work.Schema == singleWork && (role != "agent-a" || repair != "") {
		return localClaim{}, errors.New("single Go work requires original agent A task")
	}
	task := work.TaskA
	if role == "agent-b" {
		task = work.TaskB
	}
	if repair != "" {
		task, role = repair, "repair"
	}
	observed, err := s.send(ctx, "inspect", work.Objective, nil, nil, 0, 0,
		map[string]any{"id": task, "kind": "task", "offset": 0})
	if err != nil {
		return localClaim{}, err
	}
	if observed.Incarnation != s.incarnation {
		return localClaim{}, errors.New("task observation belongs to another deployment")
	}
	var epoch int64
	if expired {
		epoch, err = s.client.ExpiredClaimEpoch(observed, work.Objective, task, work.Baseline, role)
	} else if role == "repair" {
		err = serverclient.CheckReadyRepair(observed, work.Objective, task, work.Baseline)
	} else {
		err = serverclient.CheckReadyTask(observed, work.Objective, task, work.Baseline, role)
	}
	if err != nil {
		return localClaim{}, err
	}
	claimed, err := s.send(ctx, "claim", work.Objective, &task, &work.Baseline, observed.Versions.Task, epoch, struct{}{})
	if err != nil {
		return localClaim{}, err
	}
	var owned struct {
		Epoch      int64 `json:"owner_epoch"`
		Lease      int64 `json:"lease_until_unix"`
		Checkpoint struct {
			Role string `json:"role"`
		} `json:"checkpoint"`
	}
	if expired {
		err = s.client.CheckClaimObservation(claimed, claimed, work.Objective, task, work.Baseline, role)
	} else if role == "repair" {
		err = s.client.CheckInitialRepairClaim(claimed, work.Objective, task, work.Baseline)
	} else {
		err = s.client.CheckInitialClaim(claimed, work.Objective, task, work.Baseline, role)
	}
	if claimed.Incarnation != s.incarnation || err != nil ||
		json.Unmarshal(claimed.Data, &owned) != nil || owned.Epoch != epoch+1 || claimed.Versions.Task != observed.Versions.Task+1 || owned.Checkpoint.Role != role {
		return localClaim{}, fmt.Errorf("claim receipt %s requires inspection before use", claimed.RequestID)
	}
	return localClaim{Receipt: claimed.RequestID, Task: task, Baseline: work.Baseline,
		OwnerEpoch: owned.Epoch, Version: claimed.Versions.Task, LeaseUntilUnix: owned.Lease}, nil
}
