// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

type claimObservation struct {
	Objective  string  `json:"objective_id"`
	Task       string  `json:"task_id"`
	Baseline   *string `json:"source_revision"`
	Owner      *string `json:"owner"`
	Epoch      int64   `json:"owner_epoch"`
	State      string  `json:"state"`
	Version    int64   `json:"version"`
	Cancelled  bool    `json:"cancelled"`
	Lease      int64   `json:"lease_until_unix"`
	Checkpoint struct {
		Role string `json:"role"`
	} `json:"checkpoint"`
}

// CheckClaimObservation checks that a historical claim still matches an inspected
// task. The publication transaction remains authoritative for lease and fences.
func CheckClaimObservation(prior, observed wire.Response, objective, task, baseline string) error {
	if !source.ValidID(objective, 32) || !source.ValidID(task, 32) || !source.ValidID(baseline, 64) {
		return errors.New("invalid claim scope")
	}
	var first, current claimObservation
	now := time.Now().Unix()
	if !first.decodeOwned(prior, objective, task, baseline) || !current.decodeOwned(observed, objective, task, baseline) || first.Lease <= now || current.Lease <= now {
		return errors.New("claim is not a live owned task in the selected scope")
	}
	if prior.Incarnation != observed.Incarnation || prior.Versions.Task != observed.Versions.Task || *first.Owner != *current.Owner || first.Epoch != current.Epoch ||
		first.Lease != current.Lease || first.Checkpoint.Role != current.Checkpoint.Role {
		return errors.New("claim observation changed")
	}
	return nil
}

func (value *claimObservation) decodeOwned(response wire.Response, objective, task, baseline string) bool {
	if response.Schema != "codevium.responses/v1" || response.Category != "ok" || response.NextAction != nil || response.Reason != nil ||
		!source.ValidID(response.RequestID, 32) || !source.ValidID(response.Incarnation, 64) || response.Versions.Objective < 1 || response.Versions.Task < 2 ||
		json.Unmarshal(response.Data, value) != nil || value.Objective != objective || value.Task != task || value.Baseline == nil || *value.Baseline != baseline ||
		value.Owner == nil || !source.ValidID(*value.Owner, 32) || value.Epoch < 1 || value.State != "owned" || value.Version != response.Versions.Task || value.Cancelled || value.Lease <= 0 ||
		(value.Checkpoint.Role != "agent-a" && value.Checkpoint.Role != "agent-b" && value.Checkpoint.Role != "repair") {
		return false
	}
	return true
}

// CheckReadyTask verifies an ordinary initial assignment before its first claim.
// The server still checks the version and ownership atomically at mutation time.
func CheckReadyTask(response wire.Response, objective, task, baseline, role string) error {
	if !source.ValidID(objective, 32) || !source.ValidID(task, 32) || !source.ValidID(baseline, 64) || (role != "agent-a" && role != "agent-b") {
		return errors.New("invalid initial claim scope")
	}
	return checkReadyTask(response, objective, task, baseline, role)
}

// CheckReadyRepair verifies a first repair assignment against its exact scope.
func CheckReadyRepair(response wire.Response, objective, task, baseline string) error {
	if !source.ValidID(objective, 32) || !source.ValidID(task, 32) || !source.ValidID(baseline, 64) {
		return errors.New("invalid repair claim scope")
	}
	return checkReadyTask(response, objective, task, baseline, "repair")
}

func checkReadyTask(response wire.Response, objective, task, baseline, role string) error {
	var current claimObservation
	var fields map[string]json.RawMessage
	if response.Schema != "codevium.responses/v1" || response.Category != "ok" || response.NextAction != nil || response.Reason != nil ||
		!source.ValidID(response.RequestID, 32) || !source.ValidID(response.Incarnation, 64) || response.Versions.Objective < 1 || response.Versions.Task != 1 ||
		json.Unmarshal(response.Data, &fields) != nil || json.Unmarshal(response.Data, &current) != nil {
		return errors.New("unverified ready task response")
	}
	for _, field := range []string{"owner", "owner_epoch", "version", "lease_until_unix", "attempts", "cancelled"} {
		value, exists := fields[field]
		if !exists || (field != "owner" && string(value) == "null") {
			return errors.New("incomplete initial task state")
		}
	}
	var attempts int
	if json.Unmarshal(fields["attempts"], &attempts) != nil || attempts != 0 ||
		current.Objective != objective || current.Task != task || current.Baseline == nil || *current.Baseline != baseline ||
		current.State != "ready" || current.Owner != nil || current.Epoch != 0 || current.Version != 1 || current.Lease != 0 || current.Cancelled || current.Checkpoint.Role != role {
		return errors.New("task is not the selected ready assignment")
	}
	return nil
}

// CheckInitialClaim confirms a first claim against this client's mTLS identity.
// The original request remains the recovery handle if this acknowledgment fails.
func (c *Client) CheckInitialClaim(response wire.Response, objective, task, baseline, role string) error {
	if role != "agent-a" && role != "agent-b" {
		return errors.New("invalid initial claim role")
	}
	return c.checkInitialClaim(response, objective, task, baseline, role)
}

// CheckInitialRepairClaim confirms a first repair claim against this client's identity.
func (c *Client) CheckInitialRepairClaim(response wire.Response, objective, task, baseline string) error {
	return c.checkInitialClaim(response, objective, task, baseline, "repair")
}

func (c *Client) checkInitialClaim(response wire.Response, objective, task, baseline, role string) error {
	if !source.ValidID(c.actor, 32) || !source.ValidID(objective, 32) || !source.ValidID(task, 32) || !source.ValidID(baseline, 64) {
		return errors.New("invalid initial claim identity or scope")
	}
	var owned claimObservation
	var fields map[string]json.RawMessage
	var attempts int
	if response.Schema != "codevium.responses/v1" || response.Category != "ok" || response.NextAction != nil || response.Reason != nil ||
		!source.ValidID(response.RequestID, 32) || !source.ValidID(response.Incarnation, 64) || response.Versions.Objective < 1 || response.Versions.Task != 2 ||
		json.Unmarshal(response.Data, &fields) != nil || json.Unmarshal(response.Data, &owned) != nil ||
		json.Unmarshal(fields["attempts"], &attempts) != nil || attempts != 1 ||
		owned.Objective != objective || owned.Task != task || owned.Baseline == nil || *owned.Baseline != baseline ||
		owned.Owner == nil || *owned.Owner != c.actor || owned.Epoch != 1 || owned.State != "owned" || owned.Version != 2 ||
		owned.Cancelled || owned.Lease <= time.Now().Unix() || owned.Checkpoint.Role != role {
		return errors.New("initial claim does not confirm the selected owner and task")
	}
	if value, exists := fields["cancelled"]; !exists || string(value) != "false" {
		return errors.New("initial claim cancellation state unavailable")
	}
	return nil
}

// CheckClaimObservation verifies a resumed claim's live fence, client identity and
// selected role. It does not replace the publication transaction's authority.
func (c *Client) CheckClaimObservation(prior, observed wire.Response, objective, task, baseline, role string) error {
	if err := CheckClaimObservation(prior, observed, objective, task, baseline); err != nil {
		return err
	}
	var owned claimObservation
	if !source.ValidID(c.actor, 32) || (role != "agent-a" && role != "agent-b" && role != "repair") ||
		json.Unmarshal(prior.Data, &owned) != nil || owned.Owner == nil || *owned.Owner != c.actor || owned.Checkpoint.Role != role {
		return errors.New("claim does not belong to the selected client and role")
	}
	return nil
}

// ExpiredClaimEpoch selects only a previously owned assignment of this
// client. The claim transaction checks expiry, version and epoch again.
func (c *Client) ExpiredClaimEpoch(r wire.Response, objective, task, baseline, role string) (int64, error) {
	var owned claimObservation
	var fields struct {
		Attempts  int64 `json:"attempts"`
		Cancelled *bool `json:"cancelled"`
	}
	if !source.ValidID(objective, 32) || !source.ValidID(task, 32) || !source.ValidID(baseline, 64) ||
		!owned.decodeOwned(r, objective, task, baseline) ||
		*owned.Owner != c.actor || owned.Checkpoint.Role != role || json.Unmarshal(r.Data, &fields) != nil ||
		fields.Cancelled == nil || fields.Attempts != owned.Epoch {
		return 0, errors.New("inspect task-status: expected your previously owned assignment")
	}
	if owned.Lease > time.Now().Unix() {
		return 0, errors.New("claim still live: resume with the latest receipt")
	}
	if fields.Attempts >= 3 {
		return 0, errors.New("claim attempts exhausted: request a new assignment")
	}
	return owned.Epoch, nil
}
