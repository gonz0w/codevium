// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gonz0w/codevium/internal/wire"
)

func TestClaimObservationRequiresTheSameLiveFence(t *testing.T) {
	objective, task, baseline := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)
	data := map[string]any{"objective_id": objective, "task_id": task, "source_revision": baseline, "owner": strings.Repeat("d", 32), "owner_epoch": int64(1), "state": "owned", "version": int64(2), "cancelled": false, "lease_until_unix": time.Now().Add(time.Hour).Unix(), "checkpoint": map[string]string{"role": "agent-a"}}
	response := func() wire.Response {
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: strings.Repeat("f", 32), Incarnation: strings.Repeat("e", 64), Data: raw, Versions: wire.Versions{Objective: 1, Task: 2}}
	}
	prior := response()
	if err := CheckClaimObservation(prior, response(), objective, task, baseline); err != nil {
		t.Fatal(err)
	}
	for name, replace := range map[string]struct {
		field string
		value any
	}{
		"replacement epoch": {"owner_epoch", int64(2)},
		"replacement owner": {"owner", strings.Repeat("0", 32)},
		"new version":       {"version", int64(3)},
		"cancelled":         {"cancelled", true},
		"expired":           {"lease_until_unix", time.Now().Add(-time.Second).Unix()},
		"ready":             {"state", "ready"},
		"wrong objective":   {"objective_id", strings.Repeat("0", 32)},
		"wrong task":        {"task_id", strings.Repeat("0", 32)},
		"wrong base":        {"source_revision", strings.Repeat("0", 64)},
		"missing base":      {"source_revision", nil},
		"changed role":      {"checkpoint", map[string]string{"role": "agent-b"}},
	} {
		t.Run(name, func(t *testing.T) {
			old := data[replace.field]
			data[replace.field] = replace.value
			observed := response()
			data[replace.field] = old
			if CheckClaimObservation(prior, observed, objective, task, baseline) == nil {
				t.Fatal("stale or unrelated observation accepted")
			}
		})
	}
	for name, mutate := range map[string]func(*wire.Response){
		"incarnation":  func(r *wire.Response) { r.Incarnation = strings.Repeat("0", 64) },
		"task version": func(r *wire.Response) { r.Versions.Task++ },

		"failed response": func(r *wire.Response) { r.Category = "rejected" },
		"missing schema":  func(r *wire.Response) { r.Schema = "" },
		"invalid request": func(r *wire.Response) { r.RequestID = "" },
		"bad data":        func(r *wire.Response) { r.Data = json.RawMessage("null") },
	} {
		t.Run(name, func(t *testing.T) {
			observed := response()
			mutate(&observed)
			if CheckClaimObservation(prior, observed, objective, task, baseline) == nil {
				t.Fatal("unverified response accepted")
			}
		})
	}
	observed := response()
	observed.Versions.Objective++
	if err := CheckClaimObservation(prior, observed, objective, task, baseline); err != nil {
		t.Fatal("unrelated objective update invalidated a current task", err)
	}
	// A saved receipt cannot establish live ownership after its own lease expires.
	data["lease_until_unix"] = time.Now().Add(-time.Second).Unix()
	if CheckClaimObservation(response(), prior, objective, task, baseline) == nil {
		t.Fatal("expired receipt accepted")
	}
}

func TestReadyTaskRequiresAnUnclaimedAssignment(t *testing.T) {
	objective, task, baseline := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)
	data := map[string]any{"objective_id": objective, "task_id": task, "source_revision": baseline, "state": "ready", "owner": nil, "owner_epoch": 0, "version": 1, "lease_until_unix": 0, "attempts": 0, "cancelled": false, "checkpoint": map[string]string{"role": "agent-a"}}
	response := func() wire.Response {
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		return wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: strings.Repeat("d", 32), Incarnation: strings.Repeat("e", 64), Versions: wire.Versions{Objective: 1, Task: 1}, Data: raw}
	}
	if err := CheckReadyTask(response(), objective, task, baseline, "agent-a"); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{
		"objective_id": strings.Repeat("f", 32), "task_id": strings.Repeat("f", 32), "source_revision": nil,
		"state": "owned", "owner": strings.Repeat("f", 32), "owner_epoch": 1, "version": 2, "lease_until_unix": 1,
		"attempts": 1, "cancelled": true, "checkpoint": map[string]string{"role": "agent-b"},
	} {
		t.Run(name, func(t *testing.T) {
			previous := data[name]
			data[name] = value
			if CheckReadyTask(response(), objective, task, baseline, "agent-a") == nil {
				t.Fatal("unready task accepted")
			}
			data[name] = previous
		})
	}
	for _, name := range []string{"owner", "owner_epoch", "version", "lease_until_unix", "attempts", "cancelled"} {
		t.Run("missing "+name, func(t *testing.T) {
			previous := data[name]
			delete(data, name)
			if CheckReadyTask(response(), objective, task, baseline, "agent-a") == nil {
				t.Fatal("missing task state accepted")
			}
			data[name] = previous
		})
	}
	for _, role := range []string{"", "repair", "agent-b"} {
		if CheckReadyTask(response(), objective, task, baseline, role) == nil {
			t.Fatal("wrong selected role accepted", role)
		}
	}
	data["checkpoint"] = map[string]string{"role": "agent-b"}
	if err := CheckReadyTask(response(), objective, task, baseline, "agent-b"); err != nil {
		t.Fatal(err)
	}
	r := response()
	r.Versions.Task = 2
	if CheckReadyTask(r, objective, task, baseline, "agent-b") == nil {
		t.Fatal("wrong envelope version accepted")
	}
	r = response()
	r.Data = []byte("null")
	if CheckReadyTask(r, objective, task, baseline, "agent-b") == nil {
		t.Fatal("null data accepted")
	}
}

func TestRepairReadyTaskRequiresTheUnclaimedRepairScope(t *testing.T) {
	objective, task, baseline := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)
	data := map[string]any{"objective_id": objective, "task_id": task, "source_revision": baseline, "state": "ready", "owner": nil, "owner_epoch": 0, "version": 1, "lease_until_unix": 0, "attempts": 0, "cancelled": false, "checkpoint": map[string]string{"role": "repair"}}
	response := func() wire.Response {
		raw, e := json.Marshal(data)
		if e != nil {
			t.Fatal(e)
		}
		return wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: strings.Repeat("d", 32), Incarnation: strings.Repeat("e", 64), Versions: wire.Versions{Objective: 1, Task: 1}, Data: raw}
	}
	if err := CheckReadyRepair(response(), objective, task, baseline); err != nil {
		t.Fatal(err)
	}
	if CheckReadyTask(response(), objective, task, baseline, "repair") == nil {
		t.Fatal("ordinary claim accepted repair")
	}
	for name, value := range map[string]any{"objective_id": strings.Repeat("f", 32), "task_id": strings.Repeat("f", 32), "source_revision": nil, "state": "owned", "owner": strings.Repeat("f", 32), "owner_epoch": 1, "version": 2, "lease_until_unix": 1, "attempts": 1, "cancelled": true, "checkpoint": map[string]string{"role": "agent-a"}} {
		t.Run(name, func(t *testing.T) {
			previous := data[name]
			data[name] = value
			if CheckReadyRepair(response(), objective, task, baseline) == nil {
				t.Fatal("unready repair accepted")
			}
			data[name] = previous
		})
	}
}

func TestResumeClaimChecksTheClientIdentityAndSelectedRole(t *testing.T) {
	objective, task, baseline, actor := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64), strings.Repeat("d", 32)
	data := map[string]any{"objective_id": objective, "task_id": task, "source_revision": baseline, "owner": actor, "owner_epoch": 1, "state": "owned", "version": 2, "attempts": 1, "cancelled": false, "lease_until_unix": time.Now().Add(time.Hour).Unix(), "checkpoint": map[string]string{"role": "repair"}}
	raw, e := json.Marshal(data)
	if e != nil {
		t.Fatal(e)
	}
	response := wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: strings.Repeat("e", 32), Incarnation: strings.Repeat("f", 64), Data: raw, Versions: wire.Versions{Objective: 1, Task: 2}}
	client := &Client{actor: actor}
	if err := client.CheckClaimObservation(response, response, objective, task, baseline, "repair"); err != nil {
		t.Fatal(err)
	}
	if err := client.CheckInitialRepairClaim(response, objective, task, baseline); err != nil {
		t.Fatal(err)
	}
	if client.CheckInitialClaim(response, objective, task, baseline, "repair") == nil {
		t.Fatal("ordinary claim accepted repair role")
	}
	for _, role := range []string{"agent-a", "agent-b", "", "controller"} {
		if client.CheckClaimObservation(response, response, objective, task, baseline, role) == nil {
			t.Fatal("unrelated role accepted", role)
		}
	}
	client.actor = strings.Repeat("0", 32)
	if client.CheckClaimObservation(response, response, objective, task, baseline, "repair") == nil {
		t.Fatal("another identity resumed repair")
	}
	if client.CheckInitialRepairClaim(response, objective, task, baseline) == nil {
		t.Fatal("another identity claimed repair")
	}
}

func TestExpiredClaimRequiresOwnExpiredFence(t *testing.T) {
	objective, task, base := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 64)
	client := Client{actor: strings.Repeat("d", 32)}
	data := map[string]any{"objective_id": objective, "task_id": task, "source_revision": base, "owner": client.actor, "owner_epoch": 2, "attempts": 2, "state": "owned", "version": 5, "cancelled": false, "lease_until_unix": time.Now().Unix() - 1, "checkpoint": map[string]string{"role": "repair"}}
	check := func() (int64, error) {
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		r := wire.Response{Schema: "codevium.responses/v1", Category: "ok", RequestID: strings.Repeat("e", 32), Incarnation: strings.Repeat("f", 64), Versions: wire.Versions{Objective: 2, Task: 5}, Data: body}
		return client.ExpiredClaimEpoch(r, objective, task, base, "repair")
	}
	if epoch, err := check(); err != nil || epoch != 2 {
		t.Fatal(epoch, err)
	}
	for key, value := range map[string]any{
		"owner": strings.Repeat("1", 32), "cancelled": nil, "attempts": 1, "version": 6, "source_revision": nil, "lease_until_unix": time.Now().Unix() + 60, "checkpoint": map[string]string{"role": "agent-a"},
	} {
		old := data[key]
		data[key] = value
		if _, err := check(); err == nil {
			t.Errorf("accepted changed %s", key)
		}
		data[key] = old
	}
	data["attempts"], data["owner_epoch"] = 3, 3
	if _, err := check(); err == nil {
		t.Fatal("allowed exhausted claim")
	}
}
