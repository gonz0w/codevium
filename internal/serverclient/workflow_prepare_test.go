// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// Literal inert identities and an expired saved deadline: preparation must not
// invent authority, consult time or make an old operation new.
const preparationDraft = ` { "worker_epoch":7, "task_id":"cccccccccccccccccccccccccccccccc", "schema":"codevium.commands/v1", "request_id":"dddddddddddddddddddddddddddddddd", "payload": {"z":[3,{"b":true,"a":"<saved>"}],"a":null}, "objective_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "incarnation":"9999999999999999999999999999999999999999999999999999999999999999", "expected_version":42, "expires_unix":123, "base_revision":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "action":"checkpoint" } `
const preparationCanonical = `{"action":"checkpoint","base_revision":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","expires_unix":123,"expected_version":42,"incarnation":"9999999999999999999999999999999999999999999999999999999999999999","objective_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","payload":{"a":null,"z":[3,{"a":"<saved>","b":true}]},"request_id":"dddddddddddddddddddddddddddddddd","schema":"codevium.commands/v1","task_id":"cccccccccccccccccccccccccccccccc","worker_epoch":7}`

func TestPrepareWorkflowCanonicalOrderPreservesSavedFields(t *testing.T) {
	got, err := PrepareWorkflowCommand([]byte(preparationDraft))
	if err != nil || string(got) != preparationCanonical {
		t.Fatalf("saved fields/order changed: %s %v", got, err)
	}
	command, err := wire.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	typed, err := source.Canonical(command)
	if err != nil || !bytes.Equal(got, typed) {
		t.Fatal("output differs from actual typed command", err)
	}
	again, err := PrepareWorkflowCommand(got)
	if err != nil || !bytes.Equal(got, again) {
		t.Fatal("preparation not idempotent", err)
	}
	for _, action := range []string{"create-objective", "claim", "checkpoint", "publish-revision", "inspect", "heartbeat"} {
		draft := strings.Replace(preparationDraft, `"action":"checkpoint"`, `"action":"`+action+`"`, 1)
		if _, err := PrepareWorkflowCommand([]byte(draft)); err != nil {
			t.Fatal(action, err)
		}
	}
	// Preparation validates the envelope only. Action-specific scope/payload and
	// live authority remain the server's decision.
	nullable := strings.ReplaceAll(preparationDraft, `"task_id":"cccccccccccccccccccccccccccccccc"`, `"task_id":null`)
	if _, err := PrepareWorkflowCommand([]byte(nullable)); err != nil {
		t.Fatal("explicit null reference refused", err)
	}
}

func TestPrepareWorkflowRejectsInvalidBeforeReturningBytes(t *testing.T) {
	for name, draft := range map[string]string{
		"malformed": "{", "trailing": preparationDraft + ` {}`, "oversize": strings.Repeat(" ", wire.MaxCommand+1),
		"schema":            strings.Replace(preparationDraft, "codevium.commands/v1", "other", 1),
		"action":            strings.Replace(preparationDraft, `"action":"checkpoint"`, `"action":"cancel"`, 1),
		"unknown":           strings.Replace(preparationDraft, `"worker_epoch":7`, `"other":0,"worker_epoch":7`, 1),
		"missing":           strings.Replace(preparationDraft, `"worker_epoch":7,`, "", 1),
		"duplicate":         strings.Replace(preparationDraft, `"worker_epoch":7`, `"worker_epoch":7,"worker_epoch":7`, 1),
		"payload-duplicate": strings.Replace(preparationDraft, `"a":null`, `"a":null,"a":0`, 1),
		"request":           strings.Replace(preparationDraft, strings.Repeat("d", 32), "bad", 1),
		"base":              strings.Replace(preparationDraft, strings.Repeat("e", 64), "bad", 1),
		"incarnation":       strings.Replace(preparationDraft, strings.Repeat("9", 64), "bad", 1),
		"no-incarnation":    strings.Replace(preparationDraft, `"incarnation":"`+strings.Repeat("9", 64)+`"`, `"incarnation":null`, 1),
		"objective":         strings.Replace(preparationDraft, strings.Repeat("b", 32), "bad", 1),
		"task":              strings.Replace(preparationDraft, strings.Repeat("c", 32), "bad", 1),
		"expiry":            strings.Replace(preparationDraft, `"expires_unix":123`, `"expires_unix":0`, 1),
		"version":           strings.Replace(preparationDraft, `"expected_version":42`, `"expected_version":-1`, 1),
		"epoch":             strings.Replace(preparationDraft, `"worker_epoch":7`, `"worker_epoch":-1`, 1),
		"null":              strings.Replace(preparationDraft, `"worker_epoch":7`, `"worker_epoch":null`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := PrepareWorkflowCommand([]byte(draft)); err == nil || len(got) != 0 {
				t.Fatal("invalid draft exposed bytes", string(got), err)
			}
		})
	}
}

func TestPrepareWorkflowDoesNotNormalizeSubmission(t *testing.T) {
	project, _, _, _ := savedWorkflow(t)
	c := fake(nil, "application/json", func(*http.Request) { t.Fatal("noncanonical submission dispatched") }, nil)
	if _, err := c.WorkflowCommand(context.Background(), project, []byte(preparationDraft)); err == nil {
		t.Fatal("submission silently normalized")
	}
	var command wire.Command
	if err := json.Unmarshal([]byte(preparationCanonical), &command); err != nil {
		t.Fatal(err)
	}
	if command.ExpiresUnix != 123 || command.WorkerEpoch != 7 || command.ExpectedVersion != 42 {
		t.Fatal("literal preservation oracle malformed")
	}
}

func TestPrepareWorkflowRejectsCanonicalExpansionBeyondCommandLimit(t *testing.T) {
	// JSON requires escaping these literal UTF-8 separators. A bounded draft can
	// therefore expand past the wire cap during canonical serialization.
	for _, separator := range []string{" ", " "} {
		base := strings.Replace(preparationCanonical, "<saved>", "", 1)
		nearInputLimit := strings.Replace(base, `"a":""`, `"a":"`+strings.Repeat(separator, (wire.MaxCommand-len(base))/len(separator))+`"`, 1)
		if len(nearInputLimit) > wire.MaxCommand {
			t.Fatal("test draft exceeds input bound")
		}
		if _, err := wire.Parse([]byte(nearInputLimit)); err != nil {
			t.Fatal("bounded literal input failed parsing", err)
		}
		if got, err := PrepareWorkflowCommand([]byte(nearInputLimit)); err == nil || len(got) != 0 {
			t.Fatal("expanded command exposed unsubmittable bytes", len(got), err)
		}
		nearOutputLimit := strings.Replace(base, `"a":""`, `"a":"`+strings.Repeat(separator, (wire.MaxCommand-len(base))/6)+`"`, 1)
		got, err := PrepareWorkflowCommand([]byte(nearOutputLimit))
		if err != nil || len(got) > wire.MaxCommand || len(got) < wire.MaxCommand-6 {
			t.Fatal("valid near-boundary command refused", len(got), err)
		}
		if _, err := wire.Parse(got); err != nil {
			t.Fatal("prepared bytes not parseable within cap", err)
		}
	}
}
