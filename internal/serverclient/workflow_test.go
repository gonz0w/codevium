// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func savedWorkflow(t *testing.T) (string, wire.Command, []byte, []byte) {
	t.Helper()
	project, objective, task, incarnation := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("9", 64)
	c := wire.Command{Action: "claim", ObjectiveID: &objective, TaskID: &task, ExpectedVersion: 1, Incarnation: &incarnation, ExpiresUnix: 123, Payload: json.RawMessage(`{}`), RequestID: strings.Repeat("d", 32), Schema: "codevium.commands/v1"}
	body, err := source.Canonical(c)
	if err != nil {
		t.Fatal(err)
	}
	r, err := wire.Reply(c, incarnation, wire.Versions{Objective: 1, Task: 2}, struct {
		Task string `json:"task_id"`
	}{task})
	if err != nil {
		t.Fatal(err)
	}
	response, err := source.Canonical(r)
	if err != nil {
		t.Fatal(err)
	}
	return project, c, body, response
}

func TestClientWorkflowSendsSavedEnvelopeExactlyOnce(t *testing.T) {
	for _, replayed := range []string{"false", "true"} {
		t.Run(replayed, func(t *testing.T) {
			project, command, body, response := savedWorkflow(t)
			calls := 0
			client := fake(response, "application/json", func(r *http.Request) {
				calls++
				got, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(got, body) || r.Method != http.MethodPost || r.URL.Path != "/v1/projects/"+project+"/commands" || r.GetBody != nil || r.ContentLength != int64(len(body)) || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "" {
					t.Fatal("saved request changed or exposed transport replay", err)
				}
			}, func(r *http.Response) { r.Header.Set("Codevium-Replayed", replayed) })
			got, err := client.WorkflowCommand(context.Background(), project, body)
			if err != nil || calls != 1 || got.Response.RequestID != command.RequestID || got.Response.Incarnation != *command.Incarnation || got.CurrentIncarnation != *command.Incarnation || got.Replayed != (replayed == "true") {
				t.Fatal("missing original acknowledgment", got, calls, err)
			}
		})
	}
}

func TestClientWorkflowRejectsLocalInputsBeforeDispatch(t *testing.T) {
	project, command, body, _ := savedWorkflow(t)
	client := fake(nil, "application/json", func(*http.Request) { t.Fatal("invalid input dispatched") }, nil)
	for _, name := range []string{"project", "newline", "unknown-field", "duplicate-field", "oversize", "action", "incarnation", "expiry", "request"} {
		t.Run(name, func(t *testing.T) {
			p, b, c := project, append([]byte(nil), body...), command
			switch name {
			case "project":
				p = "../foreign"
			case "newline":
				b = append(b, '\n')
			case "unknown-field":
				b = append([]byte(`{"other":0,`), b[1:]...)
			case "duplicate-field":
				b = append([]byte(`{"action":"claim",`), b[1:]...)
			case "oversize":
				b = bytes.Repeat([]byte(" "), wire.MaxCommand+1)
			case "action":
				c.Action = "step"
			case "incarnation":
				c.Incarnation = nil
			case "expiry":
				c.ExpiresUnix = 0
			case "request":
				c.RequestID = ""
			}
			if name == "action" || name == "incarnation" || name == "expiry" || name == "request" {
				b, _ = source.Canonical(c)
			}
			_, err := client.WorkflowCommand(context.Background(), p, b)
			var unresolved *CommandUnresolved
			if err == nil || errors.As(err, &unresolved) {
				t.Fatal("local refusal claimed dispatch", err)
			}
		})
	}
}

func TestClientWorkflowUncertaintyDoesNotRetryOrExposeAcknowledgment(t *testing.T) {
	for _, name := range []string{"transport", "status", "request", "incarnation", "current", "schema", "category", "next-action", "versions", "replay-header", "framing", "trailing"} {
		t.Run(name, func(t *testing.T) {
			project, command, body, response := savedWorkflow(t)
			var reply wire.Response
			if err := json.Unmarshal(response, &reply); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "request":
				reply.RequestID = strings.Repeat("e", 32)
			case "incarnation":
				reply.Incarnation = strings.Repeat("e", 64)
			case "schema":
				reply.Schema = "other"
			case "category":
				reply.Category = "rejected"
			case "next-action":
				action := "retry"
				reply.NextAction = &action
			case "versions":
				reply.Versions.Task = -1
			}
			response, _ = source.Canonical(reply)
			if name == "trailing" {
				response = append(response, '\n')
			}
			calls := 0
			client := fake(response, "application/json", func(*http.Request) { calls++ }, func(r *http.Response) {
				r.Header.Set("Codevium-Replayed", "false")
				switch name {
				case "status":
					r.StatusCode = 405
				case "current":
					r.Header.Set("Codevium-Incarnation", strings.Repeat("e", 64))
				case "replay-header":
					r.Header.Del("Codevium-Replayed")
				case "framing":
					r.ContentLength++
				}
			})
			if name == "transport" {
				client.http.Transport = roundTrip(func(*http.Request) (*http.Response, error) {
					calls++
					return nil, errors.New("private network diagnostic")
				})
			}
			got, err := client.WorkflowCommand(context.Background(), project, body)
			var unresolved *CommandUnresolved
			if !errors.As(err, &unresolved) || unresolved.RequestID != command.RequestID || got.Response.Schema != "" || calls != 1 || strings.Contains(err.Error(), "private network diagnostic") {
				t.Fatal("unverified response exposed success or retried", got, calls, err)
			}
		})
	}
}

func TestClientWorkflowReplayKeepsHistoricalAndCurrentIncarnationSeparate(t *testing.T) {
	project, command, body, response := savedWorkflow(t)
	current := strings.Repeat("e", 64)
	client := fake(response, "application/json", nil, func(r *http.Response) {
		r.Header.Set("Codevium-Replayed", "true")
		r.Header.Set("Codevium-Incarnation", current)
	})
	got, err := client.WorkflowCommand(context.Background(), project, body)
	if err != nil || got.Response.Incarnation != *command.Incarnation || got.CurrentIncarnation != current || !got.Replayed {
		t.Fatal("historical replay revived current state", got, err)
	}
}

func TestClientWorkflowInspectCannotMasqueradeAsReceiptReplay(t *testing.T) {
	for _, replayed := range []string{"false", "true"} {
		t.Run(replayed, func(t *testing.T) {
			project, command, _, response := savedWorkflow(t)
			command.Action, command.TaskID, command.ExpectedVersion = "inspect", nil, 0
			command.Payload = json.RawMessage(`{"id":"cccccccccccccccccccccccccccccccc","kind":"task","offset":0}`)
			body, err := source.Canonical(command)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			client := fake(response, "application/json", func(*http.Request) { calls++ }, func(r *http.Response) { r.Header.Set("Codevium-Replayed", replayed) })
			got, err := client.WorkflowCommand(context.Background(), project, body)
			if calls != 1 {
				t.Fatal("inspection repeated")
			}
			if replayed == "false" {
				if err != nil || got.Action != "inspect" {
					t.Fatal("valid observation refused", err)
				}
			} else {
				var unresolved *CommandUnresolved
				if !errors.As(err, &unresolved) || unresolved.Action != "inspect" || got.Response.Schema != "" || strings.Contains(err.Error(), "query the original receipt") {
					t.Fatal("inspection became a mutation receipt", got, err)
				}
			}
		})
	}
}
