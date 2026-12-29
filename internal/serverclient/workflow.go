// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// CommandUnresolved retains the caller's original identity after dispatch.
// It is not rollback, retry permission, or evidence of a new/current lease.
type CommandUnresolved struct {
	RequestID  string
	Action     string
	diagnostic string
}

func (e *CommandUnresolved) Error() string {
	if e.Action == "inspect" {
		return "inspection response unverified; no mutation receipt is created"
	}
	message := "command outcome unresolved; query the original receipt " + e.RequestID
	if e.diagnostic != "" {
		return "publication " + e.diagnostic + ": " + message
	}
	return message
}

type CommandResult struct {
	Action             string        `json:"action"`
	CurrentIncarnation string        `json:"current_incarnation"`
	Replayed           bool          `json:"replayed"`
	Response           wire.Response `json:"response"`
}

// WorkflowCommand submits only the supported saved workflow envelopes.
// The caller retains the original file, project and principal before dispatch.
// It never activates a server route, invents identity/time, or retries a request.
// Returned data is an acknowledgment/observation; governing acceptance and current
// task ownership must not be inferred from this transport-level response.
func (c *Client) WorkflowCommand(ctx context.Context, project string, body []byte) (CommandResult, error) {
	var result CommandResult
	command, err := parseSavedWorkflow(body)
	if err != nil {
		return result, err
	}
	if !source.ValidID(project, 32) {
		return result, errors.New("invalid saved workflow envelope")
	}
	encoded, err := source.Canonical(command)
	if err != nil || !bytes.Equal(encoded, body) {
		return result, errors.New("canonical saved workflow envelope required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/projects/"+project+"/commands", bytes.NewReader(encoded))
	if err != nil {
		return result, errors.New("invalid workflow request")
	}
	// Do not expose replay to redirects or the HTTP transport. The original
	// envelope remains unchanged even when its saved deadline is now expired.
	r.GetBody = nil
	r.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(r)
	if err != nil {
		return result, unresolvedWorkflow(command, nil, err)
	}
	defer response.Body.Close()
	b, current, headers, err := readResponse(response, "application/json", wire.MaxResponse)
	if err != nil || len(headers.Values("Codevium-Replayed")) != 1 || headers.Get("Codevium-Replayed") != "true" && headers.Get("Codevium-Replayed") != "false" {
		return result, unresolvedWorkflow(command, response, ctx.Err())
	}
	var reply wire.Response
	_, normalizedErr := wire.Normalize(b)
	replayed := headers.Get("Codevium-Replayed") == "true"
	if normalizedErr != nil || source.DecodeCanonical(b, &reply) != nil || reply.Schema != "codevium.responses/v1" || reply.Category != "ok" || reply.RequestID != command.RequestID || reply.Incarnation != *command.Incarnation || reply.NextAction != nil || reply.Reason != nil || reply.Versions.Objective < 0 || reply.Versions.Task < 0 || !replayed && current != *command.Incarnation || command.Action == "inspect" && replayed {
		return result, unresolvedWorkflow(command, response, nil)
	}
	return CommandResult{command.Action, current, replayed, reply}, nil
}

// Keep the private recovery error intact. Diagnostic labels never contain
// response bytes, transport text, request fields or a suggested retry.
func unresolvedWorkflow(c wire.Command, response *http.Response, err error) error {
	unresolved := &CommandUnresolved{RequestID: c.RequestID, Action: c.Action}
	if c.Action != "publish-revision" {
		return unresolved
	}
	label := "invalid-response"
	switch {
	case errors.Is(err, context.Canceled):
		label = "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		label = "deadline"
	case response == nil:
		label = "transport"
	case response.StatusCode == http.StatusTooManyRequests:
		label = "http-overloaded"
	case response.StatusCode >= 400 && response.StatusCode < 500:
		label = "http-client-error"
	case response.StatusCode >= 500 && response.StatusCode < 600:
		label = "http-server-error"
	case response.StatusCode != http.StatusOK:
		label = "http-other"
	}
	unresolved.diagnostic = label
	return unresolved
}

// PrepareWorkflowCommand serializes a fully specified saved envelope in the
// actual wire.Command field order with normalized payload bytes. It consults no
// clock or authority and changes no identity, deadline, version or payload value.
// Action-specific semantics and current authorization remain server decisions.
func PrepareWorkflowCommand(body []byte) ([]byte, error) {
	command, err := parseSavedWorkflow(body)
	if err != nil {
		return nil, err
	}
	encoded, err := source.Canonical(command)
	if err != nil || len(encoded) > wire.MaxCommand {
		return nil, errors.New("prepared workflow exceeds command limit")
	}
	return encoded, nil
}

func parseSavedWorkflow(body []byte) (wire.Command, error) {
	command, err := wire.Parse(body)
	if err != nil || command.Incarnation == nil || command.ExpiresUnix < 1 {
		return wire.Command{}, errors.New("invalid saved workflow envelope")
	}
	switch command.Action {
	case "create-objective", "claim", "checkpoint", "publish-revision", "inspect", "heartbeat", "compose", "publish-evidence":
		return command, nil
	default:
		return wire.Command{}, errors.New("unsupported workflow action")
	}
}
