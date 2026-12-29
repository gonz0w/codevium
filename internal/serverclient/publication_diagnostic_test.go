// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestPublicationDiagnostic(t *testing.T) {
	project, command, _, success := savedWorkflow(t)
	command.Action = "publish-revision"
	raw, err := source.Canonical(command)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		label     string
		transport error
		status    int
	}{
		{"canceled", context.Canceled, 0},
		{"deadline", context.DeadlineExceeded, 0},
		{"transport", errors.New("private body"), 0},
		{"http-overloaded", nil, 429},
		{"http-client-error", nil, 409},
		{"http-server-error", nil, 503},
		{"http-other", nil, 302},
		{"invalid-response", nil, 200},
	} {
		t.Run(tc.label, func(t *testing.T) {
			calls := 0
			client := fake([]byte("private body"), "application/json", nil, func(r *http.Response) {
				r.StatusCode = tc.status
				r.Status = "private status"
				r.Header.Set("Codevium-Replayed", "false")
			})
			base := client.http.Transport
			client.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.GetBody != nil {
					t.Fatal("request can be replayed")
				}
				if tc.transport != nil {
					return nil, fmt.Errorf("private transport: %w", tc.transport)
				}
				return base.RoundTrip(r)
			})
			got, err := client.WorkflowCommand(t.Context(), project, raw)
			var unresolved *CommandUnresolved
			if !errors.As(err, &unresolved) || unresolved.RequestID != command.RequestID || unresolved.Action != command.Action || got.Response.Schema != "" || calls != 1 {
				t.Fatal("lost unresolved state or repeated dispatch")
			}
			if err.Error() != "publication "+tc.label+": command outcome unresolved; query the original receipt "+command.RequestID {
				t.Fatal("unexpected diagnostic")
			}
		})
	}
	client := fake(success, "application/json", nil, func(r *http.Response) { r.Header.Set("Codevium-Replayed", "false") })
	if _, err := client.WorkflowCommand(t.Context(), project, raw); err != nil {
		t.Fatal(err)
	}
	command.Action = "claim"
	raw, err = source.Canonical(command)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fake(nil, "application/json", nil, nil).WorkflowCommand(t.Context(), project, raw)
	if err == nil || strings.Contains(err.Error(), "publication") {
		t.Fatal("unrelated command changed")
	}
}
