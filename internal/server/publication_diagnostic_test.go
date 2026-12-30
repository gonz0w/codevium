// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/wire"
)

func TestPublicationFailure(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{fmt.Errorf("private detail: %w", fault(503, "unresolved-request")), "commit-unknown"},
		{fault(403, "scope-rejected"), "scope-rejected"},
		{fault(409, "expired-authority"), "expired-authority"},
		{fault(503, "content-unavailable"), "content-unavailable"},
		{fault(409, "private body"), "other-fault"},
		{context.DeadlineExceeded, "deadline"},
		{context.Canceled, "canceled"},
		{errors.New("private query"), "internal"},
	} {
		if got := publicationFailure(tc.err); got != tc.want {
			t.Fatalf("unexpected class for %T", tc.err)
		}
	}
}

func TestPublicationDispatchLog(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(previous) })
	s := new(Server)
	for _, action := range []string{"claim", "publish-revision"} {
		c := wire.Command{Action: action, RequestID: strings.Repeat("a", 32)}
		_, _, _, err := s.dispatchWorkflow(t.Context(), &http.Request{}, "private-project", c, pilotHTTP)
		if err == nil {
			t.Fatal("expected missing identity rejection")
		}
	}
	if !strings.HasSuffix(buf.String(), "publication failure: identity-rejected\n") || bytes.Count(buf.Bytes(), []byte("\n")) != 1 || strings.Contains(buf.String(), "private-project") || strings.Contains(buf.String(), strings.Repeat("a", 32)) {
		t.Fatal("expected one sanitized diagnostic")
	}
}
