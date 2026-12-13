// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"net/http"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

// LocalPOCHandler serves only the explicit nonproduction local source and governed pilot.
// The executable must enforce its platform, loopback/private DB and lifetime
// guard before selecting this handler. ServeHTTP remains heartbeat-only.
func (s *Server) LocalPOCHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveHTTP(w, r, s.localPOCCommand) })
}

type localDeploymentKey struct{}

// LocalDeploymentHandler has the same routes as the pilot and the bounded
// local source profile. Only the loopback private deployment selects it.
func (s *Server) LocalDeploymentHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), localDeploymentKey{}, true)
		s.serveHTTP(w, r.WithContext(ctx), s.localPOCCommand)
	})
}

func deploymentSourceBounds(ctx context.Context) source.Bounds {
	local, _ := ctx.Value(localDeploymentKey{}).(bool)
	return source.ServerBounds(local)
}

func parseLocalPOCCommand(r *http.Request) (wire.Command, error) {
	c, err := readCommand(r)
	if err != nil {
		return c, err
	}
	switch c.Action {
	case "create-objective", "claim", "checkpoint", "publish-revision", "inspect", "heartbeat", "compose", "publish-evidence":
		return workflowEnvelope(c)
	default:
		return c, fault(405, "unsupported-action")
	}
}
func (s *Server) localPOCCommand(ctx context.Context, r *http.Request, project string) ([]byte, string, bool, error) {
	return s.workflowRequest(ctx, r, project, parseLocalPOCCommand)
}
