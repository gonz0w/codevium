// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"net/http"

	"github.com/gonz0w/codevium/internal/source"
)

// LocalPOCHandler serves only the explicit nonproduction local source and governed pilot.
// The executable must enforce its platform, loopback/private DB and lifetime
// guard before selecting this handler. ServeHTTP admits only first work.
func (s *Server) LocalPOCHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveHTTP(w, r, s.workflow) })
}

type localDeploymentKey struct{}

// LocalDeploymentHandler has the same routes as the pilot and the bounded
// local source profile. Only the loopback private deployment selects it.
func (s *Server) LocalDeploymentHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := context.WithValue(r.Context(), localDeploymentKey{}, true)
		s.serveHTTP(w, r.WithContext(ctx), s.workflow)
	})
}

func deploymentSourceBounds(ctx context.Context) source.Bounds {
	local, _ := ctx.Value(localDeploymentKey{}).(bool)
	return source.ServerBounds(local)
}
