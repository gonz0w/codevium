// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"crypto/x509"
	"github.com/gonz0w/codevium/internal/worker"
)

// Concrete source call path; deliberately not registered by a route, scheduler,
// server flag or config default. Native/issuer/database qualification precedes
// activation. The root service receives no DB credentials or oracle capability.
func (s *Server) runPreparedFreeBSDWorker(ctx context.Context, certs []*x509.Certificate, packet preparedWorkerDispatch, p worker.Profile, h workerHostConfig, oracle worker.Oracle) (worker.Result, workerRunSnapshot, error) {
	native, e := worker.OpenFreeBSDSupervisor(ctx, packet.Job, p, h.Facility)
	if e != nil {
		return initialWorkerResult(packet.Job), workerRunSnapshot{}, e
	}
	defer native.Close()
	return s.runPreparedWorker(ctx, certs, packet, p, h, native, oracle)
}
