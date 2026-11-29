// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"
	"errors"
	"testing"

	"github.com/gonz0w/codevium/internal/worker"
)

func TestUnpreparedNativeWorkerRetainsUnknownOutcome(t *testing.T) {
	packet := preparedWorkerDispatch{Job: worker.Job{ID: "unprepared"}}
	result, _, err := new(Server).runPreparedFreeBSDWorker(context.Background(), nil, packet, worker.Profile{}, workerHostConfig{}, nil)
	if !errors.Is(err, worker.ErrUnavailable) || !workerResultIdentity(result, packet.Job) || result.Outcome != "unknown" {
		t.Fatalf("unprepared dispatch lost its identity or reported a known outcome: %v, %v", result, err)
	}
}
