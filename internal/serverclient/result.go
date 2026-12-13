// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"context"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

var ErrWorkerResultUnresolved = errors.New("original worker result remains unresolved")

type WorkerResult struct {
	Observation                               wire.WorkerResult
	ArtifactRequestID                         string
	HistoricalIncarnation, CurrentIncarnation string
}

// WorkerResult reads only the original JobID receipt and matches saved intent.
// An unsigned result is an observation, never acceptance or a retry instruction.
func (c *Client) WorkerResult(ctx context.Context, project, jobID, jobDigest, profile string) (WorkerResult, error) {
	var zero WorkerResult
	if !source.ValidID(jobDigest, 64) || !source.ValidID(profile, 64) {
		return zero, errors.New("exact saved job/profile required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	receipt, inc, err := c.Receipt(ctx, project, jobID)
	if err != nil {
		return zero, err
	}
	if receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || receipt.Response == nil {
		return zero, ErrWorkerResultUnresolved
	}
	var record wire.WorkerResultRecord
	if receipt.Response.Versions.Task < 1 || source.DecodeCanonical(receipt.Response.Data, &record) != nil || record.Result.CheckFinal() != nil || record.Result.JobID != jobID || record.Result.JobDigest != jobDigest || record.Result.ProfileID != profile || !source.ValidID(record.ArtifactRequestID, 32) {
		return zero, errors.New("result differs from saved job/profile")
	}
	return WorkerResult{Observation: record.Result, ArtifactRequestID: record.ArtifactRequestID, HistoricalIncarnation: receipt.Response.Incarnation, CurrentIncarnation: inc}, nil
}
