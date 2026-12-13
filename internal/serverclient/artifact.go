// SPDX-License-Identifier: BSD-3-Clause
package serverclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

var ErrArtifactUnresolved = errors.New("original worker artifact custody is unresolved")

type WorkerArtifact struct {
	Record                                               wire.WorkerArtifactRecord
	Bytes                                                []byte
	ReceiptID, HistoricalIncarnation, CurrentIncarnation string
}

// WorkerArtifact resolves the caller-retained original receipt and retrieves
// verified artifact bytes through existing read-only routes. It never submits
// or retries a mutation. The expected job/profile come from the saved job.
func (c *Client) WorkerArtifact(ctx context.Context, project, request, job, profile string) (WorkerArtifact, error) {
	var result WorkerArtifact
	if !source.ValidID(job, 64) || !source.ValidID(profile, 64) {
		return result, errors.New("exact saved job/profile required")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	receipt, inc, e := c.Receipt(ctx, project, request)
	if e != nil {
		return result, e
	}
	if receipt.State != "committed" || receipt.Status == nil || *receipt.Status != 200 || receipt.Response == nil {
		return result, ErrArtifactUnresolved
	}
	var record wire.WorkerArtifactRecord
	if source.DecodeCanonical(receipt.Response.Data, &record) != nil || !record.Valid() || record.JobDigest != job || record.ProfileID != profile {
		return result, errors.New("artifact receipt differs from saved job/profile")
	}
	body, readInc, e := c.blob(ctx, project, record.ArtifactBlob, record.ByteLength)
	if e != nil {
		return result, e
	}
	digest := sha256.Sum256(body)
	if readInc != inc || int64(len(body)) != record.ByteLength || hex.EncodeToString(digest[:]) != record.ArtifactSHA256 {
		return result, errors.New("artifact bytes or current incarnation changed")
	}
	original, e := source.Canonical(receipt.Response)
	if e != nil {
		return result, e
	}
	return WorkerArtifact{Record: record, Bytes: body, ReceiptID: source.ID("worker-artifact-receipt", original), HistoricalIncarnation: receipt.Response.Incarnation, CurrentIncarnation: inc}, nil
}
