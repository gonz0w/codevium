// SPDX-License-Identifier: BSD-3-Clause
package fixture

import (
	"context"
	"errors"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
)

type sourceChunk struct {
	BlobID string `json:"blob_id"`
	Bytes  []byte `json:"bytes_b64"`
	Offset int    `json:"offset"`
	Total  int    `json:"total_bytes"`
}

// validationSources never uses inline bytes or accepts an unreferenced blob.
// The fetcher is the same authenticated command path used for job inspection.
func validationSources(ctx context.Context, job *store.ValidationJob, fetch func(context.Context, string, int) (sourceChunk, error)) (map[string][]byte, error) {
	invalid := errors.New("invalid validation source transfer")
	if job == nil || job.Tree == nil || len(job.Tree) > source.MaxEntries {
		return nil, invalid
	}
	treeID, err := source.ObjectID("tree", job.Tree)
	if err != nil || treeID != job.Composition.TreeID {
		return nil, invalid
	}
	compositionID, err := source.ObjectID("composition", job.Composition)
	if err != nil || compositionID != job.CompositionID || job.Composition.ObjectiveID != job.Objective.ID {
		return nil, invalid
	}
	files := 0
	for _, entry := range job.Tree {
		if entry.Kind != "directory" {
			files++
			if files > source.MaxFiles || entry.Blob == nil || !source.ValidID(*entry.Blob, 64) {
				return nil, invalid
			}
		} else if entry.Blob != nil {
			return nil, invalid
		}
	}
	blobs := map[string][]byte{}
	for _, entry := range job.Tree {
		if entry.Blob == nil {
			continue
		}
		id := *entry.Blob
		if _, ok := blobs[id]; ok {
			continue
		}
		var data []byte
		total := -1
		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			chunk, err := fetch(ctx, id, len(data))
			if err != nil {
				return nil, err
			}
			if chunk.BlobID != id || chunk.Offset != len(data) || chunk.Total < len(data) || chunk.Total > source.MaxFileBytes || total != -1 && total != chunk.Total {
				return nil, invalid
			}
			total = chunk.Total
			if len(chunk.Bytes) != min(32768, total-len(data)) {
				return nil, invalid
			}
			data = append(data, chunk.Bytes...)
			if len(data) == total {
				break
			}
		}
		if source.ID("blob", data) != id {
			return nil, invalid
		}
		blobs[id] = data
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := job.Tree.Validate(blobs); err != nil {
		return nil, err
	}
	return blobs, nil
}
