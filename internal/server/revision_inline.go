// SPDX-License-Identifier: BSD-3-Clause
package server

import (
	"context"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
	"github.com/jackc/pgx/v5"
)

// The small-tree form carries canonical metadata with the proposal. It does
// not carry file contents. Parent and proposed files must already be present
// in this project and are verified under the ordinary publication authority.
type inlineRevision struct {
	ChangeID     string  `json:"change_id"`
	Dependencies []byte  `json:"dependencies"`
	Intent       string  `json:"intent"`
	Manifest     []byte  `json:"manifest"`
	ParentID     *string `json:"parent_id"`
	TreeID       string  `json:"tree_id"`
}

func publicationMetadata(c wire.Command) (revisionPublicationPayload, *inlineRevision, error) {
	p, err := wire.Payload[revisionPublicationPayload](c)
	if err == nil || c.TaskID == nil {
		return p, nil, err
	}
	in, e := wire.Payload[inlineRevision](c)
	if e != nil || source.ID("tree", in.Manifest) != in.TreeID {
		return p, nil, fault(400, "invalid-envelope")
	}
	return revisionPublicationPayload{in.ChangeID, source.ID("blob", in.Dependencies), in.Intent, source.ID("blob", in.Manifest), in.ParentID, in.TreeID}, &in, nil
}

const inlineTreeBytes = 1 << 20

// Bound logical bytes (including duplicate paths' content) before transferring
// any body. Join the second read to the exact sizes and rehash every file.
func verifyInlineTree(ctx context.Context, tx pgx.Tx, project string, tree source.Tree, blobs map[string][]byte) error {
	if err := readTreeBlobs(ctx, tx, project, tree, blobs, inlineTreeBytes); err != nil {
		return err
	}
	if deploymentSourceBounds(ctx).Validate(tree, blobs) != nil {
		return fault(400, "invalid-envelope")
	}
	return nil
}

// readTreeBlobs fetches distinct files in two project-scoped reads. Callers
// supply an empty map or verified parent blobs from this same transaction.
// Apply their own tree and module validation only after both reads succeed.
func readTreeBlobs(ctx context.Context, tx pgx.Tx, project string, tree source.Tree, blobs map[string][]byte, maximum int) error {
	wanted := make(map[string]bool, len(tree))
	var missing []string
	ids := make([]string, 0, len(tree))
	for _, entry := range tree {
		if entry.Blob != nil {
			id := *entry.Blob
			ids = append(ids, id)
			if _, cached := blobs[id]; !cached && !wanted[id] {
				missing = append(missing, id)
			}
			wanted[id] = true
		}
	}
	// Reuse only verified files from the parent within this publication.
	for id := range blobs {
		if !wanted[id] {
			delete(blobs, id)
		}
	}
	sizes := map[string]int32{}
	if len(missing) > 0 {
		rows, err := tx.Query(ctx, `SELECT id,byte_length FROM codevium.blobs WHERE project_id=$1 AND id=ANY($2::text[])`, project, missing)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var n int32
			if err = rows.Scan(&id, &n); err != nil {
				rows.Close()
				return err
			}
			sizes[id] = n
		}
		if err = rows.Err(); err != nil {
			return err
		}
	}
	total := 0
	for _, id := range ids {
		n, ok := sizes[id]
		if b, cached := blobs[id]; cached {
			n, ok = int32(len(b)), true
		}
		if !ok {
			return fault(403, "scope-rejected")
		}
		if n < 0 || int(n) > maximum-total {
			return fault(413, "content-limit")
		}
		total += int(n)
	}
	if len(sizes) > 0 {
		keys := make([]string, 0, len(sizes))
		lengths := make([]int32, 0, len(sizes))
		for id, n := range sizes {
			keys = append(keys, id)
			lengths = append(lengths, n)
		}
		rows, err := tx.Query(ctx, `SELECT b.id,b.body FROM unnest($2::text[],$3::integer[]) AS expected(id,n)
 JOIN codevium.blobs b ON b.project_id=$1 AND b.id=expected.id AND b.byte_length=expected.n AND octet_length(b.body)=expected.n`, project, keys, lengths)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id string
			var data []byte
			if err = rows.Scan(&id, &data); err != nil {
				rows.Close()
				return err
			}
			if n, ok := sizes[id]; !ok || int(n) != len(data) || source.ID("blob", data) != id {
				rows.Close()
				return fault(503, "recovering")
			}
			blobs[id] = data
		}
		if err = rows.Err(); err != nil {
			return err
		}
	}
	if len(blobs) != len(wanted) {
		return fault(503, "recovering")
	}
	return nil
}
