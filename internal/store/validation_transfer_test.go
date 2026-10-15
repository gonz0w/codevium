// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/gonz0w/codevium/internal/security"
	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/wire"
)

func TestValidationMetadataAndAuthenticatedSourceTransfer(t *testing.T) {
	l := evidenceLab(t)
	for _, task := range l.create(t) {
		role := task.Checkpoint.Role
		completeVariant(t, l, task, role == "expiration", role == "cache", role == "status", false)
	}
	job := jobFor(t, l)
	inspect := func(id *string, kind string, offset int) wire.Command {
		return l.command(t, "inspect", struct {
			ID     *string `json:"id"`
			Kind   string  `json:"kind"`
			Offset int     `json:"offset"`
		}{id, kind, offset}, nil)
	}
	response := l.must(t, "verifier", inspect(nil, "validation", 0))
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(response.Data, &metadata); err != nil {
		t.Fatal(err)
	}
	if _, exists := metadata["blobs"]; exists {
		t.Fatal("validation inspection inlines source bytes")
	}
	var public ValidationJob
	if err := json.Unmarshal(response.Data, &public); err != nil || public.CompositionID != job.CompositionID || public.Blobs != nil {
		t.Fatal("metadata lost identity or retained bytes", err)
	}
	for _, entry := range public.Tree {
		id := *entry.Blob
		var data []byte
		for {
			r := l.must(t, "verifier", inspect(&id, "blob", len(data)))
			var chunk struct {
				BlobID string `json:"blob_id"`
				Bytes  []byte `json:"bytes_b64"`
				Offset int    `json:"offset"`
				Total  int    `json:"total_bytes"`
			}
			if err := source.DecodeCanonical(r.Data, &chunk); err != nil || chunk.BlobID != id || chunk.Offset != len(data) || len(chunk.Bytes) > 32768 || chunk.Total > source.MaxFileBytes {
				t.Fatal("invalid authenticated chunk", err)
			}
			data = append(data, chunk.Bytes...)
			if len(data) == chunk.Total {
				break
			}
		}
		if !bytes.Equal(data, job.Blobs[id]) || source.ID("blob", data) != id {
			t.Fatal("published source bytes changed")
		}
	}
	// A credential used for metadata and earlier chunks grants no later read after
	// revocation. Existing private-upload visibility tests remain required too.
	principal, err := security.Identity(l.certs["verifier"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.s.ChangeCredential(principal, true, l.now); err != nil {
		t.Fatal(err)
	}
	_, err = l.do("verifier", inspect(job.Tree[0].Blob, "blob", 0))
	expectFault(t, err, "revoked")
}

func TestMaximumValidationMetadataFitsResponseCap(t *testing.T) {
	// Serialization bound only: this tree is never admitted for fixture execution.
	l := evidenceLab(t)
	for _, task := range l.create(t) {
		role := task.Checkpoint.Role
		completeVariant(t, l, task, role == "expiration", role == "cache", role == "status", false)
	}
	job := jobFor(t, l)
	job.Tree = source.Tree{}
	job.Blobs = map[string][]byte{}
	for i := range source.MaxFiles {
		data := bytes.Repeat([]byte{byte(i)}, source.MaxFileBytes)
		id := source.ID("blob", data)
		job.Blobs[id] = data
		job.Tree = append(job.Tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: fmt.Sprintf("file-%02d", i)})
	}
	metadata, err := source.Canonical(job)
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := source.Canonical(wire.Response{Data: metadata})
	if err != nil || len(envelope) > wire.MaxResponse {
		t.Fatal("maximum metadata exceeds response cap", len(envelope), err)
	}
	inline, err := source.Canonical(struct {
		Blobs map[string][]byte `json:"blobs"`
	}{job.Blobs})
	if err != nil || len(inline) <= wire.MaxResponse {
		t.Fatal("counterfactual did not reproduce inline response overflow", len(inline), err)
	}
}
