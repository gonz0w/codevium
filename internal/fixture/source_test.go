// SPDX-License-Identifier: BSD-3-Clause
package fixture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
)

func transferJob(t *testing.T, contents [][]byte) (*store.ValidationJob, map[string][]byte) {
	t.Helper()
	job := &store.ValidationJob{Tree: source.Tree{}, Objective: store.Objective{ID: "test-objective"}}
	blobs := map[string][]byte{}
	for i, data := range contents {
		id := source.ID("blob", data)
		job.Tree = append(job.Tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: fmt.Sprintf("file-%02d", i)})
		blobs[id] = data
	}
	bindTransferJob(t, job)
	return job, blobs
}

func bindTransferJob(t *testing.T, job *store.ValidationJob) {
	t.Helper()
	var err error
	job.Composition.TreeID, err = source.ObjectID("tree", job.Tree)
	if err != nil {
		t.Fatal(err)
	}
	job.Composition.ObjectiveID = job.Objective.ID
	job.CompositionID, err = source.ObjectID("composition", job.Composition)
	if err != nil {
		t.Fatal(err)
	}
}

func TestValidationSourceTransferMaximumAndDuplicateEmptyFiles(t *testing.T) {
	for _, maximum := range []bool{true, false} {
		var contents [][]byte
		if maximum {
			for i := range source.MaxFiles {
				contents = append(contents, bytes.Repeat([]byte{byte(i)}, source.MaxFileBytes))
			}
		} else {
			contents = [][]byte{{}, {}, []byte("duplicate"), []byte("duplicate")}
		}
		job, blobs := transferJob(t, contents)
		calls := 0
		got, err := validationSources(context.Background(), job, func(_ context.Context, id string, offset int) (sourceChunk, error) {
			calls++
			data := blobs[id]
			return sourceChunk{id, data[offset:min(offset+32768, len(data))], offset, len(data)}, nil
		})
		if err != nil || len(got) != len(blobs) {
			t.Fatal(len(got), err)
		}
		for id, data := range blobs {
			if !bytes.Equal(data, got[id]) {
				t.Fatal("source bytes changed")
			}
		}
		expected := 2
		if maximum {
			expected = 100
		}
		if calls != expected {
			t.Fatal("wrong fetch count", calls, expected)
		}
	}
}

func TestValidationSourceTransferRejectsMalformedChunksAndAuthorityErrors(t *testing.T) {
	denied := errors.New("scope-rejected")
	for _, mode := range []string{"identity", "offset", "negative-total", "oversized-file", "short", "long", "digest", "changing-total", "denied", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			job, blobs := transferJob(t, [][]byte{bytes.Repeat([]byte("x"), source.MaxFileBytes)})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			_, err := validationSources(ctx, job, func(_ context.Context, id string, offset int) (sourceChunk, error) {
				calls++
				data := blobs[id]
				chunk := sourceChunk{id, bytes.Clone(data[offset:min(offset+32768, len(data))]), offset, len(data)}
				switch mode {
				case "identity":
					chunk.BlobID = source.ID("blob", []byte("other"))
				case "offset":
					chunk.Offset++
				case "negative-total":
					chunk.Total = -1
				case "oversized-file":
					chunk.Total++
				case "short":
					chunk.Bytes = chunk.Bytes[:len(chunk.Bytes)-1]
				case "long":
					chunk.Bytes = append(chunk.Bytes, 'x')
				case "digest":
					chunk.Bytes[0] ^= 1
				case "changing-total":
					if calls == 2 {
						chunk.Total--
					}
				case "denied":
					return sourceChunk{}, denied
				case "cancelled":
					cancel()
				}
				return chunk, nil
			})
			if err == nil || calls > 2 || mode == "denied" && !errors.Is(err, denied) || mode == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("bad transfer accepted or error lost", calls, err)
			}
		})
	}
}

func TestValidationSourceTransferRejectsInvalidTreeAndBindings(t *testing.T) {
	for _, mode := range []string{"too-many-files", "too-many-entries", "nil-blob", "bad-blob", "directory-blob", "nil-tree", "path", "tree-id", "composition-id", "objective-id"} {
		t.Run(mode, func(t *testing.T) {
			job, blobs := transferJob(t, [][]byte{[]byte("source")})
			switch mode {
			case "too-many-files":
				job.Tree = bytesToEntries(source.MaxFiles + 1)
			case "too-many-entries":
				job.Tree = make(source.Tree, source.MaxEntries+1)
			case "nil-blob":
				job.Tree[0].Blob = nil
			case "bad-blob":
				id := "invalid"
				job.Tree[0].Blob = &id
			case "directory-blob":
				job.Tree[0].Kind = "directory"
			case "nil-tree":
				job.Tree = nil
			case "path":
				job.Tree[0].Path = "../escape"
			}
			bindTransferJob(t, job)
			switch mode {
			case "tree-id":
				job.Composition.TreeID = "wrong"
			case "composition-id":
				job.CompositionID = "wrong"
			case "objective-id":
				job.Objective.ID = "wrong"
			}
			calls := 0
			_, err := validationSources(context.Background(), job, func(_ context.Context, id string, offset int) (sourceChunk, error) {
				calls++
				return sourceChunk{id, blobs[id], offset, len(blobs[id])}, nil
			})
			if err == nil || mode != "path" && calls != 0 {
				t.Fatal("invalid metadata fetched or accepted", calls, err)
			}
		})
	}
}

func bytesToEntries(n int) source.Tree {
	var tree source.Tree
	for i := range n {
		id := source.ID("blob", []byte("source"))
		tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: fmt.Sprintf("file-%02d", i)})
	}
	return tree
}

func TestValidationTransferFreshnessRejectsReplacedJob(t *testing.T) {
	job := &store.ValidationJob{CompositionID: "composition", Authority: store.Authority{Mode: "active", Incarnation: "incarnation"}, PolicyEpoch: 1, TrustEpoch: 1, IssuerEpoch: 1}
	if !sameValidationJob(job, job) || sameValidationJob(job, nil) {
		t.Fatal("invalid freshness comparison")
	}
	for field := range 6 {
		current := *job
		switch field {
		case 0:
			current.Authority.Mode = "recovering"
		case 1:
			current.Authority.Incarnation = "other"
		case 2:
			current.CompositionID = "other"
		case 3:
			current.PolicyEpoch++
		case 4:
			current.TrustEpoch++
		case 5:
			current.IssuerEpoch++
		}
		if sameValidationJob(job, &current) {
			t.Fatal("stale transfer remained executable", field)
		}
	}
}
