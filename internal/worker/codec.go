// SPDX-License-Identifier: BSD-3-Clause
package worker

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"

	"github.com/gonz0w/codevium/internal/source"
)

type blobRef struct {
	ID     string `json:"id"`
	Length int64  `json:"length"`
}
type request struct {
	ArtifactBytes int64       `json:"artifact_bytes"`
	Blobs         []blobRef   `json:"blobs"`
	Job           Job         `json:"job"`
	Phase         string      `json:"phase"`
	Schema        string      `json:"schema"`
	Tree          source.Tree `json:"tree"`
}
type response struct {
	ArtifactBytes int64  `json:"artifact_bytes"`
	JobDigest     string `json:"job_digest"`
	Phase         string `json:"phase"`
	Schema        string `json:"schema"`
}

func writeHeader(w io.Writer, v any) error {
	b, e := source.Canonical(v)
	if e != nil || len(b) > 1<<20 {
		return errors.New("worker header limit")
	}
	if e = binary.Write(w, binary.BigEndian, uint32(len(b))); e != nil {
		return e
	}
	n, e := w.Write(b)
	if e == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return e
}
func readHeader(r io.Reader, v any) error {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n == 0 || n > 1<<20 {
		return errors.New("invalid worker frame length")
	}
	b := make([]byte, n)
	if _, e := io.ReadFull(r, b); e != nil {
		return e
	}
	return source.DecodeCanonical(b, v)
}
func packet(j Job, p Profile, phase string, tree source.Tree, blobs map[string][]byte, artifact []byte) ([]byte, error) {
	h := request{Blobs: []blobRef{}, Job: j, Phase: phase, Schema: "codevium.worker-input/v1", Tree: source.Tree{}}
	if phase == "build" {
		if len(artifact) != 0 || sourceInput(j, p, tree, blobs) != nil {
			return nil, errors.New("invalid build input")
		}
		h.Tree = tree
		ids := []string{}
		seen := map[string]bool{}
		for _, e := range tree {
			if e.Blob != nil && !seen[*e.Blob] {
				seen[*e.Blob] = true
				ids = append(ids, *e.Blob)
			}
		}
		slices.Sort(ids)
		for _, id := range ids {
			h.Blobs = append(h.Blobs, blobRef{id, int64(len(blobs[id]))})
		}
	} else if phase == "test" && j.Check(p) == nil && len(artifact) > 0 && int64(len(artifact)) <= p.Limits.ArtifactBytes {
		h.ArtifactBytes = int64(len(artifact))
	} else {
		return nil, errors.New("invalid worker phase/input")
	}
	var out bytes.Buffer
	if e := writeHeader(&out, h); e != nil {
		return nil, e
	}
	for _, ref := range h.Blobs {
		out.Write(blobs[ref.ID])
	}
	out.Write(artifact)
	return out.Bytes(), nil
}
func readRequest(r io.Reader, p Profile) (request, map[string][]byte, []byte, error) {
	var h request
	if readHeader(r, &h) != nil || h.Schema != "codevium.worker-input/v1" || h.Job.Check(p) != nil || h.Blobs == nil || h.Tree == nil {
		return h, nil, nil, errors.New("invalid worker input header")
	}
	blobs := map[string][]byte{}
	total, last := int64(0), ""
	if h.Phase == "build" {
		if h.ArtifactBytes != 0 || len(h.Tree) > source.ServerMaxEntries || len(h.Blobs) > source.ServerMaxFiles {
			return h, nil, nil, errors.New("build input bounds")
		}
		for _, ref := range h.Blobs {
			if !source.ValidID(ref.ID, 64) || ref.ID <= last || ref.Length < 0 || ref.Length > p.Limits.SourceBytes-total {
				return h, nil, nil, errors.New("blob frame bounds")
			}
			total += ref.Length
			last = ref.ID
			b := make([]byte, ref.Length)
			if _, e := io.ReadFull(r, b); e != nil || source.ID("blob", b) != ref.ID {
				return h, nil, nil, errors.New("incomplete/corrupt source frame")
			}
			blobs[ref.ID] = b
		}
		if sourceInput(h.Job, p, h.Tree, blobs) != nil {
			return h, nil, nil, errors.New("source graph mismatch")
		}
		referenced := map[string]bool{}
		for _, entry := range h.Tree {
			if entry.Blob != nil {
				referenced[*entry.Blob] = true
			}
		}
		if len(referenced) != len(blobs) {
			return h, nil, nil, errors.New("unreferenced worker blob")
		}
		return h, blobs, nil, nil
	}
	if h.Phase != "test" || len(h.Tree) != 0 || len(h.Blobs) != 0 || h.ArtifactBytes < 1 || h.ArtifactBytes > p.Limits.ArtifactBytes {
		return h, nil, nil, errors.New("test input bounds")
	}
	artifact := make([]byte, h.ArtifactBytes)
	if _, e := io.ReadFull(r, artifact); e != nil {
		return h, nil, nil, e
	}
	return h, blobs, artifact, nil
}
func readResponse(b []byte, j Job, p Profile, phase string) ([]byte, error) {
	r := bytes.NewReader(b)
	var h response
	if readHeader(r, &h) != nil || h.Schema != "codevium.worker-output/v1" || h.JobDigest != j.Digest() || h.Phase != phase || h.ArtifactBytes < 0 || h.ArtifactBytes > p.Limits.ArtifactBytes || h.ArtifactBytes != int64(r.Len()) || phase == "build" && h.ArtifactBytes == 0 || phase == "test" && h.ArtifactBytes != 0 {
		return nil, errors.New("invalid/incomplete guest output")
	}
	artifact := make([]byte, h.ArtifactBytes)
	_, e := io.ReadFull(r, artifact)
	return artifact, e
}
