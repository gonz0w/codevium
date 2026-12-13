// SPDX-License-Identifier: BSD-3-Clause
package localvm

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"

	"github.com/gonz0w/codevium/internal/source"
)

const (
	SourceLimit   = 96 << 20 // 64 MiB of raw bytes, plus base64 and bounded tree metadata
	ArtifactLimit = 16 << 20
	CheckLimit    = 8 << 10
)

type Source struct {
	Tree     source.Tree
	Blobs    map[string][]byte
	Packages []string `json:",omitempty"`
}

// CheckPackages accepts only ordered project-local Go package paths.
func CheckPackages(packages []string) error {
	if len(packages) > 16 || !slices.IsSorted(packages) {
		return errors.New("invalid build package list")
	}
	for i, name := range packages {
		path, ok := strings.CutPrefix(name, "./")
		if !ok || strings.Contains(path, "...") || !source.ValidPath(path) || (i > 0 && packages[i-1] == name) {
			return errors.New("invalid project-relative build package")
		}
	}
	return nil
}

type Probe struct {
	Method string
	Path   string
}

type Response struct {
	Status int
	Body   []byte
}

// Frame enforces the size limit before allocating from a guest-provided header.
func ReadFrame(r io.Reader, limit uint32) ([]byte, error) {
	var size uint32
	if err := binary.Read(r, binary.BigEndian, &size); err != nil {
		return nil, err
	}
	if size > limit {
		return nil, errors.New("VM protocol frame exceeds limit")
	}
	b := make([]byte, size)
	_, err := io.ReadFull(r, b)
	return b, err
}

func WriteFrame(w io.Writer, b []byte) error {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(b)))
	n, err := w.Write(header[:])
	if err != nil {
		return err
	}
	if n != len(header) {
		return io.ErrShortWrite
	}
	n, err = w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

func ReadJSON(r io.Reader, limit uint32, out any) error {
	b, err := ReadFrame(r, limit)
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("VM protocol message has trailing JSON")
	}
	return nil
}

func WriteJSON(w io.Writer, value any, limit int) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(b) > limit {
		return errors.New("VM protocol message exceeds limit")
	}
	return WriteFrame(w, b)
}
