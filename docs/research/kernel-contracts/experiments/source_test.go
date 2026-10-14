// SPDX-License-Identifier: BSD-3-Clause
package kernelcontracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

type entry struct {
	Path string
	Kind string
	Mode uint32
	Data []byte
}

func digest(domain string, data any) string {
	encoded, err := json.Marshal(data)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(append([]byte(domain+"\x00"), encoded...))
	return hex.EncodeToString(sum[:])
}

func snapshot(entries []entry) ([]entry, error) {
	out := make([]entry, len(entries))
	seen := map[string]string{}
	for i, item := range entries {
		if item.Path == "." || !utf8.ValidString(item.Path) || strings.ContainsAny(item.Path, "\\\x00") ||
			path.IsAbs(item.Path) || path.Clean(item.Path) != item.Path || item.Path == ".." || strings.HasPrefix(item.Path, "../") {
			return nil, errors.New("noncanonical source path")
		}
		if _, exists := seen[item.Path]; exists {
			return nil, errors.New("duplicate source path")
		}
		if (item.Kind != "file" && item.Kind != "directory" && item.Kind != "symlink") ||
			(item.Mode != 0o644 && item.Mode != 0o755 && !(item.Kind == "symlink" && item.Mode == 0o777)) {
			return nil, errors.New("unsupported source kind or mode")
		}
		if item.Kind == "directory" && (len(item.Data) != 0 || item.Mode != 0o755) {
			return nil, errors.New("invalid directory")
		}
		if item.Kind == "symlink" && (item.Mode != 0o777 || len(item.Data) == 0 || bytes.ContainsRune(item.Data, 0)) {
			return nil, errors.New("invalid symlink")
		}
		seen[item.Path] = item.Kind
		out[i] = item
		out[i].Data = bytes.Clone(item.Data)
		if item.Kind == "file" && len(item.Data) == 0 {
			out[i].Data = []byte{}
		}
	}
	for _, item := range out {
		for parent := path.Dir(item.Path); parent != "."; parent = path.Dir(parent) {
			if seen[parent] != "directory" {
				return nil, errors.New("missing directory or non-directory ancestor")
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func materialize(root string, entries []entry) error {
	canonical, err := snapshot(entries)
	if err != nil {
		return err
	}
	children, err := os.ReadDir(root)
	if err != nil || len(children) != 0 {
		return errors.New("materialization requires an empty owned directory")
	}
	for _, item := range canonical {
		name := filepath.Join(root, filepath.FromSlash(item.Path))
		switch item.Kind {
		case "directory":
			err = os.Mkdir(name, fs.FileMode(item.Mode))
			if err == nil {
				err = os.Chmod(name, fs.FileMode(item.Mode))
			}
		case "file":
			var file *os.File
			file, err = os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err == nil {
				_, err = file.Write(item.Data)
				if err == nil {
					err = file.Chmod(fs.FileMode(item.Mode))
				}
				closeErr := file.Close()
				if err == nil {
					err = closeErr
				}
			}
		case "symlink":
			err = os.Symlink(string(item.Data), name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func capture(root string) ([]entry, error) {
	var entries []entry
	err := filepath.WalkDir(root, func(name string, node fs.DirEntry, err error) error {
		if err != nil || name == root {
			return err
		}
		info, err := node.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		item := entry{Path: filepath.ToSlash(relative), Mode: uint32(info.Mode().Perm()), Kind: "file"}
		switch {
		case node.Type()&os.ModeSymlink != 0:
			item.Kind, item.Mode = "symlink", 0o777
			target, readErr := os.Readlink(name)
			item.Data, err = []byte(target), readErr
		case node.IsDir():
			item.Kind = "directory"
		default:
			item.Data, err = os.ReadFile(name)
		}
		entries = append(entries, item)
		return err
	})
	if err != nil {
		return nil, err
	}
	return snapshot(entries)
}

type edit struct {
	Path   string
	Before *entry
	After  *entry
}

// This is a whole-path preimage baseline, not Pijul's patch algebra.
func apply(base []entry, edits []edit) ([]entry, error) {
	current := map[string]entry{}
	for _, item := range base {
		current[item.Path] = item
	}
	for _, change := range edits {
		item, exists := current[change.Path]
		if (change.Before == nil && exists) || (change.Before != nil && (!exists || !reflect.DeepEqual(item, *change.Before))) {
			return nil, errors.New("preimage conflict")
		}
		if change.After == nil {
			delete(current, change.Path)
		} else {
			if change.After.Path != change.Path {
				return nil, errors.New("edit path mismatch")
			}
			current[change.Path] = *change.After
		}
	}
	var entries []entry
	for _, item := range current {
		entries = append(entries, item)
	}
	return snapshot(entries)
}

func TestSourceRoundTrip(t *testing.T) {
	fixtures := []entry{
		{"src", "directory", 0o755, nil},
		{"src/main.go", "file", 0o644, []byte("package main\n")},
		{"run", "file", 0o755, []byte("#!/bin/sh\nexit 0\n")},
		{"binary", "file", 0o644, []byte{0, 255, 0, 13, 10}},
		{"empty", "directory", 0o755, nil},
		{"empty-file", "file", 0o644, nil},
		{"link", "symlink", 0o777, []byte("src/main.go")},
	}
	want, err := snapshot(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := materialize(root, fixtures); err != nil {
		t.Fatal(err)
	}
	got, err := capture(root)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch: %v\n%#v\n%#v", err, got, want)
	}
	beforeMutation := digest("tree-v1", want)
	fixtures[1].Data[0] = 'X'
	if digest("tree-v1", want) != beforeMutation {
		t.Fatal("snapshot aliases mutable input")
	}
}

func TestSourceIdentityAndRename(t *testing.T) {
	a := entry{"a", "file", 0o644, []byte("same bytes")}
	b := entry{"b", "file", 0o755, []byte("executable")}
	first, _ := snapshot([]entry{a, b})
	second, _ := snapshot([]entry{b, a})
	if digest("tree-v1", first) != digest("tree-v1", second) {
		t.Fatal("input order changed canonical identity")
	}
	renamed := a
	renamed.Path = "renamed"
	next, err := apply(first, []edit{{"a", &a, nil}, {"renamed", nil, &renamed}})
	if err != nil || len(next) != 2 || digest("blob-v1", a.Data) != digest("blob-v1", renamed.Data) {
		t.Fatal("rename lost content identity", err)
	}
	if digest("tree-v1", first) == digest("tree-v1", next) {
		t.Fatal("rename did not change tree identity")
	}
	r1 := digest("revision-v1", []string{"change-A", digest("tree-v1", first), "parent-1"})
	r2 := digest("revision-v1", []string{"change-A", digest("tree-v1", next), "parent-1"})
	if r1 == r2 {
		t.Fatal("stable change must have distinct immutable revisions")
	}
	if r1 == digest("revision-v1", []string{"change-A", digest("tree-v1", first), "different-parent"}) {
		t.Fatal("causal dependencies were omitted from revision identity")
	}
}

func TestSourceDependentEditRequiresItsPreimage(t *testing.T) {
	first := entry{"api", "file", 0o644, []byte("contract-v1")}
	second, third := first, first
	second.Data, third.Data = []byte("contract-v2"), []byte("contract-v3")
	dependent := []edit{{"api", &second, &third}}
	if _, err := apply([]entry{first}, dependent); err == nil {
		t.Fatal("dependent edit applied before its prerequisite")
	}
	base, err := apply([]entry{first}, []edit{{"api", &first, &second}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := apply(base, dependent)
	if err != nil || string(result[0].Data) != "contract-v3" {
		t.Fatal("dependent edit did not apply after prerequisite", err)
	}
}

func TestSourceCompositionAndConflict(t *testing.T) {
	a, b := entry{"a", "file", 0o644, []byte("A")}, entry{"b", "file", 0o644, []byte("B")}
	aa, bb := a, b
	aa.Data, bb.Data = []byte("A2"), []byte("B2")
	base := []entry{a, b}
	forward, err := apply(base, []edit{{"a", &a, &aa}, {"b", &b, &bb}})
	if err != nil {
		t.Fatal(err)
	}
	reverse, err := apply(base, []edit{{"b", &b, &bb}, {"a", &a, &aa}})
	if err != nil || !reflect.DeepEqual(forward, reverse) {
		t.Fatal("independent edits do not commute", err)
	}
	if _, err := apply(forward, []edit{{"a", &a, &a}}); err == nil {
		t.Fatal("stale preimage was accepted")
	}
}

func TestSourceRejectsUnsafeMaterialization(t *testing.T) {
	for _, name := range []string{"../escape", "/absolute", "a/../b", "a\\b", ""} {
		t.Run(strings.ReplaceAll(name, "/", "_"), func(t *testing.T) {
			if _, err := snapshot([]entry{{name, "file", 0o644, nil}}); err == nil {
				t.Fatal("unsafe path accepted")
			}
		})
	}
	if _, err := snapshot([]entry{{"parent", "symlink", 0o777, []byte("../outside")}, {"parent/file", "file", 0o644, nil}}); err == nil {
		t.Fatal("symlink ancestor accepted")
	}
}

func TestSourceRepresentationAccounting(t *testing.T) {
	shared := bytes.Repeat([]byte{0xa5}, 64*1024)
	base := []entry{{"binary", "file", 0o644, shared}, {"code", "file", 0o644, []byte("v1")}}
	next := []entry{{"binary", "file", 0o644, shared}, {"code", "file", 0o644, []byte("v2")}}
	inline, _ := json.Marshal([][]entry{base, next})
	blobs := map[string][]byte{}
	type manifestEntry struct {
		Path, Kind string
		Mode       uint32
		Blob       string
	}
	var manifests [][]manifestEntry
	for _, tree := range [][]entry{base, next} {
		var manifest []manifestEntry
		for _, item := range tree {
			id := digest("blob-v1", item.Data)
			blobs[id] = item.Data
			manifest = append(manifest, manifestEntry{item.Path, item.Kind, item.Mode, id})
		}
		manifests = append(manifests, manifest)
	}
	for index, manifest := range manifests {
		var hydrated []entry
		for _, item := range manifest {
			hydrated = append(hydrated, entry{item.Path, item.Kind, item.Mode, blobs[item.Blob]})
		}
		if !reflect.DeepEqual(hydrated, [][]entry{base, next}[index]) {
			t.Fatal("deduplicated representation lost source metadata")
		}
	}
	hybrid, _ := json.Marshal(struct {
		Blobs     map[string][]byte
		Manifests [][]manifestEntry
	}{blobs, manifests})
	if len(blobs) != 3 || len(hybrid) >= len(inline) {
		t.Fatal("fixture did not demonstrate unchanged-blob reuse")
	}
	t.Logf("two inline trees=%d bytes; deduplicated blobs/manifests=%d bytes; unique blobs=%d (encoding accounting, not a performance benchmark)", len(inline), len(hybrid), len(blobs))
}
