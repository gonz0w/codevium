// SPDX-License-Identifier: BSD-3-Clause
package source

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"
)

func serverTree(files, size int) (Tree, map[string][]byte) {
	content := bytes.Repeat([]byte("x"), size)
	blob := ID("blob", content)
	tree := Tree{}
	for i := range files {
		tree = append(tree, Entry{Blob: &blob, Kind: "file", Mode: 0644, Path: fmt.Sprintf("f%04d", i)})
	}
	return tree, map[string][]byte{blob: content}
}
func TestServerProfilePreservesLocalBoundsAndIdentity(t *testing.T) {
	tree, blobs := serverTree(128, 8192)
	before, e := Canonical(tree)
	if e != nil {
		t.Fatal(e)
	}
	if e = tree.ValidateServer(blobs); e != nil {
		t.Fatal(e)
	}
	if tree.Validate(blobs) == nil {
		t.Fatal("server profile widened the local 50-file limit")
	}
	expected := sha256.Sum256(append([]byte("codevium/tree/v1\x00"), before...))
	actual, e := ObjectID("tree", tree)
	if e != nil || actual != hex.EncodeToString(expected[:]) {
		t.Fatal("server validation changed canonical identity")
	}
	after, e := Canonical(tree)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("validation mutated source")
	}
}
func TestServerProfileCardinalityAndFileBoundaries(t *testing.T) {
	for _, test := range []struct {
		files, size int
		ok          bool
	}{{1024, 1, true}, {1025, 1, false}, {1, 1 << 20, true}, {1, (1 << 20) + 1, false}} {
		tree, blobs := serverTree(test.files, test.size)
		if (tree.ValidateServer(blobs) == nil) != test.ok {
			t.Errorf("files=%d bytes=%d", test.files, test.size)
		}
	}
	tree := Tree{}
	for i := range 4096 {
		tree = append(tree, Entry{Kind: "directory", Mode: 0755, Path: fmt.Sprintf("d%04d", i)})
	}
	if e := tree.ValidateServer(map[string][]byte{}); e != nil {
		t.Fatal(e)
	}
	tree = append(tree, Entry{Kind: "directory", Mode: 0755, Path: "d4096"})
	if tree.ValidateServer(map[string][]byte{}) == nil {
		t.Fatal("4097 entries admitted")
	}
}
func TestServerProfileCountsMaterializedBytesDespiteDeduplication(t *testing.T) {
	tree, blobs := serverTree(32, 1<<20)
	if e := tree.ValidateServer(blobs); e != nil {
		t.Fatal(e)
	}
	extra := []byte("z")
	id := ID("blob", extra)
	blobs[id] = extra
	tree = append(tree, Entry{Blob: &id, Kind: "file", Mode: 0644, Path: "z"})
	if tree.ValidateServer(blobs) == nil {
		t.Fatal("deduplicated 32-MiB tree plus one byte admitted")
	}
}
func TestServerProfileKeepsPathContentAndLinkGuards(t *testing.T) {
	tree, blobs := serverTree(128, 8192)
	for _, test := range []struct {
		name   string
		change func(Tree, map[string][]byte)
	}{
		{"foreign-content", func(tree Tree, blobs map[string][]byte) { blobs[*tree[0].Blob] = []byte("corrupt") }},
		{"traversal", func(tree Tree, _ map[string][]byte) { tree[0].Path = "../outside" }},
		{"missing-parent", func(tree Tree, _ map[string][]byte) { tree[0].Path = "a/child" }},
		{"case-collision", func(tree Tree, _ map[string][]byte) { tree[1].Path = "F0000" }},
		{"invalid-mode", func(tree Tree, _ map[string][]byte) { tree[0].Mode = 04755 }},
		{"escaping-link", func(tree Tree, blobs map[string][]byte) {
			target := []byte("../outside")
			id := ID("blob", target)
			blobs[id] = target
			tree[0] = Entry{Blob: &id, Kind: "symlink", Mode: 0777, Path: "f0000"}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			candidate := slices.Clone(tree)
			content := map[string][]byte{}
			for k, v := range blobs {
				content[k] = v
			}
			test.change(candidate, content)
			if candidate.ValidateServer(content) == nil {
				t.Fatal("unsafe server source admitted")
			}
		})
	}
}

func TestLocalDevelopmentSourceBounds(t *testing.T) {
	bounds := ServerBounds(true)
	normal := ServerBounds(false)
	if bounds.FileBytes != 8<<20 || bounds.SourceBytes != 64<<20 || bounds.Files != 2048 ||
		normal.FileBytes != 1<<20 || normal.SourceBytes != 32<<20 || normal.Files != 1024 {
		t.Fatal("incorrect local or production source budget")
	}
	body := make([]byte, normal.FileBytes+1)
	entry, blobs := blobEntry("large.json", "file", 0644, body)
	tree := Tree{entry}
	if normal.Validate(tree, blobs) == nil || bounds.Validate(tree, blobs) != nil {
		t.Fatal("local source profile should admit larger verified files only here")
	}
}
