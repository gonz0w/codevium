// SPDX-License-Identifier: BSD-3-Clause
package source

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func blobEntry(p, kind string, mode int, b []byte) (Entry, map[string][]byte) {
	id := ID("blob", b)
	return Entry{&id, kind, mode, p}, map[string][]byte{id: b}
}
func TestTypedIdentityAndCanonicalRejection(t *testing.T) {
	b := []byte{0, 255, 10}
	expected := sha256.Sum256(append([]byte("codevium/blob/v1\x00"), b...))
	if ID("blob", b) != hex.EncodeToString(expected[:]) || ID("tree", b) == ID("blob", b) {
		t.Fatal("typed hash contract")
	}
	entry, blobs := blobEntry("x", "file", 0644, b)
	tree := Tree{entry}
	encoded, e := Canonical(tree)
	if e != nil {
		t.Fatal(e)
	}
	if e = tree.Validate(blobs); e != nil {
		t.Fatal(e)
	}
	if !bytes.HasPrefix(encoded, []byte(`[{"blob":`)) {
		t.Fatal(string(encoded))
	}
	var decoded Tree
	if e = DecodeCanonical(encoded, &decoded); e != nil {
		t.Fatal(e)
	}
	for _, bad := range [][]byte{
		[]byte(`[{"blob":null,"kind":"directory","mode":493,"path":"x","path":"y"}]`),
		[]byte(`[{"blob":null,"kind":"directory","mode":493,"Path":"x"}]`),
		[]byte(`[{"blob":null,"kind":"directory","mode":493,"path":"x","extra":1}]`),
		append(append([]byte{}, encoded...), []byte(` []`)...), append([]byte(" "), encoded...), {0xff},
	} {
		if DecodeCanonical(bad, &decoded) == nil {
			t.Fatalf("accepted invalid encoding %q", bad)
		}
	}
}
func TestTreeSafety(t *testing.T) {
	valid, blobs := blobEntry("safe", "file", 0644, []byte("sentinel"))
	for _, p := range []string{"/absolute", "../outside", "a/../x", "a//x", ".", "a/./b", "a\\b", "snow☃", strings.Repeat("a", 256)} {
		ent := valid
		ent.Path = p
		if (Tree{ent}).Validate(blobs) == nil {
			t.Fatalf("accepted %q", p)
		}
	}
	for name, tree := range map[string]Tree{
		"duplicate": {valid, valid}, "case": {{Blob: valid.Blob, Kind: "file", Mode: 0644, Path: "Safe"}, valid},
		"missing-parent": {{Blob: valid.Blob, Kind: "file", Mode: 0644, Path: "a/b"}},
		"file-ancestor":  {{Blob: valid.Blob, Kind: "file", Mode: 0644, Path: "a"}, {Blob: valid.Blob, Kind: "file", Mode: 0644, Path: "a/b"}},
		"mode":           {{Blob: valid.Blob, Kind: "file", Mode: 0600, Path: "x"}}, "kind": {{Blob: valid.Blob, Kind: "device", Mode: 0644, Path: "x"}},
		"dir-blob": {{Blob: valid.Blob, Kind: "directory", Mode: 0755, Path: "x"}},
	} {
		t.Run(name, func(t *testing.T) {
			if tree.Validate(blobs) == nil {
				t.Fatal("unsafe tree accepted")
			}
		})
	}
	if (Tree{valid}).Validate(map[string][]byte{}) == nil {
		t.Fatal("missing blob accepted")
	}
	if (Tree{valid}).Validate(map[string][]byte{*valid.Blob: []byte("tampered")}) == nil {
		t.Fatal("corrupt blob accepted")
	}
	for _, target := range []string{"/etc/passwd", "../outside", "a/../../outside", "", "link"} {
		ent, b := blobEntry("link", "symlink", 0777, []byte(target))
		if (Tree{ent}).Validate(b) == nil {
			t.Fatalf("unsafe symlink %q", target)
		}
	}
	// Each target is lexically inside the root, but a/.. through d's link escapes.
	a, ab := blobEntry("a", "symlink", 0777, []byte("."))
	b, bb := blobEntry("b", "symlink", 0777, []byte("a/../foreign"))
	for k, v := range bb {
		ab[k] = v
	}
	if (Tree{a, b}).Validate(ab) == nil {
		t.Fatal("symlink-chain traversal accepted")
	}
}
func TestBoundsAndReadVersions(t *testing.T) {
	empty := Tree{}
	base := Tree{{Kind: "directory", Mode: 0755, Path: "dir"}}
	v1, _ := base.Version("dir")
	negative, _ := base.Version("missing")
	rootBefore, _ := base.Version(".")
	rootAfter, _ := empty.Version(".")
	if rootBefore == rootAfter {
		t.Fatal("root membership identity lost")
	}
	entry, blobs := blobEntry("dir/file", "file", 0644, []byte("x"))
	next := append(append(Tree{}, base...), entry)
	v2, _ := next.Version("dir")
	positive, _ := next.Version("dir/file")
	if v1 == v2 || negative == positive {
		t.Fatal("membership or absence identity lost")
	}
	deps, e := NewDependencies(base, next, []string{"missing", "dir"}, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = ValidateDependencies(deps, base, next); e != nil {
		t.Fatal(e)
	}
	deps.Reads[0].Version = strings.Repeat("0", 64)
	if ValidateDependencies(deps, base, next) == nil {
		t.Fatal("stale read accepted")
	}
	big, bigBlobs := blobEntry("x", "file", 0644, make([]byte, MaxFileBytes+1))
	if (Tree{big}).Validate(bigBlobs) == nil {
		t.Fatal("oversize file")
	}
	many := Tree{}
	for i := 0; i < MaxFiles+1; i++ {
		ent := entry
		ent.Path = string(rune('A'+i/26)) + string(rune('a'+i%26))
		many = append(many, ent)
	}
	if many.Validate(blobs) == nil {
		t.Fatal("file count limit")
	}
	if empty.Validate(map[string][]byte{}) != nil {
		t.Fatal("empty tree rejected")
	}
}

func TestNewDependenciesRejectsMalformedCausalRevisions(t *testing.T) {
	base := Tree{}
	for name, id := range map[string]string{
		"empty":      "",
		"short":      strings.Repeat("a", 63),
		"long":       strings.Repeat("a", 65),
		"uppercase":  strings.Repeat("A", 64),
		"nonhex":     strings.Repeat("g", 64),
		"whitespace": strings.Repeat("a", 63) + " ",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewDependencies(base, base, nil, []string{id, id}); err == nil {
				t.Fatal("constructor accepted malformed causal revision")
			}
			invalid := Dependencies{Reads: []Read{}, Revisions: []string{id}, Writes: []string{}}
			if ValidateDependencies(invalid, base, base) == nil {
				t.Fatal("validator accepted malformed causal revision")
			}
		})
	}
}

func TestNewDependenciesPreservesCanonicalCausalRevisions(t *testing.T) {
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	revisions := []string{second, first, second}
	base := Tree{}
	deps, err := NewDependencies(base, base, []string{"missing", "missing"}, revisions)
	if err != nil {
		t.Fatal(err)
	}
	missing, err := base.Version("missing")
	if err != nil {
		t.Fatal(err)
	}
	expected, _ := Canonical(Dependencies{
		Reads:     []Read{{Path: "missing", Version: missing}},
		Revisions: []string{first, second},
		Writes:    []string{},
	})
	got, _ := Canonical(deps)
	if !bytes.Equal(got, expected) || ValidateDependencies(deps, base, base) != nil {
		t.Fatalf("valid dependency bytes changed: %s", got)
	}
	if len(revisions) != 3 || revisions[0] != second || revisions[1] != first || revisions[2] != second {
		t.Fatal("constructor mutated caller revisions")
	}
}

func TestFilesystemRoundTripAndDestinationSafety(t *testing.T) {
	input := t.TempDir()
	if e := os.Chmod(input, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(input, "empty"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Join(input, "empty"), 0755); e != nil {
		t.Fatal(e)
	}
	for name, content := range map[string][]byte{"binary": {0, 255, 10}, "emptyfile": {}, "run": []byte("never executed")} {
		if e := os.WriteFile(filepath.Join(input, name), content, 0644); e != nil {
			t.Fatal(e)
		}
		if e := os.Chmod(filepath.Join(input, name), 0644); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Chmod(filepath.Join(input, "run"), 0755); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("binary", filepath.Join(input, "link")); e != nil {
		t.Fatal(e)
	}
	tree, blobs, e := Snapshot(input)
	if e != nil {
		t.Fatal(e)
	}
	target := t.TempDir()
	if e = Populate(target, tree, blobs); e != nil {
		t.Fatal(e)
	}
	got, _, e := Snapshot(target)
	if e != nil {
		t.Fatal(e)
	}
	a, _ := Canonical(tree)
	b, _ := Canonical(got)
	if !bytes.Equal(a, b) {
		t.Fatal("filesystem changed source")
	}
	if e = Populate(target, tree, blobs); e == nil {
		t.Fatal("preexisting destination overwritten")
	}
	boundary := t.TempDir()
	sentinel := filepath.Join(boundary, "sentinel")
	output := filepath.Join(boundary, "view")
	if e := os.Mkdir(output, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(sentinel, []byte("foreign"), 0600); e != nil {
		t.Fatal(e)
	}
	bad, badBlobs := blobEntry("../sentinel", "file", 0644, []byte("damage"))
	if Populate(output, Tree{bad}, badBlobs) == nil {
		t.Fatal("traversal output")
	}
	unchanged, _ := os.ReadFile(sentinel)
	if string(unchanged) != "foreign" {
		t.Fatal("foreign file changed")
	}
	if Disjoint(input, input) == nil || Disjoint(input, filepath.Join(input, "empty")) == nil {
		t.Fatal("governing overlap")
	}
}
func FuzzCanonicalTree(f *testing.F) {
	f.Add([]byte(`[]`))
	f.Add([]byte(`[{"blob":null,"kind":"directory","mode":493,"path":"a"}]`))
	f.Add([]byte(`[{"Path":"../x"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var tree Tree
		if DecodeCanonical(b, &tree) != nil {
			return
		}
		if tree.Validate(map[string][]byte{}) == nil {
			again, e := Canonical(tree)
			if e != nil || !bytes.Equal(b, again) {
				t.Fatal("canonical ambiguity")
			}
		}
	})
}
func FuzzSymlinkBoundary(f *testing.F) {
	for _, s := range []string{"safe", "../foreign", "a/../../b", "/absolute", "a/..", "."} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		ent, blobs := blobEntry("link", "symlink", 0777, []byte(target))
		if (Tree{ent}).Validate(blobs) != nil {
			return
		}
		root := t.TempDir()
		if e := Populate(root, Tree{ent}, blobs); e != nil {
			t.Fatal(e)
		}
		link, e := os.Readlink(filepath.Join(root, "link"))
		if e != nil || link != target {
			t.Fatal("link bytes changed")
		}
	})
}

func TestPublicationBlobIDsReuseVerifiedBaseline(t *testing.T) {
	oldID := ID("blob", []byte("durable baseline content"))
	newID := ID("blob", []byte("new content"))
	secondID := ID("blob", []byte("other new content"))
	entry := func(path, id string) Entry {
		return Entry{Blob: &id, Kind: "file", Mode: 0644, Path: path}
	}
	before := Tree{entry("old.go", oldID)}
	mixed := Tree{
		{Kind: "directory", Mode: 0755, Path: "directory"},
		entry("first.go", newID),
		entry("new.go", secondID),
		entry("renamed.go", oldID),
		entry("repeated.go", newID),
	}
	tests := []struct {
		name          string
		before, after Tree
		want          []string
	}{
		{"empty", Tree{}, Tree{}, []string{}},
		{"unchanged", before, before, []string{}},
		{"removed", before, Tree{}, []string{}},
		{"rename", before, Tree{entry("renamed.go", oldID)}, []string{}},
		{"copy", before, Tree{entry("copy.go", oldID), entry("old.go", oldID)}, []string{}},
		{"replace", before, Tree{entry("old.go", newID)}, []string{newID}},
		{"new and repeated paths", before, mixed, []string{newID, secondID}},
		{"seed all unique blobs", Tree{}, mixed, []string{oldID, newID, secondID}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			slices.Sort(tc.want)
			originalBefore, err := Canonical(tc.before)
			if err != nil {
				t.Fatal(err)
			}
			originalAfter, err := Canonical(tc.after)
			if err != nil {
				t.Fatal(err)
			}
			got := PublicationBlobIDs(tc.before, tc.after)
			if !slices.Equal(got, tc.want) || !slices.IsSorted(got) {
				t.Fatalf("upload IDs %v, want %v", got, tc.want)
			}
			currentBefore, _ := Canonical(tc.before)
			currentAfter, _ := Canonical(tc.after)
			if !bytes.Equal(originalBefore, currentBefore) || !bytes.Equal(originalAfter, currentAfter) {
				t.Fatal("publication selection changed the source trees")
			}
		})
	}
}
