// SPDX-License-Identifier: BSD-3-Clause
package source

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestComposeSameBase(t *testing.T) {
	objective, baseID := strings.Repeat("1", 32), strings.Repeat("2", 64)
	entry := func(path, content string) Entry {
		id := ID("blob", []byte(content))
		return Entry{Blob: &id, Path: path, Kind: "file", Mode: 0644}
	}
	origA, origB := entry("cache.go", "original cache"), entry("expiry.go", "original expiry")
	newA, newB := entry("cache.go", "new cache"), entry("expiry.go", "new expiry")
	base := Tree{origA, origB}
	proposal := func(change string, parent string, tree Tree, reads, causal []string) CompositionMember {
		t.Helper()
		d, err := NewDependencies(base, tree, reads, causal)
		if err != nil {
			t.Fatal(err)
		}
		treeID, err := ObjectID("tree", tree)
		if err != nil {
			t.Fatal(err)
		}
		r := Revision{ChangeID: strings.Repeat(change, 32), ParentID: &parent, TreeID: treeID, Dependencies: d}
		id, err := ObjectID("revision", r)
		if err != nil {
			t.Fatal(err)
		}
		return CompositionMember{ID: id, Revision: r, Tree: tree}
	}
	a := proposal("a", baseID, Tree{newA, origB}, nil, nil)
	b := proposal("b", baseID, Tree{origA, newB}, nil, []string{a.ID})
	first, tree, err := ComposeSameBase(objective, baseID, base, []CompositionMember{a, b})
	reverse, _, reverseErr := ComposeSameBase(objective, baseID, base, []CompositionMember{b, a})
	if err != nil || reverseErr != nil || !reflect.DeepEqual(tree, Tree{newA, newB}) || !reflect.DeepEqual(first, reverse) || !reflect.DeepEqual(base, Tree{origA, origB}) {
		t.Fatalf("unexpected or order-dependent composition: %v %v %v", tree, err, reverseErr)
	}
	repair := proposal("c", baseID, Tree{entry("cache.go", "repaired cache"), newB}, nil, nil)
	repaired, _, err := ComposeSameBase(objective, baseID, base, []CompositionMember{repair})
	if err != nil || repaired.TreeID == first.TreeID || !reflect.DeepEqual(repaired.Members, []string{repair.ID}) {
		t.Fatalf("repair did not produce a fresh composition: %v %v", repaired, err)
	}
	tests := []struct {
		name     string
		members  []CompositionMember
		conflict bool
	}{
		{"overlapping writes", []CompositionMember{a, repair}, true},
		{"changed read", []CompositionMember{a, proposal("b", baseID, Tree{origA, newB}, []string{"cache.go"}, nil)}, true},
		{"deleted read", []CompositionMember{proposal("c", baseID, Tree{origB}, nil, nil), proposal("b", baseID, Tree{origA, newB}, []string{"cache.go"}, nil)}, true},
		{"stale parent", []CompositionMember{proposal("b", strings.Repeat("3", 64), Tree{origA, newB}, nil, nil)}, true},
		{"missing causal dependency", []CompositionMember{b}, true},
		{"duplicate member", []CompositionMember{a, a}, false},
		{"forged revision identity", []CompositionMember{{ID: b.ID, Revision: a.Revision, Tree: a.Tree}}, false},
		{"substituted tree", []CompositionMember{{ID: a.ID, Revision: a.Revision, Tree: b.Tree}}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, tree, err := ComposeSameBase(objective, baseID, base, tc.members)
			if err == nil || errors.Is(err, ErrCompositionConflict) != tc.conflict || tree != nil || got.TreeID != "" {
				t.Fatalf("expected no candidate on rejection, got %v, %v, %v", got, tree, err)
			}
			if errors.Is(err, ErrChangedRead) != (tc.name == "changed read" || tc.name == "deleted read") {
				t.Fatalf("incorrect read classification: %v", err)
			}
			if errors.Is(err, ErrOverlappingWrites) != (tc.name == "overlapping writes") {
				t.Fatalf("incorrect overlap classification: %v", err)
			}
		})
	}
}

func TestComposeSameBasePathCaseCollisions(t *testing.T) {
	objective, baseID := strings.Repeat("1", 32), strings.Repeat("2", 64)
	blobs := map[string][]byte{}
	entry := func(path string) Entry {
		content := []byte(path)
		id := ID("blob", content)
		blobs[id] = content
		return Entry{Blob: &id, Path: path, Kind: "file", Mode: 0644}
	}
	proposal := func(base, tree Tree, change string) CompositionMember {
		t.Helper()
		if err := tree.Validate(blobs); err != nil {
			t.Fatal(err)
		}
		dependencies, err := NewDependencies(base, tree, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		treeID, err := ObjectID("tree", tree)
		if err != nil {
			t.Fatal(err)
		}
		revision := Revision{ChangeID: strings.Repeat(change, 32), ParentID: &baseID, TreeID: treeID, Dependencies: dependencies}
		id, err := ObjectID("revision", revision)
		if err != nil {
			t.Fatal(err)
		}
		return CompositionMember{ID: id, Revision: revision, Tree: tree}
	}
	base := Tree{}
	for _, second := range []string{"README", "Readme"} {
		t.Run(second, func(t *testing.T) {
			a := proposal(base, Tree{entry("Readme")}, "a")
			b := proposal(base, Tree{entry(second)}, "b")
			for _, members := range [][]CompositionMember{{a, b}, {b, a}} {
				composition, tree, err := ComposeSameBase(objective, baseID, base, members)
				if !errors.Is(err, ErrCompositionConflict) || !errors.Is(err, ErrOverlappingWrites) || tree != nil || composition.TreeID != "" {
					t.Fatalf("colliding proposal paths produced a candidate: %v %v %v", composition, tree, err)
				}
			}
		})
	}

	t.Run("distinct additions", func(t *testing.T) {
		a := proposal(base, Tree{entry("Readme")}, "a")
		b := proposal(base, Tree{entry("Readme.md")}, "b")
		first, tree, err := ComposeSameBase(objective, baseID, base, []CompositionMember{a, b})
		reverse, reversedTree, reverseErr := ComposeSameBase(objective, baseID, base, []CompositionMember{b, a})
		if err != nil || reverseErr != nil || !reflect.DeepEqual(first, reverse) || !reflect.DeepEqual(tree, reversedTree) || len(tree) != 2 {
			t.Fatalf("distinct additions failed: %v %v %v", tree, err, reverseErr)
		}
	})

	t.Run("case-only rename", func(t *testing.T) {
		base := Tree{entry("Readme")}
		renamed := Tree{entry("README")}
		a := proposal(base, renamed, "a")
		composition, tree, err := ComposeSameBase(objective, baseID, base, []CompositionMember{a})
		if err != nil || !reflect.DeepEqual(tree, renamed) || composition.TreeID != a.Revision.TreeID {
			t.Fatalf("valid case-only rename failed: %v %v", tree, err)
		}
		if !reflect.DeepEqual(base, Tree{entry("Readme")}) {
			t.Fatal("composition mutated its baseline")
		}
	})
}

func TestComposeSameBaseDirectoryWriteConflicts(t *testing.T) {
	objective, baseID := strings.Repeat("1", 32), strings.Repeat("2", 64)
	blobs := map[string][]byte{}
	content := func(path, kind, body string, mode int) Entry {
		id := ID("blob", []byte(body))
		blobs[id] = []byte(body)
		return Entry{Path: path, Kind: kind, Mode: mode, Blob: &id}
	}
	file := func(path string) Entry { return content(path, "file", path, 0644) }
	directory := func(path string) Entry { return Entry{Path: path, Kind: "directory", Mode: 0755} }
	dir, other, child := directory("docs"), directory("other"), file("docs/new")
	cases := []struct {
		name       string
		base, a, b Tree
		conflict   bool
	}{
		{"removed parent", Tree{dir}, Tree{}, Tree{dir, child}, true},
		{"parent replaced by file", Tree{dir}, Tree{file("docs")}, Tree{dir, child}, true},
		{"parent replaced by link", Tree{dir, other},
			Tree{content("docs", "symlink", "other", 0777), other}, Tree{dir, child, other}, true},
		{"removed nested parent", Tree{dir, directory("docs/nested")}, Tree{dir},
			Tree{dir, directory("docs/nested"), file("docs/nested/new")}, true},
		{"independent sibling additions", Tree{dir}, Tree{dir, file("docs/a")}, Tree{dir, file("docs/b")}, false},
		{"directory deletion and unrelated addition", Tree{dir}, Tree{}, Tree{dir, file("other")}, false},
		{"new nested directories", Tree{}, Tree{dir, directory("docs/nested"), file("docs/nested/new")},
			Tree{file("other")}, false},
	}
	proposal := func(base, tree Tree, change string) CompositionMember {
		t.Helper()
		if err := base.Validate(blobs); err != nil {
			t.Fatal(err)
		}
		if err := tree.Validate(blobs); err != nil {
			t.Fatal(err)
		}
		deps, err := NewDependencies(base, tree, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		treeID, err := ObjectID("tree", tree)
		if err != nil {
			t.Fatal(err)
		}
		revision := Revision{ChangeID: strings.Repeat(change, 32), ParentID: &baseID, TreeID: treeID, Dependencies: deps}
		id, err := ObjectID("revision", revision)
		if err != nil {
			t.Fatal(err)
		}
		return CompositionMember{ID: id, Revision: revision, Tree: tree}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, b := proposal(tc.base, tc.a, "a"), proposal(tc.base, tc.b, "b")
			first, tree, err := ComposeSameBase(objective, baseID, tc.base, []CompositionMember{a, b})
			reverse, reversedTree, reverseErr := ComposeSameBase(objective, baseID, tc.base, []CompositionMember{b, a})
			if tc.conflict {
				for _, result := range []struct {
					composition Composition
					tree        Tree
					err         error
				}{{first, tree, err}, {reverse, reversedTree, reverseErr}} {
					if !errors.Is(result.err, ErrCompositionConflict) || !errors.Is(result.err, ErrOverlappingWrites) || result.tree != nil || result.composition.TreeID != "" {
						t.Fatalf("invalid parent produced a candidate: %v %v %v", result.composition, result.tree, result.err)
					}
				}
				if err.Error() != reverseErr.Error() {
					t.Fatalf("order-dependent conflict: %v and %v", err, reverseErr)
				}
				return
			}
			if err != nil || reverseErr != nil || !reflect.DeepEqual(first, reverse) || !reflect.DeepEqual(tree, reversedTree) {
				t.Fatalf("valid directory changes failed: %v %v", err, reverseErr)
			}
			if err := tree.Validate(blobs); err != nil {
				t.Fatalf("invalid composed tree: %v", err)
			}
		})
	}
}
