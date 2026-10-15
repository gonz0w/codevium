// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
	"github.com/gonz0w/codevium/internal/store"
)

func TestCompositionOracleRejectsLostEdit(t *testing.T) {
	root := filepath.Join(t.TempDir(), "project")
	s, err := store.Init(root)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	publish := func(parent *string, tree source.Tree, blobs map[string][]byte) store.Published {
		t.Helper()
		change, err := s.NewChange("workload oracle regression")
		if err != nil {
			t.Fatal(err)
		}
		deps, err := source.NewDependencies(source.Tree{}, tree, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		id, err := source.ObjectID("tree", tree)
		if err != nil {
			t.Fatal(err)
		}
		result, err := s.Publish(store.Proposal{Revision: source.Revision{ChangeID: change, Dependencies: deps, ParentID: parent, TreeID: id}, Tree: tree, Blobs: blobs})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	base := publish(nil, source.Tree{}, map[string][]byte{})
	b := bytes.Repeat([]byte{'_'}, 65536)
	b[17] = 'A'
	id := source.ID("blob", b)
	p := publish(&base.RevisionID, source.Tree{{Blob: &id, Kind: "file", Mode: 0644, Path: "shared.txt"}}, map[string][]byte{id: b})
	composition, err := s.Compose(base.RevisionID, []string{p.RevisionID})
	if err != nil {
		t.Fatal(err)
	}
	if err := checkCompositions(root, map[string]map[string]string{composition: {"shared.txt": id}}); err != nil {
		t.Fatal(err)
	}
	// The bytes and all stored IDs are internally valid, but one required edit
	// is absent. A structural-validity check alone would accept this result.
	b[1041] = 'B'
	want := source.ID("blob", b)
	if err := checkCompositions(root, map[string]map[string]string{composition: {"shared.txt": want}}); err == nil {
		t.Fatal("lost independent edit passed oracle")
	}
	if err := checkCompositions(root, map[string]map[string]string{composition: {}}); err == nil {
		t.Fatal("unexpected file passed oracle")
	}
	db, err := sql.Open("sqlite3", "file:"+filepath.Join(root, "state/store.db")+"?mode=rw")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Deliberately bypass the immutable-row trigger to exercise the oracle's
	// independent content identity check against a corrupted fixture database.
	if _, err = db.Exec("DROP TRIGGER immutable_composition"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE compositions SET members=? WHERE id=?", []byte(`[]`), composition); err != nil {
		t.Fatal(err)
	}
	if err := checkCompositions(root, map[string]map[string]string{composition: {"shared.txt": id}}); err == nil {
		t.Fatal("substituted causal members passed oracle")
	}
}

func TestManagedBytesDeduplicatesAndRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "blob")
	if err := os.WriteFile(path, []byte("unique"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, filepath.Join(root, "artifact")); err != nil {
		t.Fatal(err)
	}
	if got, err := managedBytes(root); err != nil || got != 6 {
		t.Fatal("hardlink counted twice", got, err)
	}
	if err := os.Symlink(path, filepath.Join(root, "alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := managedBytes(root); err == nil {
		t.Fatal("symlink escaped declared project inventory")
	}
}

func TestSharedExpectedFilesSpecifyAllBytes(t *testing.T) {
	p := policy{Files: 50, Builders: 8, FileBytes: 65536}
	for _, shared := range []bool{false, true} {
		prefix := []int{7, 3, 0, 6, 4, 1, 5, 2}
		want := expectedFiles(p, 17, 0, prefix, shared)
		if len(want) != 50 {
			t.Fatal("wrong oracle size")
		}
		for i := range 8 {
			files := fileSet(p, 17, 0, i, shared)
			for path, b := range files {
				if path == "shared.txt" {
					continue
				}
				if want[path] != source.ID("blob", b) {
					t.Fatal("independent fixture disagrees with oracle")
				}
			}
		}
		if shared {
			b := bytes.Repeat([]byte{'_'}, 65536)
			for i := range 8 {
				b[i*1024+17] = byte(65 + i)
			}
			if want["shared.txt"] != source.ID("blob", b) {
				t.Fatal("shared oracle mismatched full content")
			}
			b[65535] = '!'
			if want["shared.txt"] == source.ID("blob", b) {
				t.Fatal("unrelated corruption passed oracle")
			}
		}
	}
}
