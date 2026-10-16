// SPDX-License-Identifier: BSD-3-Clause
package store

import (
	"bytes"
	"database/sql"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gonz0w/codevium/internal/source"
)

func TestTreeReadMaximumBytesAndFreshIntegrity(t *testing.T) {
	for _, fault := range []string{"none", "changed-byte", "missing-blob", "oversized-blob", "missing-entry", "extra-entry", "changed-mode", "changed-manifest"} {
		t.Run(fault, func(t *testing.T) {
			s := newStore(t)
			tree, blobs := source.Tree{}, map[string][]byte{}
			for i := range source.MaxFiles {
				data := bytes.Repeat([]byte{byte(i)}, source.MaxFileBytes)
				id := source.ID("blob", data)
				blobs[id] = data
				tree = append(tree, source.Entry{Blob: &id, Kind: "file", Mode: 0644, Path: fmt.Sprintf("file-%02d", i)})
			}
			id, err := source.ObjectID("tree", tree)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.transaction(func(tx *sql.Tx) error {
				got, err := insertTree(tx, tree, blobs)
				if err == nil && got != id {
					return fmt.Errorf("wrong stored identity")
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			assertBytes := func() {
				t.Helper()
				got, data, err := loadTree(s.db, id)
				if err != nil || !reflect.DeepEqual(got, tree) || !reflect.DeepEqual(data, blobs) {
					t.Fatal("maximum tree did not preserve all independently specified bytes", err)
				}
			}
			assertBytes()
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := s.db.Exec(query, args...); err != nil {
					t.Fatal(err)
				}
			}
			switch fault {
			case "none":
				assertBytes()
				return
			case "changed-byte":
				exec("DROP TRIGGER immutable_blob")
				data := bytes.Clone(blobs[*tree[0].Blob])
				data[len(data)-1] ^= 1
				exec("UPDATE blobs SET bytes=? WHERE digest=?", data, *tree[0].Blob)
			case "missing-blob":
				exec("PRAGMA foreign_keys=OFF")
				exec("DELETE FROM blobs WHERE digest=?", *tree[0].Blob)
			case "oversized-blob":
				exec("DROP TRIGGER immutable_blob")
				exec("UPDATE blobs SET bytes=zeroblob(?) WHERE digest=?", source.MaxFileBytes+1, *tree[0].Blob)
			case "missing-entry":
				exec("DELETE FROM tree_entries WHERE tree_id=? AND path=?", id, tree[0].Path)
			case "extra-entry":
				exec("INSERT INTO tree_entries VALUES(?,?,?,?,?)", id, "extra", "file", 0644, *tree[0].Blob)
			case "changed-mode":
				exec("DROP TRIGGER immutable_entry")
				exec("UPDATE tree_entries SET mode=493 WHERE tree_id=? AND path=?", id, tree[0].Path)
			case "changed-manifest":
				exec("DROP TRIGGER immutable_tree")
				exec("UPDATE trees SET manifest=? WHERE id=?", []byte("[]"), id)
			}
			// Corruption is injected after a successful read on the same open store.
			// A memoized success must never substitute for checking current bytes.
			if _, _, err = loadTree(s.db, id); err == nil {
				t.Fatal("changed source passed a fresh read")
			}
		})
	}
}

func TestTreeReadRejectsNonBlobStorage(t *testing.T) {
	for _, test := range []struct {
		name, storage, expression, original, replacement string
	}{
		{"text", "text", "CAST(? AS TEXT)", "123", "123"},
		{"integer", "integer", "CAST(? AS INTEGER)", "123", "123"},
		{"real", "real", "CAST(? AS REAL)", "1.5", "1.5"},
		{"oversized-text", "text", "CAST(? AS TEXT)", "small", strings.Repeat("\u00e9", source.MaxFileBytes)},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := newStore(t)
			published := publish(t, s, nil, "", map[string]string{"source": test.original})
			if _, _, err := loadTree(s.db, published.TreeID); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec("DROP TRIGGER immutable_blob"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.db.Exec("UPDATE blobs SET bytes="+test.expression, test.replacement); err != nil {
				t.Fatal(err)
			}
			var storage string
			if err := s.db.QueryRow("SELECT typeof(bytes) FROM blobs").Scan(&storage); err != nil || storage != test.storage {
				t.Fatal("storage corruption was not injected", storage, err)
			}
			if _, _, err := loadTree(s.db, published.TreeID); err == nil {
				t.Fatal("non-BLOB storage passed a fresh source read")
			}
		})
	}
}

func TestTreeReadEmptyDuplicateAndLinkContent(t *testing.T) {
	s := newStore(t)
	empty := source.ID("blob", nil)
	content := []byte("exact target bytes")
	shared := source.ID("blob", content)
	target := []byte("a")
	link := source.ID("blob", target)
	tree := source.Tree{
		{Kind: "directory", Mode: 0755, Path: "dir"},
		{Blob: &shared, Kind: "file", Mode: 0644, Path: "dir/a"},
		{Blob: &shared, Kind: "file", Mode: 0755, Path: "dir/b"},
		{Blob: &empty, Kind: "file", Mode: 0644, Path: "dir/empty"},
		{Blob: &link, Kind: "symlink", Mode: 0777, Path: "dir/link"},
	}
	blobs := map[string][]byte{empty: {}, shared: content, link: target}
	for _, tree := range []source.Tree{{}, tree} {
		var id string
		if err := s.transaction(func(tx *sql.Tx) error { var err error; id, err = insertTree(tx, tree, blobs); return err }); err != nil {
			t.Fatal(err)
		}
		got, data, err := loadTree(s.db, id)
		if err != nil || !reflect.DeepEqual(got, tree) {
			t.Fatal("empty/deduplicated/link tree changed", err)
		}
		if len(tree) == 0 {
			if len(data) != 0 {
				t.Fatal("empty tree fetched unrelated blobs")
			}
			continue
		}
		if len(data) != 3 {
			t.Fatal("wrong referenced content count", len(data))
		}
		for id, expected := range blobs {
			actual, ok := data[id]
			if !ok || !bytes.Equal(actual, expected) || source.ID("blob", actual) != id {
				t.Fatal("source bytes or identity changed")
			}
		}
	}
}
