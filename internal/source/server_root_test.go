// SPDX-License-Identifier: BSD-3-Clause
package source

import (
	"os"
	"path/filepath"
	"testing"
)

func TestServerRootMaterializationAndSnapshotRetainOpenedDirectory(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "original")
	moved := filepath.Join(parent, "moved")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	entry, blobs := blobEntry("saved.txt", "file", 0644, []byte("inert published bytes"))
	tree := Tree{entry}
	if err := PopulateServerRoot(root, tree, blobs); err != nil {
		t.Fatal(err)
	}
	got, _, err := SnapshotServerRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := ObjectID("tree", tree)
	after, _ := ObjectID("tree", got)
	if before != after {
		t.Fatal("borrowed-root readback changed identity")
	}
	if files, err := os.ReadDir(path); err != nil || len(files) != 0 {
		t.Fatal("path replacement received source", files, err)
	}
	if content, err := os.ReadFile(filepath.Join(moved, "saved.txt")); err != nil || string(content) != "inert published bytes" {
		t.Fatal("held root unavailable", err)
	}
}
func TestServerRootMaterializationRetainsPartialAndValidationBoundary(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	entry, blobs := blobEntry("../escape", "file", 0644, []byte("inert"))
	if err := PopulateServerRoot(root, Tree{entry}, blobs); err == nil {
		t.Fatal("unsafe tree accepted")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("invalid source allocated files", files, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "partial"), []byte("retain"), 0600); err != nil {
		t.Fatal(err)
	}
	entry.Path = "saved.txt"
	if err := PopulateServerRoot(root, Tree{entry}, blobs); err == nil {
		t.Fatal("nonempty source root reused")
	}
	if content, err := os.ReadFile(filepath.Join(dir, "partial")); err != nil || string(content) != "retain" {
		t.Fatal("partial output removed", err)
	}
}
