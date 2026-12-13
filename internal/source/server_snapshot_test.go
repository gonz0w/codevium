// SPDX-License-Identifier: BSD-3-Clause
package source

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestServerSnapshotUsesProductionBoundsWithoutWideningLocalSnapshot(t *testing.T) {
	dir := t.TempDir()
	for i := range 128 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := Snapshot(dir); err == nil {
		t.Fatal("local file count widened")
	}
	tree, blobs, err := SnapshotServer(dir)
	if err != nil || len(tree) != 128 || tree.ValidateServer(blobs) != nil {
		t.Fatal(len(tree), err)
	}
	if err = os.WriteFile(filepath.Join(dir, "f0000"), bytes.Repeat([]byte("a"), 1<<20), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err = SnapshotServer(dir); err != nil {
		t.Fatal("production 1 MiB file rejected", err)
	}
	if err = os.WriteFile(filepath.Join(dir, "f0000"), bytes.Repeat([]byte("a"), (1<<20)+1), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err = SnapshotServer(dir); err == nil {
		t.Fatal("oversized file accepted")
	}
}

func TestServerSnapshotBoundsLogicalBytesBeforeDeduplicatedStorage(t *testing.T) {
	dir := t.TempDir()
	body := bytes.Repeat([]byte("x"), 1<<20)
	for i := range 32 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%02d", i)), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	tree, blobs, err := SnapshotServer(dir)
	if err != nil || len(tree) != 32 || len(blobs) != 1 {
		t.Fatal("maximum repeated source failed", err)
	}
	if err = os.WriteFile(filepath.Join(dir, "z"), []byte("extra"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err = SnapshotServer(dir); err == nil {
		t.Fatal("deduplication bypassed aggregate logical bound")
	}
}

func TestServerMaterializationRetainsLocalExecutionBoundary(t *testing.T) {
	tree, blobs := serverTree(128, 1)
	local, production := t.TempDir(), t.TempDir()
	if err := Populate(local, tree, blobs); err == nil {
		t.Fatal("local materializer widened")
	}
	if err := PopulateServer(production, tree, blobs); err != nil {
		t.Fatal(err)
	}
	captured, _, err := SnapshotServer(production)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := ObjectID("tree", tree)
	after, _ := ObjectID("tree", captured)
	if before != after {
		t.Fatal("production materialization changed source identity")
	}
}
